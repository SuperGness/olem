use anyhow::{Context, Result};
use ast_grep_core::Pattern;
use ast_grep_core::tree_sitter::LanguageExt;
use grep_matcher::{LineTerminator, Matcher};
use grep_regex::{RegexMatcher, RegexMatcherBuilder};
use grep_searcher::sinks::UTF8;
use grep_searcher::{BinaryDetection, SearcherBuilder};
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use olem_proto::{
    DecodedFile, ExploreQuery, ExploreRequest, ExploreResponse, ExploreResultItem, FileOutline,
    GrammarId, MAX_EXPLORE_OUTLINES, MAX_EXPLORE_QUERIES, SearchMatch, SearchOutputMode,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

use crate::grammars::AstLang;
use crate::outline::extract_outline;
use crate::rank::select_ranked_matches;

const DEFAULT_MAX_RESULTS: usize = 50;
const FILE_CACHE_SHARDS: usize = 16;
pub(crate) const FILE_CACHE_MAX_FILE_BYTES: u64 = 512 * 1024;
const FILE_CACHE_MAX_BYTES_PER_SHARD: usize = 1024 * 1024; // 16 MB total across 16 shards with LRU eviction
const FILE_HASH_MAX_ENTRIES_PER_SHARD: usize = 8192;
const WALK_CACHE_MAX_ENTRIES: usize = 64;
const WALK_CACHE_MAX_WATCHED_DIRS: usize = 65_536;
const TEXT_MATCHER_CACHE_MAX_ENTRIES: usize = 512;
const REGEX_SET_CACHE_MAX_ENTRIES: usize = 128;
pub(crate) const STAT_COHERENCE_LEASE_MS: u64 = 250;

static WALK_INVALIDATION_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[inline]
pub(crate) fn current_walk_invalidation_epoch() -> u64 {
    WALK_INVALIDATION_EPOCH.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn now_monotonic_ms() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nanos: i64,
}

#[cfg(unix)]
pub(crate) const FILE_STAMP_PLATFORM_TAG: u8 = 1;
#[cfg(not(unix))]
pub(crate) const FILE_STAMP_PLATFORM_TAG: u8 = 2;

impl FileStamp {
    pub(crate) fn mtime_secs(&self) -> i64 {
        self.mtime_secs
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.mtime_secs.to_le_bytes());
        out.extend_from_slice(&self.mtime_nanos.to_le_bytes());
        #[cfg(unix)]
        {
            out.extend_from_slice(&self.ino.to_le_bytes());
            out.extend_from_slice(&self.ctime_secs.to_le_bytes());
            out.extend_from_slice(&self.ctime_nanos.to_le_bytes());
        }
    }

    pub(crate) fn decode(buf: &mut &[u8]) -> Option<Self> {
        fn take<const N: usize>(buf: &mut &[u8]) -> Option<[u8; N]> {
            if buf.len() < N {
                return None;
            }
            let (head, rest) = buf.split_at(N);
            *buf = rest;
            head.try_into().ok()
        }
        let len = u64::from_le_bytes(take::<8>(buf)?);
        let mtime_secs = i64::from_le_bytes(take::<8>(buf)?);
        let mtime_nanos = u32::from_le_bytes(take::<4>(buf)?);
        #[cfg(unix)]
        {
            let ino = u64::from_le_bytes(take::<8>(buf)?);
            let ctime_secs = i64::from_le_bytes(take::<8>(buf)?);
            let ctime_nanos = i64::from_le_bytes(take::<8>(buf)?);
            Some(Self {
                len,
                mtime_secs,
                mtime_nanos,
                ino,
                ctime_secs,
                ctime_nanos,
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len,
                mtime_secs,
                mtime_nanos,
            })
        }
    }
}

pub(crate) fn file_stamp_from_meta(meta: &std::fs::Metadata) -> Option<FileStamp> {
    let mt = meta.modified().ok()?;
    let (mtime_secs, mtime_nanos) = match mt.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
            ino: meta.ino(),
            ctime_secs: meta.ctime(),
            ctime_nanos: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
        })
    }
}

pub(crate) fn path_stamp(path: &Path) -> Option<FileStamp> {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| file_stamp_from_meta(&m))
}

fn path_shard_index(path: &Path) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut hasher);
    (hasher.finish() as usize) & (FILE_CACHE_SHARDS - 1)
}

#[derive(Clone, Copy, Debug)]
struct InlineMatchSpan {
    line: u32,
    col: u32,
    start: u32,
    end: u32,
}

#[derive(Clone, Copy)]
struct LiteralFileSummary {
    count: usize,
    first_span: Option<InlineMatchSpan>,
}

type LiteralMemoMap = RwLock<HashMap<Box<str>, LiteralFileSummary>>;

const LITERAL_MEMO_MAX_PER_FILE: usize = 256;

fn build_line_ends(bytes: &[u8]) -> Arc<[u32]> {
    if bytes.is_empty() {
        return Arc::from(&[][..]);
    }
    let mut ends = Vec::with_capacity(bytes.len() / 40 + 2);
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            ends.push(i as u32);
        }
    }
    if *bytes.last().unwrap() != b'\n' {
        ends.push(bytes.len() as u32);
    }
    Arc::from(ends)
}

#[derive(Clone)]
enum CachedFileContent {
    Text(Arc<str>, Arc<[u32]>, Arc<LiteralMemoMap>),
    Binary,
}

struct CachedDecodedFile {
    stamp: FileStamp,
    byte_len: usize,
    content: CachedFileContent,
    last_access: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct FileCacheShard {
    entries: HashMap<PathBuf, CachedDecodedFile>,
    total_bytes: usize,
}

fn next_cache_access_tick() -> u64 {
    static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    TICK.fetch_add(1, Ordering::Relaxed)
}

fn file_text_cache() -> &'static [RwLock<FileCacheShard>; FILE_CACHE_SHARDS] {
    static CACHE: OnceLock<[RwLock<FileCacheShard>; FILE_CACHE_SHARDS]> = OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| RwLock::new(FileCacheShard::default())))
}

struct CachedHashEntry {
    stamp: FileStamp,
    hash: [u8; 32],
    last_access: std::sync::atomic::AtomicU64,
}

type FileHashShardMap = HashMap<PathBuf, CachedHashEntry>;
type SearchEntryTriple = (Arc<str>, Arc<[u32]>, Option<Arc<LiteralMemoMap>>);
type TextMatcherCacheKey = (String, bool, bool, bool);

fn file_hash_cache() -> &'static [RwLock<FileHashShardMap>; FILE_CACHE_SHARDS] {
    static CACHE: OnceLock<[RwLock<FileHashShardMap>; FILE_CACHE_SHARDS]> = OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| RwLock::new(HashMap::new())))
}

pub(crate) fn decode_file_bytes_for_search(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let body = &bytes[3..];
        if body.contains(&0) {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(body) {
            Some(s.to_string())
        } else {
            let dec = DecodedFile::from_bytes(bytes);
            if dec.had_decode_errors || dec.text.contains('\0') {
                return None;
            }
            Some(dec.text)
        }
    } else if !bytes.contains(&0) {
        if let Ok(s) = std::str::from_utf8(bytes) {
            Some(s.to_string())
        } else {
            let dec = DecodedFile::from_bytes(bytes);
            if dec.had_decode_errors || dec.text.contains('\0') {
                return None;
            }
            Some(dec.text)
        }
    } else if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        let dec = DecodedFile::from_bytes(bytes);
        if dec.had_decode_errors || dec.text.contains('\0') {
            return None;
        }
        Some(dec.text)
    } else {
        None
    }
}

/// Loads a text file's decoded contents, reusing a 16-shard memory cache ONLY when live
/// filesystem `(mtime, ctime, ino, len)` metadata matches identically (zero staleness).
pub(crate) fn load_cached_search_text(abs_path: &Path) -> Option<Arc<str>> {
    load_cached_search_entry(abs_path).map(|(text, _, _)| text)
}

fn load_cached_search_entry(abs_path: &Path) -> Option<SearchEntryTriple> {
    let meta = std::fs::metadata(abs_path).ok()?;
    let stamp = file_stamp_from_meta(&meta);
    let cacheable = meta.len() <= FILE_CACHE_MAX_FILE_BYTES && stamp.is_some();

    if cacheable {
        let st = stamp.unwrap();
        let shard = &file_text_cache()[path_shard_index(abs_path)];
        if let Ok(guard) = shard.read()
            && let Some(entry) = guard.entries.get(abs_path)
            && entry.stamp == st
        {
            entry
                .last_access
                .store(next_cache_access_tick(), Ordering::Relaxed);
            return match &entry.content {
                CachedFileContent::Text(arc, line_ends, memo) => Some((
                    Arc::clone(arc),
                    Arc::clone(line_ends),
                    Some(Arc::clone(memo)),
                )),
                CachedFileContent::Binary => None,
            };
        }
        let bytes = std::fs::read(abs_path).ok()?;
        let decoded = decode_file_bytes_for_search(&bytes);
        let tick = next_cache_access_tick();
        let (ret, cached) = match decoded {
            Some(text) => {
                let line_ends = build_line_ends(text.as_bytes());
                let byte_len = text.len() + line_ends.len() * std::mem::size_of::<u32>();
                let arc: Arc<str> = Arc::from(text);
                let memo: Arc<LiteralMemoMap> = Arc::new(RwLock::new(HashMap::new()));
                (
                    Some((
                        Arc::clone(&arc),
                        Arc::clone(&line_ends),
                        Some(Arc::clone(&memo)),
                    )),
                    CachedDecodedFile {
                        stamp: st,
                        byte_len,
                        content: CachedFileContent::Text(arc, line_ends, memo),
                        last_access: std::sync::atomic::AtomicU64::new(tick),
                    },
                )
            }
            None => (
                None,
                CachedDecodedFile {
                    stamp: st,
                    byte_len: 0,
                    content: CachedFileContent::Binary,
                    last_access: std::sync::atomic::AtomicU64::new(tick),
                },
            ),
        };
        if let Ok(mut guard) = shard.write() {
            if let Some(prev) = guard.entries.remove(abs_path) {
                guard.total_bytes = guard.total_bytes.saturating_sub(prev.byte_len);
            }
            if guard.total_bytes + cached.byte_len > FILE_CACHE_MAX_BYTES_PER_SHARD {
                let target_budget =
                    (FILE_CACHE_MAX_BYTES_PER_SHARD * 3 / 4).saturating_sub(cached.byte_len);
                let mut by_age: Vec<(PathBuf, u64, usize)> = guard
                    .entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.last_access.load(Ordering::Relaxed), v.byte_len))
                    .collect();
                by_age.sort_unstable_by_key(|(_, acc, _)| *acc);
                for (victim_path, _, victim_bytes) in by_age {
                    if guard.total_bytes <= target_budget {
                        break;
                    }
                    if guard.entries.remove(&victim_path).is_some() {
                        guard.total_bytes = guard.total_bytes.saturating_sub(victim_bytes);
                    }
                }
            }
            guard.total_bytes += cached.byte_len;
            guard.entries.insert(abs_path.to_path_buf(), cached);
        }
        ret
    } else {
        let bytes = std::fs::read(abs_path).ok()?;
        decode_file_bytes_for_search(&bytes).map(|text| {
            let line_ends = build_line_ends(text.as_bytes());
            (Arc::from(text), line_ends, None)
        })
    }
}

/// Computes BLAKE3 hash of `abs_path`, reusing a metadata-validated cache when live filesystem
/// `(mtime, ctime, ino, len)` matches identically.
pub(crate) fn cached_file_blake3(abs_path: &Path) -> Option<[u8; 32]> {
    let meta = std::fs::metadata(abs_path).ok()?;
    let stamp = file_stamp_from_meta(&meta)?;
    let shard = &file_hash_cache()[path_shard_index(abs_path)];
    if let Ok(guard) = shard.read()
        && let Some(entry) = guard.get(abs_path)
        && entry.stamp == stamp
    {
        entry
            .last_access
            .store(next_cache_access_tick(), Ordering::Relaxed);
        return Some(entry.hash);
    }
    let bytes = std::fs::read(abs_path).ok()?;
    let hash = *blake3::hash(&bytes).as_bytes();
    if let Ok(mut guard) = shard.write() {
        if guard.len() >= FILE_HASH_MAX_ENTRIES_PER_SHARD {
            let target_keep = FILE_HASH_MAX_ENTRIES_PER_SHARD * 3 / 4;
            let mut by_age: Vec<(PathBuf, u64)> = guard
                .iter()
                .map(|(k, v)| (k.clone(), v.last_access.load(Ordering::Relaxed)))
                .collect();
            by_age.sort_unstable_by_key(|(_, acc)| *acc);
            let evict_n = by_age.len().saturating_sub(target_keep);
            for (victim, _) in by_age.into_iter().take(evict_n) {
                guard.remove(&victim);
            }
        }
        guard.insert(
            abs_path.to_path_buf(),
            CachedHashEntry {
                stamp,
                hash,
                last_access: std::sync::atomic::AtomicU64::new(next_cache_access_tick()),
            },
        );
    }
    Some(hash)
}

struct CachedWalkEntry {
    watched_dirs: Vec<(PathBuf, FileStamp)>,
    watched_ignores: Vec<(PathBuf, Option<FileStamp>)>,
    files: Arc<Vec<WalkedFileEntry>>,
    redacted_paths: Vec<String>,
    watch_seq: Arc<std::sync::atomic::AtomicU64>,
    verified_epoch: Arc<std::sync::atomic::AtomicU64>,
    verified_ms: Arc<std::sync::atomic::AtomicU64>,
}

type WalkCacheKey = (PathBuf, Option<String>);

fn walk_cache() -> &'static RwLock<HashMap<WalkCacheKey, CachedWalkEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<WalkCacheKey, CachedWalkEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

enum WalkCacheStatus {
    Fresh,
    DirtyDirs {
        dirs: Vec<PathBuf>,
        next_watch_seq: u64,
    },
    Stale,
}

fn check_walk_entry_status(
    canon_root: &Path,
    is_root_walk: bool,
    entry: &CachedWalkEntry,
) -> WalkCacheStatus {
    let cur_epoch = current_walk_invalidation_epoch();
    let now_ms = now_monotonic_ms();

    if is_root_walk
        && entry.watched_dirs.len() >= 128
        && entry.verified_epoch.load(Ordering::Relaxed) == cur_epoch
    {
        let saved_seq = entry.watch_seq.load(Ordering::Relaxed);
        match crate::fswatch::query_watch_delta(canon_root, saved_seq) {
            crate::fswatch::WatchDelta::Events { latest_seq, events } => {
                if events.iter().any(|e| e.is_ignore_file) {
                    return WalkCacheStatus::Stale;
                }
                let mut dirty_dirs: Vec<PathBuf> = Vec::new();
                for ev in &events {
                    if ev.is_structural {
                        let Some(parent) = ev.abs_path.parent() else {
                            return WalkCacheStatus::Stale;
                        };
                        if !parent.starts_with(canon_root) {
                            return WalkCacheStatus::Stale;
                        }
                        if ev.abs_path.is_dir() {
                            return WalkCacheStatus::Stale;
                        }
                        let pb = parent.to_path_buf();
                        if !dirty_dirs.contains(&pb) {
                            dirty_dirs.push(pb);
                        }
                        if dirty_dirs.len() > 16 {
                            return WalkCacheStatus::Stale;
                        }
                    }
                }
                if dirty_dirs.is_empty() {
                    entry.watch_seq.store(latest_seq, Ordering::Relaxed);
                    entry.verified_ms.store(now_ms, Ordering::Relaxed);
                    return WalkCacheStatus::Fresh;
                }
                return WalkCacheStatus::DirtyDirs {
                    dirs: dirty_dirs,
                    next_watch_seq: latest_seq,
                };
            }
            crate::fswatch::WatchDelta::Unsupported => {
                if entry.watched_dirs.len() >= 512
                    && now_ms.saturating_sub(entry.verified_ms.load(Ordering::Relaxed))
                        <= STAT_COHERENCE_LEASE_MS
                {
                    return WalkCacheStatus::Fresh;
                }
            }
            crate::fswatch::WatchDelta::Overflow(_) => {}
        }
    }

    for (ign, saved_opt) in &entry.watched_ignores {
        if &path_stamp(ign) != saved_opt {
            return WalkCacheStatus::Stale;
        }
    }

    let changed_dirs: Vec<PathBuf> = if entry.watched_dirs.len() >= 128 {
        entry
            .watched_dirs
            .par_iter()
            .filter_map(|(dir, saved_stamp)| {
                if path_stamp(dir).as_ref() != Some(saved_stamp) {
                    Some(dir.clone())
                } else {
                    None
                }
            })
            .collect()
    } else {
        entry
            .watched_dirs
            .iter()
            .filter_map(|(dir, saved_stamp)| {
                if path_stamp(dir).as_ref() != Some(saved_stamp) {
                    Some(dir.clone())
                } else {
                    None
                }
            })
            .collect()
    };

    let latest_watch = if is_root_walk {
        match crate::fswatch::query_watch_delta(canon_root, entry.watch_seq.load(Ordering::Relaxed))
        {
            crate::fswatch::WatchDelta::Events { latest_seq, .. }
            | crate::fswatch::WatchDelta::Overflow(latest_seq) => latest_seq,
            crate::fswatch::WatchDelta::Unsupported => 0,
        }
    } else {
        0
    };

    if changed_dirs.is_empty() {
        entry.verified_epoch.store(cur_epoch, Ordering::Relaxed);
        entry.verified_ms.store(now_ms, Ordering::Relaxed);
        if latest_watch > 0 {
            entry.watch_seq.store(latest_watch, Ordering::Relaxed);
        }
        return WalkCacheStatus::Fresh;
    }

    if is_root_walk && changed_dirs.len() <= 16 {
        return WalkCacheStatus::DirtyDirs {
            dirs: changed_dirs,
            next_watch_seq: latest_watch,
        };
    }

    WalkCacheStatus::Stale
}

fn try_splice_dirty_dirs_into_walk(
    canon_root: &Path,
    prev: &CachedWalkEntry,
    dirty_dirs: &[PathBuf],
    next_watch_seq: u64,
) -> Option<CachedWalkEntry> {
    let known_dirs: std::collections::HashSet<&Path> =
        prev.watched_dirs.iter().map(|(p, _)| p.as_path()).collect();
    let dirty_set: std::collections::HashSet<&Path> =
        dirty_dirs.iter().map(PathBuf::as_path).collect();

    let has_git = canon_root.join(".git").exists();
    let has_root_cargo = canon_root.join("Cargo.toml").is_file();
    let root_target_dir = canon_root.join("target");

    let mut fresh_files_to_add: Vec<WalkedFileEntry> = Vec::new();
    let mut fresh_redacted_to_add: Vec<String> = Vec::new();
    let mut updated_dir_stamps: HashMap<PathBuf, FileStamp> =
        HashMap::with_capacity(dirty_dirs.len());

    for dir_p in dirty_dirs {
        if !dir_p.is_dir() || !known_dirs.contains(dir_p.as_path()) {
            return None;
        }
        if dir_p != canon_root
            && (dir_p.join(".gitignore").exists() || dir_p.join(".ignore").exists())
        {
            return None;
        }
        let new_dir_stamp = path_stamp(dir_p)?;
        updated_dir_stamps.insert(dir_p.clone(), new_dir_stamp);

        let mut builder = WalkBuilder::new(dir_p);
        builder
            .max_depth(Some(1))
            .hidden(false)
            .parents(false)
            .require_git(false)
            .git_global(false)
            .git_ignore(true)
            .git_exclude(false)
            .ignore(true);

        // Apply ancestor `.gitignore` / `.ignore` from `canon_root` down to `dir_p`
        let mut anc_chain: Vec<&Path> = Vec::new();
        let mut cur = Some(dir_p.as_path());
        while let Some(a) = cur {
            anc_chain.push(a);
            if a == canon_root {
                break;
            }
            cur = a.parent();
        }
        for anc in anc_chain.into_iter().rev() {
            for ign_name in [".gitignore", ".ignore"] {
                let ip = anc.join(ign_name);
                if ip.is_file() {
                    let _ = builder.add_ignore(ip);
                }
            }
        }
        if let Some(excl) = resolve_git_exclude_path(canon_root)
            && excl.is_file()
        {
            let _ = builder.add_ignore(excl);
        }
        if let Some(global_ign) = crate::map::cached_global_gitignore() {
            let _ = builder.add_ignore(global_ign);
        }

        for item in builder.build() {
            let Ok(dent) = item else {
                return None;
            };
            let p = dent.path();
            if p == dir_p {
                continue;
            }
            let ft = dent.file_type()?;
            let name = dent.file_name().to_string_lossy();
            if ft.is_dir() {
                if matches!(name.as_ref(), ".git" | ".olem-data" | "node_modules") {
                    continue;
                }
                if name == "target"
                    && (p.join("CACHEDIR.TAG").is_file()
                        || (!has_git && has_root_cargo && p == root_target_dir))
                {
                    continue;
                }
                // If a brand-new child directory was created, fall back to full walk so `watched_dirs` tracks it!
                if !known_dirs.contains(p) {
                    return None;
                }
                continue;
            }
            if ft.is_file() {
                let rel = rel_display_with_canon(canon_root, p);
                if is_sensitive_path(p) {
                    fresh_redacted_to_add.push(rel);
                } else {
                    fresh_files_to_add.push(WalkedFileEntry {
                        abs_path: p.to_path_buf(),
                        rel_path: rel,
                        grammar: GrammarId::from_path(p),
                    });
                }
            }
        }
    }

    let mut next_files: Vec<WalkedFileEntry> = prev
        .files
        .iter()
        .filter(|fe| {
            fe.abs_path
                .parent()
                .is_none_or(|par| !dirty_set.contains(par))
        })
        .cloned()
        .collect();
    next_files.extend(fresh_files_to_add);
    next_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut next_redacted: Vec<String> = prev
        .redacted_paths
        .iter()
        .filter(|rel| {
            let full = canon_root.join(rel);
            full.parent().is_none_or(|par| !dirty_set.contains(par))
        })
        .cloned()
        .collect();
    next_redacted.extend(fresh_redacted_to_add);
    next_redacted.sort();
    next_redacted.dedup();

    let next_watched_dirs: Vec<(PathBuf, FileStamp)> = prev
        .watched_dirs
        .iter()
        .map(|(d, st)| {
            let nst = updated_dir_stamps.get(d).copied().unwrap_or(*st);
            (d.clone(), nst)
        })
        .collect();

    Some(CachedWalkEntry {
        watched_dirs: next_watched_dirs,
        watched_ignores: prev.watched_ignores.clone(),
        files: Arc::new(next_files),
        redacted_paths: next_redacted,
        watch_seq: Arc::new(std::sync::atomic::AtomicU64::new(next_watch_seq)),
        verified_epoch: Arc::new(std::sync::atomic::AtomicU64::new(
            current_walk_invalidation_epoch(),
        )),
        verified_ms: Arc::new(std::sync::atomic::AtomicU64::new(now_monotonic_ms())),
    })
}

pub fn invalidate_walk_cache_for_root(_root: &Path) {
    // Bumping `WALK_INVALIDATION_EPOCH` expires all short stat leases immediately (0 ms staleness):
    // if directories/ignores changed on disk, `is_walk_entry_fresh` detects it on the next access;
    // if only an existing file was edited in-place, the 60k-file walk list & Arc identity are preserved!
    WALK_INVALIDATION_EPOCH.fetch_add(1, Ordering::Release);
}

fn resolve_git_exclude_path(canon_root: &Path) -> Option<PathBuf> {
    let dot_git = canon_root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git.join("info").join("exclude"));
    }
    if dot_git.is_file()
        && let Ok(raw) = std::fs::read_to_string(&dot_git)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:")
    {
        let p = PathBuf::from(rest.trim());
        let git_dir = if p.is_absolute() {
            p
        } else {
            canon_root.join(p)
        };
        if let Ok(commondir) = std::fs::read_to_string(git_dir.join("commondir")) {
            let cd = PathBuf::from(commondir.trim());
            let common = if cd.is_absolute() {
                cd
            } else {
                git_dir.join(cd)
            };
            return Some(common.join("info").join("exclude"));
        }
        return Some(git_dir.join("info").join("exclude"));
    }
    None
}

/// Lower score = rarer byte in typical source code, minimizing 2-byte hash collisions.
#[inline]
fn literal_byte_freq(b: u8) -> u16 {
    match b {
        b' ' | b'\t' | b'\n' | b'\r' => 255,
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 220,
        b'_' | b'/' | b'.' | b',' | b';' => 200,
        b'l' | b'c' | b'd' | b'u' | b'm' | b'p' | b'f' => 165,
        b'g' | b'h' | b'y' | b'w' | b'b' | b'v' | b'k' => 110,
        b'0'..=b'9' => 95,
        b'A'..=b'Z' => 75,
        b'x' | b'j' | b'q' | b'z' => 35,
        128..=255 => 20,
        _ => 60,
    }
}

#[inline]
fn hash_pair_12(b0: u8, b1: u8) -> usize {
    (((b0 as usize).wrapping_mul(131)) ^ (b1 as usize)) & 4095
}

struct PlainPat<'a> {
    query_idx: usize,
    bytes: &'a [u8],
    first: u8,
    last: u8,
    pair_off: usize,
    collect_extra: bool,
    cap: usize,
}

/// L1-cache-resident (`16 KB` 2-byte-gram bitmask table) single-pass scanner for up to 32
/// uncached plain-literal queries simultaneously — zero regex compilation, zero pool/mutex locks.
struct MultiLiteralScanner<'a> {
    pats: Vec<PlainPat<'a>>,
    pair_table: Box<[u32; 4096]>,
    len1_table: [u32; 256],
    has_len1: bool,
}

impl<'a> MultiLiteralScanner<'a> {
    fn new(queries: &'a [CompiledQuery], plain_qis: &[usize]) -> Self {
        debug_assert!(plain_qis.len() <= 32);
        let mut pats = Vec::with_capacity(plain_qis.len());
        let mut pair_table = Box::new([0u32; 4096]);
        let mut len1_table = [0u32; 256];
        let mut has_len1 = false;

        for (bit, &qi) in plain_qis.iter().enumerate() {
            let q = &queries[qi];
            let bytes = q.pattern_raw.as_bytes();
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            let mut pair_off = 0usize;
            if bytes.len() == 1 {
                len1_table[first as usize] |= 1u32 << bit;
                has_len1 = true;
            } else {
                let mut best_score = u16::MAX;
                for off in 0..bytes.len() - 1 {
                    let score = literal_byte_freq(bytes[off]) + literal_byte_freq(bytes[off + 1]);
                    if score < best_score {
                        best_score = score;
                        pair_off = off;
                    }
                }
                let h = hash_pair_12(bytes[pair_off], bytes[pair_off + 1]);
                pair_table[h] |= 1u32 << bit;
            }
            pats.push(PlainPat {
                query_idx: qi,
                bytes,
                first,
                last,
                pair_off,
                collect_extra: q.output_mode == SearchOutputMode::Content && q.max_results > 1,
                cap: q.max_results,
            });
        }

        Self {
            pats,
            pair_table,
            len1_table,
            has_len1,
        }
    }

    #[inline]
    fn record_hit(
        pat: &PlainPat<'_>,
        search_str: &str,
        line_idx: usize,
        line_start: usize,
        raw_end: usize,
        match_offset_in_line: usize,
        slot_out: &mut PerQueryFileHits,
    ) {
        slot_out.count += 1;
        let need_span = slot_out.first_span.is_none()
            || (pat.collect_extra && (1 + slot_out.extra_spans.len()) < pat.cap);
        if need_span {
            let hit = line_start + match_offset_in_line;
            let prefix = &search_str[line_start..hit];
            let col = if prefix.is_ascii() {
                match_offset_in_line + 1
            } else {
                prefix.chars().count() + 1
            };
            let span = InlineMatchSpan {
                line: (line_idx + 1) as u32,
                col: col as u32,
                start: line_start as u32,
                end: raw_end as u32,
            };
            if slot_out.first_span.is_none() {
                slot_out.first_span = Some(span);
            } else {
                slot_out.extra_spans.push(span);
            }
        }
    }

    fn scan_lines(
        &self,
        search_str: &str,
        line_ends: &[u32],
        active_mask: u32,
        hits: &mut [PerQueryFileHits],
    ) {
        let search_bytes = search_str.as_bytes();
        let mut line_start = 0usize;

        if !self.has_len1 {
            for (line_idx, &le_u32) in line_ends.iter().enumerate() {
                let line_end = le_u32 as usize;
                let raw_end = if line_end > line_start && search_bytes[line_end - 1] == b'\r' {
                    line_end - 1
                } else {
                    line_end
                };
                let line_bytes = &search_bytes[line_start..raw_end];
                let line_len = line_bytes.len();
                if line_len >= 2 {
                    let mut remaining = active_mask;
                    let limit = line_len - 1;
                    let mut i = 0usize;
                    while i < limit && remaining != 0 {
                        let h = hash_pair_12(line_bytes[i], line_bytes[i + 1]);
                        let mut cand = self.pair_table[h] & remaining;
                        while cand != 0 {
                            let bit = cand.trailing_zeros() as usize;
                            cand &= cand - 1;
                            let pat = &self.pats[bit];
                            if i >= pat.pair_off {
                                let start = i - pat.pair_off;
                                let end = start + pat.bytes.len();
                                if end <= line_len
                                    && line_bytes[start] == pat.first
                                    && line_bytes[end - 1] == pat.last
                                    && &line_bytes[start..end] == pat.bytes
                                {
                                    remaining &= !(1u32 << bit);
                                    Self::record_hit(
                                        pat,
                                        search_str,
                                        line_idx,
                                        line_start,
                                        raw_end,
                                        start,
                                        &mut hits[pat.query_idx],
                                    );
                                }
                            }
                        }
                        i += 1;
                    }
                }
                line_start = line_end + 1;
            }
        } else {
            for (line_idx, &le_u32) in line_ends.iter().enumerate() {
                let line_end = le_u32 as usize;
                let raw_end = if line_end > line_start && search_bytes[line_end - 1] == b'\r' {
                    line_end - 1
                } else {
                    line_end
                };
                let line_bytes = &search_bytes[line_start..raw_end];
                let line_len = line_bytes.len();
                let mut remaining = active_mask;
                let mut i = 0usize;
                while i < line_len && remaining != 0 {
                    let mut cand1 = self.len1_table[line_bytes[i] as usize] & remaining;
                    while cand1 != 0 {
                        let bit = cand1.trailing_zeros() as usize;
                        cand1 &= cand1 - 1;
                        let pat = &self.pats[bit];
                        remaining &= !(1u32 << bit);
                        Self::record_hit(
                            pat,
                            search_str,
                            line_idx,
                            line_start,
                            raw_end,
                            i,
                            &mut hits[pat.query_idx],
                        );
                    }
                    if i + 1 < line_len && remaining != 0 {
                        let h = hash_pair_12(line_bytes[i], line_bytes[i + 1]);
                        let mut cand = self.pair_table[h] & remaining;
                        while cand != 0 {
                            let bit = cand.trailing_zeros() as usize;
                            cand &= cand - 1;
                            let pat = &self.pats[bit];
                            if i >= pat.pair_off {
                                let start = i - pat.pair_off;
                                let end = start + pat.bytes.len();
                                if end <= line_len
                                    && line_bytes[start] == pat.first
                                    && line_bytes[end - 1] == pat.last
                                    && &line_bytes[start..end] == pat.bytes
                                {
                                    remaining &= !(1u32 << bit);
                                    Self::record_hit(
                                        pat,
                                        search_str,
                                        line_idx,
                                        line_start,
                                        raw_end,
                                        start,
                                        &mut hits[pat.query_idx],
                                    );
                                }
                            }
                        }
                    }
                    i += 1;
                }
                line_start = line_end + 1;
            }
        }
    }
}

fn run_single_plain_literal_with_lines(
    pattern: &str,
    search_str: &str,
    line_ends: &[u32],
    output_mode: SearchOutputMode,
    cap: usize,
    slot_out: &mut PerQueryFileHits,
) {
    if line_ends.is_empty() {
        return;
    }
    let bytes = search_str.as_bytes();
    let collect_extra = output_mode == SearchOutputMode::Content && cap > 1;
    let mut cur_line = 0usize;
    let mut next_allowed_byte = 0usize;

    for (hit, _) in search_str.match_indices(pattern) {
        if hit < next_allowed_byte {
            continue;
        }
        if cur_line < line_ends.len() && (line_ends[cur_line] as usize) <= hit {
            cur_line += line_ends[cur_line..].partition_point(|&e| (e as usize) <= hit);
        }
        if cur_line >= line_ends.len() {
            break;
        }
        let line_end = line_ends[cur_line] as usize;
        slot_out.count += 1;

        let need_span = slot_out.first_span.is_none()
            || (collect_extra && (1 + slot_out.extra_spans.len()) < cap);
        if need_span {
            let line_start = if cur_line == 0 {
                0
            } else {
                line_ends[cur_line - 1] as usize + 1
            };
            let raw_end = if line_end > line_start && bytes[line_end - 1] == b'\r' {
                line_end - 1
            } else {
                line_end
            };
            let prefix = &search_str[line_start..hit];
            let col = if prefix.is_ascii() {
                hit - line_start + 1
            } else {
                prefix.chars().count() + 1
            };
            let span = InlineMatchSpan {
                line: (cur_line + 1) as u32,
                col: col as u32,
                start: line_start as u32,
                end: raw_end as u32,
            };
            if slot_out.first_span.is_none() {
                slot_out.first_span = Some(span);
            } else {
                slot_out.extra_spans.push(span);
            }
        }

        next_allowed_byte = line_end + 1;
        cur_line += 1;
    }
}
const ALL_AST_GRAMMARS: [GrammarId; 10] = [
    GrammarId::Rust,
    GrammarId::TypeScript,
    GrammarId::Tsx,
    GrammarId::JavaScript,
    GrammarId::Python,
    GrammarId::Go,
    GrammarId::Java,
    GrammarId::C,
    GrammarId::Cpp,
    GrammarId::Bash,
];

fn grammar_slot(g: GrammarId) -> Option<usize> {
    match g {
        GrammarId::Rust => Some(0),
        GrammarId::TypeScript => Some(1),
        GrammarId::Tsx => Some(2),
        GrammarId::JavaScript => Some(3),
        GrammarId::Python => Some(4),
        GrammarId::Go => Some(5),
        GrammarId::Java => Some(6),
        GrammarId::C => Some(7),
        GrammarId::Cpp => Some(8),
        GrammarId::Bash => Some(9),
        GrammarId::PlainText => None,
    }
}

pub use olem_proto::is_sensitive_path;

/// Executes a batched `ExploreRequest` (up to 20 queries + up to 40 outlines) concurrently,
/// sharing directory walks & file reads across same-scope queries and bounding Top-K match memory.
pub fn execute_explore(root: &Path, request: &ExploreRequest) -> Result<ExploreResponse> {
    if request.queries.len() > MAX_EXPLORE_QUERIES {
        anyhow::bail!(
            "too many queries ({}): max supported per request is {}",
            request.queries.len(),
            MAX_EXPLORE_QUERIES
        );
    }

    let mut all_outline_paths: Vec<String> = request.outline_paths.clone();
    for q in &request.queries {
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

    let indexed: Vec<(usize, ExploreQuery)> = request
        .queries
        .iter()
        .cloned()
        .enumerate()
        .filter(|(_, q)| !matches!(q, ExploreQuery::Outline { .. } | ExploreQuery::Spill { .. }))
        .collect();

    let mut resp = execute_explore_indexed(root, &indexed)?;

    if !all_outline_paths.is_empty() {
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let redacted_paths = Mutex::new(Vec::<String>::new());
        let outlines: Vec<FileOutline> = all_outline_paths
            .par_iter()
            .filter_map(|rel| {
                let full = resolve_safe_path_with_canon(&canon_root, rel)?;
                if is_sensitive_path(&full) {
                    if let Ok(mut guard) = redacted_paths.lock() {
                        guard.push(rel.clone());
                    }
                    return None;
                }
                let bytes = std::fs::read(&full).ok()?;
                let decoded_text = DecodedFile::decode_text(&bytes);
                let grammar = GrammarId::from_path(&full);
                Some(extract_outline(rel, grammar, &decoded_text))
            })
            .collect();
        resp.results.push(ExploreResultItem::Outlines { outlines });
        resp.redacted_paths
            .extend(redacted_paths.into_inner().unwrap_or_default());
        resp.redacted_paths.sort();
        resp.redacted_paths.dedup();
    }

    Ok(resp)
}

#[allow(clippy::large_enum_variant)]
enum CompiledMatcher {
    PlainLiteral,
    Text {
        matcher: RegexMatcher,
        set_pattern: Option<String>,
        safe_whole_file_prefilter: bool,
        fixed_strings: bool,
        case_sensitive: bool,
    },
    Ast {
        target_grammar: Option<GrammarId>,
        patterns_by_slot: [Option<Pattern>; 10],
        required_literals: Vec<String>,
    },
}

struct CompiledQuery {
    query_index: usize,
    pattern_raw: String,
    max_results: usize,
    result_cap: usize,
    output_mode: SearchOutputMode,
    matcher: CompiledMatcher,
}

#[derive(Default, Clone)]
struct PerQueryFileHits {
    count: usize,
    first_span: Option<InlineMatchSpan>,
    extra_spans: Vec<InlineMatchSpan>,
    matches: Vec<SearchMatch>,
}

#[derive(Clone)]
pub(crate) struct WalkedFileEntry {
    pub(crate) abs_path: PathBuf,
    pub(crate) rel_path: String,
    pub(crate) grammar: GrammarId,
}

/// Executes pre-indexed lexical/regex/AST queries while strictly preserving each query's original
/// `query_index` from the caller's mixed batch, sharing file walks & reads per `(path, glob)` scope.
pub fn execute_explore_indexed(
    root: &Path,
    indexed_queries: &[(usize, ExploreQuery)],
) -> Result<ExploreResponse> {
    execute_explore_indexed_cancellable(root, indexed_queries, None)
}

/// Cancellable variant of `execute_explore_indexed` used by daemon UDS disconnect propagation.
pub fn execute_explore_indexed_cancellable(
    root: &Path,
    indexed_queries: &[(usize, ExploreQuery)],
    cancel: Option<&AtomicBool>,
) -> Result<ExploreResponse> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        anyhow::bail!("explore scan cancelled");
    }
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let redacted_paths = Mutex::new(Vec::<String>::new());
    let mut ordered_results: Vec<(usize, ExploreResultItem)> =
        Vec::with_capacity(indexed_queries.len());
    let mut groups: BTreeMap<(Option<String>, Option<String>), Vec<CompiledQuery>> =
        BTreeMap::new();

    for (orig_idx, query) in indexed_queries {
        let idx = *orig_idx;
        match query {
            ExploreQuery::Lexical {
                pattern,
                path,
                glob,
                case_sensitive,
                word,
                output_mode,
                max_results,
            } => {
                let cs = case_sensitive.unwrap_or(true);
                let wd = word.unwrap_or(false);
                if cs && !wd && !pattern.is_empty() && !pattern.contains(['\n', '\r']) {
                    groups
                        .entry((path.clone(), glob.clone()))
                        .or_default()
                        .push(CompiledQuery {
                            query_index: idx,
                            pattern_raw: pattern.clone(),
                            max_results: scan_cap(
                                max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                                *output_mode,
                            ),
                            result_cap: max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                            output_mode: output_mode.unwrap_or(SearchOutputMode::Content),
                            matcher: CompiledMatcher::PlainLiteral,
                        });
                } else {
                    match compile_text_matcher(pattern, true, cs, wd) {
                        Ok(m) => {
                            let set_pattern = build_regex_set_pattern(pattern, true, cs, wd);
                            groups
                                .entry((path.clone(), glob.clone()))
                                .or_default()
                                .push(CompiledQuery {
                                    query_index: idx,
                                    pattern_raw: pattern.clone(),
                                    max_results: scan_cap(
                                        max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                                        *output_mode,
                                    ),
                                    result_cap: max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                                    output_mode: output_mode.unwrap_or(SearchOutputMode::Content),
                                    matcher: CompiledMatcher::Text {
                                        matcher: m,
                                        set_pattern,
                                        safe_whole_file_prefilter: true,
                                        fixed_strings: true,
                                        case_sensitive: cs,
                                    },
                                });
                        }
                        Err(msg) => ordered_results.push((
                            idx,
                            ExploreResultItem::Error {
                                query_index: idx,
                                message: msg,
                            },
                        )),
                    }
                }
            }
            ExploreQuery::Regex {
                pattern,
                path,
                glob,
                case_sensitive,
                word,
                output_mode,
                max_results,
            } => {
                let cs = case_sensitive.unwrap_or(true);
                let wd = word.unwrap_or(false);
                match compile_text_matcher(pattern, false, cs, wd) {
                    Ok(m) => {
                        let safe_prefilter = !pattern.contains(r"\A") && !pattern.contains(r"\z");
                        let set_pattern = if safe_prefilter {
                            build_regex_set_pattern(pattern, false, cs, wd)
                        } else {
                            None
                        };
                        groups
                            .entry((path.clone(), glob.clone()))
                            .or_default()
                            .push(CompiledQuery {
                                query_index: idx,
                                pattern_raw: pattern.clone(),
                                max_results: scan_cap(
                                    max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                                    *output_mode,
                                ),
                                result_cap: max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                                output_mode: output_mode.unwrap_or(SearchOutputMode::Content),
                                matcher: CompiledMatcher::Text {
                                    matcher: m,
                                    set_pattern,
                                    safe_whole_file_prefilter: safe_prefilter,
                                    fixed_strings: false,
                                    case_sensitive: cs,
                                },
                            });
                    }
                    Err(msg) => ordered_results.push((
                        idx,
                        ExploreResultItem::Error {
                            query_index: idx,
                            message: msg,
                        },
                    )),
                }
            }
            ExploreQuery::Ast {
                pattern,
                lang,
                path,
                glob,
                max_results,
            } => match compile_ast_matcher(pattern, lang.as_deref()) {
                Ok(cm) => {
                    groups
                        .entry((path.clone(), glob.clone()))
                        .or_default()
                        .push(CompiledQuery {
                            query_index: idx,
                            pattern_raw: pattern.clone(),
                            max_results: scan_cap(max_results.unwrap_or(DEFAULT_MAX_RESULTS), None),
                            result_cap: max_results.unwrap_or(DEFAULT_MAX_RESULTS),
                            output_mode: SearchOutputMode::Content,
                            matcher: cm,
                        });
                }
                Err(msg) => ordered_results.push((
                    idx,
                    ExploreResultItem::Error {
                        query_index: idx,
                        message: msg,
                    },
                )),
            },
            ExploreQuery::Git { args } => {
                match execute_readonly_git(&canon_root, args, &redacted_paths) {
                    Ok(output) => ordered_results.push((
                        idx,
                        ExploreResultItem::Git {
                            query_index: idx,
                            args: args.clone(),
                            output,
                        },
                    )),
                    Err(msg) => ordered_results.push((
                        idx,
                        ExploreResultItem::Error {
                            query_index: idx,
                            message: msg,
                        },
                    )),
                }
            }
            ExploreQuery::Outline { .. } | ExploreQuery::Spill { .. } => {}
        }
    }

    for ((sub_path, glob), group_queries) in groups {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            anyhow::bail!("explore scan cancelled");
        }
        let files = match collect_walk_files(
            &canon_root,
            sub_path.as_deref(),
            glob.as_deref(),
            &redacted_paths,
            cancel,
        ) {
            Ok(f) => f,
            Err(e) => {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(e);
                }
                let err_str = e.to_string();
                for gq in group_queries {
                    ordered_results.push((
                        gq.query_index,
                        ExploreResultItem::Error {
                            query_index: gq.query_index,
                            message: err_str.clone(),
                        },
                    ));
                }
                continue;
            }
        };

        let group_items =
            execute_query_group_single_pass(&canon_root, &files, &group_queries, cancel)?;
        for item in group_items {
            let qi = match &item {
                ExploreResultItem::Matches { query_index, .. } => *query_index,
                ExploreResultItem::Error { query_index, .. } => *query_index,
                _ => 0,
            };
            ordered_results.push((qi, item));
        }
    }

    ordered_results.sort_by_key(|(qi, _)| *qi);
    let results = ordered_results.into_iter().map(|(_, item)| item).collect();

    let mut redacted = redacted_paths.into_inner().unwrap_or_default();
    redacted.sort();
    redacted.dedup();

    Ok(ExploreResponse {
        results,
        spill_id: None,
        summary: None,
        redacted_paths: redacted,
    })
}

fn compile_text_matcher(
    pattern: &str,
    fixed_strings: bool,
    case_sensitive: bool,
    word: bool,
) -> std::result::Result<RegexMatcher, String> {
    static CACHE: OnceLock<Mutex<HashMap<TextMatcherCacheKey, RegexMatcher>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pattern.to_string(), fixed_strings, case_sensitive, word);
    if let Ok(guard) = cache.lock()
        && let Some(m) = guard.get(&key)
    {
        return Ok(m.clone());
    }
    let compiled = RegexMatcherBuilder::new()
        .fixed_strings(fixed_strings)
        .case_insensitive(!case_sensitive)
        .word(word)
        .multi_line(true)
        .crlf(true)
        .build(pattern)
        .map_err(|e| format!("invalid search pattern '{pattern}': {e}"))?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= TEXT_MATCHER_CACHE_MAX_ENTRIES {
            guard.clear();
        }
        guard.insert(key, compiled.clone());
    }
    Ok(compiled)
}

fn compile_cached_regex_set(patterns: &[String]) -> Option<regex::bytes::RegexSet> {
    static CACHE: OnceLock<Mutex<HashMap<Vec<String>, Option<regex::bytes::RegexSet>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(patterns)
    {
        return hit.clone();
    }
    let built = regex::bytes::RegexSetBuilder::new(patterns).build().ok();
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= REGEX_SET_CACHE_MAX_ENTRIES {
            guard.clear();
        }
        guard.insert(patterns.to_vec(), built.clone());
    }
    built
}

fn is_word_edge_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn build_regex_set_pattern(
    pattern: &str,
    fixed_strings: bool,
    case_sensitive: bool,
    word: bool,
) -> Option<String> {
    if pattern.is_empty() || pattern.contains('\n') || pattern.contains('\r') {
        return None;
    }
    if word {
        let first = pattern.chars().next()?;
        let last = pattern.chars().last()?;
        if !fixed_strings || !is_word_edge_char(first) || !is_word_edge_char(last) {
            return None;
        }
    }
    let core = if fixed_strings {
        regex::escape(pattern)
    } else {
        format!("(?:{pattern})")
    };
    let bounded = if word { format!(r"\b{core}\b") } else { core };
    if !case_sensitive {
        Some(format!("(?i:{bounded})"))
    } else {
        Some(bounded)
    }
}

fn run_single_text_query_on_slice(
    matcher: &RegexMatcher,
    safe_whole_file_prefilter: bool,
    search_str: &str,
    rel_path: &str,
    output_mode: SearchOutputMode,
    cap: usize,
    slot_out: &mut PerQueryFileHits,
) {
    let collect_lines = output_mode == SearchOutputMode::Content;
    if !safe_whole_file_prefilter {
        for (line_idx, raw_line) in search_str.lines().enumerate() {
            let line_bytes = raw_line.as_bytes();
            if matcher.is_match(line_bytes).unwrap_or(false) {
                slot_out.count += 1;
                if collect_lines && slot_out.matches.len() < cap {
                    let col = matcher
                        .find(line_bytes)
                        .ok()
                        .flatten()
                        .map(|m| raw_line[..m.start().min(raw_line.len())].chars().count() + 1)
                        .unwrap_or(1);
                    slot_out.matches.push(SearchMatch {
                        scope: None,
                        path: rel_path.to_string(),
                        line: line_idx + 1,
                        column: col,
                        text: raw_line.to_string(),
                    });
                }
            }
        }
        return;
    }

    let search_bytes = search_str.as_bytes();
    let mut searcher = SearcherBuilder::new()
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .line_terminator(LineTerminator::crlf())
        .line_number(true)
        .build();
    let search_res = searcher.search_slice(
        matcher,
        search_bytes,
        UTF8(|line_num, line| {
            slot_out.count += 1;
            if collect_lines && slot_out.matches.len() < cap {
                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                let col = matcher
                    .find(trimmed.as_bytes())
                    .ok()
                    .flatten()
                    .map(|m| trimmed[..m.start().min(trimmed.len())].chars().count() + 1)
                    .unwrap_or(1);
                slot_out.matches.push(SearchMatch {
                    scope: None,
                    path: rel_path.to_string(),
                    line: line_num as usize,
                    column: col,
                    text: trimmed.to_string(),
                });
            }
            Ok(true)
        }),
    );
    if search_res.is_err() {
        slot_out.count = 0;
        slot_out.matches.clear();
        for (line_idx, raw_line) in search_str.lines().enumerate() {
            let line_bytes = raw_line.as_bytes();
            if matcher.is_match(line_bytes).unwrap_or(false) {
                slot_out.count += 1;
                if collect_lines && slot_out.matches.len() < cap {
                    let col = matcher
                        .find(line_bytes)
                        .ok()
                        .flatten()
                        .map(|m| raw_line[..m.start().min(raw_line.len())].chars().count() + 1)
                        .unwrap_or(1);
                    slot_out.matches.push(SearchMatch {
                        scope: None,
                        path: rel_path.to_string(),
                        line: line_idx + 1,
                        column: col,
                        text: raw_line.to_string(),
                    });
                }
            }
        }
    }
}

fn split_git_args(raw: &str) -> std::result::Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ch if ch.is_whitespace() => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if in_single || in_double {
        return Err("unclosed quote in git args".to_string());
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    Ok(args)
}

fn record_redacted_git_path(redacted_paths: &Mutex<Vec<String>>, rel: &str) {
    let cleaned = rel
        .trim_start_matches("./")
        .trim_start_matches("a/")
        .trim_start_matches("b/")
        .to_string();
    if cleaned.is_empty() {
        return;
    }
    if let Ok(mut guard) = redacted_paths.lock()
        && !guard.contains(&cleaned)
    {
        guard.push(cleaned);
    }
}

fn is_sensitive_git_rel_path(raw: &str) -> bool {
    let trimmed = raw
        .trim_matches('"')
        .trim_start_matches("./")
        .trim_start_matches("a/")
        .trim_start_matches("b/");
    if trimmed.is_empty() {
        return false;
    }
    let p = Path::new(trimmed);
    if is_sensitive_path(p) {
        return true;
    }
    let mut accum = PathBuf::new();
    for comp in p.components() {
        if let std::path::Component::Normal(seg) = comp {
            let s = seg.to_string_lossy().to_ascii_lowercase();
            if matches!(
                s.as_str(),
                ".ssh" | ".aws" | ".gnupg" | ".kube" | ".vault-token" | ".git-credentials"
            ) {
                return true;
            }
            accum.push(seg);
            if is_sensitive_path(&accum) {
                return true;
            }
        }
    }
    false
}

fn has_unsafe_git_path_escape(raw: &str, strict_pathspec: bool) -> bool {
    if raw.is_empty() {
        return false;
    }
    if raw.starts_with('/')
        || raw.starts_with('\\')
        || raw == "~"
        || raw.starts_with("~/")
        || raw.starts_with("~\\")
    {
        return true;
    }
    // Windows drive prefix `C:...`
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    if raw == ".."
        || raw.starts_with("../")
        || raw.starts_with("..\\")
        || raw.contains("/../")
        || raw.ends_with("/..")
        || raw.contains("\\..\\")
        || raw.ends_with("\\..")
    {
        return true;
    }
    if strict_pathspec {
        for comp in Path::new(raw).components() {
            if matches!(
                comp,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            ) {
                return true;
            }
        }
    }
    false
}

fn strip_git_diff_prefix(raw: &str) -> &str {
    let t = raw.trim().trim_matches('"').trim_start_matches("./");
    for pref in ["a/", "b/", "c/", "i/", "w/", "o/"] {
        if let Some(stripped) = t.strip_prefix(pref) {
            return stripped;
        }
    }
    t
}

fn strip_git_graph_prefix(line: &str) -> &str {
    line.trim_start_matches(['|', '*', '/', '\\', '_', ' '])
}

fn extract_git_colon_path(tok: &str) -> Option<&str> {
    // 1. Index stage syntax `:0:path`, `:1:path`, `:2:path`, `:3:path` or `:path`
    if let Some(after_lead) = tok.strip_prefix(':') {
        // Git pathspec magic `:(top)path`, `:(glob,icase)path`, `:!path`, `:^path`
        if let Some(after_paren) = after_lead.strip_prefix('(') {
            if let Some((_, rest)) = after_paren.split_once(')') {
                return Some(rest);
            }
            return Some(after_lead);
        }
        if let Some(rest) = after_lead
            .strip_prefix('!')
            .or_else(|| after_lead.strip_prefix('^'))
        {
            return Some(rest);
        }
        if let Some((stage, path_part)) = after_lead.split_once(':')
            && !stage.is_empty()
            && stage.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(path_part);
        }
        return Some(after_lead.trim_start_matches(':'));
    }

    // 2. `<rev>:<path>` where `<rev>` may contain balanced `^{...}` or `@{...}` braces with colons
    let bytes = tok.as_bytes();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b':' if brace_depth == 0 => {
                // Skip Windows drive letter `C:\...` so `has_unsafe_git_path_escape` catches it
                if i == 1 && bytes[0].is_ascii_alphabetic() {
                    return None;
                }
                return Some(tok[i + 1..].trim_start_matches(':'));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_ansi_sequences(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.as_bytes().contains(&0x1b) {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                }
                b']' => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    std::borrow::Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn scrub_git_output_sensitive_files(raw: &str, redacted_paths: &Mutex<Vec<String>>) -> String {
    let de_ansi = strip_ansi_sequences(raw);
    let mut out = String::with_capacity(de_ansi.len());
    let mut skip_diff_section = false;

    for line in de_ansi.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let ungraphed = strip_git_graph_prefix(trimmed);
        if let Some(rest) = ungraphed
            .strip_prefix("diff --git ")
            .or_else(|| ungraphed.strip_prefix("diff --cc "))
            .or_else(|| ungraphed.strip_prefix("diff --combined "))
        {
            skip_diff_section = false;
            let mut hit_sensitive: Option<String> = None;
            for part in rest.split_whitespace() {
                let cand = strip_git_diff_prefix(part);
                if is_sensitive_git_rel_path(cand) {
                    hit_sensitive = Some(cand.to_string());
                    break;
                }
            }
            if let Some(sens_path) = hit_sensitive {
                record_redacted_git_path(redacted_paths, &sens_path);
                skip_diff_section = true;
                out.push_str(line);
                out.push_str(&format!("[REDACTED sensitive file diff: {sens_path}]\n"));
                continue;
            }
        } else if let Some(commit_rest) = ungraphed.strip_prefix("commit ")
            && commit_rest.len() >= 7
            && commit_rest
                .split_whitespace()
                .next()
                .is_some_and(|h| h.len() >= 7 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            skip_diff_section = false;
        }

        if skip_diff_section {
            continue;
        }

        // Scrub `--raw`, `--patch-with-raw`, `ls-files -s/--stage`, `--name-status`, `--numstat`
        // tab-delimited lines so sensitive paths AND their blob SHAs are never exposed!
        if ungraphed.contains('\t') {
            let mut tab_sensitive: Option<String> = None;
            for seg in ungraphed.split('\t').skip(1) {
                let cand = strip_git_diff_prefix(seg);
                if is_sensitive_git_rel_path(cand) {
                    tab_sensitive = Some(cand.to_string());
                    break;
                }
            }
            if let Some(sens_path) = tab_sensitive {
                record_redacted_git_path(redacted_paths, &sens_path);
                continue;
            }
        }

        // Scrub `--name-only` / `tree` / plain `ls-files` single-path lines
        let single_cand = strip_git_diff_prefix(ungraphed);
        if !single_cand.is_empty()
            && !single_cand.contains(' ')
            && is_sensitive_git_rel_path(single_cand)
        {
            record_redacted_git_path(redacted_paths, single_cand);
            continue;
        }

        out.push_str(line);
    }

    out
}

fn git_spec_endpoints<'t>(sub: &str, tok: &'t str) -> Vec<&'t str> {
    if !matches!(sub, "show" | "rev-parse" | "diff" | "log" | "ls-tree") {
        return Vec::new();
    }
    if let Some((a, b)) = tok.split_once("...") {
        vec![a, b]
    } else if let Some((a, b)) = tok.split_once("..") {
        vec![a, b]
    } else {
        vec![tok]
    }
}

fn collect_git_object_type_specs(
    sub: &str,
    parsed: &[String],
    consumed_values: &[bool],
) -> std::result::Result<Vec<String>, String> {
    let mut specs: Vec<String> = Vec::new();
    let mut push = |spec: &str| {
        if !spec.is_empty() && !spec.starts_with('-') && !specs.iter().any(|s| s == spec) {
            specs.push(spec.to_string());
        }
    };
    for (tok_idx, tok) in parsed.iter().enumerate().skip(1) {
        if consumed_values[tok_idx] {
            continue;
        }
        if tok == "--" {
            break;
        }
        if tok.starts_with('-') {
            continue;
        }
        if let Some(rhs_clean) = extract_git_colon_path(tok) {
            if rhs_clean.is_empty() {
                push(tok);
            }
            continue;
        }
        for ep in git_spec_endpoints(sub, tok) {
            push(ep);
        }
    }
    if specs.iter().any(|s| s.contains(['\n', '\r'])) {
        return Err("disallowed newline in git revision spec".to_string());
    }
    Ok(specs)
}

fn resolve_git_object_types(
    canon_root: &Path,
    specs: &[String],
) -> std::collections::HashMap<String, String> {
    let mut types = std::collections::HashMap::new();
    if specs.is_empty() {
        return types;
    }
    let args = vec![
        "--no-pager".to_string(),
        "cat-file".to_string(),
        "--batch-check=%(objecttype)".to_string(),
    ];
    let stdin = format!("{}\n", specs.join("\n"));
    let Ok(out) = olem_proto::run_command_bounded_sync_with_stdin(
        "git",
        &args,
        canon_root,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        std::time::Duration::from_secs(5),
        64 * 1024,
        stdin.as_bytes(),
    ) else {
        return types;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    for (spec, line) in specs.iter().zip(stdout.lines()) {
        let line = line.trim();
        if matches!(line, "blob" | "tree" | "commit" | "tag") {
            types.insert(spec.clone(), line.to_string());
        }
    }
    types
}

#[derive(Clone, Copy)]
enum GitEqValue {
    Any,
    Digits,
    DigitsComma,
    DigitsPercent,
    OneOf(&'static [&'static str]),
}

impl GitEqValue {
    fn accepts(self, value: &str) -> bool {
        if value.is_empty() {
            return false;
        }
        match self {
            GitEqValue::Any => true,
            GitEqValue::Digits => value.bytes().all(|b| b.is_ascii_digit()),
            GitEqValue::DigitsComma => value.bytes().all(|b| b.is_ascii_digit() || b == b','),
            GitEqValue::DigitsPercent => {
                let digits = value.strip_suffix('%').unwrap_or(value);
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            }
            GitEqValue::OneOf(allowed) => allowed.contains(&value),
        }
    }
}

type GitEqTable = &'static [(&'static str, GitEqValue)];
type GitAttachedTable = &'static [(&'static str, GitEqValue)];

struct GitOptSpec {
    flags: &'static [&'static [&'static str]],
    eq: &'static [GitEqTable],
    attached: &'static [GitAttachedTable],
    bare_number: bool,
    next: GitEqTable,
    line_range: bool,
}

const GIT_DIFF_FLAGS: &[&str] = &[
    "-p",
    "-u",
    "--patch",
    "-s",
    "--no-patch",
    "--stat",
    "--numstat",
    "--shortstat",
    "--name-only",
    "--name-status",
    "--raw",
    "--summary",
    "--compact-summary",
    "--patch-with-stat",
    "--patch-with-raw",
    "--cached",
    "--staged",
    "--merge-base",
    "-M",
    "--find-renames",
    "--find-copies",
    "--find-copies-harder",
    "--no-renames",
    "-w",
    "-b",
    "--ignore-all-space",
    "--ignore-space-change",
    "--ignore-space-at-eol",
    "--ignore-cr-at-eol",
    "--ignore-blank-lines",
    "--minimal",
    "--patience",
    "--histogram",
    "-R",
    "--full-index",
    "--abbrev",
    "-W",
    "--function-context",
    "--cc",
    "-m",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--exit-code",
    "--quiet",
    "--dirstat",
    "--no-diff-merges",
    "--first-parent",
];

const GIT_DIFF_EQ: GitEqTable = &[
    ("--unified=", GitEqValue::Digits),
    ("--stat=", GitEqValue::DigitsComma),
    ("--stat-width=", GitEqValue::Digits),
    ("--stat-name-width=", GitEqValue::Digits),
    ("--stat-count=", GitEqValue::Digits),
    ("--abbrev=", GitEqValue::Digits),
    ("--find-renames=", GitEqValue::DigitsPercent),
    ("--find-copies=", GitEqValue::DigitsPercent),
    ("--diff-filter=", GitEqValue::Any),
    ("--diff-algorithm=", GitEqValue::Any),
    ("--inter-hunk-context=", GitEqValue::Digits),
    ("--dirstat=", GitEqValue::Any),
    (
        "--diff-merges=",
        GitEqValue::OneOf(&[
            "off",
            "none",
            "on",
            "m",
            "first-parent",
            "1",
            "separate",
            "combined",
            "c",
            "dense-combined",
            "cc",
        ]),
    ),
];

const GIT_DIFF_ATTACHED: GitAttachedTable = &[
    ("-U", GitEqValue::Digits),
    ("-M", GitEqValue::DigitsPercent),
    ("-l", GitEqValue::Digits),
];

const GIT_LOG_FLAGS: &[&str] = &[
    "--oneline",
    "--all",
    "--branches",
    "--tags",
    "--remotes",
    "--merges",
    "--no-merges",
    "--reverse",
    "--follow",
    "--decorate",
    "--no-decorate",
    "--abbrev-commit",
    "--no-abbrev-commit",
    "--date-order",
    "--topo-order",
    "--author-date-order",
    "--full-history",
    "--simplify-merges",
    "--simplify-by-decoration",
    "--left-right",
    "--cherry-pick",
    "--cherry",
    "--cherry-mark",
    "--boundary",
    "--no-walk",
    "--source",
    "--parents",
    "--children",
    "--ancestry-path",
    "--dense",
    "--sparse",
    "-i",
    "--regexp-ignore-case",
    "-E",
    "--extended-regexp",
    "-F",
    "--fixed-strings",
    "--invert-grep",
    "--all-match",
    "--pretty",
    "--relative-date",
    "--no-notes",
];

const GIT_LOG_EQ: GitEqTable = &[
    ("--max-count=", GitEqValue::Digits),
    ("--skip=", GitEqValue::Digits),
    ("--since=", GitEqValue::Any),
    ("--after=", GitEqValue::Any),
    ("--until=", GitEqValue::Any),
    ("--before=", GitEqValue::Any),
    ("--author=", GitEqValue::Any),
    ("--committer=", GitEqValue::Any),
    ("--grep=", GitEqValue::Any),
    ("--date=", GitEqValue::Any),
    ("--format=", GitEqValue::Any),
    ("--pretty=", GitEqValue::Any),
    ("--decorate=", GitEqValue::Any),
    ("--min-parents=", GitEqValue::Digits),
    ("--max-parents=", GitEqValue::Digits),
    ("--branches=", GitEqValue::Any),
    ("--tags=", GitEqValue::Any),
    ("--remotes=", GitEqValue::Any),
    ("--glob=", GitEqValue::Any),
    ("--exclude=", GitEqValue::Any),
];

const GIT_LOG_ATTACHED: GitAttachedTable = &[("-n", GitEqValue::Digits)];
const GIT_LOG_NEXT: GitEqTable = &[("-n", GitEqValue::Digits)];

const GIT_BLAME_FLAGS: &[&str] = &[
    "-w",
    "-M",
    "-e",
    "--show-email",
    "-s",
    "-l",
    "-t",
    "-f",
    "--show-name",
    "-n",
    "--show-number",
    "-p",
    "--porcelain",
    "--line-porcelain",
    "--root",
    "-b",
    "--first-parent",
    "--minimal",
];
const GIT_BLAME_EQ: GitEqTable = &[
    ("--date=", GitEqValue::Any),
    ("--abbrev=", GitEqValue::Digits),
    ("--since=", GitEqValue::Any),
];
const GIT_BLAME_ATTACHED: GitAttachedTable = &[("-M", GitEqValue::DigitsPercent)];

const GIT_STATUS_FLAGS: &[&str] = &[
    "-s",
    "--short",
    "-b",
    "--branch",
    "--porcelain",
    "--long",
    "--show-stash",
    "--ahead-behind",
    "--no-ahead-behind",
    "--renames",
    "--no-renames",
    "--ignored",
    "-u",
    "-uno",
    "-unormal",
    "-uall",
    "--untracked-files",
    "-sb",
    "-bs",
];
const GIT_STATUS_EQ: GitEqTable = &[
    ("--porcelain=", GitEqValue::OneOf(&["v1", "1"])),
    (
        "--untracked-files=",
        GitEqValue::OneOf(&["no", "normal", "all"]),
    ),
    (
        "--ignored=",
        GitEqValue::OneOf(&["traditional", "no", "matching"]),
    ),
    ("--find-renames=", GitEqValue::DigitsPercent),
];

const GIT_REV_PARSE_FLAGS: &[&str] = &[
    "--show-toplevel",
    "--abbrev-ref",
    "--short",
    "--verify",
    "--is-inside-work-tree",
    "--is-inside-git-dir",
    "--is-bare-repository",
    "--is-shallow-repository",
    "--show-prefix",
    "--show-cdup",
    "--git-dir",
    "--git-common-dir",
    "--absolute-git-dir",
    "--symbolic",
    "--symbolic-full-name",
    "--all",
    "--quiet",
    "-q",
    "--show-superproject-working-tree",
    "--show-object-format",
    "--branches",
    "--tags",
    "--remotes",
];
const GIT_REV_PARSE_EQ: GitEqTable = &[
    ("--short=", GitEqValue::Digits),
    ("--abbrev-ref=", GitEqValue::OneOf(&["strict", "loose"])),
    ("--branches=", GitEqValue::Any),
    ("--tags=", GitEqValue::Any),
    ("--remotes=", GitEqValue::Any),
    ("--glob=", GitEqValue::Any),
    ("--exclude=", GitEqValue::Any),
];

const GIT_LS_FILES_FLAGS: &[&str] = &[
    "-s",
    "--stage",
    "-m",
    "--modified",
    "-o",
    "--others",
    "-d",
    "--deleted",
    "-i",
    "--ignored",
    "-u",
    "--unmerged",
    "-k",
    "--killed",
    "-c",
    "--cached",
    "--exclude-standard",
    "--full-name",
    "--abbrev",
    "--directory",
    "--no-empty-directory",
    "--deduplicate",
    "--recurse-submodules",
    "--error-unmatch",
    "--eol",
];
const GIT_LS_FILES_EQ: GitEqTable = &[
    ("--abbrev=", GitEqValue::Digits),
    ("--exclude=", GitEqValue::Any),
];
const GIT_LS_FILES_NEXT: GitEqTable = &[("-x", GitEqValue::Any)];

const GIT_LS_TREE_FLAGS: &[&str] = &[
    "-d",
    "-r",
    "-t",
    "-l",
    "--long",
    "--name-only",
    "--name-status",
    "--full-name",
    "--full-tree",
    "--abbrev",
    "-rd",
    "-dr",
    "-rt",
    "-rl",
    "-lr",
];
const GIT_LS_TREE_EQ: GitEqTable = &[("--abbrev=", GitEqValue::Digits)];

const GIT_CHECK_IGNORE_FLAGS: &[&str] = &[
    "-v",
    "--verbose",
    "-n",
    "--non-matching",
    "--no-index",
    "-q",
    "--quiet",
];

fn git_opt_spec(sub: &str) -> Option<GitOptSpec> {
    match sub {
        "diff" => Some(GitOptSpec {
            flags: &[GIT_DIFF_FLAGS],
            eq: &[GIT_DIFF_EQ],
            attached: &[GIT_DIFF_ATTACHED],
            bare_number: false,
            next: &[],
            line_range: false,
        }),
        "log" | "show" => Some(GitOptSpec {
            flags: &[GIT_DIFF_FLAGS, GIT_LOG_FLAGS],
            eq: &[GIT_DIFF_EQ, GIT_LOG_EQ],
            attached: &[GIT_DIFF_ATTACHED, GIT_LOG_ATTACHED],
            bare_number: true,
            next: GIT_LOG_NEXT,
            line_range: sub == "log",
        }),
        "blame" => Some(GitOptSpec {
            flags: &[GIT_BLAME_FLAGS],
            eq: &[GIT_BLAME_EQ],
            attached: &[GIT_BLAME_ATTACHED],
            bare_number: false,
            next: &[],
            line_range: true,
        }),
        "status" => Some(GitOptSpec {
            flags: &[GIT_STATUS_FLAGS],
            eq: &[GIT_STATUS_EQ],
            attached: &[],
            bare_number: false,
            next: &[],
            line_range: false,
        }),
        "rev-parse" => Some(GitOptSpec {
            flags: &[GIT_REV_PARSE_FLAGS],
            eq: &[GIT_REV_PARSE_EQ],
            attached: &[],
            bare_number: false,
            next: &[],
            line_range: false,
        }),
        "ls-files" => Some(GitOptSpec {
            flags: &[GIT_LS_FILES_FLAGS],
            eq: &[GIT_LS_FILES_EQ],
            attached: &[],
            bare_number: false,
            next: GIT_LS_FILES_NEXT,
            line_range: false,
        }),
        "ls-tree" => Some(GitOptSpec {
            flags: &[GIT_LS_TREE_FLAGS],
            eq: &[GIT_LS_TREE_EQ],
            attached: &[],
            bare_number: false,
            next: &[],
            line_range: false,
        }),
        "check-ignore" => Some(GitOptSpec {
            flags: &[GIT_CHECK_IGNORE_FLAGS],
            eq: &[],
            attached: &[],
            bare_number: false,
            next: &[],
            line_range: false,
        }),
        _ => None,
    }
}

fn validate_git_line_range_spec(
    spec: &str,
    display_tok: &str,
    redacted_paths: &Mutex<Vec<String>>,
) -> std::result::Result<(), String> {
    if let Some((_, file_part)) = spec.rsplit_once(':') {
        if has_unsafe_git_path_escape(file_part, true) {
            return Err(format!(
                "disallowed path escape in git -L spec '{display_tok}'"
            ));
        }
        if is_sensitive_git_rel_path(file_part) {
            record_redacted_git_path(redacted_paths, file_part);
            return Err(format!(
                "git query blocked by sensitivity policy: sensitive path '{file_part}'"
            ));
        }
    }
    Ok(())
}

/// Validates every option token before `--` against the per-subcommand allowlist and returns the
/// indexes (into `parsed`) of tokens consumed as option values.
fn validate_readonly_git_options(
    sub: &str,
    parsed: &[String],
    redacted_paths: &Mutex<Vec<String>>,
) -> std::result::Result<Vec<bool>, String> {
    let mut consumed = vec![false; parsed.len()];
    let Some(spec) = git_opt_spec(sub) else {
        return Ok(consumed);
    };
    let reject = |tok: &str| -> String {
        let value_hint = if tok.starts_with("--")
            && !tok.contains('=')
            && spec.eq.iter().any(|t| {
                t.iter()
                    .any(|(name, _)| name.strip_suffix('=') == Some(tok))
            }) {
            format!("; use {tok}=<value>")
        } else {
            String::new()
        };
        format!("disallowed git option '{tok}' for read-only 'git {sub}' query{value_hint}")
    };

    let mut i = 1;
    while i < parsed.len() {
        let tok = parsed[i].as_str();
        if tok == "--" {
            break;
        }
        if !tok.starts_with('-') {
            i += 1;
            continue;
        }
        if spec.flags.iter().any(|t| t.contains(&tok)) {
            i += 1;
            continue;
        }
        if spec.line_range && tok == "-L" {
            let Some(value) = parsed.get(i + 1) else {
                return Err(reject(tok));
            };
            validate_git_line_range_spec(value, tok, redacted_paths)?;
            consumed[i + 1] = true;
            i += 2;
            continue;
        }
        if spec.line_range
            && let Some(l_spec) = tok.strip_prefix("-L")
        {
            validate_git_line_range_spec(l_spec, tok, redacted_paths)?;
            i += 1;
            continue;
        }
        if let Some((_, kind)) = spec.next.iter().find(|(name, _)| *name == tok) {
            match parsed.get(i + 1) {
                Some(value) if kind.accepts(value) => {
                    consumed[i + 1] = true;
                    i += 2;
                    continue;
                }
                _ => return Err(reject(tok)),
            }
        }
        let eq_hit = spec
            .eq
            .iter()
            .flat_map(|t| t.iter())
            .find_map(|(name, kind)| tok.strip_prefix(name).map(|value| kind.accepts(value)));
        if let Some(ok) = eq_hit {
            if ok {
                i += 1;
                continue;
            }
            return Err(reject(tok));
        }
        let attached_ok = spec
            .attached
            .iter()
            .flat_map(|t| t.iter())
            .any(|(prefix, kind)| tok.strip_prefix(prefix).is_some_and(|v| kind.accepts(v)));
        if attached_ok
            || (spec.bare_number && GitEqValue::Digits.accepts(tok.trim_start_matches('-')))
        {
            i += 1;
            continue;
        }
        return Err(reject(tok));
    }
    Ok(consumed)
}

const GIT_STATUS_LONG_LABELS: &[&str] = &[
    "modified",
    "new file",
    "deleted",
    "renamed",
    "copied",
    "typechange",
    "both modified",
    "both added",
    "added by us",
    "added by them",
    "deleted by us",
    "deleted by them",
    "both deleted",
];

fn git_status_line_has_sensitive_path(line: &str) -> Option<String> {
    let candidates: Vec<&str> = if let Some(rest) = line.strip_prefix('\t') {
        match rest.split_once(':') {
            Some((label, value)) if GIT_STATUS_LONG_LABELS.contains(&label) => {
                value.trim().split(" -> ").collect()
            }
            _ => vec![rest.trim()],
        }
    } else if let Some(rest) = line.get(3..) {
        rest.split(" -> ").map(str::trim).collect()
    } else {
        Vec::new()
    };
    candidates
        .into_iter()
        .find(|c| is_sensitive_git_rel_path(c))
        .map(str::to_string)
}

fn sanitize_git_error_text(raw: &str, redacted_paths: &Mutex<Vec<String>>) -> String {
    const MAX_GIT_ERROR_BYTES: usize = 2048;
    let mut text = scrub_git_output_sensitive_files(raw, redacted_paths);
    if text.len() > MAX_GIT_ERROR_BYTES {
        let mut cut = MAX_GIT_ERROR_BYTES;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("...[truncated]");
    }
    text
}

fn execute_readonly_git(
    canon_root: &Path,
    raw_args: &str,
    redacted_paths: &Mutex<Vec<String>>,
) -> std::result::Result<String, String> {
    let parsed = split_git_args(raw_args)?;
    if parsed.is_empty() {
        return Err("git query args cannot be empty".to_string());
    }
    let sub = parsed[0].as_str();
    let allowed = match sub {
        "status" | "diff" | "log" | "show" | "blame" | "rev-parse" | "ls-files" | "ls-tree"
        | "check-ignore" => true,
        "branch" => {
            parsed.len() >= 2
                && parsed[1..].iter().all(|a| {
                    matches!(
                        a.as_str(),
                        "--show-current"
                            | "-l"
                            | "--list"
                            | "-a"
                            | "--all"
                            | "-r"
                            | "--remotes"
                            | "-v"
                            | "-vv"
                    )
                })
        }
        _ => false,
    };
    if !allowed {
        return Err(format!(
            "disallowed git subcommand '{sub}'; only read-only status/diff/log/show/blame/rev-parse/ls-files/ls-tree/check-ignore/branch --show-current are permitted"
        ));
    }

    let consumed_values = validate_readonly_git_options(sub, &parsed, redacted_paths)?;
    let object_type_specs = collect_git_object_type_specs(sub, &parsed, &consumed_values)?;
    let object_types = resolve_git_object_types(canon_root, &object_type_specs);
    let is_blob_spec = |spec: &str| object_types.get(spec).map(String::as_str) == Some("blob");

    // Validate revisions (<rev>:<path>, raw blob SHAs) and pathspecs against workspace escape & sensitivity policy.
    let mut after_dashdash = false;
    for (tok_idx, tok) in parsed.iter().enumerate().skip(1) {
        if consumed_values[tok_idx] {
            continue;
        }
        if !after_dashdash && tok == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && tok.starts_with('-') {
            continue;
        }
        if !after_dashdash && let Some(rhs_clean) = extract_git_colon_path(tok) {
            if has_unsafe_git_path_escape(rhs_clean, true) {
                return Err(format!("disallowed path escape in git revision '{tok}'"));
            }
            if is_sensitive_git_rel_path(rhs_clean) {
                record_redacted_git_path(redacted_paths, rhs_clean);
                return Err(format!(
                    "git query blocked by sensitivity policy: sensitive path '{rhs_clean}'"
                ));
            }
            // Also block `<rev>:` or `<tree>:sub` if it resolves directly to a blob of a sensitive file or raw blob ref
            if rhs_clean.is_empty() && is_blob_spec(tok) {
                return Err(
                    "git query blocked by sensitivity policy: direct blob object access is disallowed"
                        .to_string(),
                );
            }
            continue;
        }
        if !after_dashdash && matches!(sub, "show" | "rev-parse" | "diff" | "log" | "ls-tree") {
            let endpoints = git_spec_endpoints(sub, tok);
            for ep in endpoints {
                if !ep.is_empty() && is_blob_spec(ep) {
                    return Err(
                        "git query blocked by sensitivity policy: direct blob object access by hash is disallowed"
                            .to_string(),
                    );
                }
            }
        }
        if has_unsafe_git_path_escape(tok, after_dashdash) {
            return Err(format!(
                "disallowed out-of-workspace path '{tok}' in read-only git query"
            ));
        }
        if sub != "check-ignore" && is_sensitive_git_rel_path(tok) {
            record_redacted_git_path(redacted_paths, tok);
            return Err(format!(
                "git query blocked by sensitivity policy: sensitive path '{tok}'"
            ));
        }
        if after_dashdash || sub == "check-ignore" {
            let cand = canon_root.join(tok);
            if cand.exists() && resolve_safe_path_with_canon(canon_root, tok).is_none() {
                return Err(format!("path '{tok}' resolves outside workspace root"));
            }
        }
    }

    let mut git_args: Vec<String> = [
        "--no-pager",
        "-c",
        "color.ui=never",
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.srcPrefix=a/",
        "-c",
        "diff.dstPrefix=b/",
        "-c",
        "diff.relative=false",
        "-c",
        "diff.colorMoved=no",
        "-c",
        "column.ui=never",
        "-c",
        "log.showSignature=false",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    git_args.push(sub.to_string());
    if matches!(sub, "diff" | "log" | "show") {
        git_args.push("--no-ext-diff".to_string());
        git_args.push("--no-textconv".to_string());
    }
    git_args.extend(parsed[1..].iter().cloned());
    let out = olem_proto::run_command_bounded_sync(
        "git",
        &git_args,
        canon_root,
        &[
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_PAGER", "cat"),
        ],
        std::time::Duration::from_secs(10),
        64 * 1024,
    )
    .map_err(|e| format!("failed to run git: {e}"))?;
    if out.timed_out {
        return Err(sanitize_git_error_text(
            &format!("git {raw_args} timed out after 10s"),
            redacted_paths,
        ));
    }

    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    let ok_status = out.success
        || (sub == "check-ignore" && out.exit_code == 1 && stderr.trim().is_empty());
    if !ok_status {
        return Err(sanitize_git_error_text(
            &format!(
                "git {} exited with {}: {}",
                raw_args,
                out.exit_code,
                combined.trim()
            ),
            redacted_paths,
        ));
    }
    if sub == "check-ignore" {
        combined = strip_ansi_sequences(&combined).into_owned();
        if combined.trim().is_empty() {
            combined = "(no paths ignored)".to_string();
        }
    } else {
        combined = scrub_git_output_sensitive_files(&combined, redacted_paths);
    }
    if matches!(sub, "ls-files" | "status" | "ls-tree") {
        let mut filtered = String::with_capacity(combined.len());
        for line in combined.lines() {
            let sensitive = if sub == "status" {
                git_status_line_has_sensitive_path(line)
            } else {
                let candidate = line.rsplit('\t').next().unwrap_or(line).trim();
                Some(candidate)
                    .filter(|c| is_sensitive_git_rel_path(c))
                    .map(str::to_string)
            };
            if let Some(path) = sensitive {
                record_redacted_git_path(redacted_paths, &path);
                continue;
            }
            filtered.push_str(line);
            filtered.push('\n');
        }
        combined = filtered;
    }
    if matches!(sub, "log" | "show" | "diff" | "ls-tree" | "ls-files") {
        combined = fold_git_bulk_file_runs(&combined);
    }
    const MAX_GIT_BYTES: usize = 16 * 1024;
    if combined.len() > MAX_GIT_BYTES {
        let mut cut = MAX_GIT_BYTES;
        while cut > 0 && !combined.is_char_boundary(cut) {
            cut -= 1;
        }
        combined.truncate(cut);
        combined.push_str("\n...[git output truncated at 16KB]");
    }
    Ok(combined.trim_end().to_string())
}

fn extract_git_file_run_dir(line: &str) -> Option<&str> {
    let trimmed_nl = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed_nl.is_empty() || trimmed_nl.contains("=>") {
        return None;
    }
    // 1. Diffstat line: ` dir/file.ext | 2 ++`
    if trimmed_nl.starts_with(' ')
        && let Some((left, right)) = trimmed_nl.split_once(" | ")
    {
        let rt = right.trim_start();
        let valid_stat = rt
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() || matches!(*b, b'+' | b'-'))
            || rt.starts_with("Bin");
        if valid_stat {
            let path = left.trim();
            if !path.contains(char::is_whitespace)
                && let Some((dir, _)) = path.rsplit_once('/')
                && !dir.is_empty()
            {
                return Some(dir);
            }
        }
        return None;
    }
    // 2. Tab-delimited `--name-status` / `--numstat` / `ls-tree` / `ls-files -s`
    if trimmed_nl.contains('\t') {
        let path = trimmed_nl.rsplit('\t').next().unwrap_or("").trim();
        if let Some((dir, _)) = path.rsplit_once('/')
            && !dir.is_empty()
            && !dir.contains(char::is_whitespace)
        {
            return Some(dir);
        }
        return None;
    }
    // 3. Bare relative path line (`--name-only` / `ls-files` / `ls-tree --name-only`)
    let t = trimmed_nl.trim();
    if !t.is_empty()
        && !t.contains(char::is_whitespace)
        && !t.starts_with("---")
        && !t.starts_with("+++")
        && let Some((dir, _)) = t.rsplit_once('/')
        && !dir.is_empty()
    {
        return Some(dir);
    }
    None
}

/// Folds contiguous runs of `> 8` file-list / diffstat lines sharing the same parent directory
/// outside actual `diff --git` patch hunks, keeping the first 3 lines, a count marker, and the last line.
fn fold_git_bulk_file_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_patch = false;
    let mut run_dir: Option<String> = None;
    let mut run_lines: Vec<&str> = Vec::new();

    let flush_run = |out: &mut String, run_dir: &mut Option<String>, run_lines: &mut Vec<&str>| {
        if run_lines.is_empty() {
            *run_dir = None;
            return;
        }
        if run_lines.len() <= 8 {
            for l in run_lines.iter() {
                out.push_str(l);
            }
        } else {
            for l in &run_lines[..3] {
                out.push_str(l);
            }
            let indent = if run_lines[0].starts_with(' ') {
                " "
            } else {
                ""
            };
            let dir = run_dir.as_deref().unwrap_or("");
            out.push_str(&format!(
                "{indent}... [+{} more files in {dir}/]\n",
                run_lines.len() - 4
            ));
            out.push_str(run_lines[run_lines.len() - 1]);
        }
        run_lines.clear();
        *run_dir = None;
    };

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.starts_with("diff --git ")
            || trimmed.starts_with("diff --cc ")
            || trimmed.starts_with("diff --combined ")
        {
            flush_run(&mut out, &mut run_dir, &mut run_lines);
            in_patch = true;
            out.push_str(line);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("commit ")
            && rest
                .split_whitespace()
                .next()
                .is_some_and(|h| h.len() >= 7 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            flush_run(&mut out, &mut run_dir, &mut run_lines);
            in_patch = false;
            out.push_str(line);
            continue;
        }
        if in_patch {
            out.push_str(line);
            continue;
        }
        if let Some(dir) = extract_git_file_run_dir(line) {
            if run_dir.as_deref() == Some(dir) {
                run_lines.push(line);
            } else {
                flush_run(&mut out, &mut run_dir, &mut run_lines);
                run_dir = Some(dir.to_string());
                run_lines.push(line);
            }
        } else {
            flush_run(&mut out, &mut run_dir, &mut run_lines);
            out.push_str(line);
        }
    }
    flush_run(&mut out, &mut run_dir, &mut run_lines);
    out
}

/// Extracts up to 3 longest unambiguous concrete ASCII identifier/keyword tokens (`len >= 2`)
/// from a surface `ast-grep` code pattern, skipping `$` metavariables, escapes, strings, and comments.
fn extract_ast_required_literals(pattern_src: &str) -> Vec<String> {
    let bytes = pattern_src.as_bytes();
    let mut tokens: Vec<String> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'$' {
            while i < bytes.len() && bytes[i] == b'$' {
                i += 1;
            }
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let prev = if i > 0 { bytes[i - 1] } else { b' ' };
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let next = if i < bytes.len() { bytes[i] } else { b' ' };
            if prev != b'$' && prev != b'\\' && prev != b'\'' && next != b'$' {
                let tok = &pattern_src[start..i];
                if tok.len() >= 2
                    && tok.bytes().any(|ch| ch != b'_')
                    && !tokens.iter().any(|t| t == tok)
                {
                    tokens.push(tok.to_string());
                }
            }
            continue;
        }
        i += 1;
    }
    tokens.sort_by_key(|b| std::cmp::Reverse(b.len()));
    tokens.truncate(3);
    tokens
}

fn compile_ast_matcher(
    pattern_src: &str,
    lang_hint: Option<&str>,
) -> std::result::Result<CompiledMatcher, String> {
    let target_grammar = match lang_hint {
        Some(name) => match GrammarId::from_name(name) {
            Some(g) => Some(g),
            None => return Err(format!("unsupported AST language '{name}'")),
        },
        None => None,
    };

    let mut patterns_by_slot: [Option<Pattern>; 10] = std::array::from_fn(|_| None);

    if let Some(g) = target_grammar {
        let Some(slot) = grammar_slot(g) else {
            return Err(format!("AST search unsupported for '{}'", g.as_str()));
        };
        let Some(ast_lang) = AstLang::from_grammar(g) else {
            return Err(format!("AST search unsupported for '{}'", g.as_str()));
        };
        let pat = Pattern::try_new(pattern_src, ast_lang)
            .map_err(|e| format!("invalid AST pattern for {}: {e}", g.as_str()))?;
        patterns_by_slot[slot] = Some(pat);
    } else {
        for (slot, &g) in ALL_AST_GRAMMARS.iter().enumerate() {
            if let Some(ast_lang) = AstLang::from_grammar(g)
                && let Ok(pat) = Pattern::try_new(pattern_src, ast_lang)
            {
                patterns_by_slot[slot] = Some(pat);
            }
        }
    }

    Ok(CompiledMatcher::Ast {
        target_grammar,
        patterns_by_slot,
        required_literals: extract_ast_required_literals(pattern_src),
    })
}

fn extract_compiled_query_trigrams(q: &CompiledQuery) -> Vec<u32> {
    let mut out = Vec::new();
    match &q.matcher {
        CompiledMatcher::PlainLiteral => {
            crate::trigram::extract_literal_trigrams(&q.pattern_raw, true, &mut out);
        }
        CompiledMatcher::Text {
            safe_whole_file_prefilter,
            fixed_strings,
            case_sensitive,
            ..
        } => {
            if !*safe_whole_file_prefilter {
                return out;
            }
            if *fixed_strings {
                crate::trigram::extract_literal_trigrams(&q.pattern_raw, *case_sensitive, &mut out);
            } else {
                crate::trigram::extract_regex_trigrams(&q.pattern_raw, *case_sensitive, &mut out);
            }
        }
        CompiledMatcher::Ast {
            required_literals, ..
        } => {
            for lit in required_literals {
                crate::trigram::extract_literal_trigrams(lit, true, &mut out);
            }
        }
    }
    out
}

fn should_retain_chunk_text(
    hits_for_file: &[PerQueryFileHits],
    queries: &[CompiledQuery],
    query_enabled: impl Fn(usize) -> bool,
) -> bool {
    hits_for_file.iter().enumerate().any(|(qi, h)| {
        h.first_span.is_some()
            && query_enabled(qi)
            && queries[qi].output_mode == SearchOutputMode::Content
    })
}

fn execute_query_group_single_pass(
    canon_root: &Path,
    files: &Arc<Vec<WalkedFileEntry>>,
    queries: &[CompiledQuery],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<ExploreResultItem>> {
    let q_len = queries.len();
    if files.is_empty() {
        return Ok(queries
            .iter()
            .map(|q| ExploreResultItem::Matches {
                query_index: q.query_index,
                pattern: q.pattern_raw.clone(),
                total_matches: 0,
                count_truncated: false,
                matches: Vec::new(),
                files: Vec::new(),
                not_shown: Vec::new(),
            })
            .collect());
    }

    let mut trigram_candidates: Option<Vec<(usize, u64)>> =
        if files.len() >= crate::trigram::TRIGRAM_MIN_FILES {
            let per_q_tris: Vec<Vec<u32>> = queries
                .iter()
                .map(extract_compiled_query_trigrams)
                .collect();
            if per_q_tris.iter().all(|t| !t.is_empty()) {
                crate::trigram::query_candidate_files(canon_root, files, &per_q_tris, cancel)
            } else {
                None
            }
        } else {
            None
        };

    if let Some(ref cands) = trigram_candidates
        && cands.is_empty()
    {
        return Ok(queries
            .iter()
            .map(|q| ExploreResultItem::Matches {
                query_index: q.query_index,
                pattern: q.pattern_raw.clone(),
                total_matches: 0,
                count_truncated: false,
                matches: Vec::new(),
                files: Vec::new(),
                not_shown: Vec::new(),
            })
            .collect());
    }

    let has_any_ast = queries
        .iter()
        .any(|q| matches!(q.matcher, CompiledMatcher::Ast { .. }));

    // Lazily compile a group-level multi-pattern `RegexSet` ONLY if a file actually has >=2 active
    // text queries after fast `is_match` prefiltering — 0 compile overhead on rare-query batches!
    let mut set_qis: Vec<usize> = Vec::new();
    let mut set_patterns: Vec<String> = Vec::new();
    for (qi, q) in queries.iter().enumerate() {
        if let CompiledMatcher::Text {
            set_pattern: Some(ref sp),
            ..
        } = q.matcher
        {
            set_qis.push(qi);
            set_patterns.push(sp.clone());
        }
    }
    let has_set_candidates = set_qis.len() >= 2;
    let lazy_regex_set: std::sync::OnceLock<Option<regex::bytes::RegexSet>> =
        std::sync::OnceLock::new();
    let mut in_regex_set = vec![false; q_len];
    if has_set_candidates {
        for &qi in &set_qis {
            in_regex_set[qi] = true;
        }
    }

    // Collect plain-literal queries into <=32-query chunks; lazily build ONE L1-resident
    // `MultiLiteralScanner` per chunk ONLY if a file misses >=2 plain literals!
    let mut plain_qis: Vec<usize> = Vec::new();
    for (qi, q) in queries.iter().enumerate() {
        if matches!(q.matcher, CompiledMatcher::PlainLiteral) {
            plain_qis.push(qi);
        }
    }
    let plain_chunks: Vec<(&[usize], std::sync::OnceLock<MultiLiteralScanner<'_>>)> = plain_qis
        .chunks(32)
        .map(|chunk| (chunk, std::sync::OnceLock::new()))
        .collect();

    let scan_one = |(file_idx, q_mask): (usize, u64),
                    active: &[bool]|
     -> (usize, Option<Arc<str>>, Vec<PerQueryFileHits>) {
        let f_entry = &files[file_idx];
        let mut hits_for_file = vec![PerQueryFileHits::default(); q_len];
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return (file_idx, None, hits_for_file);
        }
        let Some((text_arc, line_ends, literal_memo)) = load_cached_search_entry(&f_entry.abs_path)
        else {
            return (file_idx, None, hits_for_file);
        };
        let search_str: &str = text_arc.as_ref();
        let query_enabled =
            |qi: usize| -> bool { active[qi] && (qi >= 64 || (q_mask & (1u64 << qi)) != 0) };

        // 1. Plain-literal batch: ONE `memo.read()` per file -> serve hits immediately;
        //    merge any >=2 misses into ONE L1-resident single-pass scan; ONE `memo.try_write()`!
        if !plain_chunks.is_empty() {
            let mut newly_computed: Vec<usize> = Vec::new();
            for (chunk, lazy_scanner) in &plain_chunks {
                let mut missed_mask = 0u32;
                let mut missed_count = 0usize;
                let mut single_missed_qi = 0usize;

                if let Some(ref memo) = literal_memo {
                    if let Ok(guard) = memo.read() {
                        for (bit, &qi) in chunk.iter().enumerate() {
                            if !query_enabled(qi) {
                                continue;
                            }
                            let q = &queries[qi];
                            let cap = q.max_results;
                            let mut hit = false;
                            if let Some(&summary) = guard.get(q.pattern_raw.as_str())
                                && (q.output_mode != SearchOutputMode::Content
                                    || cap <= 1
                                    || summary.count <= 1)
                            {
                                let slot = &mut hits_for_file[qi];
                                slot.count = summary.count;
                                if q.output_mode == SearchOutputMode::Content && cap >= 1 {
                                    slot.first_span = summary.first_span;
                                }
                                hit = true;
                            }
                            if !hit {
                                missed_mask |= 1u32 << bit;
                                missed_count += 1;
                                single_missed_qi = qi;
                            }
                        }
                    } else {
                        for (bit, &qi) in chunk.iter().enumerate() {
                            if query_enabled(qi) {
                                missed_mask |= 1u32 << bit;
                                missed_count += 1;
                                single_missed_qi = qi;
                            }
                        }
                    }
                } else {
                    for (bit, &qi) in chunk.iter().enumerate() {
                        if query_enabled(qi) {
                            missed_mask |= 1u32 << bit;
                            missed_count += 1;
                            single_missed_qi = qi;
                        }
                    }
                }

                if missed_count == 1 {
                    let q = &queries[single_missed_qi];
                    run_single_plain_literal_with_lines(
                        &q.pattern_raw,
                        search_str,
                        &line_ends,
                        q.output_mode,
                        q.max_results,
                        &mut hits_for_file[single_missed_qi],
                    );
                    newly_computed.push(single_missed_qi);
                } else if missed_count >= 2 {
                    let scanner =
                        lazy_scanner.get_or_init(|| MultiLiteralScanner::new(queries, chunk));
                    scanner.scan_lines(search_str, &line_ends, missed_mask, &mut hits_for_file);
                    let mut m = missed_mask;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        m &= m - 1;
                        newly_computed.push(chunk[bit]);
                    }
                }
            }

            if !newly_computed.is_empty()
                && let Some(ref memo) = literal_memo
                && let Ok(mut guard) = memo.try_write()
            {
                if guard.len() + newly_computed.len() > LITERAL_MEMO_MAX_PER_FILE {
                    guard.clear();
                }
                for qi in newly_computed {
                    let slot = &hits_for_file[qi];
                    guard.insert(
                        queries[qi].pattern_raw.as_str().into(),
                        LiteralFileSummary {
                            count: slot.count,
                            first_span: slot.first_span,
                        },
                    );
                }
            }
        }

        let search_bytes = search_str.as_bytes();
        let file_slot = grammar_slot(f_entry.grammar);
        let ast_grep_doc = if has_any_ast {
            let needs_ast_for_this_file = file_slot.is_some_and(|slot| {
                queries.iter().enumerate().any(|(qi, q)| {
                    query_enabled(qi)
                        && match &q.matcher {
                            CompiledMatcher::Ast {
                                target_grammar,
                                patterns_by_slot,
                                required_literals,
                            } => {
                                target_grammar.is_none_or(|tg| tg == f_entry.grammar)
                                    && patterns_by_slot[slot].is_some()
                                    && required_literals
                                        .iter()
                                        .all(|lit| search_str.contains(lit.as_str()))
                            }
                            _ => false,
                        }
                })
            });
            if needs_ast_for_this_file {
                AstLang::from_grammar(f_entry.grammar).map(|al| al.ast_grep(search_str))
            } else {
                None
            }
        } else {
            None
        };

        // Fast whole-file prefilter over `set_qis` queries:
        // - 0 active -> skip file completely (zero `RegexSet` compilation on rare queries!)
        // - 1 active -> run single SIMD `Searcher`
        // - >=2 active -> lazily build & run ONE shared single-pass `RegexSet::read_matches_at`!
        if has_set_candidates {
            let mut active_set_qis: Vec<usize> = Vec::new();
            for &qi in &set_qis {
                if !query_enabled(qi) {
                    continue;
                }
                if let CompiledMatcher::Text { ref matcher, .. } = queries[qi].matcher
                    && matcher.is_match(search_bytes).unwrap_or(false)
                {
                    active_set_qis.push(qi);
                }
            }
            if active_set_qis.len() == 1 {
                let qi = active_set_qis[0];
                let q = &queries[qi];
                if let CompiledMatcher::Text {
                    ref matcher,
                    safe_whole_file_prefilter,
                    ..
                } = q.matcher
                {
                    run_single_text_query_on_slice(
                        matcher,
                        safe_whole_file_prefilter,
                        search_str,
                        &f_entry.rel_path,
                        q.output_mode,
                        q.max_results,
                        &mut hits_for_file[qi],
                    );
                }
            } else if active_set_qis.len() >= 2 {
                let rset_opt =
                    lazy_regex_set.get_or_init(|| compile_cached_regex_set(&set_patterns));
                if let Some(rset) = rset_opt.as_ref() {
                    let mut match_buf = vec![false; set_qis.len()];
                    for (line_idx, raw_line) in search_str.lines().enumerate() {
                        match_buf.fill(false);
                        let line_bytes = raw_line.as_bytes();
                        if !rset.read_matches_at(&mut match_buf, line_bytes, 0) {
                            continue;
                        }
                        for (s_idx, &matched) in match_buf.iter().enumerate() {
                            if !matched {
                                continue;
                            }
                            let qi = set_qis[s_idx];
                            if !query_enabled(qi) {
                                continue;
                            }
                            let q = &queries[qi];
                            let slot_out = &mut hits_for_file[qi];
                            slot_out.count += 1;
                            if q.output_mode == SearchOutputMode::Content
                                && slot_out.matches.len() < q.max_results
                            {
                                let col =
                                    if let CompiledMatcher::Text { ref matcher, .. } = q.matcher {
                                        matcher
                                            .find(line_bytes)
                                            .ok()
                                            .flatten()
                                            .map(|m| {
                                                raw_line[..m.start().min(raw_line.len())]
                                                    .chars()
                                                    .count()
                                                    + 1
                                            })
                                            .unwrap_or(1)
                                    } else {
                                        1
                                    };
                                slot_out.matches.push(SearchMatch {
                                    scope: None,
                                    path: f_entry.rel_path.clone(),
                                    line: line_idx + 1,
                                    column: col,
                                    text: raw_line.to_string(),
                                });
                            }
                        }
                    }
                } else {
                    // RegexSet exceeded default regex size limit -> seamless per-query fallback
                    for qi in active_set_qis {
                        let q = &queries[qi];
                        if let CompiledMatcher::Text {
                            ref matcher,
                            safe_whole_file_prefilter,
                            ..
                        } = q.matcher
                        {
                            run_single_text_query_on_slice(
                                matcher,
                                safe_whole_file_prefilter,
                                search_str,
                                &f_entry.rel_path,
                                q.output_mode,
                                q.max_results,
                                &mut hits_for_file[qi],
                            );
                        }
                    }
                }
            }
        }

        for (qi, q) in queries.iter().enumerate() {
            if in_regex_set[qi] || !query_enabled(qi) {
                continue;
            }
            let slot_out = &mut hits_for_file[qi];
            let cap = q.max_results;
            match &q.matcher {
                CompiledMatcher::PlainLiteral => {}
                CompiledMatcher::Text {
                    matcher,
                    safe_whole_file_prefilter,
                    ..
                } => {
                    if *safe_whole_file_prefilter
                        && !matcher.is_match(search_bytes).unwrap_or(false)
                    {
                        continue;
                    }
                    run_single_text_query_on_slice(
                        matcher,
                        *safe_whole_file_prefilter,
                        search_str,
                        &f_entry.rel_path,
                        q.output_mode,
                        cap,
                        slot_out,
                    );
                }
                CompiledMatcher::Ast {
                    target_grammar,
                    patterns_by_slot,
                    required_literals,
                } => {
                    if let Some(req_g) = target_grammar
                        && *req_g != f_entry.grammar
                    {
                        continue;
                    }
                    if !required_literals
                        .iter()
                        .all(|lit| search_str.contains(lit.as_str()))
                    {
                        continue;
                    }
                    let Some(slot) = file_slot else {
                        continue;
                    };
                    let Some(ref pattern) = patterns_by_slot[slot] else {
                        continue;
                    };
                    let Some(ref grep) = ast_grep_doc else {
                        continue;
                    };
                    for m in grep.root().find_all(pattern) {
                        slot_out.count += 1;
                        if q.output_mode == SearchOutputMode::Content
                            && slot_out.matches.len() < cap
                        {
                            let pos = m.start_pos();
                            let snippet = m.text().lines().next().unwrap_or("").trim().to_string();
                            slot_out.matches.push(SearchMatch {
                                scope: None,
                                path: f_entry.rel_path.clone(),
                                line: pos.line() + 1,
                                column: pos.column(m.get_node()) + 1,
                                text: snippet,
                            });
                        }
                    }
                }
            }
        }

        let retain_text = if should_retain_chunk_text(&hits_for_file, queries, query_enabled) {
            Some(text_arc)
        } else {
            None
        };
        (file_idx, retain_text, hits_for_file)
    };

    let mut total_matches_by_q = vec![0usize; q_len];
    let mut count_truncated_by_q = vec![false; q_len];
    let mut collected_by_q: Vec<Vec<SearchMatch>> = queries
        .iter()
        .map(|q| Vec::with_capacity(q.max_results.min(64)))
        .collect();
    let mut matched_files_by_q: Vec<Vec<String>> = (0..q_len).map(|_| Vec::new()).collect();

    type ScannedFileBatchItem = (usize, Option<Arc<str>>, Vec<PerQueryFileHits>);
    let merge_batch_results =
        |batch_res: &[ScannedFileBatchItem],
         total_matches_by_q: &mut [usize],
         collected_by_q: &mut [Vec<SearchMatch>],
         matched_files_by_q: &mut [Vec<String>]| {
            for &(fi, ref text_opt, ref file_vec) in batch_res {
                for (qi, q) in queries.iter().enumerate() {
                    let fh = &file_vec[qi];
                    if fh.count == 0 {
                        continue;
                    }
                    total_matches_by_q[qi] += fh.count;
                    match q.output_mode {
                        SearchOutputMode::Content => {
                            let collected = &mut collected_by_q[qi];
                            let pool_cap = q.max_results;
                            if collected.len() < pool_cap {
                                if let Some(first_sp) = fh.first_span {
                                    if let Some(text_arc) = text_opt.as_ref() {
                                        let rel = &files[fi].rel_path;
                                        let push_span =
                                            |sp: InlineMatchSpan, out: &mut Vec<SearchMatch>| {
                                                out.push(SearchMatch {
                                                    scope: None,
                                                    path: rel.clone(),
                                                    line: sp.line as usize,
                                                    column: sp.col as usize,
                                                    text: text_arc
                                                        [sp.start as usize..sp.end as usize]
                                                        .to_string(),
                                                });
                                            };
                                        push_span(first_sp, collected);
                                        for &sp in &fh.extra_spans {
                                            if collected.len() >= pool_cap {
                                                break;
                                            }
                                            push_span(sp, collected);
                                        }
                                    }
                                } else if !fh.matches.is_empty() {
                                    let needed = pool_cap - collected.len();
                                    collected.extend(fh.matches.iter().take(needed).cloned());
                                }
                            }
                        }
                        SearchOutputMode::FilesWithMatches => {
                            let mf = &mut matched_files_by_q[qi];
                            if mf.len() < q.max_results {
                                mf.push(files[fi].rel_path.clone());
                            }
                        }
                        SearchOutputMode::Count => {}
                    }
                }
            }
        };

    // Prioritize primary source/test/schema files ahead of archive/fixture/vendor directories
    // during scan & result collection WITHOUT altering `WalkedFileEntry`'s sorted `rel_path` order
    // (required by `trigram.rs` binary searches and merge joins).
    if let Some(cands) = trigram_candidates.as_mut() {
        if cands
            .iter()
            .any(|&(fi, _)| crate::map::is_aux_or_archive_rel(&files[fi].rel_path))
        {
            let prev = std::mem::take(cands);
            let (mut primary, aux): (Vec<_>, Vec<_>) = prev
                .into_iter()
                .partition(|&(fi, _)| !crate::map::is_aux_or_archive_rel(&files[fi].rel_path));
            primary.extend(aux);
            *cands = primary;
        }
    } else if files
        .iter()
        .any(|fe| crate::map::is_aux_or_archive_rel(&fe.rel_path))
    {
        let (mut primary, aux): (Vec<_>, Vec<_>) = (0..files.len())
            .map(|fi| (fi, u64::MAX))
            .partition(|&(fi, _)| !crate::map::is_aux_or_archive_rel(&files[fi].rel_path));
        primary.extend(aux);
        trigram_candidates = Some(primary);
    }

    const EARLY_STOP_CHUNK_FILES: usize = 256;
    let total_scan_len = trigram_candidates.as_ref().map_or(files.len(), |c| c.len());
    let mut active = vec![true; q_len];
    let mut cursor = 0usize;
    while cursor < total_scan_len && active.iter().any(|&enabled| enabled) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            anyhow::bail!("explore scan cancelled");
        }
        let end = (cursor + EARLY_STOP_CHUNK_FILES).min(total_scan_len);
        let mask_now = active
            .iter()
            .take(64)
            .enumerate()
            .fold(0u64, |mask, (qi, &enabled)| {
                mask | if enabled { 1u64 << qi } else { 0 }
            });
        let high_queries_active = active.iter().skip(64).any(|&enabled| enabled);
        let chunk_res: Vec<ScannedFileBatchItem> = if let Some(ref cands) = trigram_candidates {
            cands[cursor..end]
                .par_iter()
                .filter_map(|&(fi, cmask)| {
                    let m = cmask & mask_now;
                    (m != 0 || high_queries_active).then(|| scan_one((fi, m), &active))
                })
                .collect()
        } else {
            (cursor..end)
                .into_par_iter()
                .map(|fi| scan_one((fi, mask_now), &active))
                .collect()
        };
        merge_batch_results(
            &chunk_res,
            &mut total_matches_by_q,
            &mut collected_by_q,
            &mut matched_files_by_q,
        );
        drop(chunk_res);
        cursor = end;
        if total_scan_len <= 512 {
            continue;
        }
        let has_more_files = cursor < total_scan_len;
        for (qi, q) in queries.iter().enumerate() {
            if !active[qi] {
                continue;
            }
            let satisfied = match q.output_mode {
                SearchOutputMode::Content => collected_by_q[qi].len() >= q.max_results,
                SearchOutputMode::FilesWithMatches => matched_files_by_q[qi].len() >= q.max_results,
                SearchOutputMode::Count => false,
            };
            if satisfied {
                active[qi] = false;
                count_truncated_by_q[qi] = has_more_files;
            }
        }
    }

    let mut final_items = Vec::with_capacity(q_len);
    for (qi, q) in queries.iter().enumerate() {
        let pool = std::mem::take(&mut collected_by_q[qi]);
        let pool_len = pool.len();
        let (matches, mut not_shown) = select_ranked_matches(pool, q.result_cap);
        if q.output_mode == SearchOutputMode::Content
            && total_matches_by_q[qi] > pool_len
            && !count_truncated_by_q[qi]
        {
            not_shown.push((
                "(other files)".to_string(),
                total_matches_by_q[qi] - pool_len,
            ));
        }
        final_items.push(ExploreResultItem::Matches {
            query_index: q.query_index,
            pattern: q.pattern_raw.clone(),
            total_matches: total_matches_by_q[qi],
            count_truncated: count_truncated_by_q[qi],
            matches,
            files: std::mem::take(&mut matched_files_by_q[qi]),
            not_shown,
        });
    }

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        anyhow::bail!("explore scan cancelled");
    }
    Ok(final_items)
}

fn scan_cap(max_results: usize, output_mode: Option<SearchOutputMode>) -> usize {
    match output_mode.unwrap_or(SearchOutputMode::Content) {
        SearchOutputMode::Content => (max_results * 4).min(max_results + 256),
        _ => max_results,
    }
}

fn resolve_safe_path_with_canon(canon_root: &Path, sub: &str) -> Option<PathBuf> {
    let candidate = if Path::new(sub).is_absolute() {
        PathBuf::from(sub)
    } else {
        canon_root.join(sub)
    };
    let canon_cand = match std::fs::canonicalize(&candidate) {
        Ok(c) => c,
        Err(_) => unique_stem_sibling(canon_root, &candidate)?,
    };
    if canon_cand.starts_with(canon_root) {
        Some(canon_cand)
    } else {
        None
    }
}

fn unique_stem_sibling(canon_root: &Path, candidate: &Path) -> Option<PathBuf> {
    let name = candidate.file_name()?;
    let parent = std::fs::canonicalize(candidate.parent()?).ok()?;
    if !parent.starts_with(canon_root) {
        return None;
    }
    let mut found: Option<PathBuf> = None;
    for entry in std::fs::read_dir(&parent).ok()?.flatten() {
        let path = entry.path();
        if path.file_stem() == Some(name) {
            if found.is_some() {
                return None;
            }
            found = Some(path);
        }
    }
    std::fs::canonicalize(found?).ok()
}

pub(crate) fn collect_walk_files_cached(canon_root: &Path) -> Result<Arc<Vec<WalkedFileEntry>>> {
    let redacted = Mutex::new(Vec::new());
    collect_walk_files(canon_root, None, None, &redacted, None)
}

fn override_matches_entry(
    ov: &ignore::overrides::Override,
    search_root: &Path,
    abs_path: &Path,
) -> bool {
    let rel = abs_path.strip_prefix(search_root).unwrap_or(abs_path);
    let mut ancestor_whitelisted = false;
    let mut cur = rel.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        let dm = ov.matched(dir, true);
        if dm.is_ignore() {
            return false;
        }
        if dm.is_whitelist() {
            ancestor_whitelisted = true;
        }
        cur = dir.parent();
    }
    let fm = ov.matched(rel, false);
    if fm.is_ignore() {
        return false;
    }
    if ov.num_whitelists() == 0 {
        true
    } else {
        fm.is_whitelist() || ancestor_whitelisted
    }
}

fn collect_walk_files(
    canon_root: &Path,
    sub_path: Option<&str>,
    glob: Option<&str>,
    redacted_paths: &Mutex<Vec<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<Arc<Vec<WalkedFileEntry>>> {
    let search_root = match sub_path {
        Some(p) => resolve_safe_path_with_canon(canon_root, p)
            .ok_or_else(|| anyhow::anyhow!("path '{p}' is outside workspace or does not exist"))?,
        None => canon_root.to_path_buf(),
    };

    // Fast in-memory glob filtering over the cached `(canon_root, sub_path)` file list:
    // avoids re-walking 50k+ directories on disk whenever a caller passes `glob`!
    if let Some(g) = glob {
        let glob_base = if search_root.is_file() {
            search_root.parent().unwrap_or(&search_root).to_path_buf()
        } else {
            search_root.clone()
        };
        let mut ob = OverrideBuilder::new(&glob_base);
        ob.add(g).with_context(|| format!("invalid glob '{g}'"))?;
        let ov = ob.build()?;
        let base_files = collect_walk_files(canon_root, sub_path, None, redacted_paths, cancel)?;
        let filtered: Vec<WalkedFileEntry> = if base_files.len() >= 2048 {
            base_files
                .par_iter()
                .filter(|e| override_matches_entry(&ov, &glob_base, &e.abs_path))
                .cloned()
                .collect()
        } else {
            base_files
                .iter()
                .filter(|e| override_matches_entry(&ov, &glob_base, &e.abs_path))
                .cloned()
                .collect()
        };
        return Ok(Arc::new(filtered));
    }

    let cache_key = (canon_root.to_path_buf(), sub_path.map(str::to_string));
    let is_root_walk = sub_path.is_none();

    let pending_splice = if let Ok(guard) = walk_cache().read()
        && let Some(entry) = guard.get(&cache_key)
    {
        match check_walk_entry_status(canon_root, is_root_walk, entry) {
            WalkCacheStatus::Fresh => {
                if !entry.redacted_paths.is_empty()
                    && let Ok(mut rguard) = redacted_paths.lock()
                {
                    rguard.extend(entry.redacted_paths.iter().cloned());
                }
                return Ok(Arc::clone(&entry.files));
            }
            WalkCacheStatus::DirtyDirs {
                dirs,
                next_watch_seq,
            } => try_splice_dirty_dirs_into_walk(canon_root, entry, &dirs, next_watch_seq),
            WalkCacheStatus::Stale => None,
        }
    } else {
        None
    };

    if let Some(spliced) = pending_splice {
        let ret_files = Arc::clone(&spliced.files);
        if !spliced.redacted_paths.is_empty()
            && let Ok(mut rguard) = redacted_paths.lock()
        {
            rguard.extend(spliced.redacted_paths.iter().cloned());
        }
        if let Ok(mut guard) = walk_cache().write() {
            guard.insert(cache_key, spliced);
        }
        return Ok(ret_files);
    }

    if search_root.is_file() {
        let rel = rel_display_with_canon(canon_root, &search_root);
        if is_sensitive_path(&search_root) {
            if let Ok(mut guard) = redacted_paths.lock() {
                guard.push(rel);
            }
            return Ok(Arc::new(Vec::new()));
        }
        let grammar = GrammarId::from_path(&search_root);
        return Ok(Arc::new(vec![WalkedFileEntry {
            abs_path: search_root,
            rel_path: rel,
            grammar,
        }]));
    }

    let has_git = canon_root.join(".git").exists();
    let has_root_cargo = canon_root.join("Cargo.toml").is_file();
    let root_target_dir = canon_root.join("target");
    let search_in_node_modules = search_root
        .components()
        .any(|c| c.as_os_str() == "node_modules");

    let mut builder = WalkBuilder::new(&search_root);
    crate::map::configure_repo_walker(&mut builder, canon_root, &search_root);
    builder.filter_entry(move |entry| {
        let name = entry.file_name().to_string_lossy();
        match name.as_ref() {
            ".git" | ".olem-data" => false,
            "node_modules" => {
                if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    true
                } else {
                    search_in_node_modules
                }
            }
            "target" => {
                // Only skip Cargo build output directories (never nested tracked source dirs like `src/target/`)!
                if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    return true;
                }
                let p = entry.path();
                if p.join("CACHEDIR.TAG").is_file() {
                    return false;
                }
                if !has_git && has_root_cargo && p == root_target_dir {
                    return false;
                }
                true
            }
            _ => true,
        }
    });

    // Watch ancestor directories & ignore files between `canon_root` and `search_root`, plus git exclude & global gitignore.
    let mut base_ignores: Vec<(PathBuf, Option<FileStamp>)> = Vec::new();
    let mut cur = Some(search_root.as_path());
    while let Some(d) = cur {
        for ign_name in [".gitignore", ".ignore"] {
            let p = d.join(ign_name);
            base_ignores.push((p.clone(), path_stamp(&p)));
        }
        if d == canon_root {
            break;
        }
        cur = d.parent();
    }
    if let Some(excl) = resolve_git_exclude_path(canon_root) {
        base_ignores.push((excl.clone(), path_stamp(&excl)));
    }
    if let Some(global_ign) = crate::map::cached_global_gitignore() {
        base_ignores.push((global_ign.to_path_buf(), path_stamp(global_ign)));
    }

    type ThreadWalkBatch = (
        Vec<WalkedFileEntry>,
        Vec<String>,
        Vec<(PathBuf, FileStamp)>,
        Vec<(PathBuf, Option<FileStamp>)>,
        bool,
    );
    let collector: Mutex<Vec<ThreadWalkBatch>> = Mutex::new(Vec::new());
    let dir_counter = std::sync::atomic::AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);

    let threads = rayon::current_num_threads().clamp(2, 8);
    builder.threads(threads).build_parallel().run(|| {
        let collector_ref = &collector;
        let dir_counter_ref = &dir_counter;
        let aborted_ref = &aborted;
        let search_root_ref = &search_root;
        Box::new({
            struct LocalAcc<'a> {
                collector: &'a Mutex<Vec<ThreadWalkBatch>>,
                files: Vec<WalkedFileEntry>,
                redacted: Vec<String>,
                dirs: Vec<(PathBuf, FileStamp)>,
                ignores: Vec<(PathBuf, Option<FileStamp>)>,
                overflow: bool,
            }
            impl Drop for LocalAcc<'_> {
                fn drop(&mut self) {
                    if let Ok(mut g) = self.collector.lock() {
                        g.push((
                            std::mem::take(&mut self.files),
                            std::mem::take(&mut self.redacted),
                            std::mem::take(&mut self.dirs),
                            std::mem::take(&mut self.ignores),
                            self.overflow,
                        ));
                    }
                }
            }
            let mut acc = LocalAcc {
                collector: collector_ref,
                files: Vec::new(),
                redacted: Vec::new(),
                dirs: Vec::new(),
                ignores: Vec::new(),
                overflow: false,
            };
            move |entry_res| {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    aborted_ref.store(true, Ordering::Relaxed);
                    return ignore::WalkState::Quit;
                }
                let Ok(entry) = entry_res else {
                    return ignore::WalkState::Continue;
                };
                let Some(ft) = entry.file_type() else {
                    return ignore::WalkState::Continue;
                };
                if ft.is_dir() {
                    if !acc.overflow {
                        let seen_n = dir_counter_ref.fetch_add(1, Ordering::Relaxed);
                        if seen_n >= WALK_CACHE_MAX_WATCHED_DIRS {
                            acc.overflow = true;
                        } else {
                            let dir_p = entry.into_path();
                            if let Some(st) = path_stamp(&dir_p) {
                                if dir_p != *search_root_ref {
                                    for ign_name in [".gitignore", ".ignore"] {
                                        let ip = dir_p.join(ign_name);
                                        if let Some(ist) = path_stamp(&ip) {
                                            acc.ignores.push((ip, Some(ist)));
                                        }
                                    }
                                }
                                acc.dirs.push((dir_p, st));
                            } else {
                                acc.overflow = true;
                            }
                        }
                    }
                } else if ft.is_file() {
                    let path = entry.into_path();
                    let rel = rel_display_with_canon(canon_root, &path);
                    if is_sensitive_path(&path) {
                        acc.redacted.push(rel);
                    } else {
                        let grammar = GrammarId::from_path(&path);
                        acc.files.push(WalkedFileEntry {
                            abs_path: path,
                            rel_path: rel,
                            grammar,
                        });
                    }
                }
                ignore::WalkState::Continue
            }
        })
    });

    if aborted.load(Ordering::Relaxed) || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        anyhow::bail!("explore scan cancelled");
    }

    let batches = collector.into_inner().unwrap_or_default();
    let total_files: usize = batches.iter().map(|b| b.0.len()).sum();
    let mut files = Vec::with_capacity(total_files);
    let mut local_redacted = Vec::new();
    let mut watched_dirs = Vec::new();
    let mut watched_ignores = base_ignores;
    let mut cache_overflow = false;

    for (f, r, d, ign, ovf) in batches {
        files.extend(f);
        local_redacted.extend(r);
        if ovf {
            cache_overflow = true;
        } else if !cache_overflow {
            watched_dirs.extend(d);
            watched_ignores.extend(ign);
        }
    }

    if files.len() >= 2048 {
        files.par_sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    } else {
        files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    }
    if !local_redacted.is_empty()
        && let Ok(mut guard) = redacted_paths.lock()
    {
        guard.extend(local_redacted.iter().cloned());
    }
    let files_arc = Arc::new(files);

    if !cache_overflow && !watched_dirs.is_empty() {
        let init_watch_seq = if is_root_walk {
            crate::fswatch::ensure_root_watcher(canon_root, Some(&watched_dirs)).unwrap_or(0)
        } else {
            0
        };
        if let Ok(mut guard) = walk_cache().write() {
            if guard.len() >= WALK_CACHE_MAX_ENTRIES {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedWalkEntry {
                    watched_dirs,
                    watched_ignores,
                    files: Arc::clone(&files_arc),
                    redacted_paths: local_redacted,
                    watch_seq: Arc::new(std::sync::atomic::AtomicU64::new(init_watch_seq)),
                    verified_epoch: Arc::new(std::sync::atomic::AtomicU64::new(
                        current_walk_invalidation_epoch(),
                    )),
                    verified_ms: Arc::new(std::sync::atomic::AtomicU64::new(now_monotonic_ms())),
                },
            );
        }
    }

    Ok(files_arc)
}

fn rel_display_with_canon(canon_root: &Path, full: &Path) -> String {
    full.strip_prefix(canon_root)
        .unwrap_or(full)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn mixed_count_batches_release_satisfied_queries_and_preserve_order() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("archive")).unwrap();
        for i in 0..700 {
            let sub = if i < 600 { "src" } else { "archive" };
            fs::write(root.join(format!("{sub}/f{i:04}.rs")), "x\nx\n").unwrap();
        }
        fs::write(root.join(".env"), "x\nx\n").unwrap();
        let content = ExploreQuery::Lexical {
            pattern: "x".into(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: Some(SearchOutputMode::Content),
            max_results: Some(3),
        };
        let files = ExploreQuery::Regex {
            pattern: "x+".into(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: Some(SearchOutputMode::FilesWithMatches),
            max_results: Some(3),
        };
        let count = ExploreQuery::Regex {
            pattern: "[x]".into(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: Some(SearchOutputMode::Count),
            max_results: Some(1),
        };
        let queries = vec![(0, content.clone()), (1, files.clone()), (2, count.clone())];
        let mixed = execute_explore_indexed(root, &queries).unwrap();
        for (qi, query) in [content.clone(), files].into_iter().enumerate() {
            let alone = execute_explore_indexed(root, &[(qi, query)]).unwrap();
            assert_eq!(
                serde_json::to_value(&mixed.results[qi]).unwrap(),
                serde_json::to_value(&alone.results[0]).unwrap()
            );
            let ExploreResultItem::Matches {
                count_truncated,
                total_matches,
                matches,
                files,
                ..
            } = &mixed.results[qi]
            else {
                panic!("expected matches");
            };
            assert!(*count_truncated);
            assert_eq!(*total_matches, 512);
            assert!(matches.iter().all(|m| m.path.starts_with("src/")));
            assert!(files.iter().all(|p| p.starts_with("src/")));
        }
        let ExploreResultItem::Matches {
            count_truncated,
            total_matches,
            matches,
            files,
            ..
        } = &mixed.results[2]
        else {
            panic!("expected count");
        };
        assert!(!count_truncated);
        assert_eq!(*total_matches, 1400);
        assert!(matches.is_empty() && files.is_empty());

        let mut wide: Vec<_> = (0..65).map(|qi| (qi, content.clone())).collect();
        wide.push((65, count));
        let response = execute_explore_indexed(root, &wide).unwrap();
        let ExploreResultItem::Matches {
            total_matches,
            count_truncated,
            ..
        } = &response.results[65]
        else {
            panic!("expected count beyond bitmask");
        };
        assert_eq!(*total_matches, 1400);
        assert!(!count_truncated);
        let cancel = AtomicBool::new(true);
        assert!(
            execute_explore_indexed_cancellable(root, &queries, Some(&cancel))
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
    }

    #[test]
    fn small_mixed_count_batches_keep_exact_totals_and_last_chunk() {
        let dir = tempdir().unwrap();
        for i in 0..257 {
            fs::write(dir.path().join(format!("f{i:04}.rs")), "x\n").unwrap();
        }
        let queries: Vec<_> = [
            SearchOutputMode::Content,
            SearchOutputMode::FilesWithMatches,
            SearchOutputMode::Count,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, mode)| {
            (
                i,
                ExploreQuery::Lexical {
                    pattern: "x".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: Some(mode),
                    max_results: Some(1),
                },
            )
        })
        .collect();
        let response = execute_explore_indexed(dir.path(), &queries).unwrap();
        for result in response.results {
            let ExploreResultItem::Matches {
                total_matches,
                count_truncated,
                ..
            } = result
            else {
                panic!("expected matches")
            };
            assert_eq!(total_matches, 257);
            assert!(!count_truncated);
        }
    }

    #[test]
    fn explores_multilang_lexical_regex_ast_outlines_and_ignores() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        // Initialize minimal gitignore
        fs::write(root.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("ignored_dir")).unwrap();

        fs::write(
            root.join("src/calc.rs"),
            r#"pub struct Calc {
    pub rate: f64,
}

impl Calc {
    pub fn apply_discount(&self, price: f64) -> f64 {
        price * (1.0 - self.rate)
    }
}

pub fn helper_fn(x: i32) -> i32 {
    x + 1
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/widget.tsx"),
            r#"export interface Props { label: string }
export function renderBadge(p: Props) {
    return <span>{p.label}</span>;
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/script.py"),
            "class Runner:\n    def execute(self, val):\n        return val * 2\n",
        )
        .unwrap();

        // Should be ignored by .gitignore
        fs::write(
            root.join("ignored_dir/noise.rs"),
            "pub fn apply_discount() {}\n",
        )
        .unwrap();

        // Sensitive file must be redacted / skipped
        fs::write(root.join(".env"), "API_KEY=sk-secret-apply_discount\n").unwrap();

        let req = ExploreRequest {
            worktree_root: None,
            queries: vec![
                ExploreQuery::Lexical {
                    pattern: "apply_discount".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                },
                ExploreQuery::Regex {
                    pattern: r"def\s+execute\(".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                },
                ExploreQuery::Ast {
                    pattern: "pub fn $NAME($$$ARGS) -> $RET { $$$BODY }".into(),
                    lang: Some("rust".into()),
                    path: None,
                    glob: None,
                    max_results: None,
                },
            ],
            outline_paths: vec![
                "src/calc.rs".into(),
                "src/widget.tsx".into(),
                "src/script.py".into(),
                ".env".into(),
            ],
            read_slices: vec![],
            read_files: vec![],
            max_inline_bytes: None,
            ..Default::default()
        };

        let resp = execute_explore(root, &req).unwrap();
        assert!(resp.redacted_paths.iter().any(|p| p == ".env"));

        // Lexical hit: only src/calc.rs (not ignored_dir/noise.rs and not .env)
        match &resp.results[0] {
            ExploreResultItem::Matches { matches, .. } => {
                assert_eq!(matches.len(), 1);
                assert_eq!(matches[0].path, "src/calc.rs");
                assert_eq!(matches[0].line, 6);
            }
            other => panic!("unexpected result[0]: {other:?}"),
        }

        // Regex hit: src/script.py line 2
        match &resp.results[1] {
            ExploreResultItem::Matches { matches, .. } => {
                assert_eq!(matches.len(), 1);
                assert_eq!(matches[0].path, "src/script.py");
                assert_eq!(matches[0].line, 2);
            }
            other => panic!("unexpected result[1]: {other:?}"),
        }

        // AST hit: both apply_discount and helper_fn in src/calc.rs
        match &resp.results[2] {
            ExploreResultItem::Matches { matches, .. } => {
                assert_eq!(matches.len(), 2);
                assert_eq!(matches[0].line, 6);
                assert_eq!(matches[1].line, 11);
            }
            other => panic!("unexpected result[2]: {other:?}"),
        }

        // Outlines: 3 valid files (.env excluded)
        match &resp.results[3] {
            ExploreResultItem::Outlines { outlines } => {
                assert_eq!(outlines.len(), 3);
                let rs = outlines.iter().find(|o| o.path == "src/calc.rs").unwrap();
                assert_eq!(rs.grammar, GrammarId::Rust);
                assert!(rs.symbols.iter().any(|s| s.name == "Calc::apply_discount"
                    && s.start_line == 6
                    && s.end_line == 8));
                assert!(
                    rs.symbols
                        .iter()
                        .any(|s| s.name == "helper_fn" && s.start_line == 11)
                );

                let tsx = outlines
                    .iter()
                    .find(|o| o.path == "src/widget.tsx")
                    .unwrap();
                assert_eq!(tsx.grammar, GrammarId::Tsx);
                assert!(tsx.symbols.iter().any(|s| s.name == "renderBadge"));

                let py = outlines.iter().find(|o| o.path == "src/script.py").unwrap();
                assert_eq!(py.grammar, GrammarId::Python);
                assert!(py.symbols.iter().any(|s| s.name == "Runner::execute"));
            }
            other => panic!("unexpected result[3]: {other:?}"),
        }
    }

    #[test]
    fn enforces_20_query_and_40_outline_batch_limits() {
        let dir = tempdir().unwrap();
        let req_20 = ExploreRequest {
            worktree_root: None,
            queries: (0..20)
                .map(|i| ExploreQuery::Lexical {
                    pattern: format!("pat_{i}"),
                    path: None,
                    glob: None,
                    case_sensitive: None,
                    word: None,
                    output_mode: None,
                    max_results: None,
                })
                .collect(),
            outline_paths: vec![],
            read_slices: vec![],
            read_files: vec![],
            max_inline_bytes: None,
            ..Default::default()
        };
        assert!(execute_explore(dir.path(), &req_20).is_ok());

        let req_21 = ExploreRequest {
            worktree_root: None,
            queries: (0..21)
                .map(|i| ExploreQuery::Lexical {
                    pattern: format!("pat_{i}"),
                    path: None,
                    glob: None,
                    case_sensitive: None,
                    word: None,
                    output_mode: None,
                    max_results: None,
                })
                .collect(),
            outline_paths: vec![],
            read_slices: vec![],
            read_files: vec![],
            max_inline_bytes: None,
            ..Default::default()
        };
        assert!(execute_explore(dir.path(), &req_21).is_err());

        let req_41 = ExploreRequest {
            worktree_root: None,
            queries: vec![],
            outline_paths: (0..41).map(|i| format!("f{i}.rs")).collect(),
            read_slices: vec![],
            read_files: vec![],
            max_inline_bytes: None,
            ..Default::default()
        };
        assert!(execute_explore(dir.path(), &req_41).is_err());
    }

    #[test]
    fn preserves_caller_query_indices_and_computes_exact_utf8_regex_and_lexical_columns() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("utf8.rs"),
            "// 中文前缀 target_tok end\n    let regex_hit = 123;\n",
        )
        .unwrap();

        let indexed = vec![
            (
                3,
                ExploreQuery::Lexical {
                    pattern: "TARGET_TOK".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(false),
                    word: None,
                    output_mode: None,
                    max_results: Some(5),
                },
            ),
            (
                7,
                ExploreQuery::Regex {
                    pattern: r"let\s+regex_hit".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(5),
                },
            ),
        ];

        let resp = execute_explore_indexed(root, &indexed).unwrap();
        assert_eq!(resp.results.len(), 2);
        match &resp.results[0] {
            ExploreResultItem::Matches {
                query_index,
                matches,
                ..
            } => {
                assert_eq!(*query_index, 3);
                // "// 中文前缀 " is 8 Unicode chars (`/` `/` ` ` `中` `文` `前` `缀` ` `), so `target_tok` starts at col 9!
                assert_eq!(matches[0].column, 9);
            }
            other => panic!("unexpected result[0]: {other:?}"),
        }
        match &resp.results[1] {
            ExploreResultItem::Matches {
                query_index,
                matches,
                ..
            } => {
                assert_eq!(*query_index, 7);
                // 4 leading spaces -> `let regex_hit` starts at column 5 (not hardcoded 1)!
                assert_eq!(matches[0].column, 5);
            }
            other => panic!("unexpected result[1]: {other:?}"),
        }
    }

    #[test]
    fn supports_word_boundary_files_with_matches_and_sandboxed_readonly_git() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        fs::write(root.join("a.rs"), "let tax = 10;\nlet tax_exempt = true;\n").unwrap();
        fs::write(root.join("b.rs"), "let tax_rate = 20;\n").unwrap();

        let req = ExploreRequest {
            queries: vec![
                ExploreQuery::Lexical {
                    pattern: "tax".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: Some(true),
                    output_mode: Some(SearchOutputMode::FilesWithMatches),
                    max_results: Some(10),
                },
                ExploreQuery::Git {
                    args: "status --short".into(),
                },
                ExploreQuery::Git {
                    args: "checkout -b evil".into(),
                },
                ExploreQuery::Git {
                    args: "-c core.fsmonitor=evil status".into(),
                },
            ],
            ..Default::default()
        };

        let resp = execute_explore(root, &req).unwrap();
        assert_eq!(resp.results.len(), 4);
        match &resp.results[0] {
            ExploreResultItem::Matches {
                total_matches,
                matches,
                files,
                ..
            } => {
                assert_eq!(*total_matches, 1);
                assert!(matches.is_empty());
                assert_eq!(files, &vec!["a.rs".to_string()]);
            }
            other => panic!("unexpected result[0]: {other:?}"),
        }
        match &resp.results[1] {
            ExploreResultItem::Git { output, .. } => {
                assert!(output.contains("a.rs"));
            }
            other => panic!("unexpected result[1]: {other:?}"),
        }
        assert!(matches!(&resp.results[2], ExploreResultItem::Error { .. }));
        assert!(matches!(&resp.results[3], ExploreResultItem::Error { .. }));
    }

    #[test]
    fn matches_line_anchored_regex_utf16_bom_and_overlapping_multi_query_regex_set() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        // 1. 3-line file where target is on line 2 (CRLF & LF)
        fs::write(
            root.join("anchors.rs"),
            "// header line 1\r\npub fn target() {}\r\n// footer line 3\r\n",
        )
        .unwrap();

        // 2. Identical function in UTF-8, UTF-16LE BOM, UTF-16BE BOM, plus a true binary file
        let fn_src = "pub fn discount(x: i32) -> i32 { x }\n";
        fs::write(root.join("utf8.rs"), fn_src).unwrap();
        let mut utf16le = vec![0xFFu8, 0xFEu8];
        for u in fn_src.encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(root.join("utf16le.rs"), &utf16le).unwrap();
        let mut utf16be = vec![0xFEu8, 0xFFu8];
        for u in fn_src.encode_utf16() {
            utf16be.extend_from_slice(&u.to_be_bytes());
        }
        fs::write(root.join("utf16be.rs"), &utf16be).unwrap();
        fs::write(root.join("raw.bin"), b"discount\x00\x01\x02\x03").unwrap();

        // 3. Test line-start `^`, line-end `$`, UTF-16 lexical/regex/AST, and overlapping RegexSet hits
        let req = ExploreRequest {
            queries: vec![
                ExploreQuery::Regex {
                    pattern: "^pub fn target".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                },
                ExploreQuery::Regex {
                    pattern: r"target\(\) \{\}$".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                },
                ExploreQuery::Lexical {
                    pattern: "discount".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                },
                ExploreQuery::Lexical {
                    pattern: "fn disc".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                },
                ExploreQuery::Ast {
                    pattern: "pub fn discount($X: i32) -> i32 { $$$BODY }".into(),
                    lang: Some("rust".into()),
                    path: None,
                    glob: None,
                    max_results: Some(10),
                },
            ],
            ..Default::default()
        };

        let resp = execute_explore(root, &req).unwrap();
        // `^pub fn target` matches line 2 col 1
        match &resp.results[0] {
            ExploreResultItem::Matches {
                total_matches,
                matches,
                ..
            } => {
                assert_eq!(*total_matches, 1);
                assert_eq!(matches[0].path, "anchors.rs");
                assert_eq!(matches[0].line, 2);
                assert_eq!(matches[0].column, 1);
            }
            other => panic!("unexpected result[0]: {other:?}"),
        }
        // `target() {}$` matches line 2 col 8
        match &resp.results[1] {
            ExploreResultItem::Matches {
                total_matches,
                matches,
                ..
            } => {
                assert_eq!(*total_matches, 1);
                assert_eq!(matches[0].path, "anchors.rs");
                assert_eq!(matches[0].line, 2);
                assert_eq!(matches[0].column, 8);
            }
            other => panic!("unexpected result[1]: {other:?}"),
        }
        // Lexical `discount` AND overlapping `fn disc` match all 3 encoded files (NOT raw.bin)
        for qi in [2, 3, 4] {
            match &resp.results[qi] {
                ExploreResultItem::Matches {
                    total_matches,
                    matches,
                    ..
                } => {
                    assert_eq!(
                        *total_matches, 3,
                        "query {qi} must match utf8 + utf16le + utf16be"
                    );
                    let paths: Vec<&str> = matches.iter().map(|m| m.path.as_str()).collect();
                    assert_eq!(paths, vec!["utf16be.rs", "utf16le.rs", "utf8.rs"]);
                }
                other => panic!("unexpected result[{qi}]: {other:?}"),
            }
        }

        // 4. Also verify single-query line-anchored regex (non-RegexSet path) on CRLF
        let single_anchor = execute_explore(
            root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Regex {
                    pattern: r"^pub fn target\(\) \{\}$".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(5),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        match &single_anchor.results[0] {
            ExploreResultItem::Matches {
                total_matches,
                matches,
                ..
            } => {
                assert_eq!(*total_matches, 1);
                assert_eq!(matches[0].line, 2);
                assert_eq!(matches[0].column, 1);
            }
            other => panic!("unexpected single_anchor: {other:?}"),
        }
    }

    fn ro_git_run(root: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(status.status.success(), "git {args:?} failed: {status:?}");
    }

    fn ro_git_query(root: &Path, args: &str) -> std::result::Result<String, String> {
        let redacted = Mutex::new(Vec::new());
        let canon_root = fs::canonicalize(root).unwrap();
        execute_readonly_git(&canon_root, args, &redacted)
    }

    fn ro_git_fixture(root: &Path) {
        ro_git_run(root, &["init", "-q"]);
        fs::write(root.join("README.md"), "line one\nline two\nline three\n").unwrap();
        fs::write(root.join("file.txt"), "alpha\n").unwrap();
        fs::write(root.join(".env"), "SECRET_A=LEAKMARK01xyz\n").unwrap();
        fs::write(root.join("secrets.yaml"), "key: LEAKMARK02\n").unwrap();
        fs::write(root.join("notes.txt"), "token: LEAKMARK03value\n").unwrap();
        ro_git_run(root, &["add", "-f", "."]);
        ro_git_run(root, &["commit", "-q", "-m", "first"]);
        fs::write(
            root.join("README.md"),
            "line one\nline 2\nline three\nmore\n",
        )
        .unwrap();
        fs::write(root.join("file.txt"), "beta\n").unwrap();
        fs::write(root.join(".env"), "SECRET_A=LEAKMARK01NEW\n").unwrap();
        fs::write(root.join("secrets.yaml"), "key: LEAKMARK02NEW\n").unwrap();
        fs::write(root.join("notes.txt"), "token: LEAKMARK03NEW\n").unwrap();
        ro_git_run(root, &["add", "-f", "."]);
        ro_git_run(root, &["commit", "-q", "-m", "second"]);
    }

    #[test]
    fn readonly_git_rejects_disallowed_options_before_spawning_git() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let rejected = [
            "blame --content=README.md README.md",
            "blame --contents README.md README.md",
            "blame --content ../outside.txt README.md",
            "blame --ignore-revs-file=.env README.md",
            "blame --ignore-revs-file .env README.md",
            "blame --ignore-rev HEAD README.md",
            "blame -S revs README.md",
            "diff --src-prefix x --dst-prefix x",
            "diff --src-prefix=x",
            "diff --no-prefix",
            "diff --relative=sub",
            "diff --word-diff",
            "diff --word-diff=porcelain",
            "show -m HEAD --word-diff",
            "log -p --graph",
            "diff --color-words",
            "diff --color=always",
            "log --line-prefix=zz",
            "diff --no-index /dev/null /etc/shells",
            "diff -O orderfile",
            "log --stdin",
            "log --since 2020",
            "status -v",
            "status --porcelain=v2",
            "status --column",
            "ls-files -t",
            "ls-files --format=%(objectname)",
            "diff --ext-diff",
            "diff --textconv",
            "log -G secret",
            "log -S secret",
            "log -z",
            "diff --output=x",
            "-c core.pager=x status",
            "diff --unified=abc",
            "diff -sb",
            "diff --stat=",
            "show -L1,2:README.md HEAD",
            "log -L1,2:.env",
        ];
        for args in rejected {
            let err =
                ro_git_query(root, args).expect_err(&format!("`git {args}` must be rejected"));
            assert!(
                err.starts_with("disallowed git")
                    || err.contains("disallowed path escape")
                    || err.contains("sensitivity policy"),
                "`git {args}` rejected with unexpected error (git may have been spawned): {err}"
            );
        }
        let err = ro_git_query(root, "log --since 2020").unwrap_err();
        assert!(err.contains("--since=<value>"), "{err}");
        let err = ro_git_query(root, "blame --content=README.md README.md").unwrap_err();
        assert!(err.contains("'--content=README.md'"), "{err}");
    }

    #[test]
    fn readonly_git_accepts_allowlisted_invocations() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        ro_git_fixture(root);
        fs::write(root.join("file.txt"), "gamma\n").unwrap();
        let accepted = [
            "status",
            "status -sb",
            "status --porcelain",
            "status --short --branch",
            "diff",
            "diff --stat",
            "diff --cached --name-status",
            "diff HEAD~1 HEAD -- README.md",
            "diff -U5 HEAD~1",
            "diff --unified=1 HEAD~1",
            "diff -M50% HEAD~1",
            "log --oneline -n 3",
            "log --oneline -n3",
            "log -3 --format=%h",
            "log -p -1",
            "log --since=2000-01-01 --author=a --grep=x -i",
            "log --follow --stat -- README.md",
            "log -L1,2:README.md",
            "log -L 1,2:README.md",
            "show HEAD --stat",
            "show --no-patch --format=%s HEAD",
            "show -m HEAD",
            "blame README.md",
            "blame -L 1,2 README.md",
            "blame -L1,2 -w -e README.md",
            "blame --line-porcelain README.md",
            "rev-parse HEAD",
            "rev-parse --abbrev-ref HEAD",
            "rev-parse --short=8 HEAD",
            "rev-parse --show-toplevel",
            "ls-files",
            "ls-files -s",
            "ls-files -o --exclude-standard",
            "ls-files -x '*.log' -o",
            "branch --show-current",
        ];
        for args in accepted {
            if let Err(e) = ro_git_query(root, args) {
                panic!("`git {args}` should succeed but failed: {e}");
            }
        }
        let out = ro_git_query(root, "log --oneline -n 1").unwrap();
        assert!(out.contains("second"), "{out}");
        let out = ro_git_query(root, "blame -L 1,2 README.md").unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    static RO_GIT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn readonly_git_never_leaks_sensitive_file_content_even_with_hostile_user_config() {
        let _env_guard = RO_GIT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        ro_git_fixture(&root);

        let cfg = dir.path().join("hostile.gitconfig");
        fs::write(
            &cfg,
            "[diff]\n\tnoprefix = true\n\tmnemonicPrefix = true\n[color]\n\tui = always\n",
        )
        .unwrap();
        let prev = std::env::var_os("GIT_CONFIG_GLOBAL");
        unsafe { std::env::set_var("GIT_CONFIG_GLOBAL", &cfg) };

        let queries = [
            "log -p",
            "log -p -m",
            "show HEAD",
            "show -m HEAD",
            "diff HEAD~1",
            "diff HEAD~1 --stat --patch",
            "log -p --format=%s",
        ];
        let mut results = Vec::new();
        for q in queries {
            results.push((q, ro_git_query(&root, q)));
        }
        unsafe {
            match prev {
                Some(v) => std::env::set_var("GIT_CONFIG_GLOBAL", v),
                None => std::env::remove_var("GIT_CONFIG_GLOBAL"),
            }
        }

        for (q, res) in &results {
            let text = match res {
                Ok(s) | Err(s) => s,
            };
            for marker in ["LEAKMARK01", "LEAKMARK02"] {
                assert!(!text.contains(marker), "`git {q}` leaked {marker}: {text}");
            }
            assert!(!text.contains('\u{1b}'), "`git {q}` emitted color: {text}");
        }
        let (_, diff_res) = results.iter().find(|(q, _)| *q == "diff HEAD~1").unwrap();
        let diff_text = diff_res.as_ref().unwrap();
        assert!(
            diff_text.contains("diff --git a/README.md b/README.md"),
            "{diff_text}"
        );
        assert!(
            diff_text.contains("[REDACTED sensitive file diff"),
            "{diff_text}"
        );
    }

    #[test]
    fn readonly_git_status_hides_sensitive_file_names_in_all_formats() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        ro_git_fixture(root);
        fs::write(root.join("secrets.yaml"), "key: changed\n").unwrap();
        fs::write(root.join("file.txt"), "changed\n").unwrap();
        ro_git_run(root, &["rm", "-q", "--cached", ".env"]);
        fs::write(root.join("untracked_ok.txt"), "x\n").unwrap();
        fs::write(root.join(".env.local"), "X=1\n").unwrap();

        for args in ["status", "status -s", "status --porcelain"] {
            let out = ro_git_query(root, args).unwrap();
            assert!(
                out.contains("file.txt"),
                "`git {args}` lost normal path: {out}"
            );
            assert!(out.contains("untracked_ok.txt"), "`git {args}`: {out}");
            for name in [".env", "secrets.yaml"] {
                assert!(!out.contains(name), "`git {args}` leaked {name}: {out}");
            }
        }
    }

    #[test]
    fn readonly_git_error_text_is_scrubbed_and_bounded() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        ro_git_fixture(root);
        let err = ro_git_query(root, "show HEAD:nonexistent_LEAKMARK").unwrap_err();
        assert!(
            err.starts_with("git show HEAD:nonexistent_LEAKMARK exited with"),
            "{err}"
        );
        assert!(err.len() <= 2048 + 64, "{}", err.len());

        let redacted = Mutex::new(Vec::new());
        let long = format!(
            "diff --git a/.env b/.env\nSECRET=LEAKMARK09\n{}",
            "é".repeat(4000)
        );
        let cleaned = sanitize_git_error_text(&long, &redacted);
        assert!(!cleaned.contains("LEAKMARK09"));
        assert!(cleaned.len() <= 2048 + 16);
        assert!(std::str::from_utf8(cleaned.as_bytes()).is_ok());
    }

    #[test]
    fn readonly_git_blocks_blob_hash_among_several_positional_revs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        ro_git_fixture(root);
        let blob = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD:README.md"])
                .current_dir(root)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert_eq!(blob.len(), 40);

        assert!(ro_git_query(root, "diff HEAD~1 HEAD").is_ok());
        assert!(ro_git_query(root, "show HEAD HEAD~1 --stat").is_ok());
        for q in [
            format!("diff HEAD~1 {blob} HEAD"),
            format!("show HEAD {blob} HEAD~1 --stat"),
            format!("diff HEAD~1..{blob}"),
            format!("log HEAD {blob}"),
        ] {
            let res = ro_git_query(root, &q);
            let err = res.expect_err(&format!("`git {q}` must be blocked"));
            assert!(err.contains("direct blob object access"), "{q}: {err}");
        }
    }

    #[test]
    fn search_ranks_primary_code_ahead_of_legacy_and_fixtures_under_max_results() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("legacy/v1")).unwrap();
        fs::write(
            root.join("src/dto.rs"),
            "pub struct OrderDto { pub id: String }\n",
        )
        .unwrap();
        for i in 0..60 {
            fs::write(
                root.join(format!("legacy/v1/order_{i:02}.rs")),
                format!("pub struct OrderDto {{ pub old_{i}: i32 }}\n"),
            )
            .unwrap();
        }
        let resp = execute_explore(
            root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "OrderDto".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let ExploreResultItem::Matches {
            total_matches,
            matches,
            ..
        } = &resp.results[0]
        else {
            panic!("expected Matches");
        };
        assert_eq!(*total_matches, 61);
        assert_eq!(matches.len(), 10);
        assert_eq!(
            matches[0].path,
            "src/dto.rs",
            "primary src/dto.rs must rank ahead of legacy/v1/* decoys: {:?}",
            matches.iter().map(|m| &m.path).collect::<Vec<_>>()
        );
    }

    fn quota_lexical(path: Option<&str>) -> ExploreRequest {
        ExploreRequest {
            queries: vec![ExploreQuery::Lexical {
                pattern: "quota".into(),
                path: path.map(str::to_string),
                glob: None,
                case_sensitive: Some(false),
                word: None,
                output_mode: None,
                max_results: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn definitions_outrank_comment_lines_when_max_results_is_exceeded() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let comments: String = (0..60).map(|i| format!("// quota note {i}\n")).collect();
        fs::write(root.join("a.rs"), comments).unwrap();
        fs::write(root.join("z.rs"), "pub const QUOTA_LIMIT: u32 = 7;\n").unwrap();
        let resp = execute_explore(root, &quota_lexical(None)).unwrap();
        let ExploreResultItem::Matches {
            total_matches,
            matches,
            not_shown,
            ..
        } = &resp.results[0]
        else {
            panic!("expected Matches");
        };
        assert_eq!(*total_matches, 61);
        assert_eq!(matches.len(), 50);
        assert!(matches.iter().any(|m| m.path == "z.rs"));
        assert_eq!(not_shown, &vec![("a.rs".to_string(), 11)]);
    }

    #[test]
    fn glob_combined_with_single_file_path_filters_by_name() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "// dedup here\n").unwrap();
        let run = |path: &str, glob: &str| -> usize {
            let resp = execute_explore(
                root,
                &ExploreRequest {
                    queries: vec![ExploreQuery::Regex {
                        pattern: "dedup".into(),
                        path: Some(path.into()),
                        glob: Some(glob.into()),
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: None,
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
            let ExploreResultItem::Matches { total_matches, .. } = &resp.results[0] else {
                panic!("expected Matches");
            };
            *total_matches
        };
        assert_eq!(run("src/a.rs", "*.rs"), 1);
        assert_eq!(run("src/a.rs", "*.ts"), 0);
        assert_eq!(run("src", "*.rs"), 1);
    }

    #[test]
    fn search_path_resolves_unique_extensionless_stem() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/worker.rs"), "// quota here\n").unwrap();
        let resp = execute_explore(root, &quota_lexical(Some("src/worker"))).unwrap();
        let ExploreResultItem::Matches { matches, .. } = &resp.results[0] else {
            panic!("expected Matches");
        };
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "src/worker.rs");

        fs::write(root.join("src/worker.ts"), "// quota there\n").unwrap();
        let resp = execute_explore(root, &quota_lexical(Some("src/worker")));
        let unresolved = match resp {
            Err(_) => true,
            Ok(r) => {
                !matches!(&r.results[0], ExploreResultItem::Matches { matches, .. } if !matches.is_empty())
            }
        };
        assert!(unresolved, "ambiguous stem must not resolve");
    }

    #[test]
    fn readonly_git_ls_tree_scrubs_secrets_blocks_blobs_and_folds_bulk_stat_dirs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        ro_git_fixture(root);

        let names = ro_git_query(root, "ls-tree --name-only HEAD").unwrap();
        assert!(names.contains("README.md"), "{names}");
        assert!(!names.contains(".env"), "must scrub .env: {names}");
        assert!(
            !names.contains("secrets.yaml"),
            "must scrub secrets.yaml: {names}"
        );

        let rec = ro_git_query(root, "ls-tree -r HEAD").unwrap();
        assert!(rec.contains("README.md"), "{rec}");
        assert!(
            !rec.contains(".env"),
            "must scrub .env from ls-tree -r: {rec}"
        );

        let obj_only_err = ro_git_query(root, "ls-tree --object-only HEAD").unwrap_err();
        assert!(obj_only_err.starts_with("disallowed git"), "{obj_only_err}");

        let blob = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD:README.md"])
                .current_dir(root)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        let blob_err = ro_git_query(root, &format!("ls-tree {blob}")).unwrap_err();
        assert!(blob_err.contains("direct blob object access"), "{blob_err}");

        // Bulk diffstat run (>8 files in same dir) collapses while core 2-file changes stay verbatim
        let mut fake_stat = String::from(
            "commit 1234567890abcdef\nAuthor: Test\n\n    chore: bulk sql archive\n\n src/dto.rs | 2 ++\n db/schema.sql | 1 +\n",
        );
        for i in 0..50 {
            fake_stat.push_str(&format!(" legacy/sql/archive_{i:03}.sql | 2 ++\n"));
        }
        fake_stat.push_str(" 52 files changed, 103 insertions(+)\n");
        let folded = fold_git_bulk_file_runs(&fake_stat);
        assert!(folded.contains(" src/dto.rs | 2 ++"), "{folded}");
        assert!(folded.contains(" db/schema.sql | 1 +"), "{folded}");
        assert!(
            folded.contains("legacy/sql/archive_000.sql | 2 ++"),
            "{folded}"
        );
        assert!(
            folded.contains("legacy/sql/archive_049.sql | 2 ++"),
            "{folded}"
        );
        assert!(
            folded.contains("[+46 more files in legacy/sql/]"),
            "{folded}"
        );
        assert!(!folded.contains("archive_025.sql"), "{folded}");
        assert!(
            folded.contains("52 files changed, 103 insertions(+)"),
            "{folded}"
        );
    }

    #[test]
    fn retain_chunk_text_only_when_active_content_query_has_span() {
        let mk_query = |qi: usize, mode: SearchOutputMode| CompiledQuery {
            query_index: qi,
            pattern_raw: "needle".to_string(),
            output_mode: mode,
            max_results: 50,
            result_cap: 50,
            matcher: CompiledMatcher::PlainLiteral,
        };
        let span = InlineMatchSpan {
            line: 1,
            col: 1,
            start: 0,
            end: 6,
        };
        let hit_with_span = PerQueryFileHits {
            count: 1,
            first_span: Some(span),
            extra_spans: Vec::new(),
            matches: Vec::new(),
        };
        let empty_hit = PerQueryFileHits::default();

        // Count & FilesWithMatches must NOT retain text_arc even when first_span is populated for memo
        let non_content = vec![
            mk_query(0, SearchOutputMode::Count),
            mk_query(1, SearchOutputMode::FilesWithMatches),
        ];
        assert!(!should_retain_chunk_text(
            &[hit_with_span.clone(), hit_with_span.clone()],
            &non_content,
            |_| true,
        ));

        // Inactive Content query must NOT retain text_arc
        let mixed = vec![
            mk_query(0, SearchOutputMode::Count),
            mk_query(1, SearchOutputMode::Content),
        ];
        assert!(!should_retain_chunk_text(
            &[hit_with_span.clone(), hit_with_span.clone()],
            &mixed,
            |qi| qi == 0,
        ));
        // Active Content query with no span does NOT retain text_arc
        assert!(!should_retain_chunk_text(
            &[hit_with_span.clone(), empty_hit],
            &mixed,
            |_| true,
        ));
        // Active Content query with first_span DOES retain text_arc
        assert!(should_retain_chunk_text(
            &[PerQueryFileHits::default(), hit_with_span],
            &mixed,
            |_| true,
        ));
    }

    #[test]
    fn git_check_ignore_handles_ignored_and_unignored_dotenv_without_leaking_values() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        let fake_secret = "sk_live_CheckIgnoreFakeSecret99887766554433";
        std::fs::write(root.join(".env"), format!("STRIPE_SECRET_KEY={fake_secret}\n")).unwrap();
        let redacted = Mutex::new(Vec::new());

        // 1. Unignored `.env` -> exit 1 treated as normal `(no paths ignored)` result, not error
        let unignored = execute_readonly_git(&root, "check-ignore -v .env", &redacted).unwrap();
        assert_eq!(unignored, "(no paths ignored)");
        assert!(!unignored.contains(fake_secret));

        // 2. Ignored `.env` -> preserves `.gitignore:1:.env\t.env` without dropping tab line or leaking values
        std::fs::write(root.join(".gitignore"), ".env\n").unwrap();
        let ignored = execute_readonly_git(&root, "check-ignore -v .env", &redacted).unwrap();
        assert!(
            ignored.contains(".gitignore:1:.env\t.env"),
            "expected gitignore rule match: {ignored}"
        );
        assert!(!ignored.contains(fake_secret));

        // 3. Disallowed flags and path escapes still blocked
        assert!(execute_readonly_git(&root, "check-ignore --stdin", &redacted).is_err());
        assert!(execute_readonly_git(&root, "check-ignore ../outside", &redacted).is_err());
    }
}
