use anyhow::{Context, Result};
use ast_grep_core::Pattern;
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

use crate::grammars::{AstLang, parse_tree};
use crate::outline::{extract_outline, extract_outline_with_tree};
use crate::rank::select_ranked_matches_with_inline_tests;

const DEFAULT_MAX_RESULTS: usize = 50;
const FILE_CACHE_SHARDS: usize = 16;
pub(crate) const FILE_CACHE_MAX_FILE_BYTES: u64 = 512 * 1024;
const FILE_CACHE_MAX_BYTES_PER_SHARD: usize = 1024 * 1024; // 16 MB total across 16 shards with LRU eviction
const FILE_CACHE_MAX_ENTRIES_PER_SHARD: usize = 4096;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;
const FILE_HASH_MAX_ENTRIES_PER_SHARD: usize = 8192;
const WALK_CACHE_MAX_ENTRIES: usize = 64;
const WALK_CACHE_MAX_WATCHED_DIRS: usize = 65_536;
const WALK_WATCH_MIN_DIRS: usize = 128;
const TEXT_MATCHER_CACHE_MAX_ENTRIES: usize = 512;
const AST_MATCHER_CACHE_MAX_ENTRIES: usize = 256;
const OUTLINE_CACHE_MAX_PER_SHARD: usize = 32;
const TREE_CACHE_MAX_PER_SHARD: usize = 4;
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
    #[cfg(any(unix, windows))]
    ino: u64,
    #[cfg(any(unix, windows))]
    ctime_secs: i64,
    #[cfg(any(unix, windows))]
    ctime_nanos: i64,
}

#[cfg(unix)]
pub(crate) const FILE_STAMP_PLATFORM_TAG: u8 = 1;
#[cfg(windows)]
pub(crate) const FILE_STAMP_PLATFORM_TAG: u8 = 3;
#[cfg(not(any(unix, windows)))]
pub(crate) const FILE_STAMP_PLATFORM_TAG: u8 = 2;

impl FileStamp {
    pub(crate) fn mtime_secs(&self) -> i64 {
        self.mtime_secs
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.mtime_secs.to_le_bytes());
        out.extend_from_slice(&self.mtime_nanos.to_le_bytes());
        #[cfg(any(unix, windows))]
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
        #[cfg(any(unix, windows))]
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
        #[cfg(not(any(unix, windows)))]
        {
            Some(Self {
                len,
                mtime_secs,
                mtime_nanos,
            })
        }
    }
}

pub(crate) fn file_stamp_from_meta(path: &Path, meta: &std::fs::Metadata) -> Option<FileStamp> {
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
        let _ = path;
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
    #[cfg(windows)]
    {
        let (_dev, ino, ctime_secs, ctime_nanos) = olem_proto::query_file_os_identity(path)?;
        Some(FileStamp {
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
            ino,
            ctime_secs,
            ctime_nanos,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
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
        .and_then(|m| file_stamp_from_meta(path, &m))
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

#[derive(Clone)]
enum CachedFileContent {
    Text(Arc<str>, Arc<[u32]>),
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

fn build_line_ends(bytes: &[u8]) -> Arc<[u32]> {
    if bytes.is_empty() {
        return Arc::from(&[][..]);
    }
    let mut ends = Vec::with_capacity(bytes.len() / 40 + 2);
    for i in memchr::memchr_iter(b'\n', bytes) {
        ends.push(i as u32);
    }
    if *bytes.last().unwrap() != b'\n' {
        ends.push(bytes.len() as u32);
    }
    Arc::from(ends)
}

struct CachedOutlineEntry {
    stamp: FileStamp,
    outline: Arc<FileOutline>,
    last_access: std::sync::atomic::AtomicU64,
}

struct CachedTreeEntry {
    stamp: FileStamp,
    grammar: GrammarId,
    tree: tree_sitter::Tree,
    last_access: std::sync::atomic::AtomicU64,
}

type OutlineShardMap = HashMap<PathBuf, CachedOutlineEntry>;
type TreeShardMap = HashMap<PathBuf, CachedTreeEntry>;

fn file_outline_cache() -> &'static [RwLock<OutlineShardMap>; FILE_CACHE_SHARDS] {
    static CACHE: OnceLock<[RwLock<OutlineShardMap>; FILE_CACHE_SHARDS]> = OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| RwLock::new(HashMap::new())))
}

fn file_tree_cache() -> &'static [RwLock<TreeShardMap>; FILE_CACHE_SHARDS] {
    static CACHE: OnceLock<[RwLock<TreeShardMap>; FILE_CACHE_SHARDS]> = OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| RwLock::new(HashMap::new())))
}

fn load_cached_parsed_tree(
    abs_path: &Path,
    stamp: Option<FileStamp>,
    grammar: GrammarId,
    source: &str,
) -> Option<tree_sitter::Tree> {
    if let Some(st) = stamp
        && source.len() as u64 <= FILE_CACHE_MAX_FILE_BYTES
    {
        let shard = &file_tree_cache()[path_shard_index(abs_path)];
        if let Ok(guard) = shard.read()
            && let Some(entry) = guard.get(abs_path)
            && entry.stamp == st
            && entry.grammar == grammar
        {
            entry
                .last_access
                .store(next_cache_access_tick(), Ordering::Relaxed);
            // `tree_sitter::Tree::clone` is an O(1) atomic refcount bump (`ts_tree_copy`).
            return Some(entry.tree.clone());
        }
        let parsed = parse_tree(grammar, source)?;
        if let Ok(mut guard) = shard.write() {
            if !guard.contains_key(abs_path)
                && guard.len() >= TREE_CACHE_MAX_PER_SHARD
                && let Some(victim) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.last_access.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&victim);
            }
            guard.insert(
                abs_path.to_path_buf(),
                CachedTreeEntry {
                    stamp: st,
                    grammar,
                    tree: parsed.clone(),
                    last_access: std::sync::atomic::AtomicU64::new(next_cache_access_tick()),
                },
            );
        }
        return Some(parsed);
    }
    parse_tree(grammar, source)
}

type FileHashShardMap = HashMap<PathBuf, CachedHashEntry>;
type SearchEntryPair = (Arc<str>, Arc<[u32]>);
type SearchEntryTriple = (Arc<str>, Arc<[u32]>, Option<FileStamp>);
type TextMatcherCacheKey = (String, bool, bool, bool);

fn file_hash_cache() -> &'static [RwLock<FileHashShardMap>; FILE_CACHE_SHARDS] {
    static CACHE: OnceLock<[RwLock<FileHashShardMap>; FILE_CACHE_SHARDS]> = OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| RwLock::new(HashMap::new())))
}

pub(crate) const MAX_SEARCHABLE_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_MATCH_LINE_BYTES: usize = 512;

fn clip_match_line(line: &str, col_1based: usize) -> String {
    if line.len() <= MAX_MATCH_LINE_BYTES {
        return line.to_string();
    }
    let byte_center = line
        .char_indices()
        .nth(col_1based.saturating_sub(1))
        .map(|(idx, _)| idx)
        .unwrap_or(0);
    let half = MAX_MATCH_LINE_BYTES / 2;
    let mut start = byte_center.saturating_sub(half);
    while start > 0 && !line.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + MAX_MATCH_LINE_BYTES).min(line.len());
    while end > start && !line.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end - start + 8);
    if start > 0 {
        out.push('…');
    }
    out.push_str(&line[start..end]);
    if end < line.len() {
        out.push('…');
    }
    out
}

pub(crate) fn decode_file_bytes_cow(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    if bytes.len() > MAX_SEARCHABLE_FILE_BYTES {
        return None;
    }
    let utf16_bom = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(bytes);
    if !utf16_bom {
        if memchr::memchr(0, body).is_some() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(body) {
            return Some(std::borrow::Cow::Borrowed(s));
        }
        let dec = DecodedFile::from_bytes(bytes);
        return (memchr::memchr(0, dec.text.as_bytes()).is_none())
            .then_some(std::borrow::Cow::Owned(dec.text));
    }
    let dec = DecodedFile::from_bytes(bytes);
    (!dec.had_decode_errors && memchr::memchr(0, dec.text.as_bytes()).is_none())
        .then_some(std::borrow::Cow::Owned(dec.text))
}

fn decode_file_bytes_owned(mut bytes: Vec<u8>) -> Option<String> {
    if bytes.len() > MAX_SEARCHABLE_FILE_BYTES {
        return None;
    }
    let utf16_bom = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
    let has_utf8_bom = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
    if !utf16_bom {
        let body = if has_utf8_bom {
            &bytes[3..]
        } else {
            &bytes[..]
        };
        if memchr::memchr(0, body).is_some() {
            return None;
        }
        if !has_utf8_bom {
            return match String::from_utf8(bytes) {
                Ok(s) => Some(s),
                Err(err) => {
                    let raw = err.into_bytes();
                    let dec = DecodedFile::from_bytes(&raw);
                    (memchr::memchr(0, dec.text.as_bytes()).is_none()).then_some(dec.text)
                }
            };
        }
        if std::str::from_utf8(&bytes[3..]).is_ok() {
            bytes.drain(..3);
            return String::from_utf8(bytes).ok();
        }
        let dec = DecodedFile::from_bytes(&bytes);
        return (memchr::memchr(0, dec.text.as_bytes()).is_none()).then_some(dec.text);
    }
    let dec = DecodedFile::from_bytes(&bytes);
    (!dec.had_decode_errors && memchr::memchr(0, dec.text.as_bytes()).is_none()).then_some(dec.text)
}

#[allow(dead_code)]
pub(crate) fn decode_file_bytes_for_search(bytes: &[u8]) -> Option<String> {
    decode_file_bytes_cow(bytes).map(std::borrow::Cow::into_owned)
}

/// Loads a text file's decoded contents, reusing a 16-shard memory cache ONLY when live
/// filesystem `(mtime, ctime, ino, len)` metadata matches identically (zero staleness).
pub(crate) fn load_cached_search_text(abs_path: &Path) -> Option<Arc<str>> {
    load_cached_search_entry(abs_path).map(|(text, _)| text)
}

fn load_cached_search_entry(abs_path: &Path) -> Option<SearchEntryPair> {
    load_cached_search_entry_with_stamp(abs_path).map(|(text, lines, _)| (text, lines))
}

fn read_up_to(
    file: &mut std::fs::File,
    limit: usize,
    out: &mut Vec<u8>,
) -> std::io::Result<usize> {
    use std::io::Read;
    let mut total = 0usize;
    let mut scratch = [0u8; 4096];
    while total < limit {
        let want = (limit - total).min(scratch.len());
        match file.read(&mut scratch[..want]) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&scratch[..n]);
                total += n;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

#[inline]
fn head_indicates_binary(head: &[u8]) -> bool {
    let utf16_bom = head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]);
    !utf16_bom && memchr::memchr(0, head).is_some()
}

fn insert_file_cache_entry(abs_path: &Path, cached: CachedDecodedFile) {
    let shard = &file_text_cache()[path_shard_index(abs_path)];
    if let Ok(mut guard) = shard.write() {
        if let Some(prev) = guard.entries.remove(abs_path) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.byte_len);
        }
        if guard.total_bytes + cached.byte_len > FILE_CACHE_MAX_BYTES_PER_SHARD
            || guard.entries.len() >= FILE_CACHE_MAX_ENTRIES_PER_SHARD
        {
            let target_budget =
                (FILE_CACHE_MAX_BYTES_PER_SHARD * 3 / 4).saturating_sub(cached.byte_len);
            let target_entries = (FILE_CACHE_MAX_ENTRIES_PER_SHARD * 3 / 4).max(1);
            let mut by_age: Vec<(PathBuf, u64, usize)> = guard
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.last_access.load(Ordering::Relaxed), v.byte_len))
                .collect();
            by_age.sort_unstable_by_key(|(_, acc, _)| *acc);
            for (victim_path, _, victim_bytes) in by_age {
                if guard.total_bytes <= target_budget && guard.entries.len() < target_entries {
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
}

fn cache_binary_entry(abs_path: &Path, stamp: FileStamp) {
    insert_file_cache_entry(
        abs_path,
        CachedDecodedFile {
            stamp,
            byte_len: 0,
            content: CachedFileContent::Binary,
            last_access: std::sync::atomic::AtomicU64::new(next_cache_access_tick()),
        },
    );
}

/// Checks whether a `> FILE_CACHE_MAX_FILE_BYTES` file is binary by consulting the stamp-validated
/// binary cache first and otherwise sniffing only the leading `BINARY_SNIFF_BYTES` (8 KB).
pub(crate) fn is_large_file_known_binary_head(
    abs_path: &Path,
    stamp: Option<FileStamp>,
) -> bool {
    if let Some(st) = stamp {
        let shard = &file_text_cache()[path_shard_index(abs_path)];
        if let Ok(guard) = shard.read()
            && let Some(entry) = guard.entries.get(abs_path)
            && entry.stamp == st
        {
            entry
                .last_access
                .store(next_cache_access_tick(), Ordering::Relaxed);
            if matches!(entry.content, CachedFileContent::Binary) {
                olem_proto::record_disk_skip_binary();
                return true;
            }
            return false;
        }
    }
    let Ok(mut file) = std::fs::File::open(abs_path) else {
        return true;
    };
    let mut head = Vec::with_capacity(BINARY_SNIFF_BYTES);
    if read_up_to(&mut file, BINARY_SNIFF_BYTES, &mut head).is_err() {
        return true;
    }
    olem_proto::record_disk_read(head.len() as u64);
    if head_indicates_binary(&head) {
        olem_proto::record_disk_skip_binary();
        if let Some(st) = stamp {
            cache_binary_entry(abs_path, st);
        }
        return true;
    }
    false
}

fn load_cached_search_entry_with_stamp(abs_path: &Path) -> Option<SearchEntryTriple> {
    let meta = std::fs::metadata(abs_path).ok()?;
    if meta.len() > MAX_SEARCHABLE_FILE_BYTES as u64 {
        olem_proto::record_disk_skip_oversize();
        return None;
    }
    let stamp = file_stamp_from_meta(abs_path, &meta);
    if let Some(st) = stamp {
        let shard = &file_text_cache()[path_shard_index(abs_path)];
        if let Ok(guard) = shard.read()
            && let Some(entry) = guard.entries.get(abs_path)
            && entry.stamp == st
        {
            entry
                .last_access
                .store(next_cache_access_tick(), Ordering::Relaxed);
            return match &entry.content {
                CachedFileContent::Text(arc, line_ends) => {
                    Some((Arc::clone(arc), Arc::clone(line_ends), Some(st)))
                }
                CachedFileContent::Binary => {
                    olem_proto::record_disk_skip_binary();
                    None
                }
            };
        }
    }

    if meta.len() <= FILE_CACHE_MAX_FILE_BYTES {
        let bytes = std::fs::read(abs_path).ok()?;
        olem_proto::record_disk_read(bytes.len() as u64);
        if bytes.len() > MAX_SEARCHABLE_FILE_BYTES {
            olem_proto::record_disk_skip_oversize();
            return None;
        }
        let decoded = decode_file_bytes_owned(bytes);
        if decoded.is_none() {
            olem_proto::record_disk_skip_binary();
        }
        if let Some(st) = stamp {
            let tick = next_cache_access_tick();
            let (ret, cached) = match decoded {
                Some(text) => {
                    let line_ends = build_line_ends(text.as_bytes());
                    let byte_len = text.len() + line_ends.len() * std::mem::size_of::<u32>();
                    let arc: Arc<str> = Arc::from(text);
                    (
                        Some((Arc::clone(&arc), Arc::clone(&line_ends), Some(st))),
                        CachedDecodedFile {
                            stamp: st,
                            byte_len,
                            content: CachedFileContent::Text(arc, line_ends),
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
            insert_file_cache_entry(abs_path, cached);
            ret
        } else {
            decoded.map(|text| {
                let line_ends = build_line_ends(text.as_bytes());
                (Arc::from(text), line_ends, stamp)
            })
        }
    } else {
        use std::io::Read;
        let mut file = std::fs::File::open(abs_path).ok()?;
        let mut buf = Vec::with_capacity(BINARY_SNIFF_BYTES);
        read_up_to(&mut file, BINARY_SNIFF_BYTES, &mut buf).ok()?;
        if head_indicates_binary(&buf) {
            olem_proto::record_disk_read(buf.len() as u64);
            olem_proto::record_disk_skip_binary();
            if let Some(st) = stamp {
                cache_binary_entry(abs_path, st);
            }
            return None;
        }
        let max_total = MAX_SEARCHABLE_FILE_BYTES + 1;
        let remaining_cap = max_total.saturating_sub(buf.len());
        let reserve_hint = (meta.len() as usize).min(MAX_SEARCHABLE_FILE_BYTES);
        if reserve_hint > buf.len() {
            buf.reserve(reserve_hint - buf.len());
        }
        file.take(remaining_cap as u64).read_to_end(&mut buf).ok()?;
        olem_proto::record_disk_read(buf.len() as u64);
        if buf.len() > MAX_SEARCHABLE_FILE_BYTES {
            olem_proto::record_disk_skip_oversize();
            return None;
        }
        match decode_file_bytes_owned(buf) {
            Some(text) => {
                let line_ends = build_line_ends(text.as_bytes());
                Some((Arc::from(text), line_ends, stamp))
            }
            None => {
                olem_proto::record_disk_skip_binary();
                if let Some(st) = stamp {
                    cache_binary_entry(abs_path, st);
                }
                None
            }
        }
    }
}

/// Computes BLAKE3 hash of `abs_path`, reusing a metadata-validated cache when live filesystem
/// `(mtime, ctime, ino, len)` matches identically.
pub(crate) fn cached_file_blake3(abs_path: &Path) -> Option<[u8; 32]> {
    let meta = std::fs::metadata(abs_path).ok()?;
    let stamp = file_stamp_from_meta(abs_path, &meta)?;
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
    let mut file = std::fs::File::open(abs_path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    let mut total_read = 0u64;
    loop {
        use std::io::Read;
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total_read = total_read.saturating_add(n as u64);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    olem_proto::record_disk_read(total_read);
    let hash = *hasher.finalize().as_bytes();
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

fn is_walk_entry_fresh(canon_root: &Path, is_root_walk: bool, entry: &CachedWalkEntry) -> bool {
    let cur_epoch = current_walk_invalidation_epoch();
    let now_ms = now_monotonic_ms();
    if is_root_walk
        && entry.watched_dirs.len() >= WALK_WATCH_MIN_DIRS
        && entry.verified_epoch.load(Ordering::Relaxed) == cur_epoch
    {
        let saved_seq = entry.watch_seq.load(Ordering::Relaxed);
        match crate::fswatch::query_watch_delta(canon_root, saved_seq) {
            crate::fswatch::WatchDelta::Events { latest_seq, events } => {
                if events.iter().any(|e| e.is_ignore_file || e.is_structural) {
                    return false;
                }
                entry.watch_seq.store(latest_seq, Ordering::Relaxed);
                entry.verified_ms.store(now_ms, Ordering::Relaxed);
                return true;
            }
            crate::fswatch::WatchDelta::Unsupported => {
                if entry.watched_dirs.len() >= 512
                    && now_ms.saturating_sub(entry.verified_ms.load(Ordering::Relaxed))
                        <= STAT_COHERENCE_LEASE_MS
                {
                    return true;
                }
            }
            crate::fswatch::WatchDelta::Overflow(_) => {}
        }
    }
    if entry
        .watched_ignores
        .iter()
        .any(|(ign, saved)| &path_stamp(ign) != saved)
    {
        return false;
    }
    let dir_changed = if entry.watched_dirs.len() >= WALK_WATCH_MIN_DIRS {
        entry
            .watched_dirs
            .par_iter()
            .any(|(dir, saved)| path_stamp(dir).as_ref() != Some(saved))
    } else {
        entry
            .watched_dirs
            .iter()
            .any(|(dir, saved)| path_stamp(dir).as_ref() != Some(saved))
    };
    if dir_changed {
        return false;
    }
    entry.verified_epoch.store(cur_epoch, Ordering::Relaxed);
    entry.verified_ms.store(now_ms, Ordering::Relaxed);
    if is_root_walk
        && entry.watched_dirs.len() >= WALK_WATCH_MIN_DIRS
        && let crate::fswatch::WatchDelta::Events { latest_seq, .. }
        | crate::fswatch::WatchDelta::Overflow(latest_seq) =
            crate::fswatch::query_watch_delta(canon_root, entry.watch_seq.load(Ordering::Relaxed))
        && latest_seq > 0
    {
        entry.watch_seq.store(latest_seq, Ordering::Relaxed);
    }
    true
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

    for hit in memchr::memmem::find_iter(bytes, pattern.as_bytes()) {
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
const AST_GRAMMAR_COUNT: usize = 12;

const ALL_AST_GRAMMARS: [GrammarId; AST_GRAMMAR_COUNT] = [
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
    GrammarId::Gdscript,
    GrammarId::Php,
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
        GrammarId::Gdscript => Some(10),
        GrammarId::Php => Some(11),
        _ => None,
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
        let irregular_paths = Mutex::new(Vec::<String>::new());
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
                let shard = &file_outline_cache()[path_shard_index(&full)];
                if let Ok(meta) = std::fs::metadata(&full)
                    && meta.is_file()
                    && let Some(st) = file_stamp_from_meta(&full, &meta)
                    && let Ok(guard) = shard.read()
                    && let Some(entry) = guard.get(&full)
                    && entry.stamp == st
                {
                    entry
                        .last_access
                        .store(next_cache_access_tick(), Ordering::Relaxed);
                    let mut cached = (*entry.outline).clone();
                    if cached.path != *rel {
                        cached.path = rel.clone();
                    }
                    return Some(cached);
                }
                let (bytes, meta) = match olem_proto::read_regular_file_with_metadata(&full) {
                    Ok(pair) => pair,
                    Err(err) => {
                        if err.kind() == std::io::ErrorKind::InvalidInput
                            && let Ok(mut guard) = irregular_paths.lock()
                        {
                            guard.push(rel.clone());
                        }
                        return None;
                    }
                };
                let stamp = file_stamp_from_meta(&full, &meta);
                let decoded_text = DecodedFile::decode_text(&bytes);
                let grammar = GrammarId::from_path(&full);
                let outline = if let Some(tree) =
                    load_cached_parsed_tree(&full, stamp, grammar, &decoded_text)
                {
                    extract_outline_with_tree(rel, grammar, &decoded_text, Some(&tree))
                } else {
                    extract_outline(rel, grammar, &decoded_text)
                };
                if let Some(st) = stamp
                    && let Ok(mut guard) = shard.write()
                {
                    if !guard.contains_key(&full)
                        && guard.len() >= OUTLINE_CACHE_MAX_PER_SHARD
                        && let Some(victim) = guard
                            .iter()
                            .min_by_key(|(_, v)| v.last_access.load(Ordering::Relaxed))
                            .map(|(k, _)| k.clone())
                    {
                        guard.remove(&victim);
                    }
                    guard.insert(
                        full,
                        CachedOutlineEntry {
                            stamp: st,
                            outline: Arc::new(outline.clone()),
                            last_access: std::sync::atomic::AtomicU64::new(
                                next_cache_access_tick(),
                            ),
                        },
                    );
                }
                Some(outline)
            })
            .collect();
        resp.results.push(ExploreResultItem::Outlines { outlines });
        let mut irregular = irregular_paths.into_inner().unwrap_or_default();
        if !irregular.is_empty() {
            irregular.sort();
            resp.results.push(ExploreResultItem::Note {
                text: format!(
                    "[outline: not a regular file (FIFO, socket or device), skipped: {}]",
                    irregular.join(", ")
                ),
            });
        }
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
        safe_whole_file_prefilter: bool,
        fixed_strings: bool,
        case_sensitive: bool,
    },
    Ast {
        target_grammar: Option<GrammarId>,
        patterns_by_slot: [Option<Pattern>; AST_GRAMMAR_COUNT],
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
    let mut git_queries: Vec<(usize, String)> = Vec::new();
    type DeferredFilesQuery = (usize, String, Option<String>, Option<String>, Option<usize>);
    let mut files_queries: Vec<DeferredFilesQuery> = Vec::new();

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
                let cs = case_sensitive.unwrap_or_else(|| pattern.chars().any(char::is_uppercase));
                let wd = word.unwrap_or(false);
                match compile_text_matcher(pattern, false, cs, wd) {
                    Ok(m) => {
                        let safe_prefilter = !pattern.contains(r"\A") && !pattern.contains(r"\z");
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
                git_queries.push((idx, args.clone()));
            }
            ExploreQuery::Files {
                pattern,
                path,
                glob,
                max_results,
            } => {
                files_queries.push((
                    idx,
                    pattern.clone(),
                    path.clone(),
                    glob.clone(),
                    *max_results,
                ));
            }
            ExploreQuery::Outline { .. } | ExploreQuery::Spill { .. } => {}
        }
    }

    let run_one_git = |idx: usize, args: String| -> (usize, ExploreResultItem) {
        match execute_readonly_git(&canon_root, &args, &redacted_paths) {
            Ok(output) => (
                idx,
                ExploreResultItem::Git {
                    query_index: idx,
                    args,
                    output,
                },
            ),
            Err(msg) => (
                idx,
                ExploreResultItem::Error {
                    query_index: idx,
                    message: msg,
                },
            ),
        }
    };

    let has_non_git = !groups.is_empty() || !files_queries.is_empty();
    let run_non_git_work = |ordered_out: &mut Vec<(usize, ExploreResultItem)>| -> Result<()> {
        for (idx, pattern, path, glob, max_results) in files_queries {
            match execute_files_query(
                &canon_root,
                &pattern,
                path.as_deref(),
                glob.as_deref(),
                max_results,
                &redacted_paths,
                cancel,
            ) {
                Ok((total_matches, files)) => ordered_out.push((
                    idx,
                    ExploreResultItem::Matches {
                        query_index: idx,
                        pattern,
                        total_matches,
                        count_truncated: false,
                        matches: Vec::new(),
                        files,
                        not_shown: Vec::new(),
                    },
                )),
                Err(msg) => ordered_out.push((
                    idx,
                    ExploreResultItem::Error {
                        query_index: idx,
                        message: msg,
                    },
                )),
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
                        ordered_out.push((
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
                ordered_out.push((qi, item));
            }
        }
        Ok(())
    };

    if git_queries.is_empty() {
        run_non_git_work(&mut ordered_results)?;
    } else if !has_non_git && git_queries.len() == 1 {
        let (idx, args) = git_queries.pop().unwrap();
        ordered_results.push(run_one_git(idx, args));
    } else {
        // Overlap external `git` subprocess wait (~29ms) with Rayon directory walk & lexical/regex/AST scanning!
        let mut git_out = Vec::with_capacity(git_queries.len());
        let non_git_res = std::thread::scope(|scope| {
            let handles: Vec<_> = git_queries
                .into_iter()
                .map(|(idx, args)| scope.spawn(move || run_one_git(idx, args)))
                .collect();
            let scan_res = run_non_git_work(&mut ordered_results);
            for h in handles {
                if let Ok(item) = h.join() {
                    git_out.push(item);
                }
            }
            scan_res
        });
        non_git_res?;
        ordered_results.extend(git_out);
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
        redacted_section: None,
        session_commit_token: None,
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
    let wants_multiline = !fixed_strings
        && (pattern.contains(r"\n")
            || pattern.contains(r"\r")
            || pattern.contains('\n')
            || pattern.contains("(?s)"));
    let mut builder = RegexMatcherBuilder::new();
    builder
        .fixed_strings(fixed_strings)
        .case_insensitive(!case_sensitive)
        .word(word)
        .multi_line(true)
        .crlf(true);
    if wants_multiline {
        builder.line_terminator(None);
    }
    let compiled = builder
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

thread_local! {
    static TLS_SEARCHER: std::cell::RefCell<grep_searcher::Searcher> = std::cell::RefCell::new(
        SearcherBuilder::new()
            .binary_detection(BinaryDetection::quit(b'\x00'))
            .line_terminator(LineTerminator::crlf())
            .line_number(true)
            .multi_line(true)
            .build()
    );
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
    let scan_lines_fallback = |slot_out: &mut PerQueryFileHits| {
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
                        text: clip_match_line(raw_line, col),
                    });
                }
            }
        }
    };
    if !safe_whole_file_prefilter {
        scan_lines_fallback(slot_out);
        return;
    }

    let mut run_with_searcher = |searcher: &mut grep_searcher::Searcher| {
        searcher.search_slice(
            matcher,
            search_str.as_bytes(),
            UTF8(|line_num, line| {
                slot_out.count += 1;
                if collect_lines && slot_out.matches.len() < cap {
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                    let first_line = trimmed
                        .split('\n')
                        .next()
                        .unwrap_or(trimmed)
                        .trim_end_matches('\r');
                    let col = matcher
                        .find(trimmed.as_bytes())
                        .ok()
                        .flatten()
                        .map(|m| {
                            let mut safe = m.start().min(first_line.len());
                            while safe > 0 && !first_line.is_char_boundary(safe) {
                                safe -= 1;
                            }
                            first_line[..safe].chars().count() + 1
                        })
                        .unwrap_or(1);
                    slot_out.matches.push(SearchMatch {
                        scope: None,
                        path: rel_path.to_string(),
                        line: line_num as usize,
                        column: col,
                        text: clip_match_line(first_line, col),
                    });
                }
                Ok(true)
            }),
        )
    };
    let search_res = TLS_SEARCHER.with(|cell| {
        if let Ok(mut searcher) = cell.try_borrow_mut() {
            run_with_searcher(&mut searcher)
        } else {
            let mut fallback = SearcherBuilder::new()
                .binary_detection(BinaryDetection::quit(b'\x00'))
                .line_terminator(LineTerminator::crlf())
                .line_number(true)
                .multi_line(true)
                .build();
            run_with_searcher(&mut fallback)
        }
    });
    if search_res.is_err() {
        slot_out.count = 0;
        slot_out.matches.clear();
        scan_lines_fallback(slot_out);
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
    NonFlag,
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
            GitEqValue::NonFlag => !value.starts_with('-'),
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
const GIT_LOG_ATTACHED: GitAttachedTable = &[
    ("-n", GitEqValue::Digits),
    ("-S", GitEqValue::Any),
    ("-G", GitEqValue::Any),
];
const GIT_LOG_NEXT: GitEqTable = &[
    ("-n", GitEqValue::Digits),
    ("-S", GitEqValue::NonFlag),
    ("-G", GitEqValue::NonFlag),
    ("--grep", GitEqValue::NonFlag),
];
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

fn strip_subrepo_prefix_from_token(tok: &str, prefix: &str) -> Option<String> {
    let norm = tok.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    if trimmed == prefix || trimmed.trim_end_matches('/') == prefix {
        return Some(".".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix(prefix)
        && let Some(inner) = rest.strip_prefix('/')
    {
        return Some(if inner.is_empty() {
            ".".to_string()
        } else {
            inner.to_string()
        });
    }
    None
}

fn rewrite_git_args_for_subrepo(
    parsed: &[String],
    consumed_values: &[bool],
    sub: &olem_proto::DiscoveredSubrepo,
) -> (Vec<String>, bool) {
    let mut out = Vec::with_capacity(parsed.len());
    out.push(parsed[0].clone());
    let mut matched_any = false;
    let mut after_dashdash = false;
    for (idx, tok) in parsed.iter().enumerate().skip(1) {
        if consumed_values[idx] {
            out.push(tok.clone());
            continue;
        }
        if !after_dashdash && tok == "--" {
            after_dashdash = true;
            out.push(tok.clone());
            continue;
        }
        if !after_dashdash && tok.starts_with('-') {
            out.push(tok.clone());
            continue;
        }
        if !after_dashdash
            && let Some((lhs, rhs)) = tok.split_once(':')
            && !lhs.is_empty()
            && let Some(rewritten_rhs) = strip_subrepo_prefix_from_token(rhs, &sub.rel_prefix)
        {
            matched_any = true;
            out.push(format!("{lhs}:{rewritten_rhs}"));
            continue;
        }
        if let Some(rewritten) = strip_subrepo_prefix_from_token(tok, &sub.rel_prefix) {
            matched_any = true;
            out.push(rewritten);
            continue;
        }
        out.push(tok.clone());
    }
    (out, matched_any)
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

    // Fast path for normal Git worktrees (zero subrepo probing overhead).
    if olem_proto::discover_repo_fast(canon_root).is_git_repo {
        return execute_readonly_git_on_repo(
            canon_root,
            raw_args,
            &parsed,
            &consumed_values,
            redacted_paths,
        );
    }

    // Non-Git container root: drill down to nested Git subrepos when present.
    let topo = olem_proto::discover_container_topology(canon_root);
    let git_subs: Vec<&olem_proto::DiscoveredSubrepo> = topo.git_subrepos().collect();
    if git_subs.is_empty() {
        return execute_readonly_git_on_repo(
            canon_root,
            raw_args,
            &parsed,
            &consumed_values,
            redacted_paths,
        );
    }

    // Pre-validate workspace escape & sensitivity against container root before routing.
    let mut after_dashdash = false;
    let mut matched_sub_indices: Vec<usize> = Vec::new();
    let mut unmatched_explicit_paths: Vec<String> = Vec::new();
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
            if let Some((m_idx, _)) = git_subs
                .iter()
                .enumerate()
                .find(|(_, s)| strip_subrepo_prefix_from_token(rhs_clean, &s.rel_prefix).is_some())
                && !matched_sub_indices.contains(&m_idx)
            {
                matched_sub_indices.push(m_idx);
            }
            continue;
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
        if let Some((m_idx, _)) = git_subs
            .iter()
            .enumerate()
            .find(|(_, s)| strip_subrepo_prefix_from_token(tok, &s.rel_prefix).is_some())
        {
            if !matched_sub_indices.contains(&m_idx) {
                matched_sub_indices.push(m_idx);
            }
        } else if after_dashdash || matches!(sub, "blame" | "check-ignore") {
            unmatched_explicit_paths.push(tok.clone());
        }
    }

    if matched_sub_indices.len() == 1 && unmatched_explicit_paths.is_empty() {
        let target_sub = git_subs[matched_sub_indices[0]];
        let (rewritten, _) = rewrite_git_args_for_subrepo(&parsed, &consumed_values, target_sub);
        let out = execute_readonly_git_on_repo(
            &target_sub.abs_root,
            raw_args,
            &rewritten,
            &consumed_values,
            redacted_paths,
        )?;
        let header = format!("[subrepo: {}/]", target_sub.rel_prefix);
        if out.is_empty() {
            return Ok(if sub == "status" {
                format!("{header}\n(clean)")
            } else {
                header
            });
        }
        return Ok(format!("{header}\n{out}"));
    }

    if !unmatched_explicit_paths.is_empty() {
        let known = git_subs
            .iter()
            .map(|s| format!("{}/", s.rel_prefix))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "path '{}' is not inside any discovered git subrepo (available: {known})",
            unmatched_explicit_paths[0]
        ));
    }

    if matched_sub_indices.len() > 1 {
        let matched_list = matched_sub_indices
            .iter()
            .map(|&i| format!("{}/", git_subs[i].rel_prefix))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "git query spans multiple nested git subrepos ({matched_list}); run separate git queries scoped to one subrepo at a time"
        ));
    }

    // Aggregate workspace-wide read-only git query across nested git subrepos.
    const MAX_AGGREGATED_GIT_SUBREPOS: usize = 16;
    const MAX_GIT_BYTES: usize = 16 * 1024;
    let total_subs = git_subs.len();
    let mut sections: Vec<String> = Vec::new();
    let mut clean_count = 0usize;
    let mut first_err: Option<String> = None;

    for target_sub in git_subs.iter().take(MAX_AGGREGATED_GIT_SUBREPOS) {
        match execute_readonly_git_on_repo(
            &target_sub.abs_root,
            raw_args,
            &parsed,
            &consumed_values,
            redacted_paths,
        ) {
            Ok(out) => {
                if out.trim().is_empty() {
                    clean_count += 1;
                    if sub == "status" {
                        sections.push(format!("=== subrepo: {}/ ===\n(clean)", target_sub.rel_prefix));
                    }
                } else {
                    sections.push(format!("=== subrepo: {}/ ===\n{out}", target_sub.rel_prefix));
                }
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(format!("[{}] {err}", target_sub.rel_prefix));
                }
            }
        }
    }

    if sections.is_empty() {
        if clean_count > 0 {
            return Ok(format!("(all {clean_count} git subrepos clean)"));
        }
        return Err(first_err.unwrap_or_else(|| "no nested git subrepos returned output".to_string()));
    }
    if total_subs > MAX_AGGREGATED_GIT_SUBREPOS {
        sections.push(format!(
            "...[+{} more git subrepos omitted; scope with a subrepo pathspec]",
            total_subs - MAX_AGGREGATED_GIT_SUBREPOS
        ));
    }
    let mut combined = sections.join("\n\n");
    if combined.len() > MAX_GIT_BYTES {
        let mut cut = MAX_GIT_BYTES;
        while cut > 0 && !combined.is_char_boundary(cut) {
            cut -= 1;
        }
        combined.truncate(cut);
        combined.push_str("\n...[git output truncated at 16KB]");
    }
    Ok(combined)
}

fn execute_readonly_git_on_repo(
    canon_root: &Path,
    raw_args: &str,
    parsed: &[String],
    consumed_values: &[bool],
    redacted_paths: &Mutex<Vec<String>>,
) -> std::result::Result<String, String> {
    let sub = parsed[0].as_str();
    let object_type_specs = collect_git_object_type_specs(sub, parsed, consumed_values)?;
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
    let ok_status =
        out.success || (sub == "check-ignore" && out.exit_code == 1 && stderr.trim().is_empty());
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

type AstMatcherCacheKey = (String, Option<GrammarId>);
type AstMatcherCacheVal = ([Option<Pattern>; AST_GRAMMAR_COUNT], Vec<String>);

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

    static AST_CACHE: OnceLock<Mutex<HashMap<AstMatcherCacheKey, AstMatcherCacheVal>>> =
        OnceLock::new();
    let cache = AST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pattern_src.to_string(), target_grammar);
    if let Ok(guard) = cache.lock()
        && let Some((patterns, req_lits)) = guard.get(&key)
    {
        return Ok(CompiledMatcher::Ast {
            target_grammar,
            patterns_by_slot: patterns.clone(),
            required_literals: req_lits.clone(),
        });
    }

    let mut patterns_by_slot: [Option<Pattern>; AST_GRAMMAR_COUNT] = std::array::from_fn(|_| None);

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

    let required_literals = extract_ast_required_literals(pattern_src);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= AST_MATCHER_CACHE_MAX_ENTRIES {
            guard.clear();
        }
        guard.insert(key, (patterns_by_slot.clone(), required_literals.clone()));
    }

    Ok(CompiledMatcher::Ast {
        target_grammar,
        patterns_by_slot,
        required_literals,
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

    type ScannedFileBatchItem = (
        usize,
        Option<Arc<str>>,
        Vec<(usize, usize)>,
        Vec<PerQueryFileHits>,
    );
    let scan_one = |(file_idx, q_mask): (usize, u64),
                    active: &[bool]|
     -> Option<ScannedFileBatchItem> {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return None;
        }
        let f_entry = &files[file_idx];
        let (text_arc, line_ends, file_stamp) =
            load_cached_search_entry_with_stamp(&f_entry.abs_path)?;
        let search_str: &str = text_arc.as_ref();
        let query_enabled =
            |qi: usize| -> bool { active[qi] && (qi >= 64 || (q_mask & (1u64 << qi)) != 0) };

        let search_bytes = search_str.as_bytes();
        let file_slot = grammar_slot(f_entry.grammar);
        let mut ast_ready_mask: u64 = 0;
        let mut ast_ready_any = false;
        if has_any_ast && let Some(slot) = file_slot {
            for (qi, q) in queries.iter().enumerate() {
                if !query_enabled(qi) {
                    continue;
                }
                if let CompiledMatcher::Ast {
                    target_grammar,
                    patterns_by_slot,
                    required_literals,
                } = &q.matcher
                    && target_grammar.is_none_or(|tg| tg == f_entry.grammar)
                    && patterns_by_slot[slot].is_some()
                    && required_literals
                        .iter()
                        .all(|lit| memchr::memmem::find(search_bytes, lit.as_bytes()).is_some())
                {
                    ast_ready_any = true;
                    if qi < 64 {
                        ast_ready_mask |= 1u64 << qi;
                    }
                }
            }
        }
        let ast_grep_doc = if ast_ready_any {
            AstLang::from_grammar(f_entry.grammar).and_then(|al| {
                let tree = load_cached_parsed_tree(
                    &f_entry.abs_path,
                    file_stamp,
                    f_entry.grammar,
                    search_str,
                )?;
                Some(ast_grep_core::AstGrep::doc(
                    ast_grep_core::tree_sitter::StrDoc {
                        src: search_str.to_string(),
                        lang: al,
                        tree,
                    },
                ))
            })
        } else {
            None
        };

        let mut hits_opt: Option<Vec<PerQueryFileHits>> = None;

        // Run every active query through the same per-query engine as solo execution so batched
        // queries NEVER diverge from solo execution (including multiline `\n`/`\s` regexes).
        for (qi, q) in queries.iter().enumerate() {
            if !query_enabled(qi) {
                continue;
            }
            let cap = q.max_results;
            match &q.matcher {
                CompiledMatcher::PlainLiteral => {
                    if memchr::memmem::find(search_bytes, q.pattern_raw.as_bytes()).is_none() {
                        continue;
                    }
                    let hits =
                        hits_opt.get_or_insert_with(|| vec![PerQueryFileHits::default(); q_len]);
                    run_single_plain_literal_with_lines(
                        &q.pattern_raw,
                        search_str,
                        &line_ends,
                        q.output_mode,
                        cap,
                        &mut hits[qi],
                    );
                }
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
                    let mut local_hits = PerQueryFileHits::default();
                    run_single_text_query_on_slice(
                        matcher,
                        *safe_whole_file_prefilter,
                        search_str,
                        &f_entry.rel_path,
                        q.output_mode,
                        cap,
                        &mut local_hits,
                    );
                    if local_hits.count > 0 {
                        let hits = hits_opt
                            .get_or_insert_with(|| vec![PerQueryFileHits::default(); q_len]);
                        hits[qi] = local_hits;
                    }
                }
                CompiledMatcher::Ast {
                    target_grammar,
                    patterns_by_slot,
                    required_literals,
                } => {
                    let eligible = if qi < 64 {
                        (ast_ready_mask & (1u64 << qi)) != 0
                    } else {
                        target_grammar.is_none_or(|tg| tg == f_entry.grammar)
                            && required_literals.iter().all(|lit| {
                                memchr::memmem::find(search_bytes, lit.as_bytes()).is_some()
                            })
                    };
                    if !eligible {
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
                        let hits = hits_opt
                            .get_or_insert_with(|| vec![PerQueryFileHits::default(); q_len]);
                        let slot_out = &mut hits[qi];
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

        let hits_for_file = hits_opt?;
        if hits_for_file.iter().all(|h| h.count == 0) {
            return None;
        }
        let has_lines = hits_for_file
            .iter()
            .any(|h| h.first_span.is_some() || !h.matches.is_empty());
        let inline_test_ranges = if has_lines && f_entry.grammar == GrammarId::Rust {
            rust_cfg_test_line_ranges(search_str)
        } else {
            Vec::new()
        };
        let retain_text = if should_retain_chunk_text(&hits_for_file, queries, query_enabled) {
            Some(text_arc)
        } else {
            None
        };
        Some((file_idx, retain_text, inline_test_ranges, hits_for_file))
    };

    let mut total_matches_by_q = vec![0usize; q_len];
    let mut count_truncated_by_q = vec![false; q_len];
    let mut collected_by_q: Vec<Vec<SearchMatch>> = queries
        .iter()
        .map(|q| Vec::with_capacity(q.max_results.min(64)))
        .collect();
    let mut collected_inline_test_by_q: Vec<Vec<bool>> = queries
        .iter()
        .map(|q| Vec::with_capacity(q.max_results.min(64)))
        .collect();
    let mut matched_files_by_q: Vec<Vec<String>> = (0..q_len).map(|_| Vec::new()).collect();

    let merge_batch_results =
        |batch_res: &[ScannedFileBatchItem],
         total_matches_by_q: &mut [usize],
         collected_by_q: &mut [Vec<SearchMatch>],
         collected_inline_test_by_q: &mut [Vec<bool>],
         matched_files_by_q: &mut [Vec<String>]| {
            for &(fi, ref text_opt, ref test_ranges, ref file_vec) in batch_res {
                for (qi, q) in queries.iter().enumerate() {
                    let fh = &file_vec[qi];
                    if fh.count == 0 {
                        continue;
                    }
                    total_matches_by_q[qi] += fh.count;
                    match q.output_mode {
                        SearchOutputMode::Content => {
                            let collected = &mut collected_by_q[qi];
                            let collected_tests = &mut collected_inline_test_by_q[qi];
                            let pool_cap = q.max_results;
                            if collected.len() < pool_cap {
                                if let Some(first_sp) = fh.first_span {
                                    if let Some(text_arc) = text_opt.as_ref() {
                                        let rel = &files[fi].rel_path;
                                        let push_span =
                                            |sp: InlineMatchSpan,
                                             out: &mut Vec<SearchMatch>,
                                             out_tests: &mut Vec<bool>| {
                                                let raw = &text_arc
                                                    [sp.start as usize..sp.end as usize];
                                                out_tests.push(line_in_ranges(
                                                    sp.line as usize,
                                                    test_ranges,
                                                ));
                                                out.push(SearchMatch {
                                                    scope: None,
                                                    path: rel.clone(),
                                                    line: sp.line as usize,
                                                    column: sp.col as usize,
                                                    text: clip_match_line(raw, sp.col as usize),
                                                });
                                            };
                                        push_span(first_sp, collected, collected_tests);
                                        for &sp in &fh.extra_spans {
                                            if collected.len() >= pool_cap {
                                                break;
                                            }
                                            push_span(sp, collected, collected_tests);
                                        }
                                    }
                                } else if !fh.matches.is_empty() {
                                    let needed = pool_cap - collected.len();
                                    for m in fh.matches.iter().take(needed) {
                                        collected_tests.push(line_in_ranges(m.line, test_ranges));
                                        collected.push(m.clone());
                                    }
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
        let io_bucket = olem_proto::current_disk_io_bucket();
        let chunk_res: Vec<ScannedFileBatchItem> = if let Some(ref cands) = trigram_candidates {
            cands[cursor..end]
                .par_iter()
                .filter_map(|&(fi, cmask)| {
                    let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                    let m = cmask & mask_now;
                    if m != 0 || high_queries_active {
                        scan_one((fi, m), &active)
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            (cursor..end)
                .into_par_iter()
                .filter_map(|fi| {
                    let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                    scan_one((fi, mask_now), &active)
                })
                .collect()
        };
        merge_batch_results(
            &chunk_res,
            &mut total_matches_by_q,
            &mut collected_by_q,
            &mut collected_inline_test_by_q,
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
        let inline_tests = std::mem::take(&mut collected_inline_test_by_q[qi]);
        let pool_len = pool.len();
        let (matches, mut not_shown) =
            select_ranked_matches_with_inline_tests(pool, &inline_tests, q.result_cap);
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

/// Scans a Rust source file for top-level `#[cfg(test)]` / `#[cfg(all(test, ...))]`
/// blocks and returns their 1-based inclusive `(start_line, end_line)` spans.
/// Tracks string literals, raw strings, char literals, and nested block comments so
/// braces inside test fixtures cannot prematurely close a test block.
fn rust_cfg_test_line_ranges(text: &str) -> Vec<(usize, usize)> {
    if !text.contains("cfg(") || !text.contains("test") {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut in_block_comment: usize = 0;
    let mut in_string = false;
    let mut in_raw_string: Option<usize> = None;
    let mut pending_cfg = false;
    let mut active_start: Option<usize> = None;
    let mut brace_depth: i32 = 0;
    let mut saw_open_brace = false;

    let scan_code_slice = |slice: &str,
                           in_block_comment: &mut usize,
                           in_string: &mut bool,
                           in_raw_string: &mut Option<usize>,
                           count_braces: bool,
                           brace_depth: &mut i32,
                           saw_open_brace: &mut bool|
     -> bool {
        let bytes = slice.as_bytes();
        let n = bytes.len();
        let mut i = 0;
        let mut saw_semicolon = false;
        while i < n {
            if let Some(hashes) = *in_raw_string {
                if bytes[i] == b'"' {
                    let mut h = 0;
                    while i + 1 + h < n && h < hashes && bytes[i + 1 + h] == b'#' {
                        h += 1;
                    }
                    if h == hashes {
                        *in_raw_string = None;
                        i += 1 + hashes;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            if *in_string {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == b'"' {
                    *in_string = false;
                }
                i += 1;
                continue;
            }
            if *in_block_comment > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    *in_block_comment += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    *in_block_comment -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *in_block_comment += 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'r'
                && (i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
                    || (bytes[i - 1] == b'b'
                        && (i == 1
                            || !(bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_'))))
            {
                let mut j = i + 1;
                while j < n && bytes[j] == b'#' {
                    j += 1;
                }
                if j < n && bytes[j] == b'"' {
                    *in_raw_string = Some(j - (i + 1));
                    i = j + 1;
                    continue;
                }
            }
            if bytes[i] == b'"' {
                *in_string = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 2 < n && bytes[i + 1] == b'\\' {
                    let mut j = i + 2;
                    let limit = (i + 14).min(n);
                    while j < limit {
                        if bytes[j] == b'\'' {
                            i = j + 1;
                            break;
                        }
                        j += 1;
                    }
                    if j < limit {
                        continue;
                    }
                } else if i + 2 < n && bytes[i + 2] == b'\'' && bytes[i + 1] != b'\'' {
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if count_braces {
                if bytes[i] == b'{' {
                    *brace_depth += 1;
                    *saw_open_brace = true;
                } else if bytes[i] == b'}' {
                    *brace_depth -= 1;
                } else if bytes[i] == b';' {
                    saw_semicolon = true;
                }
            }
            i += 1;
        }
        saw_semicolon
    };

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        let in_literal_or_comment = in_block_comment > 0 || in_string || in_raw_string.is_some();

        if let Some(start) = active_start {
            let saw_semi = scan_code_slice(
                raw,
                &mut in_block_comment,
                &mut in_string,
                &mut in_raw_string,
                true,
                &mut brace_depth,
                &mut saw_open_brace,
            );
            if (saw_open_brace && brace_depth <= 0) || (!saw_open_brace && saw_semi) {
                ranges.push((start, line_no));
                active_start = None;
                brace_depth = 0;
                saw_open_brace = false;
            }
            continue;
        }

        if !in_literal_or_comment
            && raw.len().saturating_sub(trimmed.len()) <= 4
            && (trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test,"))
        {
            pending_cfg = true;
            let rest = trimmed.split_once(']').map(|(_, r)| r.trim()).unwrap_or("");
            if !rest.is_empty() && !rest.starts_with('#') && !rest.starts_with("//") {
                pending_cfg = false;
                active_start = Some(line_no);
                brace_depth = 0;
                saw_open_brace = false;
                let saw_semi = scan_code_slice(
                    rest,
                    &mut in_block_comment,
                    &mut in_string,
                    &mut in_raw_string,
                    true,
                    &mut brace_depth,
                    &mut saw_open_brace,
                );
                if (saw_open_brace && brace_depth <= 0) || (!saw_open_brace && saw_semi) {
                    ranges.push((line_no, line_no));
                    active_start = None;
                    brace_depth = 0;
                    saw_open_brace = false;
                }
            }
            continue;
        }

        if pending_cfg && !in_literal_or_comment {
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            pending_cfg = false;
            active_start = Some(line_no);
            brace_depth = 0;
            saw_open_brace = false;
            let saw_semi = scan_code_slice(
                raw,
                &mut in_block_comment,
                &mut in_string,
                &mut in_raw_string,
                true,
                &mut brace_depth,
                &mut saw_open_brace,
            );
            if (saw_open_brace && brace_depth <= 0) || (!saw_open_brace && saw_semi) {
                ranges.push((line_no, line_no));
                active_start = None;
                brace_depth = 0;
                saw_open_brace = false;
            }
            continue;
        }

        scan_code_slice(
            raw,
            &mut in_block_comment,
            &mut in_string,
            &mut in_raw_string,
            false,
            &mut brace_depth,
            &mut saw_open_brace,
        );
    }
    if let Some(start) = active_start {
        ranges.push((start, usize::MAX));
    }
    ranges
}

#[inline]
fn line_in_ranges(line: usize, ranges: &[(usize, usize)]) -> bool {
    let index = ranges.partition_point(|&(_, end)| end < line);
    ranges.get(index).is_some_and(|&(start, _)| start <= line)
}

fn scan_cap(max_results: usize, output_mode: Option<SearchOutputMode>) -> usize {
    match output_mode.unwrap_or(SearchOutputMode::Content) {
        SearchOutputMode::Content => max_results
            .saturating_mul(4)
            .min(max_results.saturating_add(256)),
        _ => max_results,
    }
}

fn resolve_safe_path_with_canon(canon_root: &Path, sub: &str) -> Option<PathBuf> {
    if olem_proto::is_drive_relative_path(sub) {
        return None;
    }
    let candidate = if Path::new(sub).is_absolute() {
        PathBuf::from(sub)
    } else {
        canon_root.join(sub)
    };
    // Keep the representation returned by canonicalize when it already matches
    // the caller's root. Windows may return a verbatim `\\?\` path here, and
    // callers use the same root representation for ordinary `strip_prefix`.
    let canon_cand = std::fs::canonicalize(&candidate).ok()?;
    if canon_cand.starts_with(canon_root) {
        return Some(canon_cand);
    }
    let normalized = olem_proto::strip_windows_verbatim_prefix(canon_cand);
    normalized.starts_with(canon_root).then_some(normalized)
}

pub(crate) fn collect_walk_files_cached(canon_root: &Path) -> Result<Arc<Vec<WalkedFileEntry>>> {
    let redacted = Mutex::new(Vec::new());
    collect_walk_files(canon_root, None, None, &redacted, None)
}

fn fuzzy_subsequence_score(haystack_lower: &str, needle_lower: &str) -> Option<i32> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let hb = haystack_lower.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.len() > hb.len() {
        return None;
    }
    let mut hi = 0usize;
    let mut score = 0i32;
    let mut prev_match: Option<usize> = None;
    for &b in nb {
        let mut found = None;
        while hi < hb.len() {
            if hb[hi] == b {
                found = Some(hi);
                hi += 1;
                break;
            }
            hi += 1;
        }
        let pos = found?;
        score += 10;
        if let Some(prev) = prev_match {
            if pos == prev + 1 {
                score += 18;
            } else {
                score -= ((pos - prev - 1).min(8)) as i32;
            }
        }
        if pos == 0 || matches!(hb[pos - 1], b'/' | b'_' | b'-' | b'.') {
            score += 14;
        }
        prev_match = Some(pos);
    }
    Some(score.max(1))
}

fn fuzzy_path_score(rel_path: &str, pattern: &str) -> Option<i32> {
    let pat = pattern.trim();
    if pat.is_empty() || pat == "*" {
        return Some(1);
    }
    let pat_lower = pat.replace('\\', "/").to_ascii_lowercase();
    let rel_lower = rel_path.to_ascii_lowercase();
    let basename_lower = rel_lower.rsplit('/').next().unwrap_or(&rel_lower);
    let len_penalty = (rel_path.len() as i32).min(120) / 4;

    if basename_lower == pat_lower {
        return Some(1200 - len_penalty);
    }
    if rel_lower == pat_lower {
        return Some(1150 - len_penalty);
    }
    if basename_lower.starts_with(&pat_lower) {
        return Some(900 - len_penalty);
    }
    if basename_lower.contains(&pat_lower) {
        return Some(700 - len_penalty);
    }
    if rel_lower.contains(&pat_lower) {
        return Some(520 - len_penalty);
    }
    if let Some(sub) = fuzzy_subsequence_score(basename_lower, &pat_lower) {
        return Some(320 + sub - len_penalty);
    }
    fuzzy_subsequence_score(&rel_lower, &pat_lower).map(|sub| 120 + sub - len_penalty)
}

fn execute_files_query(
    canon_root: &Path,
    pattern: &str,
    sub_path: Option<&str>,
    glob: Option<&str>,
    max_results: Option<usize>,
    redacted_paths: &Mutex<Vec<String>>,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(usize, Vec<String>), String> {
    let cap = max_results.unwrap_or(DEFAULT_MAX_RESULTS).clamp(1, 200);
    let trimmed = pattern.trim();
    if let Some(inner) = trimmed
        .strip_prefix('*')
        .and_then(|s| s.strip_suffix('*'))
        .filter(|s| !s.is_empty() && !s.contains(['*', '?', '[', '{', '/', '\\']))
    {
        let walked = collect_walk_files(canon_root, sub_path, glob, redacted_paths, cancel)
            .map_err(|e| e.to_string())?;
        let case_sensitive = inner.bytes().any(|b| b.is_ascii_uppercase());
        let inner_low = inner.to_ascii_lowercase();
        let mut matched: Vec<String> = walked
            .iter()
            .filter(|e| {
                if case_sensitive {
                    e.rel_path.contains(inner)
                } else {
                    e.rel_path.to_ascii_lowercase().contains(&inner_low)
                }
            })
            .map(|e| e.rel_path.clone())
            .collect();
        matched.sort();
        let total = matched.len();
        matched.truncate(cap);
        return Ok((total, matched));
    }
    let has_glob_meta = trimmed.contains(['*', '?', '{', '[']);
    let effective_glob = if has_glob_meta && glob.is_none() {
        Some(trimmed)
    } else {
        glob
    };
    let walked = collect_walk_files(canon_root, sub_path, effective_glob, redacted_paths, cancel)
        .map_err(|e| e.to_string())?;

    if has_glob_meta && glob.is_some() {
        let mut ob = OverrideBuilder::new(canon_root);
        ob.add(trimmed)
            .map_err(|e| format!("invalid file glob '{trimmed}': {e}"))?;
        let ov = ob.build().map_err(|e| e.to_string())?;
        let mut matched: Vec<String> = walked
            .iter()
            .filter(|e| override_matches_entry(&ov, canon_root, &e.abs_path))
            .map(|e| e.rel_path.clone())
            .collect();
        matched.sort();
        let total = matched.len();
        matched.truncate(cap);
        return Ok((total, matched));
    }

    if has_glob_meta || trimmed.is_empty() || trimmed == "*" {
        let mut matched: Vec<String> = walked.iter().map(|e| e.rel_path.clone()).collect();
        matched.sort();
        let total = matched.len();
        matched.truncate(cap);
        return Ok((total, matched));
    }

    let mut scored: Vec<(i32, usize, &str)> = walked
        .iter()
        .filter_map(|e| {
            fuzzy_path_score(&e.rel_path, trimmed)
                .map(|score| (score, e.rel_path.len(), e.rel_path.as_str()))
        })
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(b.2))
    });
    let total = scored.len();
    let files = scored
        .into_iter()
        .take(cap)
        .map(|(_, _, rel)| rel.to_string())
        .collect();
    Ok((total, files))
}

fn is_fallback_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "a" | "an"
            | "and"
            | "are"
            | "as"
            | "at"
            | "be"
            | "by"
            | "do"
            | "does"
            | "for"
            | "from"
            | "how"
            | "in"
            | "into"
            | "is"
            | "it"
            | "of"
            | "on"
            | "or"
            | "that"
            | "the"
            | "this"
            | "to"
            | "what"
            | "when"
            | "where"
            | "which"
            | "why"
            | "with"
    )
}

fn extract_multiword_tokens(pattern: &str) -> Vec<String> {
    if !pattern
        .chars()
        .any(|c| c.is_whitespace() || c == '_' || c == '-')
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw in pattern.split(|c: char| !c.is_ascii_alphanumeric()) {
        let trimmed = raw.trim();
        if trimmed.len() < 2 {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !is_fallback_stopword(&lower) && !out.contains(&lower) {
            out.push(lower);
        }
        if out.len() >= 6 {
            break;
        }
    }
    if out.len() < 2 {
        out.clear();
    }
    out
}

/// Scores one file for the token fallback; returns at most 2 best lines as (score, match).
fn score_fallback_file(rel_path: &str, text: &str, tokens: &[String]) -> Vec<(i32, SearchMatch)> {
    let lower_text = text.to_ascii_lowercase();
    let path_lower = rel_path.to_ascii_lowercase();

    let mut hits: Vec<(usize, u8)> = Vec::new();
    let mut text_mask = 0u32;
    let mut path_mask = 0u32;
    for (ti, tok) in tokens.iter().enumerate() {
        let before = hits.len();
        hits.extend(
            lower_text
                .match_indices(tok.as_str())
                .map(|(pos, _)| (pos, ti as u8)),
        );
        if hits.len() > before {
            text_mask |= 1 << ti;
        }
        if path_lower.contains(tok.as_str()) {
            path_mask |= 1 << ti;
        }
    }
    let distinct_file_hits = (text_mask | path_mask).count_ones() as i32;
    let path_hits = path_mask.count_ones() as i32;
    if distinct_file_hits < 2 {
        return Vec::new();
    }
    hits.sort_unstable();

    let aux_penalty = if crate::map::is_aux_or_archive_rel(rel_path) {
        -60
    } else {
        0
    };
    let mut best_in_file: Vec<(i32, usize, usize, &str)> = Vec::with_capacity(2);
    let (mut line_start, mut line_no) = (0usize, 1usize);
    let mut i = 0usize;
    while i < hits.len() {
        let first_pos = hits[i].0;
        while let Some(off) = lower_text[line_start..first_pos].find('\n') {
            line_start += off + 1;
            line_no += 1;
        }
        let line_end = lower_text[line_start..]
            .find('\n')
            .map_or(lower_text.len(), |off| line_start + off);
        let mut line_mask = 0u32;
        while i < hits.len() && hits[i].0 < line_end {
            line_mask |= 1 << hits[i].1;
            i += 1;
        }
        let mut orig_line = &text[line_start..line_end];
        if line_end < text.len() {
            orig_line = orig_line.strip_suffix('\r').unwrap_or(orig_line);
        }
        let line_hits = line_mask.count_ones() as i32;
        if best_in_file.len() == 2
            && distinct_file_hits * 45 + line_hits * 55 + path_hits * 20 + 80 + aux_penalty
                <= best_in_file[1].0
        {
            continue;
        }
        let first_byte = first_pos - line_start;
        let rank_bonus = match crate::rank::match_line_rank(orig_line) {
            0 => 80,  // definition
            1 => 25,  // code
            2 => 5,   // import
            _ => -20, // comment
        };
        let score =
            distinct_file_hits * 45 + line_hits * 55 + path_hits * 20 + rank_bonus + aux_penalty;
        // Lines arrive in order, so earlier lines win ties.
        let rank = best_in_file.partition_point(|entry| entry.0 >= score);
        if rank < 2 {
            best_in_file.truncate(1);
            best_in_file.insert(rank, (score, line_no, first_byte, orig_line));
        }
    }
    best_in_file
        .into_iter()
        .map(|(score, line, first_byte, line_text)| {
            let col = line_text[..first_byte].chars().count() + 1;
            (
                score,
                SearchMatch {
                    path: rel_path.to_string(),
                    line,
                    column: col,
                    text: clip_match_line(line_text, col),
                    scope: None,
                },
            )
        })
        .collect()
}

/// Multi-word token/BM25 fallback for `ExploreQuery::Lexical` queries that contain whitespace
/// and produced 0 exact literal matches. Returns ranked `SearchMatch` entries (definitions first).
pub fn fallback_multiword_lexical_search(
    root: &Path,
    pattern: &str,
    sub_path: Option<&str>,
    glob: Option<&str>,
    max_results: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<SearchMatch>> {
    fallback_multiword_lexical_search_with_stats(root, pattern, sub_path, glob, max_results, cancel)
        .map(|(matches, _)| matches)
}

const FALLBACK_CHUNK_FILES: usize = 256;

/// Also returns `(candidate files, files actually scored)`.
fn fallback_multiword_lexical_search_with_stats(
    root: &Path,
    pattern: &str,
    sub_path: Option<&str>,
    glob: Option<&str>,
    max_results: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<SearchMatch>, (usize, usize))> {
    let tokens = extract_multiword_tokens(pattern);
    if tokens.len() < 2 {
        return Ok((Vec::new(), (0, 0)));
    }
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let redacted = Mutex::new(Vec::new());
    let walked = collect_walk_files(&canon_root, sub_path, glob, &redacted, cancel)?;
    if walked.is_empty() {
        return Ok((Vec::new(), (0, 0)));
    }
    let k = max_results.clamp(1, 30);

    let per_q: Vec<Vec<u32>> = tokens
        .iter()
        .map(|t| {
            let mut tris = Vec::new();
            crate::trigram::extract_literal_trigrams(t, false, &mut tris);
            tris
        })
        .collect();
    let long: Vec<usize> = (0..tokens.len())
        .filter(|&i| !per_q[i].is_empty())
        .collect();
    let short_count = (tokens.len() - long.len()) as u32;
    let text_masks: Option<Vec<u64>> = if sub_path.is_none()
        && glob.is_none()
        && walked.len() >= crate::trigram::TRIGRAM_MIN_FILES
        && !long.is_empty()
    {
        let long_lists: Vec<Vec<u32>> = long.iter().map(|&i| per_q[i].clone()).collect();
        crate::trigram::query_candidate_files(&canon_root, &walked, &long_lists, cancel).map(
            |cands| {
                let mut masks = vec![0u64; walked.len()];
                for (fid, mask) in cands {
                    if let Some(m) = masks.get_mut(fid) {
                        *m = mask;
                    }
                }
                masks
            },
        )
    } else {
        None
    };

    // `(score upper bound, walked index)`; the bound covers every line score `score_fallback_file`
    // can emit for the file (80 is the largest rank bonus).
    let ordered: Vec<(i32, usize)> = match &text_masks {
        Some(masks) => {
            let mut v: Vec<(i32, usize)> = (0..walked.len())
                .filter_map(|i| {
                    let rel_path = &walked[i].rel_path;
                    let path_lower = rel_path.to_ascii_lowercase();
                    let path_all = tokens
                        .iter()
                        .filter(|t| path_lower.contains(t.as_str()))
                        .count() as u32;
                    let mut path_long = 0u64;
                    for (j, &ti) in long.iter().enumerate() {
                        if path_lower.contains(tokens[ti].as_str()) {
                            path_long |= 1u64 << j;
                        }
                    }
                    let ub_text = short_count + masks[i].count_ones();
                    let ub_distinct = short_count + (masks[i] | path_long).count_ones();
                    if ub_text == 0 || ub_distinct < 2 {
                        return None;
                    }
                    let aux_penalty = if crate::map::is_aux_or_archive_rel(rel_path) {
                        -60
                    } else {
                        0
                    };
                    let ub_score = ub_distinct as i32 * 45
                        + ub_text as i32 * 55
                        + path_all as i32 * 20
                        + 80
                        + aux_penalty;
                    Some((ub_score, i))
                })
                .collect();
            v.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            v
        }
        None => (0..walked.len()).map(|i| (i32::MAX, i)).collect(),
    };
    let chunk_len = if text_masks.is_some() {
        FALLBACK_CHUNK_FILES
    } else {
        ordered.len().max(1)
    };

    let mut scored: Vec<(i32, SearchMatch)> = Vec::new();
    let mut files_scored = 0usize;
    let mut next = 0usize;
    while next < ordered.len() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let end = (next + chunk_len).min(ordered.len());
        let chunk = &ordered[next..end];
        files_scored += chunk.len();
        let io_bucket = olem_proto::current_disk_io_bucket();
        scored.extend(
            chunk
                .par_iter()
                .filter_map(|&(_, idx)| {
                    let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return None;
                    }
                    let entry = walked.get(idx)?;
                    let text = load_cached_search_text(&entry.abs_path)?;
                    Some(score_fallback_file(&entry.rel_path, &text, &tokens))
                })
                .flatten()
                .collect::<Vec<_>>(),
        );
        next = end;
        if text_masks.is_some() && scored.len() >= k && next < ordered.len() {
            let mut scores: Vec<i32> = scored.iter().map(|(s, _)| *s).collect();
            let (_, kth, _) = scores.select_nth_unstable_by(k - 1, |a, b| b.cmp(a));
            if *kth > ordered[next].0 {
                break;
            }
        }
    }

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        anyhow::bail!("explore scan cancelled");
    }
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.path.cmp(&b.1.path))
            .then_with(|| a.1.line.cmp(&b.1.line))
    });
    scored.truncate(k);
    Ok((
        scored.into_iter().map(|(_, m)| m).collect(),
        (ordered.len(), files_scored),
    ))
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
    let mut resolved_sub: Option<String> = sub_path.map(str::to_string);
    let search_root = match sub_path {
        Some(p) => match resolve_safe_path_with_canon(canon_root, p) {
            Some(found) => found,
            None => {
                let mut fallback = None;
                if !p.is_empty() && !p.starts_with('.') && !p.contains(['/', '\\']) {
                    let mut hits = Vec::new();
                    for prefix in ["crates", "packages", "src", "apps", "libs"] {
                        let cand = format!("{prefix}/{p}");
                        if let Some(res) = resolve_safe_path_with_canon(canon_root, &cand) {
                            hits.push((cand, res));
                        }
                    }
                    if hits.len() == 1 {
                        let (cand, res) = hits.remove(0);
                        resolved_sub = Some(cand);
                        fallback = Some(res);
                    }
                }
                fallback.ok_or_else(|| {
                    anyhow::anyhow!("path '{p}' is outside workspace or does not exist")
                })?
            }
        },
        None => canon_root.to_path_buf(),
    };
    let eff_sub = resolved_sub.as_deref();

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
        let base_files = collect_walk_files(canon_root, eff_sub, None, redacted_paths, cancel)?;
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

    let is_root_walk = eff_sub.is_none();
    let cache_key = (canon_root.to_path_buf(), resolved_sub);

    if let Ok(guard) = walk_cache().read()
        && let Some(entry) = guard.get(&cache_key)
        && is_walk_entry_fresh(canon_root, is_root_walk, entry)
    {
        if !entry.redacted_paths.is_empty()
            && let Ok(mut rguard) = redacted_paths.lock()
        {
            rguard.extend(entry.redacted_paths.iter().cloned());
        }
        return Ok(Arc::clone(&entry.files));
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
    let has_root_gi = olem_proto::root_has_gitignore_coverage(canon_root);
    let extra_ignore = Arc::new(olem_proto::load_workspace_ignore_config(canon_root));
    let extra_patterns = crate::map::build_extra_ignore_matcher(canon_root, &extra_ignore);
    let canon_root_buf = canon_root.to_path_buf();
    let search_root_buf = search_root.clone();
    let extra_ignore_for_walk = Arc::clone(&extra_ignore);

    let mut builder = WalkBuilder::new(&search_root);
    let bounded_anc = crate::map::configure_repo_walker_bounded(&mut builder, canon_root, &search_root);
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        if let Some(ref anc_gi) = bounded_anc
            && anc_gi.matched(entry.path(), is_dir).is_ignore()
        {
            return false;
        }
        if let Some(ref pat_gi) = extra_patterns
            && pat_gi.matched(entry.path(), is_dir).is_ignore()
        {
            return false;
        }
        let name = entry.file_name().to_string_lossy();
        !olem_proto::should_prune_walk_entry(
            &canon_root_buf,
            entry.path(),
            name.as_ref(),
            is_dir,
            &search_root_buf,
            has_root_gi,
            Some(&extra_ignore_for_walk),
        )
    });

    // Watch ancestor directories & ignore files between `canon_root` and `search_root`, plus git
    // exclude, global gitignore, and `[ignore]` config files.
    let mut base_ignores: Vec<(PathBuf, Option<FileStamp>)> = Vec::new();
    let mut cur = Some(search_root.as_path());
    while let Some(d) = cur {
        for ign_name in [".gitignore", ".ignore"] {
            let p = d.join(ign_name);
            base_ignores.push((p.clone(), path_stamp(&p)));
        }
        if let Some(excl) = resolve_git_exclude_path(d) {
            base_ignores.push((excl.clone(), path_stamp(&excl)));
        }
        if d == canon_root {
            break;
        }
        cur = d.parent();
    }
    for global_ign in olem_proto::resolve_global_gitignore_candidates() {
        let st = path_stamp(&global_ign);
        base_ignores.push((global_ign, st));
    }
    for cfg_path in &extra_ignore.watched_config_paths {
        base_ignores.push((cfg_path.clone(), path_stamp(cfg_path)));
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

    const UNMANAGED_SIBLING_FILE_QUOTA: usize = 256;
    let unmanaged_quotas: Arc<HashMap<String, std::sync::atomic::AtomicUsize>> =
        if sub_path.is_none() && !has_git {
            let topo = olem_proto::discover_container_topology(canon_root);
            Arc::new(
                topo.unmanaged_top_dirs
                    .iter()
                    .map(|d| (d.clone(), std::sync::atomic::AtomicUsize::new(0)))
                    .collect(),
            )
        } else {
            Arc::new(HashMap::new())
        };

    let threads = rayon::current_num_threads().clamp(2, 8);
    builder.threads(threads).build_parallel().run(|| {
        let collector_ref = &collector;
        let dir_counter_ref = &dir_counter;
        let aborted_ref = &aborted;
        let search_root_ref = &search_root;
        let unmanaged_quotas_ref = Arc::clone(&unmanaged_quotas);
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
                if !unmanaged_quotas_ref.is_empty()
                    && let Ok(rel_p) = entry.path().strip_prefix(canon_root)
                    && let Some(first) = rel_p.components().next()
                    && let Some(counter) =
                        unmanaged_quotas_ref.get(first.as_os_str().to_string_lossy().as_ref())
                {
                    if ft.is_dir() {
                        if counter.load(Ordering::Relaxed) >= UNMANAGED_SIBLING_FILE_QUOTA {
                            return ignore::WalkState::Skip;
                        }
                    } else if ft.is_file() {
                        let prev = counter.fetch_add(1, Ordering::Relaxed);
                        if prev >= UNMANAGED_SIBLING_FILE_QUOTA {
                            return ignore::WalkState::Continue;
                        }
                    }
                }
                if ft.is_dir() {
                    if !acc.overflow {
                        let seen_n = dir_counter_ref.fetch_add(1, Ordering::Relaxed);
                        if seen_n >= WALK_CACHE_MAX_WATCHED_DIRS {
                            acc.overflow = true;
                        } else {
                            let depth = entry.depth();
                            let dir_p = entry.into_path();
                            if let Some(st) = path_stamp(&dir_p) {
                                if dir_p != *search_root_ref {
                                    for ign_name in [".gitignore", ".ignore"] {
                                        let ip = dir_p.join(ign_name);
                                        if let Some(ist) = path_stamp(&ip) {
                                            acc.ignores.push((ip, Some(ist)));
                                        }
                                    }
                                    if !has_git
                                        && depth <= 2
                                        && let Some(excl) = resolve_git_exclude_path(&dir_p)
                                    {
                                        acc.ignores.push((excl.clone(), path_stamp(&excl)));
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
    if search_root.is_dir()
        && let Ok(rd) = std::fs::read_dir(&search_root)
    {
        for entry in rd.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                let p = entry.path();
                if is_sensitive_path(&p) {
                    let rel = rel_display_with_canon(canon_root, &p);
                    if !local_redacted.contains(&rel) {
                        local_redacted.push(rel);
                    }
                }
            }
        }
    }
    local_redacted.sort();
    local_redacted.dedup();
    if !local_redacted.is_empty()
        && let Ok(mut guard) = redacted_paths.lock()
    {
        guard.extend(local_redacted.iter().cloned());
    }
    let files_arc = Arc::new(files);

    if !cache_overflow && !watched_dirs.is_empty() {
        // Small walks already stat every directory. Avoid blocking on FSEventStreamStart
        // for them, but refresh existing directory filters and keep Linux inotify registration.
        let init_watch_seq = if is_root_walk
            && (!cfg!(target_os = "macos")
                || watched_dirs.len() >= WALK_WATCH_MIN_DIRS
                || files_arc.len() >= crate::trigram::TRIGRAM_MIN_FILES
                || crate::fswatch::has_root_watcher(canon_root))
        {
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
    let stripped = full.strip_prefix(canon_root).unwrap_or(full);
    let lossy = stripped.to_string_lossy();
    if lossy.contains('\\') {
        lossy.replace('\\', "/")
    } else {
        lossy.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score_fallback_file_reference(
        rel_path: &str,
        text: &str,
        tokens: &[String],
    ) -> Vec<(i32, SearchMatch)> {
        let lower_text = text.to_ascii_lowercase();
        let path_lower = rel_path.to_ascii_lowercase();

        let mut distinct_file_hits = 0i32;
        let mut path_hits = 0i32;
        for tok in tokens {
            let in_path = path_lower.contains(tok.as_str());
            path_hits += i32::from(in_path);
            distinct_file_hits += i32::from(in_path || lower_text.contains(tok.as_str()));
        }
        if distinct_file_hits < 2 {
            return Vec::new();
        }

        let aux_penalty = if crate::map::is_aux_or_archive_rel(rel_path) {
            -60
        } else {
            0
        };
        let mut best_in_file: Vec<(i32, usize, usize, &str)> = Vec::with_capacity(2);
        for (li, (orig_line, low_line)) in text.lines().zip(lower_text.lines()).enumerate() {
            let mut line_hits = 0i32;
            let mut first_byte = usize::MAX;
            for tok in tokens {
                if let Some(pos) = low_line.find(tok.as_str()) {
                    line_hits += 1;
                    first_byte = first_byte.min(pos);
                }
            }
            if line_hits == 0 {
                continue;
            }
            let rank_bonus = match crate::rank::match_line_rank(orig_line) {
                0 => 80,
                1 => 25,
                2 => 5,
                _ => -20,
            };
            let score = distinct_file_hits * 45
                + line_hits * 55
                + path_hits * 20
                + rank_bonus
                + aux_penalty;
            let rank = best_in_file.partition_point(|entry| entry.0 >= score);
            if rank < 2 {
                best_in_file.truncate(1);
                best_in_file.insert(rank, (score, li + 1, first_byte, orig_line));
            }
        }
        best_in_file
            .into_iter()
            .map(|(score, line, first_byte, line_text)| {
                let col = line_text[..first_byte].chars().count() + 1;
                (
                    score,
                    SearchMatch {
                        path: rel_path.to_string(),
                        line,
                        column: col,
                        text: clip_match_line(line_text, col),
                        scope: None,
                    },
                )
            })
            .collect()
    }

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[cfg(unix)]
    #[test]
    fn outline_of_a_fifo_path_reports_a_note_instead_of_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("pipe.fifo"))
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let resp = execute_explore(
                &root,
                &ExploreRequest {
                    outline_paths: vec!["pipe.fifo".into()],
                    ..Default::default()
                },
            );
            let _ = tx.send(resp.map_err(|e| e.to_string()));
        });
        let resp = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("outline of a FIFO must not hang")
            .unwrap();
        let rendered = format!("{:?}", resp.results);
        assert!(
            rendered.contains("not a regular file") && rendered.contains("pipe.fifo"),
            "{rendered}"
        );
    }

    #[test]
    fn search_finds_matches_in_files_with_invalid_utf8_bytes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("latin1.rs"),
            b"// caf\xe9 comment\nfn NEEDLE_LATIN() {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("gbk.rs"),
            b"// \xb1\xe4\xc1\xbf \xd5\xe2\xca\xc7\xd6\xd0\xce\xc4\nfn NEEDLE_GBK() {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("nul.rs"),
            b"fn NEEDLE_NUL() {}\n\0\0binary\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("utf8.rs"),
            "// h\u{e9}llo\nfn NEEDLE_UTF8() {}\n",
        )
        .unwrap();
        for query in [
            ExploreQuery::Lexical {
                pattern: "NEEDLE".into(),
                path: None,
                glob: None,
                case_sensitive: None,
                word: None,
                output_mode: Some(SearchOutputMode::Content),
                max_results: None,
            },
            ExploreQuery::Regex {
                pattern: "NEEDLE_[A-Z0-9]+".into(),
                path: None,
                glob: None,
                case_sensitive: None,
                word: None,
                output_mode: Some(SearchOutputMode::Content),
                max_results: None,
            },
        ] {
            let response = execute_explore(
                dir.path(),
                &ExploreRequest {
                    queries: vec![query],
                    ..Default::default()
                },
            )
            .unwrap();
            let ExploreResultItem::Matches { matches, .. } = &response.results[0] else {
                panic!("expected matches, got {:?}", response.results[0]);
            };
            let mut paths: Vec<&str> = matches.iter().map(|m| m.path.as_str()).collect();
            paths.sort();
            assert_eq!(paths, ["gbk.rs", "latin1.rs", "utf8.rs"], "{matches:?}");
            let latin1 = matches.iter().find(|m| m.path == "latin1.rs").unwrap();
            assert!(
                latin1.text.contains("fn NEEDLE_LATIN() {}"),
                "{}",
                latin1.text
            );
        }
    }

    #[test]
    fn token_fallback_scoring_matches_reference_on_generated_files() {
        const WORDS: &[&str] = &[
            "run",
            "runtime",
            "Run",
            "RUNTIME",
            "alpha",
            "Beta",
            "beta",
            "ab",
            "AB",
            "x1",
            "gamma",
            "héllo",
            "变量",
            "fn",
            "pub fn",
            "use",
            "//",
            "#",
            "foo_bar",
            "unrelated",
            "",
        ];
        const TOKENS: &[&str] = &[
            "run", "runtime", "alpha", "beta", "ab", "x1", "gamma", "llo",
        ];
        const PATHS: &[&str] = &[
            "src/main.rs",
            "src/run_tests.rs",
            "docs/alpha/readme.md",
            "vendor/beta.rs",
            "tests/fixture_gamma.rs",
            "a/b/ab.txt",
        ];
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        let mut non_empty = 0usize;
        for case in 0..4000 {
            let mut text = String::new();
            let lines = rng.below(12);
            for _ in 0..lines {
                if rng.below(8) == 0 {
                    text.push_str(&"filler ".repeat(100 + rng.below(40)));
                }
                for _ in 0..rng.below(7) {
                    text.push_str(WORDS[rng.below(WORDS.len())]);
                    text.push(if rng.below(5) == 0 { '\t' } else { ' ' });
                }
                text.push_str(["\n", "\r\n", "\n\n"][rng.below(3)]);
            }
            text.push_str(["", "\n", "\r", "\r\n", "run \r", "alpha beta"][rng.below(6)]);
            let mut tokens: Vec<String> = Vec::new();
            for _ in 0..2 + rng.below(3) {
                let t = TOKENS[rng.below(TOKENS.len())];
                if !tokens.iter().any(|x| x == t) {
                    tokens.push(t.to_string());
                }
            }
            let path = PATHS[rng.below(PATHS.len())];
            let got = score_fallback_file(path, &text, &tokens);
            let want = score_fallback_file_reference(path, &text, &tokens);
            non_empty += usize::from(!want.is_empty());
            assert_eq!(
                got.len(),
                want.len(),
                "case {case}: {text:?} {tokens:?} {path}"
            );
            for ((gs, gm), (ws, wm)) in got.iter().zip(&want) {
                assert_eq!(gs, ws, "case {case} score: {text:?} {tokens:?} {path}");
                assert_eq!(gm.path, wm.path, "case {case}");
                assert_eq!(gm.line, wm.line, "case {case}: {text:?} {tokens:?}");
                assert_eq!(gm.column, wm.column, "case {case}: {text:?} {tokens:?}");
                assert_eq!(gm.text, wm.text, "case {case}: {text:?} {tokens:?}");
            }
        }
        assert!(non_empty > 1000, "generator too sparse: {non_empty}");
    }

    #[test]
    fn token_fallback_pruning_keeps_exactly_the_brute_force_results() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let write_old = |rel: &str, body: &[u8]| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
                .unwrap();
        };
        for i in 0..620 {
            write_old(
                &format!("pkg_{:02}/f_{i:04}.txt", i / 20),
                format!("filler line {i} common shared text\n").as_bytes(),
            );
        }
        write_old(
            "special/latin1_idx.rs",
            b"// caf\xe9 comment\nfn zq_latin_unique_marker() {}\n",
        );
        write_old(
            "special/both.txt",
            b"zebra and quartz together\nzebra again\n",
        );
        write_old("special/zebra_only.txt", b"zebra alone here\n");
        write_old("special/quartz_only.txt", b"quartz alone here\n");
        write_old(
            "special/zebra_in_path_quartz.txt",
            b"mentions quartz only\n",
        );
        write_old("special/qz_pair.txt", b"zebra with qz marker\n");
        write_old("special/short_pair.txt", b"qz and xy markers with quartz\n");
        write_old("special/pair_zq.txt", b"zebra quartz\n");
        write_old("special/pair_qw.txt", b"quartz walrus\n");
        write_old("special/pair_zw.txt", b"walrus zebra\n");
        write_old("special/single_w.txt", b"walrus alone\n");
        for i in 0..40 {
            write_old(
                &format!("stop_full/f_{i:03}.txt"),
                b"fn stopalpha stopbeta() {}\n",
            );
        }
        for i in 0..300 {
            write_old(
                &format!("stopbeta_dir/p_{i:03}.txt"),
                b"fn stopalpha() {}\n",
            );
        }
        for i in 0..250 {
            write_old(
                &format!("zz/vendor/tiebeta_a_{i:03}.txt"),
                b"fn tiealpha() {}\ntiebeta elsewhere\n",
            );
        }
        for i in 0..100 {
            write_old(
                &format!("aa/vendor/tiebeta_b_{i:03}.txt"),
                b"fn tiealpha() {}\n",
            );
        }

        let redacted = Mutex::new(Vec::new());
        let walked = collect_walk_files(&root, None, None, &redacted, None).unwrap();
        assert!(walked.len() >= crate::trigram::TRIGRAM_MIN_FILES);
        let mut tris = Vec::new();
        crate::trigram::extract_literal_trigrams("zebra", false, &mut tris);
        assert!(
            crate::trigram::query_candidate_files(&root, &walked, &[tris], None).is_some(),
            "trigram index must be live for this test to exercise pruning"
        );

        let latin1_hit = execute_explore(
            &root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "zq_latin_unique_marker".into(),
                    path: None,
                    glob: None,
                    case_sensitive: None,
                    word: None,
                    output_mode: Some(SearchOutputMode::Content),
                    max_results: None,
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let ExploreResultItem::Matches { matches, .. } = &latin1_hit.results[0] else {
            panic!("expected matches, got {:?}", latin1_hit.results[0]);
        };
        assert!(
            matches.iter().any(|m| m.path == "special/latin1_idx.rs"),
            "non-UTF-8 file must be found through the trigram index: {matches:?}"
        );

        let brute = |pattern: &str, k: usize| -> Vec<SearchMatch> {
            let tokens = extract_multiword_tokens(pattern);
            let mut scored: Vec<(i32, SearchMatch)> = Vec::new();
            for entry in walked.iter() {
                if let Some(text) = load_cached_search_text(&entry.abs_path) {
                    scored.extend(score_fallback_file_reference(
                        &entry.rel_path,
                        &text,
                        &tokens,
                    ));
                }
            }
            scored.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.path.cmp(&b.1.path))
                    .then_with(|| a.1.line.cmp(&b.1.line))
            });
            scored.truncate(k);
            scored.into_iter().map(|(_, m)| m).collect()
        };
        let key = |v: &[SearchMatch]| -> Vec<(String, usize, usize, String)> {
            v.iter()
                .map(|m| (m.path.clone(), m.line, m.column, m.text.clone()))
                .collect()
        };
        let check = |pattern: &str, k: usize| -> (usize, usize) {
            let (got, stats) =
                fallback_multiword_lexical_search_with_stats(&root, pattern, None, None, k, None)
                    .unwrap();
            assert_eq!(
                key(&got),
                key(&brute(pattern, k)),
                "pattern {pattern:?} k={k}"
            );
            stats
        };
        let ks = [1usize, 5, 12, 30];
        for pattern in [
            "zebra quartz",
            "zebra qz",
            "qz xy quartz",
            "zebra quartz walrus",
            "zebra nothing_here_at_all",
        ] {
            for k in ks {
                check(pattern, k);
            }
            if pattern == "zebra quartz" {
                let got = fallback_multiword_lexical_search(&root, pattern, None, None, 30, None)
                    .unwrap();
                assert!(!got.is_empty(), "vacuous pruning test");
            }
        }

        let vocab = [
            "zebra",
            "quartz",
            "walrus",
            "qz",
            "xy",
            "common",
            "shared",
            "filler",
            "stopalpha",
            "stopbeta",
            "tiealpha",
            "tiebeta",
            "special",
            "markers",
            "alone",
        ];
        let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
        for _ in 0..40 {
            let mut picked: Vec<&str> = Vec::new();
            for _ in 0..2 + rng.below(4) {
                let t = vocab[rng.below(vocab.len())];
                if !picked.contains(&t) {
                    picked.push(t);
                }
            }
            let pattern = picked.join(" ");
            for k in ks {
                check(&pattern, k);
            }
        }

        for k in ks {
            let (candidates, scored) = check("stopalpha stopbeta", k);
            assert!(
                scored < candidates,
                "k={k}: early stop must skip files ({scored}/{candidates})"
            );
        }
        let (candidates, scored) = check("tiealpha tiebeta", 30);
        assert_eq!(
            scored, candidates,
            "files that can tie the k-th score must still be scored"
        );
    }

    #[test]
    fn small_root_walk_observes_creates_and_deletes_without_an_event_stream() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let file = root.join("src/a.rs");
        std::fs::create_dir(root.join("src")).unwrap();
        assert!(collect_walk_files_cached(&root).unwrap().is_empty());
        std::fs::write(&file, "fn a() {}").unwrap();
        let files = collect_walk_files_cached(&root).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].abs_path, file);
        std::fs::remove_file(file).unwrap();
        assert!(collect_walk_files_cached(&root).unwrap().is_empty());
        #[cfg(target_os = "macos")]
        assert!(!crate::fswatch::has_root_watcher(&root));
    }

    #[test]
    fn explore_keeps_all_matches_when_content_limit_is_near_usize_max() {
        let dir = tempfile::tempdir().unwrap();
        let match_count = 300;
        std::fs::write(
            dir.path().join("sample.rs"),
            "// needle\n".repeat(match_count),
        )
        .unwrap();
        let queries = [usize::MAX / 4 + 1, usize::MAX]
            .into_iter()
            .map(|cap| ExploreQuery::Lexical {
                pattern: "needle".into(),
                path: None,
                glob: None,
                case_sensitive: None,
                word: None,
                output_mode: Some(SearchOutputMode::Content),
                max_results: Some(cap),
            })
            .collect();
        let response = execute_explore(
            dir.path(),
            &ExploreRequest {
                queries,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(response.results.len(), 2);
        for result in response.results {
            let ExploreResultItem::Matches {
                matches,
                total_matches,
                count_truncated,
                not_shown,
                ..
            } = result
            else {
                panic!("expected matches, got {result:?}");
            };
            assert_eq!(matches.len(), match_count);
            assert_eq!(total_matches, match_count);
            assert!(!count_truncated);
            assert!(not_shown.is_empty());
        }
    }

    #[test]
    fn test_invariant_batched_queries_equal_solo_execution() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let src = "pub fn process(\n    ctx: &Context,\n) -> usize {\n    let alpha = 1;\n    let beta = 2;\n    alpha + beta\n}\r\npub struct Widget {\r\n    id: u64,\r\n}\r\n";
        std::fs::write(root.join("src/lib.rs"), src).unwrap();
        // Also write a huge 600 KB single-line minified JS file to verify match clipping.
        let minified = format!(
            "const a=\"{}\";const needle_hit=1;const b=\"{}\";\n",
            "x".repeat(300_000),
            "y".repeat(300_000)
        );
        std::fs::write(root.join("src/bundle.min.js"), minified).unwrap();

        let queries = vec![
            ExploreQuery::Regex {
                pattern: r"pub fn process\(\n\s+ctx:".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(20),
            },
            ExploreQuery::Regex {
                pattern: r"pub struct Widget \{\r?\n\s+id:".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(20),
            },
            ExploreQuery::Lexical {
                pattern: "needle_hit".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(20),
            },
        ];

        let batch = execute_explore(
            &root,
            &ExploreRequest {
                queries: queries.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(batch.results.len(), queries.len());

        for (i, q) in queries.iter().enumerate() {
            let solo = execute_explore(
                &root,
                &ExploreRequest {
                    queries: vec![q.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
            match (&batch.results[i], &solo.results[0]) {
                (
                    ExploreResultItem::Matches {
                        total_matches: bt,
                        matches: bm,
                        ..
                    },
                    ExploreResultItem::Matches {
                        total_matches: st,
                        matches: sm,
                        ..
                    },
                ) => {
                    assert!(
                        *bt >= 1,
                        "query[{i}] MUST match at least once (multiline regexes must never drop to 0 in batches!)"
                    );
                    assert_eq!(bt, st, "batch vs solo total_matches diverged at query[{i}]");
                    assert_eq!(
                        bm.len(),
                        sm.len(),
                        "batch vs solo matches len diverged at query[{i}]"
                    );
                    for m in bm {
                        assert!(
                            m.text.len() <= MAX_MATCH_LINE_BYTES + 16,
                            "minified line was not clipped: {} bytes",
                            m.text.len()
                        );
                    }
                }
                other => panic!("unexpected result pair at query[{i}]: {other:?}"),
            }
        }
    }

    #[test]
    fn rust_cfg_test_ranges_handle_braces_in_strings_and_demote_inline_tests_in_search() {
        let src = "\
pub fn prod_dedup(v: &mut Vec<i32>) {
    v.dedup();
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_dedup_braces() {
        let _s = \"}\";
        let _r = r#\"}}}\"#;
        let _c = '}';
        let _lt: &'static str = \"dedup\";
    }
}

pub fn after_tests_dedup() {}
";
        let ranges = rust_cfg_test_line_ranges(src);
        assert_eq!(ranges, vec![(6, 14)], "exact mod tests line range");
        assert!(!line_in_ranges(1, &ranges));
        assert!(line_in_ranges(8, &ranges));
        assert!(line_in_ranges(12, &ranges));
        assert!(!line_in_ranges(16, &ranges));

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/a_store.rs"),
            "pub fn init() {}\n\n#[cfg(test)]\nmod tests {\n    fn test_dedup_a() {}\n    fn test_dedup_b() {}\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/z_engine.rs"),
            "pub fn lookup_dedup() -> bool { true }\n",
        )
        .unwrap();
        let resp = execute_explore(
            root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "dedup".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(1),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let ExploreResultItem::Matches { matches, .. } = &resp.results[0] else {
            panic!("expected Matches");
        };
        assert_eq!(matches.len(), 1);
        assert_eq!(
            matches[0].path, "src/z_engine.rs",
            "production def must beat inline #[cfg(test)] fn even when test file sorts earlier"
        );
    }

    #[test]
    fn owned_and_cow_decode_match_across_bom_utf16_nul_and_invalid_utf8() {
        for sample in [
            &b"plain ascii\nline 2\n"[..],
            &b"\xEF\xBB\xBFutf8 bom\r\nsecond\r\n"[..],
            &b"\xFF\xFEh\x00i\x00\n\x00"[..],
            &b"\xFE\xFF\x00h\x00i\x00\n"[..],
            &b"binary\x00nul"[..],
            &b"\xEF\xBB\xBFbom_with\x00nul"[..],
            &b"non-utf8 \xC4\xE3\xBA\xC3 line\n"[..],
        ] {
            let cow = decode_file_bytes_cow(sample).map(std::borrow::Cow::into_owned);
            let owned = decode_file_bytes_owned(sample.to_vec());
            assert_eq!(owned, cow, "owned vs cow mismatch for {sample:?}");
        }
    }

    #[test]
    fn outline_cache_invalidates_on_same_size_file_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("lib.rs");
        let v1 = "pub fn alpha_one() -> i32 { 1 }\n";
        let v2 = "pub fn bravo_two() -> i32 { 2 }\n";
        assert_eq!(v1.len(), v2.len(), "must be identical byte length");
        std::fs::write(&p, v1).unwrap();

        let req = ExploreRequest {
            outline_paths: vec!["lib.rs".into()],
            ..Default::default()
        };
        let r1 = execute_explore(dir.path(), &req).unwrap();
        let ExploreResultItem::Outlines { outlines: o1 } = &r1.results[0] else {
            panic!("expected Outlines");
        };
        assert_eq!(o1[0].symbols[0].name, "alpha_one");

        // Warm cache hit
        let r1_warm = execute_explore(dir.path(), &req).unwrap();
        let ExploreResultItem::Outlines { outlines: o1w } = &r1_warm.results[0] else {
            panic!("expected Outlines");
        };
        assert_eq!(o1w[0].symbols[0].name, "alpha_one");

        // Atomic rename replacement with identical byte length
        let tmp = dir.path().join("lib.rs.tmp");
        std::fs::write(&tmp, v2).unwrap();
        std::fs::rename(&tmp, &p).unwrap();

        let r2 = execute_explore(dir.path(), &req).unwrap();
        let ExploreResultItem::Outlines { outlines: o2 } = &r2.results[0] else {
            panic!("expected Outlines");
        };
        assert_eq!(o2[0].symbols[0].name, "bravo_two");
    }

    #[test]
    fn concurrent_git_and_search_batch_preserves_query_order() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let st = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::write(
            root.join("lib.rs"),
            "pub fn parallel_probe(v: i32) -> i32 { v + 7 }\n",
        )
        .unwrap();

        let req = ExploreRequest {
            queries: vec![
                ExploreQuery::Git {
                    args: "status --short".into(),
                },
                ExploreQuery::Lexical {
                    pattern: "parallel_probe".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                },
                ExploreQuery::Ast {
                    pattern: "pub fn parallel_probe($V: i32) -> i32 { $$$B }".into(),
                    lang: Some("rust".into()),
                    path: None,
                    glob: None,
                    max_results: Some(10),
                },
                ExploreQuery::Regex {
                    pattern: r"v \+ \d+".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                },
            ],
            ..Default::default()
        };
        let resp = execute_explore(root, &req).unwrap();
        assert_eq!(resp.results.len(), 4);
        assert!(matches!(
            &resp.results[0],
            ExploreResultItem::Git { query_index: 0, output, .. } if output.contains("lib.rs")
        ));
        for expected_qi in 1..=3 {
            assert!(matches!(
                &resp.results[expected_qi],
                ExploreResultItem::Matches { query_index, total_matches: 1, .. } if *query_index == expected_qi
            ));
        }
    }

    #[test]
    fn readonly_git_log_allows_pickaxe_s_and_g_while_rejecting_flag_values() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("git")
                .args(["config", "user.name", "Test"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("git")
                .args(["config", "user.email", "t@t.local"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(root.join("lib.rs"), "pub fn pickaxe_marker() {}\n").unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["add", "lib.rs"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("git")
                .args(["commit", "-q", "-m", "add pickaxe_marker"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );

        let ok_req = ExploreRequest {
            queries: vec![
                ExploreQuery::Git {
                    args: "log --all --oneline -S pickaxe_marker -- lib.rs".into(),
                },
                ExploreQuery::Git {
                    args: "log --oneline -Spickaxe_marker -- lib.rs".into(),
                },
                ExploreQuery::Git {
                    args: "log --oneline -G pickaxe_.* -- lib.rs".into(),
                },
            ],
            ..Default::default()
        };
        let ok_resp = execute_explore(root, &ok_req).unwrap();
        for (idx, item) in ok_resp.results.iter().enumerate() {
            assert!(
                matches!(item, ExploreResultItem::Git { output, .. } if output.contains("add pickaxe_marker")),
                "expected pickaxe query #{idx} to succeed, got: {item:?}"
            );
        }

        let bad_req = ExploreRequest {
            queries: vec![ExploreQuery::Git {
                args: "log --oneline -S --evil".into(),
            }],
            ..Default::default()
        };
        let bad_resp = execute_explore(root, &bad_req).unwrap();
        assert!(
            matches!(&bad_resp.results[0], ExploreResultItem::Error { message, .. } if message.contains("disallowed git option")),
            "flag-like value after -S must be rejected: {:?}",
            bad_resp.results[0]
        );
    }

    #[test]
    fn svn_repo_prunes_pristine_and_fingerprint_noise_while_keeping_legit_build_scripts() {
        use std::fs;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // SVN metadata + pristine copy containing the same token
        fs::create_dir_all(root.join(".svn/pristine/aa")).unwrap();
        fs::write(
            root.join(".svn/pristine/aa/deadbeef.svn-base"),
            "SHARED_TOKEN_XYZ\n",
        )
        .unwrap();

        // Python venv with pyvenv.cfg fingerprint
        fs::create_dir_all(root.join(".venv/lib")).unwrap();
        fs::write(root.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        fs::write(root.join(".venv/lib/mod.py"), "SHARED_TOKEN_XYZ\n").unwrap();

        // Unambiguous CMake build dir
        fs::create_dir_all(root.join("cmake-build-debug")).unwrap();
        fs::write(root.join("cmake-build-debug/gen.c"), "SHARED_TOKEN_XYZ\n").unwrap();

        // Legitimate build/ script directory (no CMakeCache/package.json/gradle fingerprint!)
        fs::create_dir_all(root.join("build/scripts")).unwrap();
        fs::write(
            root.join("build/scripts/deploy.sh"),
            "echo SHARED_TOKEN_XYZ\n",
        )
        .unwrap();

        // Real source file
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "const S: &str = \"SHARED_TOKEN_XYZ\";\n").unwrap();

        let req = ExploreRequest {
            queries: vec![ExploreQuery::Lexical {
                pattern: "SHARED_TOKEN_XYZ".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: Some(false),
                output_mode: Some(olem_proto::SearchOutputMode::Content),
                max_results: Some(20),
            }],
            ..Default::default()
        };
        let resp = execute_explore(root, &req).unwrap();
        let ExploreResultItem::Matches { matches, .. } = &resp.results[0] else {
            panic!("expected matches, got {:?}", resp.results[0]);
        };
        let files: Vec<&str> = matches.iter().map(|m| m.path.as_str()).collect();
        assert!(files.contains(&"src/main.rs"), "files={files:?}");
        assert!(
            files.contains(&"build/scripts/deploy.sh"),
            "legit build/ script dir must not be falsely pruned: {files:?}"
        );
        assert!(
            !files.iter().any(|f| f.contains(".svn")
                || f.contains(".venv")
                || f.contains("cmake-build-debug")),
            "VCS metadata and noise dirs must be pruned: {files:?}"
        );
    }

    #[test]
    fn container_workspace_throttles_unmanaged_sibling_and_routes_readonly_git_to_subrepos() {
        use std::fs;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let init_sub = |name: &str, msg: &str| {
            let sub = root.join(name);
            fs::create_dir_all(sub.join("src")).unwrap();
            let run = |args: &[&str]| {
                assert!(
                    std::process::Command::new("git")
                        .args(args)
                        .current_dir(&sub)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            run(&["init", "-q"]);
            run(&["config", "user.email", "t@example.com"]);
            run(&["config", "user.name", "t"]);
            fs::write(sub.join("src/lib.rs"), format!("pub fn {name}_v1() {{}}\n")).unwrap();
            run(&["add", "-A"]);
            run(&["commit", "-q", "-m", msg]);
            sub
        };

        let repo_a = init_sub("repo_a", "init_repo_a_marker");
        let _repo_b = init_sub("repo_b", "init_repo_b_marker");
        fs::write(repo_a.join("src/lib.rs"), "pub fn repo_a_v2() {}\n").unwrap();

        // Unmanaged sibling dump dir with 310 files (>256 quota)
        fs::create_dir_all(root.join("dump_noise")).unwrap();
        for i in 0..310 {
            fs::write(
                root.join(format!("dump_noise/f_{i:03}.txt")),
                "DUMP_NOISE_MARKER\n",
            )
            .unwrap();
        }

        // 1. Top-level full walk throttles unmanaged sibling to <= 256 files.
        let top_walk = collect_walk_files(&olem_proto::normalize_canon_path(root), None, None, &Mutex::new(Vec::new()), None).unwrap();
        let dump_in_top = top_walk
            .iter()
            .filter(|f| f.rel_path.starts_with("dump_noise/"))
            .count();
        assert!(
            dump_in_top <= 256 && dump_in_top > 0,
            "expected unmanaged sibling throttled to <=256 on top-level scan, got {dump_in_top}"
        );

        // 2. Explicit path into unmanaged sibling bypasses quota and sees all 310 files.
        let explicit_walk = collect_walk_files(
            &olem_proto::normalize_canon_path(root),
            Some("dump_noise"),
            None,
            &Mutex::new(Vec::new()),
            None,
        )
        .unwrap();
        assert_eq!(explicit_walk.len(), 310);

        // 3. Aggregated workspace-wide git status + targeted subrepo git log + unmatched path error.
        let req = ExploreRequest {
            queries: vec![
                ExploreQuery::Git {
                    args: "status --short".into(),
                },
                ExploreQuery::Git {
                    args: "log -n 1 --oneline -- repo_a/src/lib.rs".into(),
                },
                ExploreQuery::Git {
                    args: "diff -- dump_noise/f_000.txt".into(),
                },
            ],
            ..Default::default()
        };
        let resp = execute_explore(root, &req).unwrap();

        let ExploreResultItem::Git { output: status_out, .. } = &resp.results[0] else {
            panic!("expected aggregated git status, got {:?}", resp.results[0]);
        };
        assert!(
            status_out.contains("=== subrepo: repo_a/ ===")
                && status_out.contains("M src/lib.rs")
                && status_out.contains("=== subrepo: repo_b/ ===")
                && status_out.contains("(clean)"),
            "unexpected aggregated git status:\n{status_out}"
        );

        let ExploreResultItem::Git { output: log_out, .. } = &resp.results[1] else {
            panic!("expected scoped subrepo git log, got {:?}", resp.results[1]);
        };
        assert!(
            log_out.contains("[subrepo: repo_a/]") && log_out.contains("init_repo_a_marker"),
            "unexpected scoped git log:\n{log_out}"
        );

        assert!(
            matches!(
                &resp.results[2],
                ExploreResultItem::Error { message, .. }
                    if message.contains("not inside any discovered git subrepo")
            ),
            "expected clear error for unmanaged pathspec, got {:?}",
            resp.results[2]
        );
    }

    #[test]
    fn large_binary_and_oversize_files_avoid_full_disk_reads() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();

        // 1. >32 MB sparse file: rejected via metadata without reading the body.
        let oversize = dir.path().join("model.gguf");
        let f = std::fs::File::create(&oversize).unwrap();
        f.set_len((MAX_SEARCHABLE_FILE_BYTES + 8192) as u64).unwrap();
        drop(f);
        let io_before = olem_proto::snapshot_disk_io();
        assert!(load_cached_search_entry_with_stamp(&oversize).is_none());
        let io_delta = olem_proto::snapshot_disk_io().delta_since(io_before);
        assert!(
            io_delta.skipped_oversize >= 1,
            "expected skipped_oversize increment, got {io_delta:?}"
        );
        assert!(
            io_delta.read_bytes < (MAX_SEARCHABLE_FILE_BYTES as u64 / 4),
            "oversize file must not be read into memory, got {io_delta:?}"
        );

        // 2. 4 MB binary file with NUL in header: only <=8 KB sniffed on first call,
        //    then cached as zero-byte Binary tombstone; invalidated cleanly when rewritten as text.
        let big_bin = dir.path().join("symbols.pdb");
        let mut bf = std::fs::File::create(&big_bin).unwrap();
        bf.write_all(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00")
            .unwrap();
        bf.set_len(4 * 1024 * 1024).unwrap();
        drop(bf);

        let bin_before = olem_proto::snapshot_disk_io();
        assert!(load_cached_search_entry_with_stamp(&big_bin).is_none());
        let bin_delta = olem_proto::snapshot_disk_io().delta_since(bin_before);
        assert!(
            bin_delta.skipped_binary >= 1,
            "expected skipped_binary increment, got {bin_delta:?}"
        );
        assert!(
            bin_delta.read_bytes < 512 * 1024,
            "4 MB binary should only sniff leading 8 KB, got {bin_delta:?}"
        );

        // Verify zero-byte Binary tombstone is present in the shard cache for this stamp.
        let bin_stamp = file_stamp_from_meta(&big_bin, &std::fs::metadata(&big_bin).unwrap())
            .expect("binary stamp");
        {
            let shard = &file_text_cache()[path_shard_index(&big_bin)];
            let guard = shard.read().unwrap();
            let cached = guard
                .entries
                .get(&big_bin)
                .expect("expected cached Binary entry for >512 KB binary");
            assert_eq!(cached.stamp, bin_stamp);
            assert_eq!(cached.byte_len, 0);
            assert!(matches!(cached.content, CachedFileContent::Binary));
        }

        // Second call hits cache with zero body read, then rewrite as >512 KB text invalidates it.
        assert!(load_cached_search_entry_with_stamp(&big_bin).is_none());
        let mut text_body = String::from("needle_after_binary_rewrite\n");
        text_body.push_str(&"x".repeat(600 * 1024));
        std::fs::write(&big_bin, &text_body).unwrap();
        let (reloaded, _, _) = load_cached_search_entry_with_stamp(&big_bin)
            .expect("rewritten text file must invalidate cached Binary entry");
        assert!(reloaded.starts_with("needle_after_binary_rewrite"));

        // 3. Large UTF-16 LE text file (>512 KB) contains NUL bytes for ASCII but MUST still load.
        let utf16_path = dir.path().join("wide.txt");
        let mut u16_bytes = vec![0xFFu8, 0xFEu8];
        let payload = "utf16_searchable_marker\n".repeat(15_000);
        for unit in payload.encode_utf16() {
            u16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(u16_bytes.len() as u64 > FILE_CACHE_MAX_FILE_BYTES);
        std::fs::write(&utf16_path, &u16_bytes).unwrap();
        let (decoded_u16, _, _) = load_cached_search_entry_with_stamp(&utf16_path)
            .expect("UTF-16 LE text file must not be rejected as binary");
        assert!(decoded_u16.contains("utf16_searchable_marker"));

        // 4. Streaming cached_file_blake3 matches direct blake3::hash.
        let expected_hash = *blake3::hash(&u16_bytes).as_bytes();
        assert_eq!(cached_file_blake3(&utf16_path), Some(expected_hash));
    }

    #[test]
    fn explore_issue2_acceptance_suite() {
        use std::fs;

        let search_token = |root: &Path, token: &str| -> Vec<String> {
            let req = ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: token.into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: Some(false),
                    output_mode: Some(olem_proto::SearchOutputMode::FilesWithMatches),
                    max_results: Some(100),
                }],
                ..Default::default()
            };
            let resp = execute_explore(root, &req).unwrap();
            let ExploreResultItem::Matches { files, .. } = &resp.results[0] else {
                panic!("expected matches, got {:?}", resp.results[0]);
            };
            files.clone()
        };

        // 1. Non-git workspace with .svn, 5000 .venv files (no pyvenv.cfg), IDE dirs,
        //    arbitrary CACHEDIR.TAG dir, [ignore] config, and OS/editor junk files.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn real_fn() { /* NEEDLE_2 */ }\n").unwrap();

        for (rel, body) in [
            (".svn/pristine/app.rs.svn-base", "NEEDLE_2\n"),
            (".idea/workspace.xml", "NEEDLE_2\n"),
            (".vscode/settings.json", "NEEDLE_2\n"),
            (".hg/store/app.rs.i", "NEEDLE_2\n"),
            (".terraform/providers/x.json", "NEEDLE_2\n"),
            (".pytest_cache/v/cache/lastfailed", "NEEDLE_2\n"),
            (".cursor/rules.md", "NEEDLE_2\n"),
            ("CVS/Entries", "NEEDLE_2\n"),
            ("custom_cache/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n"),
            ("custom_cache/blob.txt", "NEEDLE_2\n"),
            ("extra_dir/skip.rs", "NEEDLE_2\n"),
            ("src/auto.gen.rs", "NEEDLE_2\n"),
            (".DS_Store", "NEEDLE_2\n"),
            ("Thumbs.db", "NEEDLE_2\n"),
            ("desktop.ini", "NEEDLE_2\n"),
            ("src/lib.rs~", "NEEDLE_2\n"),
            ("src/lib.rs.orig", "NEEDLE_2\n"),
            ("src/lib.rs.bak", "NEEDLE_2\n"),
            ("src/lib.rs.swp", "NEEDLE_2\n"),
            ("src/.#lib.rs", "NEEDLE_2\n"),
            ("src/#lib.rs#", "NEEDLE_2\n"),
        ] {
            let p = root.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(p, body).unwrap();
        }
        fs::create_dir_all(root.join(".venv/lib")).unwrap();
        for i in 0..5000 {
            fs::write(
                root.join(format!(".venv/lib/site_{i:04}.py")),
                "NEEDLE_2\n",
            )
            .unwrap();
        }
        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::write(
            root.join(".olem/config.toml"),
            "[ignore]\nextra_dirs = [\"extra_dir\"]\nextra_patterns = [\"*.gen.rs\"]\n",
        )
        .unwrap();

        let files = search_token(root, "NEEDLE_2");
        assert_eq!(files, vec!["src/lib.rs".to_string()]);

        // 2. Acceptance #3: git repo with EMPTY .gitignore + Cargo.toml + target/out.txt
        //    must exclude target/out.txt while keeping src/target/mod.rs and src/lib.rs!
        let git_tmp = tempfile::tempdir().unwrap();
        let groot = git_tmp.path();
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(groot)
                .status()
                .unwrap()
                .success()
        );
        fs::write(groot.join(".gitignore"), "").unwrap();
        fs::write(groot.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        fs::create_dir_all(groot.join("target")).unwrap();
        fs::write(groot.join("target/out.txt"), "NEEDLE_3\n").unwrap();
        fs::create_dir_all(groot.join("src/target")).unwrap();
        fs::write(groot.join("src/lib.rs"), "const A: &str = \"NEEDLE_3\";\n").unwrap();
        fs::write(groot.join("src/target/mod.rs"), "const B: &str = \"NEEDLE_3\";\n").unwrap();

        let git_files = search_token(groot, "NEEDLE_3");
        assert!(
            git_files.contains(&"src/lib.rs".to_string())
                && git_files.contains(&"src/target/mod.rs".to_string()),
            "legitimate src/lib.rs and src/target/mod.rs must be returned: {git_files:?}"
        );
        assert!(
            !git_files.iter().any(|f| f.starts_with("target/")),
            "Cargo target/ must be excluded even when .gitignore is empty: {git_files:?}"
        );
    }
}

fn rust_code(text: &str) -> impl Iterator<Item = (usize, u8)> + '_ {
    let bytes = text.as_bytes();
    let (mut i, mut line) = (0, 1);
    std::iter::from_fn(move || {
        while let Some(&c) = bytes.get(i) {
            let start = i;
            i += 1;
            match c {
                b'\n' => {
                    line += 1;
                    continue;
                }
                b'/' if bytes.get(i) == Some(&b'/') => {
                    i += bytes[i..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .unwrap_or(bytes.len() - i);
                    continue;
                }
                b'/' if bytes.get(i) == Some(&b'*') => {
                    i += 1;
                    let mut depth = 1;
                    while depth > 0 && i < bytes.len() {
                        match &bytes[i..] {
                            [b'/', b'*', ..] => {
                                depth += 1;
                                i += 2;
                            }
                            [b'*', b'/', ..] => {
                                depth -= 1;
                                i += 2;
                            }
                            _ => i += 1,
                        }
                    }
                }
                b'r' if matches!(bytes.get(i), Some(b'#' | b'"')) => {
                    let first = i;
                    while bytes.get(i) == Some(&b'#') {
                        i += 1;
                    }
                    if bytes.get(i) != Some(&b'"') {
                        return Some((line, c));
                    }
                    let hashes = &bytes[first..i];
                    i += 1;
                    while i < bytes.len() {
                        i += 1;
                        if bytes[i - 1] == b'"' && bytes[i..].starts_with(hashes) {
                            i += hashes.len();
                            break;
                        }
                    }
                }
                b'"' => {
                    while i < bytes.len() {
                        i += 1;
                        match bytes[i - 1] {
                            b'\\' if i < bytes.len() => i += 1,
                            b'"' => break,
                            _ => {}
                        }
                    }
                }
                b'\'' if bytes.get(i) == Some(&b'\\') => {
                    i = (i + 2).min(bytes.len());
                    while i < bytes.len() && bytes[i] != b'\'' {
                        i += 1;
                    }
                    i = (i + 1).min(bytes.len());
                }
                b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
                _ if c.is_ascii_whitespace() => continue,
                _ => return Some((line, c)),
            }
            line += bytes[start..i].iter().filter(|&&b| b == b'\n').count();
        }
        None
    })
}

fn test_attribute(body: &[u8]) -> bool {
    let name = body.split(|&c| c == b'(').next().unwrap();
    if name == b"test" || name.ends_with(b"::test") || body == b"cfg(test)" {
        return true;
    }
    let Some(args) = body
        .strip_prefix(b"cfg(all(")
        .and_then(|b| b.strip_suffix(b"))"))
    else {
        return false;
    };
    // Only a direct conjunct implies a test build. E.g. any(test, unix)
    // can still select production code.
    let mut depth = 0usize;
    args.split(|&c| {
        match c {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        c == b',' && depth == 0
    })
    .any(|arg| arg == b"test")
}

pub fn is_rust_test_attribute(raw: &str) -> bool {
    if !raw.contains("test") {
        return false;
    }
    let tokens: Vec<_> = rust_code(raw).map(|(_, c)| c).collect();
    matches!(tokens.as_slice(), [b'#', b'[', body @ .., b']'] if test_attribute(body))
}
