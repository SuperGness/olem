mod snapshot;
mod svn;
pub use snapshot::{execute_explore_snapshot_indexed, execute_explore_with_snapshot};

use anyhow::{Context, Result};
use ast_grep_core::Pattern;
use grep_matcher::Matcher;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};
use ignore::overrides::OverrideBuilder;
use olem_proto::binary::ByteReader;
use olem_proto::encoding::{open_regular_file, strip_ansi_sequences};
use olem_proto::git_snapshot::SourceSnapshot;
use olem_proto::{
    DecodedFile, ExploreQuery, ExploreRequest, ExploreResponse, ExploreResultItem, FileOutline,
    GrammarId, SearchMatch, SearchOutputMode,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

use crate::grammars::{AstLang, BUILTIN_GRAMMARS, builtin_slot, parse_tree};
use crate::map::{inspect_walk_root, rel_slash_string, repo_walker};
use crate::outline::{extract_outline, extract_outline_with_tree};
use crate::rank::select_ranked_matches_with_inline_tests;

const DEFAULT_MAX_RESULTS: usize = 50;
const FILE_CACHE_SHARDS: usize = 16;
pub(crate) const FILE_CACHE_MAX_FILE_BYTES: u64 = 512 * 1024;
// Group text separately: a pair of large source files plus their line tables
// can exhaust a 1 MiB shard even when most of the 16 MiB budget is unused.
const TEXT_SHARDS: usize = 4;
const TEXT_ENTRIES_PER_SHARD: usize = 65_536 / TEXT_SHARDS;
const MAX_TEXT_ENTRY_BYTES: usize = 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;
const FILE_HASH_MAX_ENTRIES_PER_SHARD: usize = 8192;
const WALK_CACHE_MAX_ENTRIES: usize = 64;
const WALK_CACHE_MAX_WATCHED_DIRS: usize = 65_536;
const WALK_WATCH_MIN_DIRS: usize = 128;
const TEXT_MATCHER_CACHE_MAX_ENTRIES: usize = 512;
const AST_MATCHER_CACHE_MAX_ENTRIES: usize = 256;
const OUTLINE_CACHE_MAX_PER_SHARD: usize = 32;
const TREE_CACHE_MAX_PER_SHARD: usize = 4;

static WALK_INVALIDATION_EPOCHS: LazyLock<RwLock<HashMap<PathBuf, u64>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

#[inline]
pub(crate) fn current_walk_invalidation_epoch(root: &Path) -> u64 {
    WALK_INVALIDATION_EPOCHS
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .get(root)
        .copied()
        .unwrap_or(1)
}

#[inline]
pub(crate) fn now_monotonic_ms() -> u64 {
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    START.elapsed().as_millis() as u64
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

    pub(crate) fn decode(buf: &mut ByteReader<'_>) -> Option<Self> {
        Some(Self {
            len: buf.u64()?,
            mtime_secs: i64::from_le_bytes(buf.array()?),
            mtime_nanos: buf.u32()?,
            #[cfg(any(unix, windows))]
            ino: buf.u64()?,
            #[cfg(any(unix, windows))]
            ctime_secs: i64::from_le_bytes(buf.array()?),
            #[cfg(any(unix, windows))]
            ctime_nanos: i64::from_le_bytes(buf.array()?),
        })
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
    let (ino, ctime_secs, ctime_nanos) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ino(), meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(windows)]
    let (_, ino, ctime_secs, ctime_nanos) = olem_proto::query_file_os_identity(path)?;
    #[cfg(not(windows))]
    let _ = path;
    Some(FileStamp {
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
        #[cfg(any(unix, windows))]
        ino,
        #[cfg(any(unix, windows))]
        ctime_secs,
        #[cfg(any(unix, windows))]
        ctime_nanos,
    })
}

pub(crate) fn path_stamp(path: &Path) -> Option<FileStamp> {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| file_stamp_from_meta(path, &m))
}

fn path_shard_index(path: &Path, shards: usize) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut hasher);
    hasher.finish() as usize % shards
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

struct FileEntry<T, S> {
    stamp: S,
    byte_len: usize,
    content: T,
    last_access: AtomicU64,
}

struct FileCacheShard<T, S> {
    entries: HashMap<PathBuf, FileEntry<T, S>>,
    total_bytes: usize,
    clock: AtomicU64,
}

struct FileCache<T, S = FileStamp, const N: usize = FILE_CACHE_SHARDS> {
    shards: [RwLock<FileCacheShard<T, S>>; N],
    max_entries: usize,
    keep_on_overflow: usize,
    max_bytes: usize,
}

impl<T: Clone, S: PartialEq, const N: usize> FileCache<T, S, N> {
    fn new(max_entries: usize, keep_on_overflow: usize, max_bytes: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                RwLock::new(FileCacheShard {
                    entries: HashMap::new(),
                    total_bytes: 0,
                    clock: AtomicU64::new(1),
                })
            }),
            max_entries,
            keep_on_overflow,
            max_bytes,
        }
    }

    fn get(&self, path: &Path, stamp: S) -> Option<T> {
        let shard = self.shards[path_shard_index(path, N)].read().ok()?;
        let entry = shard.entries.get(path)?;
        if entry.stamp != stamp {
            return None;
        }
        entry.last_access.store(
            shard.clock.fetch_add(1, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        Some(entry.content.clone())
    }

    fn insert(&self, path: &Path, stamp: S, content: T, byte_len: usize) {
        let Ok(mut shard) = self.shards[path_shard_index(path, N)].write() else {
            return;
        };
        if let Some(old) = shard.entries.remove(path) {
            shard.total_bytes -= old.byte_len;
        }
        if shard.entries.len() >= self.max_entries || shard.total_bytes + byte_len > self.max_bytes
        {
            // Access ticks are unique within a shard. Find the oldest prefix to evict
            // without cloning every path or searching the map again for each victim.
            let mut ages: Vec<_> = shard
                .entries
                .values()
                .map(|entry| (entry.last_access.load(Ordering::Relaxed), entry.byte_len))
                .collect();
            ages.sort_unstable_by_key(|&(tick, _)| tick);
            let budget = (self.max_bytes / 4 * 3).saturating_sub(byte_len);
            let mut cutoff = 0;
            let mut remaining = ages.len();
            for (tick, bytes) in ages {
                if remaining <= self.keep_on_overflow && shard.total_bytes <= budget {
                    break;
                }
                cutoff = tick;
                shard.total_bytes -= bytes;
                remaining -= 1;
            }
            shard
                .entries
                .retain(|_, entry| entry.last_access.load(Ordering::Relaxed) > cutoff);
        }
        let tick = shard.clock.fetch_add(1, Ordering::Relaxed);
        shard.total_bytes += byte_len;
        shard.entries.insert(
            path.to_owned(),
            FileEntry {
                stamp,
                byte_len,
                content,
                last_access: AtomicU64::new(tick),
            },
        );
    }
}

static TEXT_FILES: LazyLock<FileCache<CachedFileContent, FileStamp, TEXT_SHARDS>> =
    LazyLock::new(|| {
        FileCache::new(
            TEXT_ENTRIES_PER_SHARD,
            TEXT_ENTRIES_PER_SHARD * 3 / 4 - 1,
            16 * 1024 * 1024 / TEXT_SHARDS,
        )
    });
static FILE_HASHES: LazyLock<FileCache<[u8; 32]>> = LazyLock::new(|| {
    FileCache::new(
        FILE_HASH_MAX_ENTRIES_PER_SHARD,
        FILE_HASH_MAX_ENTRIES_PER_SHARD * 3 / 4,
        usize::MAX,
    )
});
static FILE_OUTLINES: LazyLock<FileCache<Arc<FileOutline>>> = LazyLock::new(|| {
    FileCache::new(
        OUTLINE_CACHE_MAX_PER_SHARD,
        OUTLINE_CACHE_MAX_PER_SHARD - 1,
        usize::MAX,
    )
});
static FILE_TREES: LazyLock<FileCache<tree_sitter::Tree, (FileStamp, GrammarId)>> =
    LazyLock::new(|| {
        FileCache::new(
            TREE_CACHE_MAX_PER_SHARD,
            TREE_CACHE_MAX_PER_SHARD - 1,
            usize::MAX,
        )
    });

fn build_line_ends(bytes: &[u8]) -> Vec<u32> {
    let mut ends = Vec::with_capacity((bytes.len() / 40 + 2).min(4096));
    ends.extend(memchr::memchr_iter(b'\n', bytes).map(|i| i as u32));
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        ends.push(bytes.len() as u32);
    }
    ends
}

fn load_cached_parsed_tree(
    abs_path: &Path,
    stamp: Option<FileStamp>,
    grammar: GrammarId,
    source: &str,
) -> Option<tree_sitter::Tree> {
    let Some(stamp) = stamp.filter(|_| source.len() as u64 <= FILE_CACHE_MAX_FILE_BYTES) else {
        return parse_tree(grammar, source);
    };
    let version = (stamp, grammar);
    if let Some(tree) = FILE_TREES.get(abs_path, version) {
        return Some(tree);
    }
    let tree = parse_tree(grammar, source)?;
    // Tree-sitter shares immutable nodes when cloning a tree.
    FILE_TREES.insert(abs_path, version, tree.clone(), 0);
    Some(tree)
}

type SearchEntry = (Arc<str>, Option<Arc<[u32]>>, Option<FileStamp>);
type TextMatcherCacheKey = (String, bool, bool, bool);

pub(crate) const MAX_SEARCHABLE_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_MATCH_LINE_BYTES: usize = 512;

fn clip_match_line(line: &str, col_1based: usize) -> String {
    if line.len() <= MAX_MATCH_LINE_BYTES {
        return line.to_string();
    }
    let byte_center = if line.is_ascii() {
        (col_1based - 1).min(line.len())
    } else {
        line.char_indices()
            .nth(col_1based - 1)
            .map_or(line.len(), |(idx, _)| idx)
    };
    let half = MAX_MATCH_LINE_BYTES / 2;
    let start = line.floor_char_boundary(byte_center.saturating_sub(half));
    let end = line.floor_char_boundary(start + MAX_MATCH_LINE_BYTES);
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

fn decode_file_bytes_owned(bytes: Vec<u8>) -> Option<String> {
    if bytes.len() > MAX_SEARCHABLE_FILE_BYTES {
        return None;
    }
    // Reuse the input allocation for ordinary UTF-8. All other encodings must
    // use exactly the same decoder as the trigram index.
    if bytes.starts_with(b"\xEF\xBB\xBF")
        || bytes.starts_with(b"\xFF\xFE")
        || bytes.starts_with(b"\xFE\xFF")
    {
        return decode_file_bytes_cow(&bytes).map(std::borrow::Cow::into_owned);
    }
    match String::from_utf8(bytes) {
        Ok(text) => (!text.contains('\0')).then_some(text),
        Err(e) => decode_file_bytes_cow(e.as_bytes()).map(std::borrow::Cow::into_owned),
    }
}

pub(crate) fn try_load_search_text(abs_path: &Path) -> std::io::Result<Option<Arc<str>>> {
    Ok(load_cached_search_entry_with_stamp(abs_path)?.map(|(text, _, _)| text))
}

#[cfg(test)]
pub(crate) fn load_cached_search_text(abs_path: &Path) -> Option<Arc<str>> {
    match try_load_search_text(abs_path) {
        Ok(entry) => entry,
        Err(error) => {
            olem_proto::log_daemon_event(
                "warn",
                "search_file_read_failed",
                &format!("stage=read path={} error={error}", abs_path.display()),
            );
            None
        }
    }
}

#[inline]
fn head_indicates_binary(head: &[u8]) -> bool {
    let utf16_bom = head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]);
    !utf16_bom && memchr::memchr(0, head).is_some()
}

fn record_binary(abs_path: &Path, stamp: Option<FileStamp>) {
    olem_proto::record_disk_skip_binary();
    if let Some(stamp) = stamp {
        TEXT_FILES.insert(abs_path, stamp, CachedFileContent::Binary, 0);
    }
}

/// Checks whether a `> FILE_CACHE_MAX_FILE_BYTES` file is binary by consulting the stamp-validated
/// binary cache first and otherwise sniffing only the leading `BINARY_SNIFF_BYTES` (8 KB).
pub(crate) fn is_large_file_known_binary_head(abs_path: &Path, stamp: Option<FileStamp>) -> bool {
    if let Some(entry) = stamp.and_then(|s| TEXT_FILES.get(abs_path, s)) {
        let binary = matches!(entry, CachedFileContent::Binary);
        if binary {
            olem_proto::record_disk_skip_binary();
        }
        return binary;
    }
    let Ok((file, meta)) = open_regular_file(abs_path) else {
        return false;
    };
    let mut head = Vec::with_capacity(BINARY_SNIFF_BYTES);
    if file
        .take(BINARY_SNIFF_BYTES as u64)
        .read_to_end(&mut head)
        .is_err()
    {
        return false;
    }
    olem_proto::record_disk_read(head.len() as u64);
    if head_indicates_binary(&head) {
        record_binary(abs_path, file_stamp_from_meta(abs_path, &meta));
        return true;
    }
    false
}

fn load_cached_search_entry_with_stamp(abs_path: &Path) -> std::io::Result<Option<SearchEntry>> {
    load_search_entry_with_meta(abs_path, std::fs::metadata(abs_path)?)
}

pub(crate) fn load_search_entry_with_meta(
    abs_path: &Path,
    meta: std::fs::Metadata,
) -> std::io::Result<Option<SearchEntry>> {
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > MAX_SEARCHABLE_FILE_BYTES as u64 {
        olem_proto::record_disk_skip_oversize();
        return Ok(None);
    }
    let stamp = file_stamp_from_meta(abs_path, &meta);
    if let Some(entry) = stamp.and_then(|s| TEXT_FILES.get(abs_path, s)) {
        return Ok(match entry {
            CachedFileContent::Text(text, ends) => Some((text, Some(ends), stamp)),
            CachedFileContent::Binary => {
                olem_proto::record_disk_skip_binary();
                None
            }
        });
    }

    let (mut file, opened) = open_regular_file(abs_path)?;
    let stamp = file_stamp_from_meta(abs_path, &opened);
    let len = opened.len().min(MAX_SEARCHABLE_FILE_BYTES as u64) as usize;
    let mut bytes = Vec::with_capacity(if opened.len() <= FILE_CACHE_MAX_FILE_BYTES {
        len
    } else {
        BINARY_SNIFF_BYTES
    });
    if opened.len() > FILE_CACHE_MAX_FILE_BYTES {
        (&mut file)
            .take(BINARY_SNIFF_BYTES as u64)
            .read_to_end(&mut bytes)?;
        if head_indicates_binary(&bytes) {
            olem_proto::record_disk_read(bytes.len() as u64);
            record_binary(abs_path, stamp);
            return Ok(None);
        }
    }
    bytes.reserve_exact(len.saturating_sub(bytes.len()));
    file.take((MAX_SEARCHABLE_FILE_BYTES + 1 - bytes.len()) as u64)
        .read_to_end(&mut bytes)?;
    olem_proto::record_disk_read(bytes.len() as u64);
    if bytes.len() > MAX_SEARCHABLE_FILE_BYTES {
        olem_proto::record_disk_skip_oversize();
        return Ok(None);
    }
    let Some(text) = decode_file_bytes_owned(bytes) else {
        record_binary(abs_path, stamp);
        return Ok(None);
    };
    Ok(Some(search_text_entry(
        abs_path,
        stamp,
        opened.len() <= FILE_CACHE_MAX_FILE_BYTES,
        text,
    )))
}

fn search_text_entry(
    abs_path: &Path,
    stamp: Option<FileStamp>,
    cacheable: bool,
    text: String,
) -> SearchEntry {
    let text: Arc<str> = Arc::from(text);
    let ends = cacheable.then(|| Arc::<[u32]>::from(build_line_ends(text.as_bytes())));
    if let (Some(st), Some(ends)) = (stamp, &ends) {
        let byte_len = text.len() + std::mem::size_of_val(&**ends);
        if byte_len <= MAX_TEXT_ENTRY_BYTES {
            TEXT_FILES.insert(
                abs_path,
                st,
                CachedFileContent::Text(Arc::clone(&text), Arc::clone(ends)),
                byte_len,
            );
        }
    }
    (text, ends, stamp)
}

/// Computes BLAKE3 hash of `abs_path`, reusing a metadata-validated cache when live filesystem
/// `(mtime, ctime, ino, len)` matches identically.
pub(crate) fn cached_file_blake3(abs_path: &Path, parser_input: bool) -> Result<[u8; 32]> {
    let context = || format!("stage=semantic_hash path={}", abs_path.display());
    let meta = std::fs::metadata(abs_path).with_context(context)?;
    cached_file_blake3_with_meta(abs_path, &meta, parser_input)
}

pub(crate) fn cached_file_blake3_with_meta(
    abs_path: &Path,
    meta: &std::fs::Metadata,
    parser_input: bool,
) -> Result<[u8; 32]> {
    let context = || format!("stage=semantic_hash path={}", abs_path.display());
    let stamp = file_stamp_from_meta(abs_path, meta);
    if let Some(hash) = stamp.and_then(|s| FILE_HASHES.get(abs_path, s)) {
        return Ok(hash);
    }
    let (mut file, opened) = open_regular_file(abs_path).with_context(context)?;
    let stamp = file_stamp_from_meta(abs_path, &opened);
    let mut hasher = blake3::Hasher::new();
    if parser_input && stamp.is_some() && opened.len() <= FILE_CACHE_MAX_FILE_BYTES {
        // 摘要始终以原始字节为准。解析器随后按文件版本取回解码文本并核对摘要。
        let mut bytes = Vec::with_capacity(opened.len() as usize);
        (&mut file)
            .take(FILE_CACHE_MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(context)?;
        hasher.update(&bytes);
        if bytes.len() as u64 > FILE_CACHE_MAX_FILE_BYTES {
            hasher.update_reader(file).with_context(context)?;
        } else if let Some(text) = decode_file_bytes_owned(bytes) {
            search_text_entry(abs_path, stamp, true, text);
        }
    } else {
        hasher.update_reader(file).with_context(context)?;
    }
    olem_proto::record_disk_read(hasher.count());
    let hash = *hasher.finalize().as_bytes();
    if let Some(stamp) = stamp {
        FILE_HASHES.insert(abs_path, stamp, hash, 0);
    }
    Ok(hash)
}

struct CachedWalkEntry {
    watched_dirs: Vec<(PathBuf, FileStamp)>,
    watched_ignores: Vec<(PathBuf, Option<FileStamp>)>,
    files: Arc<Vec<WalkedFileEntry>>,
    redacted_paths: Vec<String>,
    watch_seq: AtomicU64,
    watch_start_failed: bool,
    verified_epoch: AtomicU64,
}

type WalkCacheKey = (PathBuf, Option<String>);

static WALK_CACHE: LazyLock<RwLock<HashMap<WalkCacheKey, Arc<CachedWalkEntry>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// A small worktree may deliberately use directory checks without requesting a watcher.
pub(crate) fn watcher_issue(canon_root: &Path) -> Option<olem_proto::WatcherIssue> {
    use olem_proto::WatcherIssue;
    if crate::fswatch::watcher_disabled() {
        return Some(WatcherIssue::Disabled);
    }
    match crate::fswatch::root_watcher_health(canon_root) {
        Some(true) => None,
        Some(false) => Some(WatcherIssue::Stopped),
        None => WALK_CACHE
            .read()
            .ok()?
            .get(&(canon_root.to_owned(), None))?
            .watch_start_failed
            .then_some(WatcherIssue::Unavailable),
    }
}

fn is_walk_entry_fresh(canon_root: &Path, is_root_walk: bool, entry: &CachedWalkEntry) -> bool {
    let cur_epoch = current_walk_invalidation_epoch(canon_root);
    // Observe before stat. Events arriving while directories are inspected must
    // still be visible on the next walk.
    let mut checkpoint = None;
    if is_root_walk && entry.watched_dirs.len() >= WALK_WATCH_MIN_DIRS {
        use crate::fswatch::WatchDelta;
        let delta =
            crate::fswatch::query_watch_delta(canon_root, entry.watch_seq.load(Ordering::Relaxed));
        checkpoint = delta.sequence();
        let current = entry.verified_epoch.load(Ordering::Acquire) == cur_epoch;
        if let WatchDelta::Events { latest_seq, events } = delta {
            if events.iter().any(|e| e.is_ignore_file || e.is_structural) {
                return false;
            }
            if current {
                entry.watch_seq.store(latest_seq, Ordering::Relaxed);
                return true;
            }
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
    if let Some(seq) = checkpoint {
        entry.watch_seq.store(seq, Ordering::Relaxed);
    }
    entry.verified_epoch.store(cur_epoch, Ordering::Release);
    true
}

pub fn invalidate_walk_cache_for_root(root: &Path) {
    // Check directory and file stamps on the next access, even if a native
    // notification for the completed write has not reached this process yet.
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut epochs = WALK_INVALIDATION_EPOCHS
        .write()
        .unwrap_or_else(|error| error.into_inner());
    let next = epochs.get(&root).copied().unwrap_or(1).saturating_add(1);
    epochs.insert(root, next);
}

pub use olem_proto::is_sensitive_path;

/// Executes a batched `ExploreRequest` (up to 20 queries + up to 40 outlines) concurrently,
/// sharing directory walks & file reads across same-scope queries and bounding Top-K match memory.
pub fn execute_explore(root: &Path, request: &ExploreRequest) -> Result<ExploreResponse> {
    execute_explore_cancellable(root, request, None, None)
}

/// The sandbox supplies both its cancellation flag and its absolute execution deadline.
pub fn execute_explore_cancellable(
    root: &Path,
    request: &ExploreRequest,
    cancel: Option<&AtomicBool>,
    deadline: Option<std::time::Instant>,
) -> Result<ExploreResponse> {
    if let Some(reference) = request.snapshot_ref() {
        check_scan(cancel)?;
        let paths = olem_proto::git_snapshot::request_paths(
            &request.queries,
            request.checked_outline_paths()?.map(String::as_str),
        );
        let snapshot = SourceSnapshot::open_ref(root, reference, &paths)?;
        return execute_explore_with_snapshot(root, request, &snapshot, cancel, deadline);
    }
    let all_outline_paths: Vec<_> = request.checked_outline_paths()?.collect();
    let mut resp = run_queries(
        root,
        request.queries.iter().enumerate(),
        cancel,
        None,
        deadline,
    )?;

    if !all_outline_paths.is_empty() {
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        enum ReadOutline {
            File(FileOutline),
            Redacted(String),
            Unavailable(String),
            Interrupted,
        }
        let items: Vec<_> = all_outline_paths
            .into_par_iter()
            .map(|rel| {
                if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
                    || deadline.is_some_and(|end| std::time::Instant::now() >= end)
                {
                    return ReadOutline::Interrupted;
                }
                let Some(full) = resolve_safe_path_with_canon(&canon_root, rel) else {
                    return ReadOutline::Unavailable(rel.clone());
                };
                if is_sensitive_path(&full) {
                    return ReadOutline::Redacted(rel.clone());
                }
                if let Ok(meta) = std::fs::metadata(&full)
                    && meta.is_file()
                    && let Some(stamp) = file_stamp_from_meta(&full, &meta)
                    && let Some(outline) = FILE_OUTLINES.get(&full, stamp)
                {
                    let mut cached = (*outline).clone();
                    if cached.path != *rel {
                        cached.path = rel.clone();
                    }
                    return ReadOutline::File(cached);
                }
                let (bytes, meta) = match olem_proto::read_regular_file_with_metadata(&full) {
                    Ok(pair) => pair,
                    Err(err) => return ReadOutline::Unavailable(format!("{rel} ({err})")),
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
                if let Some(stamp) = stamp {
                    FILE_OUTLINES.insert(&full, stamp, Arc::new(outline.clone()), 0);
                }
                ReadOutline::File(outline)
            })
            .collect();
        let (mut outlines, mut problems) = (Vec::new(), Vec::new());
        for item in items {
            match item {
                ReadOutline::File(outline) => outlines.push(outline),
                ReadOutline::Redacted(path) => resp.redacted_paths.push(path),
                ReadOutline::Unavailable(error) => problems.push(error),
                ReadOutline::Interrupted => anyhow::bail!("explore scan cancelled"),
            }
        }
        resp.results.push(ExploreResultItem::Outlines { outlines });
        resp.report_unavailable_outlines(&problems);
        resp.redacted_paths.sort();
        resp.redacted_paths.dedup();
    }

    Ok(resp)
}

enum CompiledMatcher<'q> {
    PlainLiteral(memchr::memmem::Finder<'q>),
    Text {
        matcher: RegexMatcher,
        search_whole_file: bool,
        fixed_strings: bool,
        case_sensitive: bool,
    },
    Ast(Arc<AstMatcher>),
}

struct CompiledQuery<'q> {
    query_index: usize,
    pattern_raw: &'q str,
    max_results: usize,
    result_cap: usize,
    output_mode: SearchOutputMode,
    matcher: CompiledMatcher<'q>,
}

#[derive(Default)]
struct PerQueryFileHits {
    count: usize,
    spans: Vec<InlineMatchSpan>,
}
#[derive(Clone)]
pub(crate) struct WalkedFileEntry {
    pub(crate) abs_path: PathBuf,
    pub(crate) rel_path: String,
    pub(crate) grammar: GrammarId,
}

fn check_scan(cancel: Option<&AtomicBool>) -> Result<()> {
    anyhow::ensure!(
        !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
        "explore scan cancelled"
    );
    Ok(())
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
    run_queries(
        root,
        indexed_queries.iter().map(|(i, q)| (*i, q)),
        cancel,
        None,
        None,
    )
}

#[derive(Default)]
struct QueryGroup<'q> {
    text: Vec<CompiledQuery<'q>>,
    names: Vec<FileQuery<'q>>,
}

fn run_queries<'q>(
    root: &Path,
    queries: impl ExactSizeIterator<Item = (usize, &'q ExploreQuery)>,
    cancel: Option<&AtomicBool>,
    snapshot: Option<&SourceSnapshot>,
    worker_deadline: Option<std::time::Instant>,
) -> Result<ExploreResponse> {
    check_scan(cancel)?;
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let redacted_paths = Mutex::new(Vec::new());
    let mut results = Vec::with_capacity(queries.len());
    let mut groups = BTreeMap::<_, QueryGroup>::new();
    let mut git_queries = Vec::new();
    for (idx, query) in queries {
        let (pattern, path, glob, cap, output_mode, matcher) = match query {
            ExploreQuery::Lexical {
                pattern,
                path,
                glob,
                case_sensitive,
                word,
                output_mode,
                max_results,
            }
            | ExploreQuery::Regex {
                pattern,
                path,
                glob,
                case_sensitive,
                word,
                output_mode,
                max_results,
            } => {
                let fixed_strings = matches!(query, ExploreQuery::Lexical { .. });
                let case_sensitive = case_sensitive
                    .unwrap_or_else(|| fixed_strings || pattern.chars().any(char::is_uppercase));
                let word = word.unwrap_or(false);
                let matcher = if fixed_strings
                    && case_sensitive
                    && !word
                    && !pattern.is_empty()
                    && !pattern.contains(['\n', '\r'])
                {
                    Ok(CompiledMatcher::PlainLiteral(memchr::memmem::Finder::new(
                        pattern,
                    )))
                } else {
                    compile_text_matcher(pattern, fixed_strings, case_sensitive, word).map(
                        |matcher| CompiledMatcher::Text {
                            matcher,
                            search_whole_file: fixed_strings
                                || (!pattern.contains(r"\A") && !pattern.contains(r"\z")),
                            fixed_strings,
                            case_sensitive,
                        },
                    )
                };
                (pattern, path, glob, max_results, *output_mode, matcher)
            }
            ExploreQuery::Ast {
                pattern,
                lang,
                path,
                glob,
                max_results,
            } => (
                pattern,
                path,
                glob,
                max_results,
                None,
                compile_ast_matcher(pattern, lang.as_deref()).map(CompiledMatcher::Ast),
            ),
            ExploreQuery::Svn { args } => {
                anyhow::ensure!(
                    snapshot.is_none(),
                    "run SVN commands separately from snapshot queries"
                );
                check_scan(cancel)?;
                anyhow::ensure!(
                    worker_deadline.is_none_or(|end| std::time::Instant::now() < end),
                    "explore scan cancelled"
                );
                results.push(match svn::query(&canon_root, args, &redacted_paths) {
                    Ok(output) => ExploreResultItem::Svn {
                        query_index: idx,
                        args: args.clone(),
                        output,
                    },
                    Err(err) => ExploreResultItem::Error {
                        query_index: idx,
                        message: format!("{err:#}"),
                    },
                });
                continue;
            }
            ExploreQuery::Git { args } => {
                git_queries.push((idx, args.as_str()));
                continue;
            }
            ExploreQuery::Files {
                pattern,
                path,
                glob,
                max_results,
            } => {
                let (scope, matcher) = filename_filter(pattern.trim(), glob.as_deref());
                groups
                    .entry((path.as_deref(), scope))
                    .or_default()
                    .names
                    .push(FileQuery {
                        index: idx,
                        pattern,
                        matcher,
                        cap: max_results.unwrap_or(DEFAULT_MAX_RESULTS).clamp(1, 200),
                    });
                continue;
            }
            ExploreQuery::Outline { .. } | ExploreQuery::Spill { .. } => continue,
        };
        let result_cap = cap.unwrap_or(DEFAULT_MAX_RESULTS);
        match matcher {
            Ok(matcher) => groups
                .entry((path.as_deref(), glob.as_deref()))
                .or_default()
                .text
                .push(CompiledQuery {
                    query_index: idx,
                    pattern_raw: pattern,
                    max_results: scan_cap(result_cap, output_mode),
                    result_cap,
                    output_mode: output_mode.unwrap_or_default(),
                    matcher,
                }),
            Err(message) => results.push(ExploreResultItem::Error {
                query_index: idx,
                message,
            }),
        }
    }
    anyhow::ensure!(
        snapshot.is_none() || git_queries.is_empty(),
        "run Git commands separately from git_ref searches"
    );

    if !git_queries.is_empty() && olem_proto::discover_repo_fast(&canon_root).is_git_repo {
        snapshot::show_files(&canon_root, &mut git_queries, &mut results, cancel)?;
    }
    let run_git = |(query_index, args): (usize, &str)| match execute_readonly_git(
        &canon_root,
        args,
        &redacted_paths,
    ) {
        Ok(output) => ExploreResultItem::Git {
            query_index,
            args: args.to_owned(),
            output,
            file: None,
        },
        Err(message) => ExploreResultItem::Error {
            query_index,
            message,
        },
    };
    // A standalone Code Mode worker shares four Windows Job slots with its
    // children. Git for Windows can use both a launcher and the Git process.
    // Keep daemon batches parallel and check the worker budget between commands.
    let limited_worker = cfg!(windows) && worker_deadline.is_some();
    if limited_worker || (groups.is_empty() && git_queries.len() == 1) {
        for job in git_queries.drain(..) {
            check_scan(cancel)?;
            anyhow::ensure!(
                worker_deadline.is_none_or(|end| std::time::Instant::now() < end),
                "explore scan cancelled"
            );
            results.push(run_git(job));
        }
    }
    if !git_queries.is_empty() || !groups.is_empty() {
        std::thread::scope(|scope| -> Result<()> {
            let workers: Vec<_> = git_queries
                .into_iter()
                .map(|job| (job.0, scope.spawn(move || run_git(job))))
                .collect();
            for ((path, glob), group) in groups {
                check_scan(cancel)?;
                let error = |index, message| ExploreResultItem::Error {
                    query_index: index,
                    message,
                };
                let selection = match snapshot {
                    Some(tree) => {
                        snapshot::scope(&canon_root, tree, path, glob, &redacted_paths, cancel)
                    }
                    None => collect_walk_files(&canon_root, path, glob, &redacted_paths, cancel),
                };
                let matches = match selection {
                    Ok(scope) => {
                        match_filenames(&canon_root, &scope, group.names, &mut results, cancel)?;
                        if group.text.is_empty() {
                            continue;
                        }
                        execute_query_group_single_pass(
                            &canon_root,
                            &scope,
                            path.is_none(),
                            &group.text,
                            cancel,
                            snapshot,
                        )
                    }
                    Err(err) => {
                        for query in group.names {
                            results.push(error(query.index, err.to_string()));
                        }
                        Err(err)
                    }
                };
                match matches {
                    Ok(items) => results.extend(items),
                    Err(err) => {
                        check_scan(cancel)?;
                        for query in group.text {
                            results.push(error(query.query_index, format!("{err:#}")));
                        }
                    }
                }
            }
            for (query_index, worker) in workers {
                results.push(worker.join().unwrap_or_else(|_| ExploreResultItem::Error {
                    query_index,
                    message: format!("stage=git_search query={query_index}: worker panicked"),
                }));
            }
            check_scan(cancel)
        })?;
    }
    results.sort_by_key(ExploreResultItem::query_index);
    let mut redacted = redacted_paths
        .into_inner()
        .map_err(|_| anyhow::anyhow!("stage=search_redaction path collection failed"))?;
    redacted.sort();
    redacted.dedup();

    let mut response = ExploreResponse {
        results,
        redacted_paths: redacted,
        ..Default::default()
    };
    if let Some(tree) = snapshot {
        tree.set_revision(&mut response);
    }
    Ok(response)
}

fn pattern_enables_dotall(pattern: &str) -> bool {
    use regex_syntax::ast::{Ast, Flag, Flags, FlagsItemKind, parse::Parser};

    fn flags_enable_dotall(flags: &Flags) -> bool {
        let mut enabled = false;
        let mut negated = false;
        for item in &flags.items {
            match item.kind {
                FlagsItemKind::Negation => negated = true,
                FlagsItemKind::Flag(Flag::DotMatchesNewLine) => enabled = !negated,
                _ => {}
            }
        }
        enabled
    }

    fn ast_has_dotall(ast: &Ast) -> bool {
        match ast {
            Ast::Flags(set) => flags_enable_dotall(&set.flags),
            Ast::Group(g) => {
                matches!(&g.kind, regex_syntax::ast::GroupKind::NonCapturing(f) if flags_enable_dotall(f))
                    || ast_has_dotall(&g.ast)
            }
            Ast::Concat(c) => c.asts.iter().any(ast_has_dotall),
            Ast::Alternation(a) => a.asts.iter().any(ast_has_dotall),
            Ast::Repetition(r) => ast_has_dotall(&r.ast),
            _ => false,
        }
    }

    Parser::new().parse(pattern).is_ok_and(|ast| ast_has_dotall(&ast))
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
            || pattern_enables_dotall(pattern));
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

/// Scan a large file once without storing every line boundary. Only displayed
/// matches need a line number. Keep the indexed path for complex regexes.
fn unindexed_text_hits(query: &CompiledQuery, text: &str) -> PerQueryFileHits {
    let bytes = text.as_bytes();
    if let CompiledMatcher::Text {
        matcher,
        search_whole_file,
        ..
    } = &query.matcher
        && (!search_whole_file || matches_newlines(matcher))
    {
        return text_hits(query, text, &build_line_ends(bytes));
    }
    let mut hits = PerQueryFileHits::default();
    let mut cursor = 0;
    let mut line = 0;
    while cursor < bytes.len() {
        let found = match &query.matcher {
            CompiledMatcher::PlainLiteral(finder) => finder.find(&bytes[cursor..]),
            CompiledMatcher::Text { matcher, .. } => {
                matcher.find(&bytes[cursor..]).unwrap().map(|m| m.start())
            }
            CompiledMatcher::Ast(_) => unreachable!(),
        };
        let Some(offset) = found else { break };
        let pos = cursor + offset;
        if pos == bytes.len() && bytes.ends_with(b"\n") {
            break;
        }
        hits.count += 1;
        let end = memchr::memchr(b'\n', &bytes[pos..]).map_or(bytes.len(), |i| pos + i);
        if query.output_mode == SearchOutputMode::Content && hits.count <= query.max_results {
            let skipped = &bytes[cursor..pos];
            line += memchr::memchr_iter(b'\n', skipped).count();
            let start = memchr::memrchr(b'\n', skipped).map_or(cursor, |i| cursor + i + 1);
            hits.spans
                .push(text_span(query, text, line, start, end, pos));
            line += 1;
        }
        cursor = end + 1;
    }
    hits
}

fn matches_newlines(matcher: &RegexMatcher) -> bool {
    matcher.line_terminator().is_none()
        && !matcher
            .non_matching_bytes()
            .is_some_and(|b| b.contains(b'\n'))
}

fn text_span(
    query: &CompiledQuery,
    text: &str,
    line: usize,
    start: usize,
    end: usize,
    pos: usize,
) -> InlineMatchSpan {
    let raw = &text[start..end];
    let raw = match query.matcher {
        CompiledMatcher::Text {
            search_whole_file: true,
            ..
        } => raw.trim_end_matches('\r'),
        CompiledMatcher::Text { .. } if end == text.len() => raw,
        _ => raw.strip_suffix('\r').unwrap_or(raw),
    };
    // Byte-mode regexes can start inside a UTF-8 character.
    let prefix = &raw[..raw.floor_char_boundary((pos - start).min(raw.len()))];
    InlineMatchSpan {
        line: (line + 1) as u32,
        col: (prefix.chars().count() + 1) as u32,
        start: start as u32,
        end: (start + raw.len()) as u32,
    }
}

/// The line index is shared by literal and regex searches. Count once per
/// matching line and jump directly to the next line, even in minified files.
fn text_hits(query: &CompiledQuery, text: &str, ends: &[u32]) -> PerQueryFileHits {
    let mut hits = PerQueryFileHits::default();
    let span_limit = if query.output_mode == SearchOutputMode::Content {
        query.max_results
    } else {
        0
    };
    let mut capture = |line: usize, pos: usize| {
        let start = if line == 0 {
            0
        } else {
            ends[line - 1] as usize + 1
        };
        let end = ends[line] as usize;
        hits.spans
            .push(text_span(query, text, line, start, end, pos));
    };
    if let CompiledMatcher::Text {
        matcher,
        search_whole_file: false,
        ..
    } = &query.matcher
    {
        // Explicit \A and \z apply to each input line.
        let mut start = 0;
        for (line, raw) in text.lines().enumerate() {
            if let Some(m) = matcher.find(raw.as_bytes()).unwrap() {
                hits.count += 1;
                if hits.count <= span_limit {
                    capture(line, start + m.start());
                }
            }
            start = ends[line] as usize + 1;
        }
        return hits;
    }
    let multiline = matches!(&query.matcher, CompiledMatcher::Text { matcher, .. } if matches_newlines(matcher));
    let mut cursor = 0;
    let mut line = 0;
    let mut previous_end = None;
    while cursor < text.len() {
        let pos = match &query.matcher {
            CompiledMatcher::PlainLiteral(finder) => {
                let Some(i) = finder.find(&text.as_bytes()[cursor..]) else {
                    break;
                };
                cursor + i
            }
            CompiledMatcher::Text { matcher, .. } => {
                // Word-boundary assertions see only the remaining slice.
                let Some(m) = matcher.find(&text.as_bytes()[cursor..]).unwrap() else {
                    break;
                };
                let pos = cursor + m.start();
                cursor += m.end().max(m.start() + 1);
                pos
            }
            CompiledMatcher::Ast(_) => unreachable!(),
        };
        if ends[line] < pos as u32 {
            line += ends[line..].partition_point(|&e| e < pos as u32);
            if line == ends.len() {
                break;
            }
        }
        if previous_end.is_none_or(|last| line > last) {
            hits.count += 1;
            if hits.count <= span_limit {
                capture(line, pos);
            }
        }
        if multiline {
            // Overlapping multiline ranges sharing a line form one output block,
            // while adjacent non-overlapping matches on consecutive lines stay distinct.
            let last = (cursor - 1) as u32;
            previous_end = Some(line + ends[line..].partition_point(|&e| e < last));
        } else {
            cursor = ends[line] as usize + 1;
            line += 1;
        }
    }
    hits
}

/// Extracts a plain `git show <revision>:<path>` source-file request for snapshot routing.
/// Flags, index stages, pathspec magic, and empty paths are deliberately excluded.
pub fn git_show_file(raw_args: &str) -> Option<(String, String)> {
    let parsed = split_vcs_args(raw_args).ok()?;
    let [cmd, operand] = parsed.as_slice() else {
        return None;
    };
    if cmd != "show" || operand.starts_with(['-', ':']) {
        return None;
    }
    let (reference, path) = operand.split_once(':')?;
    let path = olem_proto::git_snapshot::normalize_path(path).ok()?;
    (!path.is_empty()).then(|| (reference.to_owned(), path))
}

fn split_vcs_args(raw: &str) -> std::result::Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (Some('"'), '\\') => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in command arguments".to_string());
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
    olem_proto::git_snapshot::is_sensitive_git_path(trimmed)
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

fn scrub_check_ignore_output(raw: &str, redacted_paths: &Mutex<Vec<String>>) -> (String, bool) {
    let de_ansi = strip_ansi_sequences(raw);
    let mut out = String::with_capacity(de_ansi.len());
    let mut redacted = false;
    for line in de_ansi.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let candidate = trimmed
            .rsplit_once('\t')
            .map_or(trimmed, |(_, path)| path)
            .trim();
        if !candidate.is_empty() && is_sensitive_git_rel_path(candidate) {
            record_redacted_git_path(redacted_paths, candidate);
            redacted = true;
            continue;
        }
        out.push_str(line);
    }
    (out, redacted)
}

/// Arguments left after consuming all options and their values.
#[derive(Clone, Copy)]
struct GitOperand {
    index: usize,
    after_separator: bool,
}

impl GitOperand {
    // A revision carries its own path. Return that path to the subrepo router.
    fn validate<'a>(
        self,
        root: &Path,
        args: &'a [String],
        redacted: &Mutex<Vec<String>>,
    ) -> Result<Option<&'a str>, String> {
        let token = args[self.index].as_str();
        let check_ignore = args[0] == "check-ignore";
        let revision = if self.after_separator {
            None
        } else {
            extract_git_colon_path(token)
        };
        let path = revision.unwrap_or(token);
        if has_unsafe_git_path_escape(path, self.after_separator || revision.is_some()) {
            return Err(if revision.is_some() {
                format!("disallowed path escape in git revision '{token}'")
            } else {
                format!("disallowed out-of-workspace path '{token}' in read-only git query")
            });
        }
        if (revision.is_some() || !check_ignore) && is_sensitive_git_rel_path(path) {
            record_redacted_git_path(redacted, path);
            return Err(format!(
                "git query blocked by sensitivity policy: sensitive path '{path}'"
            ));
        }
        if revision.is_none()
            && (self.after_separator || check_ignore)
            && root.join(path).exists()
            && resolve_safe_path_with_canon(root, path).is_none()
        {
            return Err(format!("path '{path}' resolves outside workspace root"));
        }
        Ok(revision)
    }
}

fn reject_git_blobs(root: &Path, specs: &[&str]) -> Result<(), String> {
    if specs.is_empty() {
        return Ok(());
    }
    if specs.iter().any(|s| s.contains(['\n', '\r'])) {
        return Err("disallowed newline in git revision spec".to_string());
    }
    let input = format!("{}\n", specs.join("\n"));
    let out = olem_proto::proc_exec::run_bounded(
        olem_proto::git::git_command(root).args([
            "--no-pager",
            "cat-file",
            "--batch-check=%(objecttype)",
        ]),
        std::time::Duration::from_secs(5),
        64 * 1024,
        Some(input.into_bytes()),
    )
    .map_err(|e| format!("git cat-file could not check revision types: {e}"))?;
    if out.timed_out || !out.success || out.truncated_bytes > 0 {
        return Err(format!(
            "git cat-file could not check revision types (exit={}, timed_out={}, truncated_bytes={})",
            out.exit_code, out.timed_out, out.truncated_bytes
        ));
    }
    let output = String::from_utf8_lossy(&out.stdout);
    let mut types = output.lines();
    for spec in specs {
        match types.next() {
            Some("blob") => {
                let suffix = if spec.ends_with(':') { "" } else { " by hash" };
                return Err(format!(
                    "git query blocked by sensitivity policy: direct blob object access{suffix} is disallowed"
                ));
            }
            Some("tree" | "commit" | "tag") => {}
            Some(line) if line.ends_with(" missing") || line.ends_with(" ambiguous") => {}
            _ => return Err("git cat-file returned incomplete or invalid revision types".into()),
        }
    }
    Ok(())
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

type GitValueTable = &'static [(&'static str, GitEqValue)];

#[derive(Default)]
struct GitOptSpec {
    flags: &'static [&'static [&'static str]],
    eq: &'static [GitValueTable],
    attached: &'static [GitValueTable],
    bare_number: bool,
    next: GitValueTable,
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
const GIT_DIFF_EQ: GitValueTable = &[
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
const GIT_DIFF_ATTACHED: GitValueTable = &[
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
const GIT_LOG_EQ: GitValueTable = &[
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
const GIT_LOG_ATTACHED: GitValueTable = &[
    ("-n", GitEqValue::Digits),
    ("-S", GitEqValue::Any),
    ("-G", GitEqValue::Any),
];
const GIT_LOG_NEXT: GitValueTable = &[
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
const GIT_BLAME_EQ: GitValueTable = &[
    ("--date=", GitEqValue::Any),
    ("--abbrev=", GitEqValue::Digits),
    ("--since=", GitEqValue::Any),
];
const GIT_BLAME_ATTACHED: GitValueTable = &[("-M", GitEqValue::DigitsPercent)];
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
const GIT_STATUS_EQ: GitValueTable = &[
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
const GIT_REV_PARSE_EQ: GitValueTable = &[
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
const GIT_LS_FILES_EQ: GitValueTable = &[
    ("--abbrev=", GitEqValue::Digits),
    ("--exclude=", GitEqValue::Any),
];
const GIT_LS_FILES_NEXT: GitValueTable = &[("-x", GitEqValue::Any)];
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
const GIT_LS_TREE_EQ: GitValueTable = &[("--abbrev=", GitEqValue::Digits)];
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
            flags: &[GIT_DIFF_FLAGS, &["--check"]],
            eq: &[GIT_DIFF_EQ],
            attached: &[GIT_DIFF_ATTACHED],
            ..Default::default()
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
            line_range: true,
            ..Default::default()
        }),
        "status" => Some(GitOptSpec {
            flags: &[GIT_STATUS_FLAGS],
            eq: &[GIT_STATUS_EQ],
            ..Default::default()
        }),
        "rev-parse" => Some(GitOptSpec {
            flags: &[GIT_REV_PARSE_FLAGS],
            eq: &[GIT_REV_PARSE_EQ],
            ..Default::default()
        }),
        "ls-files" => Some(GitOptSpec {
            flags: &[GIT_LS_FILES_FLAGS],
            eq: &[GIT_LS_FILES_EQ],
            next: GIT_LS_FILES_NEXT,
            ..Default::default()
        }),
        "ls-tree" => Some(GitOptSpec {
            flags: &[GIT_LS_TREE_FLAGS],
            eq: &[GIT_LS_TREE_EQ],
            ..Default::default()
        }),
        "check-ignore" => Some(GitOptSpec {
            flags: &[GIT_CHECK_IGNORE_FLAGS],
            ..Default::default()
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

/// Validate flags once. Option values such as a -G pattern must never be treated
/// as paths or rewritten when routing a query to a nested repository.
fn validate_readonly_git_options(
    sub: &str,
    parsed: &[String],
    redacted_paths: &Mutex<Vec<String>>,
) -> Result<Vec<GitOperand>, String> {
    if sub == "branch"
        && parsed.len() >= 2
        && parsed[1..].iter().all(|arg| {
            matches!(
                arg.as_str(),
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
    {
        return Ok(Vec::new());
    }
    if sub == "worktree" {
        return if parsed == ["worktree", "list"] || parsed == ["worktree", "list", "--porcelain"] {
            Ok(Vec::new())
        } else {
            Err("only 'git worktree list' and 'git worktree list --porcelain' are permitted".into())
        };
    }
    let Some(spec) = git_opt_spec(sub) else {
        if sub == "grep" {
            return Err(r#"disallowed git subcommand 'grep'. Use olem_explore with {"git_ref":"HEAD","queries":[{"kind":"lexical","pattern":"text"}]} or kind 'regex'"#.into());
        }
        return Err(format!(
            "disallowed git subcommand '{sub}'; only read-only status/diff/log/show/blame/rev-parse/ls-files/ls-tree/check-ignore/branch --show-current/worktree list are permitted"
        ));
    };
    let mut operands = Vec::new();
    let reject = |tok: &str| -> String {
        if sub == "show" && tok.starts_with("-L") {
            return format!(
                r#"disallowed git option '{tok}' for 'git show'. Read a range with {{"git_ref":"HEAD","read_files":["src/lib.rs:10-40"]}}"#
            );
        }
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

    let mut args = parsed.iter().enumerate().skip(1);
    let mut after_separator = false;
    while let Some((index, arg)) = args.next() {
        let tok = arg.as_str();
        if after_separator || !tok.starts_with('-') {
            operands.push(GitOperand {
                index,
                after_separator,
            });
        } else if tok == "--" {
            after_separator = true;
        } else if spec.flags.iter().any(|flags| flags.contains(&tok)) {
            continue;
        } else if spec.line_range
            && let Some(suffix) = tok.strip_prefix("-L")
        {
            let value = if suffix.is_empty() {
                args.next().ok_or_else(|| reject(tok))?.1.as_str()
            } else {
                suffix
            };
            validate_git_line_range_spec(value, tok, redacted_paths)?;
        } else if let Some((_, kind)) = spec.next.iter().find(|(name, _)| *name == tok) {
            if !args.next().is_some_and(|(_, value)| kind.accepts(value)) {
                return Err(reject(tok));
            }
        } else if let Some(valid) = spec
            .eq
            .iter()
            .flat_map(|t| t.iter())
            .find_map(|(name, kind)| tok.strip_prefix(name).map(|value| kind.accepts(value)))
        {
            if !valid {
                return Err(reject(tok));
            }
        } else {
            let bare = spec.bare_number && GitEqValue::Digits.accepts(tok.trim_start_matches('-'));
            let attached = spec
                .attached
                .iter()
                .flat_map(|t| t.iter())
                .any(|(prefix, kind)| tok.strip_prefix(prefix).is_some_and(|v| kind.accepts(v)));
            if !bare && !attached {
                return Err(reject(tok));
            }
        }
    }
    Ok(operands)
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

fn truncate_vcs_output(mut text: String, limit: usize, suffix: &str) -> String {
    // A clipped token can be too short for the host's redactor to recognize.
    if let std::borrow::Cow::Owned(safe) = olem_proto::redact::redact_secrets_cow(&text).0 {
        text = safe;
    }
    if text.len() > limit {
        text.truncate(text.floor_char_boundary(limit));
        text.push_str(suffix);
    }
    text
}

fn sanitize_git_error_text(raw: &str, redacted_paths: &Mutex<Vec<String>>) -> String {
    truncate_vcs_output(
        scrub_git_output_sensitive_files(raw, redacted_paths),
        2048,
        "...[truncated]",
    )
}

fn bounded_git_output(text: String) -> String {
    truncate_vcs_output(text, 16 * 1024, "\n...[git output truncated at 16KB]")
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

fn execute_readonly_git(
    canon_root: &Path,
    raw_args: &str,
    redacted_paths: &Mutex<Vec<String>>,
) -> std::result::Result<String, String> {
    let parsed = split_vcs_args(raw_args)?;
    if parsed.is_empty() {
        return Err("git query args cannot be empty".to_string());
    }
    let sub = parsed[0].as_str();
    let operands = validate_readonly_git_options(sub, &parsed, redacted_paths)?;

    // Fast path for normal Git worktrees (zero subrepo probing overhead).
    if olem_proto::discover_repo_fast(canon_root).is_git_repo {
        return execute_readonly_git_on_repo(
            canon_root,
            raw_args,
            &parsed,
            &operands,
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
            &operands,
            redacted_paths,
        );
    }

    let mut matched_sub_indices = Vec::new();
    let mut unmatched = None;
    for &operand in &operands {
        let revision = operand.validate(canon_root, &parsed, redacted_paths)?;
        let path = revision.unwrap_or(&parsed[operand.index]);
        if let Some(index) = git_subs
            .iter()
            .position(|repo| strip_subrepo_prefix_from_token(path, &repo.rel_prefix).is_some())
        {
            if !matched_sub_indices.contains(&index) {
                matched_sub_indices.push(index);
            }
        } else if revision.is_none()
            && (operand.after_separator || matches!(sub, "blame" | "check-ignore"))
        {
            unmatched.get_or_insert(path);
        }
    }

    if matched_sub_indices.len() == 1 && unmatched.is_none() {
        let target_sub = git_subs[matched_sub_indices[0]];
        let mut rewritten = parsed.clone();
        let strip = |path: &str| strip_subrepo_prefix_from_token(path, &target_sub.rel_prefix);
        for operand in &operands {
            let token = &parsed[operand.index];
            if !operand.after_separator
                && let Some((rev, path)) = token.split_once(':')
                && !rev.is_empty()
                && let Some(inner) = strip(path)
            {
                rewritten[operand.index] = format!("{rev}:{inner}");
            } else if let Some(inner) = strip(token) {
                rewritten[operand.index] = inner;
            }
        }
        let out = execute_readonly_git_on_repo(
            &target_sub.abs_root,
            raw_args,
            &rewritten,
            &operands,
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

    if let Some(path) = unmatched {
        let known = git_subs
            .iter()
            .map(|s| format!("{}/", s.rel_prefix))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "path '{}' is not inside any discovered git subrepo (available: {known})",
            path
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
    let total_subs = git_subs.len();
    let mut sections: Vec<String> = Vec::new();
    let mut clean_count = 0usize;
    let mut failures = Vec::new();

    for target_sub in git_subs.iter().take(MAX_AGGREGATED_GIT_SUBREPOS) {
        match execute_readonly_git_on_repo(
            &target_sub.abs_root,
            raw_args,
            &parsed,
            &operands,
            redacted_paths,
        ) {
            Ok(out) => {
                if out.trim().is_empty() {
                    clean_count += 1;
                    if sub == "status" {
                        sections.push(format!(
                            "=== subrepo: {}/ ===\n(clean)",
                            target_sub.rel_prefix
                        ));
                    }
                } else {
                    sections.push(format!(
                        "=== subrepo: {}/ ===\n{out}",
                        target_sub.rel_prefix
                    ));
                }
            }
            Err(err) => failures.push(format!("[{}] {err}", target_sub.rel_prefix)),
        }
    }
    if sections.is_empty() && clean_count == 0 {
        return Err(bounded_git_output(failures.join("\n")));
    }
    if !failures.is_empty() {
        sections.insert(
            0,
            format!(
                "Partial git results, {} subrepo(s) failed:\n{}",
                failures.len(),
                failures.join("\n")
            ),
        );
    } else if sections.is_empty() {
        sections.push(format!("(all {clean_count} git subrepos clean)"));
    }
    if total_subs > MAX_AGGREGATED_GIT_SUBREPOS {
        sections.push(format!(
            "...[+{} more git subrepos omitted; scope with a subrepo pathspec]",
            total_subs - MAX_AGGREGATED_GIT_SUBREPOS
        ));
    }
    Ok(bounded_git_output(sections.join("\n\n")))
}

// Git prints a diagnostic followed by the offending source line prefixed with '+'.
// Keep locations and messages only, including when a sensitive file is the only finding.
fn diff_check_findings(stdout: &str, redacted_paths: &Mutex<Vec<String>>) -> String {
    let mut report = String::from("git diff --check: issues found\n");
    for line in strip_ansi_sequences(stdout).lines() {
        if line.starts_with('+') {
            continue;
        }
        if let Some((location, _)) = line.rsplit_once(": ")
            && let Some((path, _)) = location.rsplit_once(':')
            && is_sensitive_git_rel_path(path)
        {
            record_redacted_git_path(redacted_paths, path);
            continue;
        }
        report.push_str(line);
        report.push('\n');
    }
    report
}

fn execute_readonly_git_on_repo(
    canon_root: &Path,
    raw_args: &str,
    parsed: &[String],
    operands: &[GitOperand],
    redacted_paths: &Mutex<Vec<String>>,
) -> Result<String, String> {
    let sub = parsed[0].as_str();
    let mut options = parsed[1..]
        .iter()
        .map(String::as_str)
        .take_while(|s| *s != "--");
    let check = sub == "diff" && options.clone().any(|s| s == "--check");
    if check
        && let Some(flag) =
            options.find(|s| matches!(*s, "--quiet" | "-s" | "--no-patch" | "--exit-code"))
    {
        return Err(format!("git diff --check is incompatible with {flag}"));
    }
    let mut specs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for &operand in operands {
        let token = parsed[operand.index].as_str();
        let revision = operand.validate(canon_root, parsed, redacted_paths)?;
        if operand.after_separator {
            continue;
        }
        if let Some(path) = revision {
            if path.is_empty() && seen.insert(token) {
                specs.push(token);
            }
        } else if matches!(sub, "show" | "rev-parse" | "diff" | "log" | "ls-tree") {
            let (left, right) = token
                .split_once("...")
                .or_else(|| token.split_once(".."))
                .unwrap_or((token, ""));
            for spec in [left, right] {
                if !spec.is_empty() && !spec.starts_with('-') && seen.insert(spec) {
                    specs.push(spec);
                }
            }
        }
    }
    reject_git_blobs(canon_root, &specs)?;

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
    const STREAM_LIMIT: usize = 64 * 1024;
    let mut out = olem_proto::proc_exec::run_bounded(
        olem_proto::git::git_command(canon_root).args(git_args),
        std::time::Duration::from_secs(10),
        STREAM_LIMIT,
        None,
    )
    .map_err(|e| format!("failed to run git: {e}"))?;
    if out.timed_out {
        return Err(sanitize_git_error_text(
            &format!("git {raw_args} timed out after 10s"),
            redacted_paths,
        ));
    }

    if out.truncated_bytes > 0 {
        // Never treat the end of a capture buffer as a complete path or diagnostic.
        for stream in [&mut out.stdout, &mut out.stderr] {
            if stream.len() == STREAM_LIMIT {
                stream.truncate(
                    stream
                        .iter()
                        .rposition(|b| *b == b'\n')
                        .map_or(0, |i| i + 1),
                );
            }
        }
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Exit 2 reports whitespace errors or conflict markers. Other failures stay errors.
    let findings = check && out.exit_code == 2;
    let mut combined = if findings {
        diff_check_findings(&stdout, redacted_paths)
    } else {
        stdout.into_owned()
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    let ok_status = out.success
        || findings
        || (sub == "check-ignore"
            && out.exit_code == 1
            && out.truncated_bytes == 0
            && stderr.trim().is_empty());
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
        let (scrubbed, redacted) = scrub_check_ignore_output(&combined, redacted_paths);
        combined = scrubbed;
        if combined.trim().is_empty() && out.truncated_bytes == 0 {
            combined = if redacted {
                format!("[{}]", olem_proto::redact::REDACTED_MARKER)
            } else {
                "(no paths ignored)".to_string()
            };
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
    // Filtering source lines or folding paths can hide the capture limit.
    if out.truncated_bytes > 0 {
        combined.push_str("\n...[git output truncated at 64KB per stream. Narrow the query]");
    }
    let mut combined = bounded_git_output(combined);
    combined.truncate(combined.trim_end().len());
    Ok(combined)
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

// Smart AST matching compares named leaves verbatim. Anonymous nodes can
// match by kind alone, and a metavariable has no required spelling. Without
// an explicit language the prefilter must be valid in every compiled grammar.
fn required_literals<'a>(patterns: impl Iterator<Item = &'a Pattern>) -> Vec<String> {
    use ast_grep_core::matcher::PatternNode;
    let mut sets = patterns.map(|pattern| {
        let mut terms = Vec::new();
        let mut nodes = vec![&pattern.node];
        while let Some(node) = nodes.pop() {
            match node {
                PatternNode::Terminal {
                    is_named: true,
                    text,
                    ..
                } if text.len() >= 2 => terms.push(text.as_str()),
                PatternNode::Internal { children, .. } => nodes.extend(children),
                _ => {}
            }
        }
        terms.sort_unstable();
        terms.dedup();
        terms
    });
    let mut common = sets.next().unwrap();
    while !common.is_empty()
        && let Some(other) = sets.next()
    {
        crate::trigram::intersect_sorted(&mut common, &other, |&s| s);
    }
    common.sort_by_key(|s| std::cmp::Reverse(s.len()));
    common.into_iter().take(3).map(str::to_owned).collect()
}

type AstMatcherCacheKey = (String, Option<GrammarId>);
struct AstMatcher {
    patterns_by_slot: [Option<Pattern>; BUILTIN_GRAMMARS.len()],
    required_literals: Vec<String>,
}

fn compile_ast_matcher(
    pattern_src: &str,
    lang_hint: Option<&str>,
) -> std::result::Result<Arc<AstMatcher>, String> {
    let target_grammar = match lang_hint {
        Some(name) => match GrammarId::from_name(name) {
            Some(g) => Some(g),
            None => return Err(format!("unsupported AST language '{name}'")),
        },
        None => None,
    };

    static AST_CACHE: OnceLock<Mutex<HashMap<AstMatcherCacheKey, Arc<AstMatcher>>>> =
        OnceLock::new();
    let cache = AST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pattern_src.to_string(), target_grammar);
    if let Ok(guard) = cache.lock()
        && let Some(compiled) = guard.get(&key)
    {
        return Ok(Arc::clone(compiled));
    }

    let mut patterns_by_slot: [Option<Pattern>; BUILTIN_GRAMMARS.len()] =
        std::array::from_fn(|_| None);

    if let Some(g) = target_grammar {
        let Some(slot) = builtin_slot(g) else {
            return Err(format!("AST search unsupported for '{}'", g.as_str()));
        };
        let pat = AstLang(g)
            .query_pattern(pattern_src)
            .map_err(|e| format!("invalid AST pattern for {}: {e}", g.as_str()))?;
        patterns_by_slot[slot] = Some(pat);
    } else {
        for (slot, &g) in BUILTIN_GRAMMARS.iter().enumerate() {
            if let Ok(pat) = AstLang(g).query_pattern(pattern_src) {
                patterns_by_slot[slot] = Some(pat);
            }
        }
    }

    if patterns_by_slot.iter().all(Option::is_none) {
        return Err(
            "invalid AST pattern for all supported languages. Set lang to see the parser error"
                .into(),
        );
    }
    let compiled = Arc::new(AstMatcher {
        required_literals: required_literals(patterns_by_slot.iter().flatten()),
        patterns_by_slot,
    });
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= AST_MATCHER_CACHE_MAX_ENTRIES {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&compiled));
    }

    Ok(compiled)
}

fn extract_compiled_query_trigrams(q: &CompiledQuery) -> Vec<u32> {
    let mut out = Vec::new();
    match &q.matcher {
        CompiledMatcher::PlainLiteral(_) => {
            crate::trigram::extract_literal_trigrams(q.pattern_raw, true, &mut out);
        }
        CompiledMatcher::Text {
            search_whole_file,
            fixed_strings,
            case_sensitive,
            ..
        } => {
            if !*search_whole_file {
                return out;
            }
            if *fixed_strings {
                crate::trigram::extract_literal_trigrams(q.pattern_raw, *case_sensitive, &mut out);
            } else {
                crate::trigram::extract_regex_trigrams(q.pattern_raw, *case_sensitive, &mut out);
            }
        }
        CompiledMatcher::Ast(matcher) => crate::trigram::add_literals(
            matcher.required_literals.iter().map(String::as_str),
            true,
            &mut out,
        ),
    }
    out
}

#[derive(Default)]
struct QueryResults {
    total: usize,
    truncated: bool,
    matches: Vec<SearchMatch>,
    inline_tests: Vec<bool>,
    files: Vec<String>,
}

impl QueryResults {
    fn finish(self, query: &CompiledQuery) -> ExploreResultItem {
        let pool_len = self.matches.len();
        let (matches, mut not_shown) = select_ranked_matches_with_inline_tests(
            self.matches,
            &self.inline_tests,
            query.result_cap,
        );
        if query.output_mode == SearchOutputMode::Content
            && self.total > pool_len
            && !self.truncated
        {
            not_shown.push(("(other files)".into(), self.total - pool_len));
        }
        ExploreResultItem::Matches {
            query_index: query.query_index,
            pattern: query.pattern_raw.to_owned(),
            total_matches: self.total,
            count_truncated: self.truncated,
            matches,
            files: self.files,
            not_shown,
        }
    }
}

struct ScannedFile<'a> {
    file: &'a WalkedFileEntry,
    text: Option<Arc<str>>,
    test_ranges: Vec<(usize, usize)>,
    found: Vec<(usize, PerQueryFileHits)>,
}

/// One test per distinct AST literal in a query group. A miss rules out
/// every dependent query, using the same bit positions as the trigram scan.
struct FileQueries<'q> {
    queries: &'q [CompiledQuery<'q>],
    literals: Vec<(memchr::memmem::Finder<'q>, u64)>,
}

#[derive(Clone, Copy)]
struct EligibleQuery<'a> {
    index: usize,
    query: &'a CompiledQuery<'a>,
    ast: Option<(&'a Pattern, &'a [String])>,
}

impl<'q> FileQueries<'q> {
    fn new(queries: &'q [CompiledQuery<'q>]) -> Self {
        let mut uses = HashMap::<&str, u64>::new();
        for (i, q) in queries.iter().take(64).enumerate() {
            if let CompiledMatcher::Ast(m) = &q.matcher {
                for literal in &m.required_literals {
                    *uses.entry(literal).or_default() |= 1 << i;
                }
            }
        }
        let mut terms: Vec<_> = uses.into_iter().collect();
        terms.sort_unstable_by_key(|(term, used)| {
            std::cmp::Reverse((used.count_ones(), term.len()))
        });
        let literals = terms
            .into_iter()
            .map(|(term, used)| (memchr::memmem::Finder::new(term), used))
            .collect();
        Self { queries, literals }
    }

    fn eligible<'a>(
        &'a self,
        grammar: GrammarId,
        mask: u64,
        results: &'a [QueryResults],
    ) -> impl Iterator<Item = EligibleQuery<'a>> + Clone {
        let slot = builtin_slot(grammar);
        self.queries.iter().enumerate().filter_map(move |(qi, q)| {
            if results[qi].truncated || (qi < 64 && mask & (1u64 << qi) == 0) {
                return None;
            }
            let pattern = match &q.matcher {
                CompiledMatcher::Ast(m) => Some((
                    m.patterns_by_slot[slot?].as_ref()?,
                    m.required_literals.as_slice(),
                )),
                _ => None,
            };
            Some(EligibleQuery {
                index: qi,
                query: q,
                ast: pattern,
            })
        })
    }

    fn filter_ast(&self, text: &str, mut mask: u64) -> u64 {
        for (finder, used) in &self.literals {
            if mask == 0 {
                break;
            }
            if mask & used != 0 && finder.find(text.as_bytes()).is_none() {
                mask &= !used;
            }
        }
        mask
    }
}

fn scan_file<'a>(
    file: &'a WalkedFileEntry,
    mask: u64,
    plan: &FileQueries<'_>,
    results: &[QueryResults],
    load: impl FnOnce() -> Result<Option<SearchEntry>>,
) -> Result<Option<ScannedFile<'a>>> {
    let mut applicable = plan.eligible(file.grammar, mask, results).peekable();
    if applicable.peek().is_none() {
        return Ok(None);
    }
    let Some((text, cached_ends, stamp)) = load()? else {
        return Ok(None);
    };
    // Only repeated text scans amortize a temporary line index. AST matches
    // already report source positions from the syntax tree.
    let batch_ends = (cached_ends.is_none()
        && applicable
            .clone()
            .filter(|q| q.ast.is_none())
            .nth(1)
            .is_some())
    .then(|| build_line_ends(text.as_bytes()));
    let ends = cached_ends.as_deref().or(batch_ends.as_deref());
    let ast_candidates = if plan.literals.is_empty() {
        mask
    } else {
        let eligible = applicable
            .clone()
            .take_while(|q| q.index < 64)
            .filter(|q| q.ast.is_some())
            .fold(0, |bits, q| bits | (1u64 << q.index));
        plan.filter_ast(&text, eligible)
    };
    let ast = std::cell::OnceCell::new();
    let mut found = Vec::new();
    for EligibleQuery {
        index: qi,
        query: q,
        ast: pattern,
    } in applicable
    {
        let hits = if let Some((pattern, literals)) = pattern {
            // Queries beyond the candidate mask still need the exact same prefilter.
            if (qi < 64 && ast_candidates & (1u64 << qi) == 0)
                || (qi >= 64 && !literals.iter().all(|lit| text.contains(lit)))
            {
                continue;
            }
            let doc = ast
                .get_or_init(|| {
                    let lang = AstLang(file.grammar);
                    let tree = load_cached_parsed_tree(&file.abs_path, stamp, file.grammar, &text)?;
                    Some(ast_grep_core::AstGrep::doc(
                        ast_grep_core::tree_sitter::StrDoc {
                            src: text.to_string(),
                            lang,
                            tree,
                        },
                    ))
                })
                .as_ref()
                .with_context(|| {
                    format!(
                        "stage=ast_parse path={} language={}",
                        file.rel_path,
                        file.grammar.as_str()
                    )
                })?;
            let mut hits = PerQueryFileHits::default();
            for m in doc.root().find_all(pattern) {
                hits.count += 1;
                if hits.spans.len() < q.max_results {
                    let pos = m.start_pos();
                    let range = m.range();
                    hits.spans.push(InlineMatchSpan {
                        line: (pos.line() + 1) as u32,
                        col: (pos.column(m.get_node()) + 1) as u32,
                        start: range.start as u32,
                        end: range.end as u32,
                    });
                }
            }
            hits
        } else if let Some(ends) = ends {
            text_hits(q, &text, ends)
        } else {
            unindexed_text_hits(q, &text)
        };
        if hits.count > 0 {
            found.push((qi, hits));
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    let has_content = found.iter().any(|(_, h)| !h.spans.is_empty());
    Ok(Some(ScannedFile {
        file,
        text: has_content.then_some(text),
        test_ranges: Vec::new(),
        found,
    }))
}

// Reserve the same candidate prefix as the ordered merge, keeping exact hit
// counts even for files beyond the ranking window. Earlier batches must mark
// inline tests before dropping their source, since later hits may force ranking.
fn prepare_ranking(
    scanned: &mut [Option<ScannedFile<'_>>],
    queries: &[CompiledQuery],
    results: &[QueryResults],
    last_batch: bool,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let mut pool_lens: Vec<_> = results.iter().map(|r| r.matches.len()).collect();
    let mut rust_files = Vec::new();
    for scan in scanned.iter_mut().flatten() {
        for (i, hits) in &mut scan.found {
            hits.spans
                .truncate(queries[*i].max_results.saturating_sub(pool_lens[*i]));
            pool_lens[*i] += hits.spans.len();
        }
        if scan.file.grammar == GrammarId::Rust && scan.text.is_some() {
            rust_files.push(scan);
        }
    }
    rust_files.retain(|scan| {
        scan.found.iter().any(|(i, hits)| {
            !hits.spans.is_empty() && (!last_batch || pool_lens[*i] > queries[*i].result_cap)
        })
    });
    rust_files.into_par_iter().try_for_each(|scan| {
        check_scan(cancel)?;
        scan.test_ranges = rust_cfg_test_line_ranges(scan.text.as_deref().unwrap());
        Ok(())
    })
}

fn accumulate_scanned_files(
    mut scanned: Vec<Option<ScannedFile<'_>>>,
    queries: &[CompiledQuery],
    results: &mut [QueryResults],
    last_batch: bool,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    prepare_ranking(&mut scanned, queries, results, last_batch, cancel)?;
    for ScannedFile {
        file,
        text,
        test_ranges,
        found,
    } in scanned.into_iter().flatten()
    {
        let path = &file.rel_path;
        for (query_index, hits) in found {
            let query = &queries[query_index];
            let result = &mut results[query_index];
            result.total += hits.count;
            match query.output_mode {
                SearchOutputMode::Content => {
                    for span in hits.spans {
                        let raw = &text.as_ref().unwrap()[span.start as usize..span.end as usize];
                        let line = span.line as usize;
                        let column = span.col as usize;
                        let snippet = if matches!(query.matcher, CompiledMatcher::Ast(_)) {
                            raw.lines().next().unwrap_or("").trim().to_owned()
                        } else {
                            clip_match_line(raw, column)
                        };
                        result.inline_tests.push(line_in_ranges(line, &test_ranges));
                        result.matches.push(SearchMatch {
                            path: path.to_owned(),
                            line,
                            column,
                            text: snippet,
                            scope: None,
                        });
                    }
                }
                SearchOutputMode::FilesWithMatches if result.files.len() < query.max_results => {
                    result.files.push(path.to_owned())
                }
                SearchOutputMode::FilesWithMatches | SearchOutputMode::Count => {}
            }
        }
    }
    Ok(())
}

fn execute_query_group_single_pass(
    canon_root: &Path,
    scope: &FileSelection,
    is_root_walk: bool,
    queries: &[CompiledQuery],
    cancel: Option<&AtomicBool>,
    snapshot: Option<&SourceSnapshot>,
) -> Result<Vec<ExploreResultItem>> {
    let files = &scope.files;
    let mut git_trigrams = Vec::new();
    let indexed = if scope.indices().len() >= crate::trigram::TRIGRAM_MIN_FILES {
        let trigrams: Vec<_> = queries
            .iter()
            .map(extract_compiled_query_trigrams)
            .collect();
        if snapshot.is_some() {
            if trigrams.iter().all(|tris| !tris.is_empty()) {
                git_trigrams = trigrams;
            }
            None
        } else {
            crate::trigram::query_candidate_files(
                canon_root,
                files,
                is_root_walk,
                &trigrams,
                cancel,
            )
        }
    } else {
        None
    };
    let mut candidates = if let Some(indexed) = indexed {
        let mut hits = indexed.hits;
        if let Some(ids) = &scope.selected {
            crate::trigram::intersect_sorted(&mut hits, ids, |&(i, _)| i);
        }
        hits
    } else {
        scope.indices().map(|i| (i, u64::MAX)).collect()
    };
    // Keep source files ahead of archives without reordering the shared walk.
    let mut aux = Vec::new();
    candidates.retain(|&(i, mask)| {
        let defer = crate::map::is_aux_or_archive_rel(&files[i].rel_path);
        if defer {
            aux.push((i, mask));
        }
        !defer
    });
    candidates.extend(aux);

    let plan = FileQueries::new(queries);
    let mut results: Vec<_> = queries.iter().map(|_| QueryResults::default()).collect();
    let io_bucket = olem_proto::current_disk_io_bucket();
    const CHUNK: usize = 256;
    let mut chunks = candidates.chunks(CHUNK);
    while let Some(chunk) = chunks.next() {
        check_scan(cancel)?;
        let last_chunk = chunks.len() == 0;
        let active = results
            .iter()
            .take(64)
            .enumerate()
            .fold(0u64, |mask, (i, r)| mask | (u64::from(!r.truncated) << i));
        let high_active = results.iter().skip(64).any(|r| !r.truncated);
        if active == 0 && !high_active {
            break;
        }
        if let Some(tree) = snapshot {
            snapshot::scan_chunk(
                tree,
                chunk.iter().map(|&(i, _)| &files[i]),
                last_chunk,
                &plan,
                &git_trigrams,
                &mut results,
                cancel,
            )?;
        } else {
            let scanned = chunk
                .par_iter()
                .filter(|&&(_, mask)| {
                    (mask & active != 0 || high_active)
                        && !cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                })
                .map(|&(fi, mask)| {
                    let _guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                    let file = &files[fi];
                    scan_file(file, mask, &plan, &results, || {
                        load_cached_search_entry_with_stamp(&file.abs_path)
                            .with_context(|| format!("stage=search_read path={}", file.rel_path))
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            accumulate_scanned_files(scanned, queries, &mut results, last_chunk, cancel)?;
        }
        if candidates.len() > 512 && !last_chunk {
            for (q, r) in queries.iter().zip(&mut results) {
                r.truncated = match q.output_mode {
                    SearchOutputMode::Content => r.matches.len() >= q.max_results,
                    SearchOutputMode::FilesWithMatches => r.files.len() >= q.max_results,
                    SearchOutputMode::Count => false,
                };
            }
        }
    }
    check_scan(cancel)?;
    Ok(results
        .into_iter()
        .zip(queries)
        .map(|(r, q)| r.finish(q))
        .collect())
}

// Search needs only the delimiters and attributes, not a syntax tree per file.
// Skip literals and nested comments before interpreting either of them.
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

fn next_test_item(
    tokens: &mut std::iter::Peekable<impl Iterator<Item = (usize, u8)>>,
    attr: &mut Vec<u8>,
) -> Option<(usize, u8)> {
    let mut pending = false;
    while let Some((line, c)) = tokens.next() {
        if c == b'#' && tokens.next_if(|&(_, b)| b == b'[').is_some() {
            attr.clear();
            let mut depth = 1;
            for (_, b) in tokens.by_ref() {
                match b {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
                attr.push(b);
            }
            pending |= test_attribute(attr);
        } else if pending {
            return Some((line, c));
        }
    }
    None
}

pub(crate) fn has_rust_test_item(text: &str) -> bool {
    text.contains("test")
        && text.contains('#')
        && next_test_item(&mut rust_code(text).peekable(), &mut Vec::new()).is_some()
}

pub(crate) fn rust_cfg_test_line_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    if !text.contains("test") || !text.contains('#') {
        return ranges;
    }
    let mut tokens = rust_code(text).peekable();
    let mut attr = Vec::new();
    while let Some((line, c)) = next_test_item(&mut tokens, &mut attr) {
        let mut depth = 0usize;
        let mut end = usize::MAX;
        for (n, b) in std::iter::once((line, c)).chain(&mut tokens) {
            match b {
                b'{' => depth += 1,
                b'}' if depth == 1 => {
                    end = n;
                    break;
                }
                b'}' => depth = depth.saturating_sub(1),
                b';' if depth == 0 => {
                    end = n;
                    break;
                }
                _ => {}
            }
        }
        ranges.push((line, end));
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
    Ok(collect_walk_files(canon_root, None, None, &redacted, None)?.files)
}

fn fuzzy_subsequence_score(haystack_lower: &str, needle_lower: &str) -> Option<i32> {
    let bytes = haystack_lower.as_bytes();
    if needle_lower.len() > bytes.len() {
        return None;
    }
    let (mut offset, mut score) = (0, 0);
    for b in needle_lower.bytes() {
        let gap = bytes[offset..].iter().position(|&x| x == b)?;
        let pos = offset + gap;
        score += 10;
        if offset > 0 {
            score += if gap == 0 { 18 } else { -(gap.min(8) as i32) };
        }
        if pos == 0 || matches!(bytes[pos - 1], b'/' | b'_' | b'-' | b'.') {
            score += 14;
        }
        offset = pos + 1;
    }
    Some(score.max(1))
}

fn fuzzy_path_score(rel_lower: &str, pat_lower: &str) -> Option<i32> {
    let basename_lower = rel_lower.rsplit('/').next().unwrap_or(rel_lower);
    let len_penalty = (rel_lower.len() as i32).min(120) / 4;

    if basename_lower == pat_lower {
        return Some(1200 - len_penalty);
    }
    if rel_lower == pat_lower {
        return Some(1150 - len_penalty);
    }
    if basename_lower.starts_with(pat_lower) {
        return Some(900 - len_penalty);
    }
    if basename_lower.contains(pat_lower) {
        return Some(700 - len_penalty);
    }
    if rel_lower.contains(pat_lower) {
        return Some(520 - len_penalty);
    }
    if let Some(sub) = fuzzy_subsequence_score(basename_lower, pat_lower) {
        return Some(320 + sub - len_penalty);
    }
    fuzzy_subsequence_score(rel_lower, pat_lower).map(|sub| 120 + sub - len_penalty)
}

struct FileQuery<'a> {
    index: usize,
    pattern: &'a str,
    cap: usize,
    matcher: FilePattern<'a>,
}

enum FilePattern<'a> {
    All,
    ExtraGlob(&'a str),
    Contains(Box<memchr::memmem::Finder<'a>>, bool),
    Fuzzy(String),
}

fn filename_filter<'a>(
    pattern: &'a str,
    glob: Option<&'a str>,
) -> (Option<&'a str>, FilePattern<'a>) {
    if pattern.is_empty() || pattern == "*" {
        return (glob, FilePattern::All);
    }
    if let Some(inner) = pattern.strip_prefix('*').and_then(|s| s.strip_suffix('*'))
        && !inner.is_empty()
        && !inner.contains(['*', '?', '[', '{', '/', '\\'])
    {
        return (
            glob,
            FilePattern::Contains(
                Box::new(memchr::memmem::Finder::new(inner)),
                inner.bytes().any(|b| b.is_ascii_uppercase()),
            ),
        );
    }
    if pattern.contains(['*', '?', '{', '[']) {
        return if glob.is_some() {
            (glob, FilePattern::ExtraGlob(pattern))
        } else {
            (Some(pattern), FilePattern::All)
        };
    }
    (
        glob,
        FilePattern::Fuzzy(pattern.replace('\\', "/").to_ascii_lowercase()),
    )
}

fn match_filenames(
    root: &Path,
    scope: &FileSelection,
    queries: Vec<FileQuery<'_>>,
    results: &mut Vec<ExploreResultItem>,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let files = &scope.files;
    let report = |q: FileQuery<'_>, total_matches, files| ExploreResultItem::Matches {
        query_index: q.index,
        pattern: q.pattern.to_owned(),
        total_matches,
        count_truncated: false,
        matches: Vec::new(),
        files,
        not_shown: Vec::new(),
    };
    let mut pending = Vec::new();
    for q in queries {
        let filter = match q.matcher {
            FilePattern::All => None,
            FilePattern::ExtraGlob(glob) => {
                match OverrideBuilder::new(root).add(glob).and_then(|b| b.build()) {
                    Ok(ov) => Some(ov),
                    Err(err) => {
                        results.push(ExploreResultItem::Error {
                            query_index: q.index,
                            message: format!("invalid file glob '{glob}': {err}"),
                        });
                        continue;
                    }
                }
            }
            _ => {
                pending.push((q, 0, std::collections::BinaryHeap::new()));
                continue;
            }
        };
        let mut ids = scope.indices().filter(|&i| {
            filter
                .as_ref()
                .is_none_or(|ov| override_matches_entry(ov, &files[i].abs_path))
        });
        let paths: Vec<_> = ids
            .by_ref()
            .take(q.cap)
            .map(|i| files[i].rel_path.clone())
            .collect();
        let total = if filter.is_some() {
            paths.len() + ids.count()
        } else {
            scope.indices().len()
        };
        results.push(report(q, total, paths));
    }
    if pending.is_empty() {
        return Ok(());
    }
    let mut lower = String::new();
    for i in scope.indices() {
        let file = &files[i];
        check_scan(cancel)?;
        lower.clone_from(&file.rel_path);
        lower.make_ascii_lowercase();
        for (q, total, best) in &mut pending {
            let (score, length) = match &q.matcher {
                FilePattern::Contains(needle, case) => {
                    let path = if *case { &file.rel_path } else { &lower };
                    if needle.find(path.as_bytes()).is_none() {
                        continue;
                    }
                    (0, 0)
                }
                FilePattern::Fuzzy(needle) => {
                    let Some(score) = fuzzy_path_score(&lower, needle) else {
                        continue;
                    };
                    (score, lower.len())
                }
                _ => unreachable!(),
            };
            *total += 1;
            // The walk is sorted by relative path, so the file index breaks ties.
            let key = (std::cmp::Reverse(score), length, i);
            if best.len() < q.cap {
                best.push(key);
            } else if let Some(mut worst) = best.peek_mut()
                && key < *worst
            {
                *worst = key;
            }
        }
    }
    for (q, total, best) in pending {
        let paths = best
            .into_sorted_vec()
            .into_iter()
            .map(|(_, _, i)| files[i].rel_path.clone())
            .collect();
        results.push(report(q, total, paths));
    }
    Ok(())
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

// Index candidates and actual matches use the same path bonus and file score.
// Only the text mask is an upper bound before opening the file.
fn fallback_file_score(rel_path: &str, tokens: &[String], text_mask: u64) -> Option<i32> {
    let path = crate::map::lowercase(rel_path);
    let mut path_mask = 0;
    for (i, token) in tokens.iter().enumerate() {
        if path.contains(token) {
            path_mask |= 1u64 << i;
        }
    }
    let distinct = (text_mask | path_mask).count_ones() as i32;
    if distinct < 2 {
        return None;
    }
    let penalty = if crate::map::is_aux_or_archive_rel(rel_path) {
        60
    } else {
        0
    };
    Some(distinct * 45 + path_mask.count_ones() as i32 * 20 - penalty)
}

fn score_fallback_file(rel_path: &str, text: &str, tokens: &[String]) -> Vec<(i32, SearchMatch)> {
    let lower = text.to_ascii_lowercase();
    let mut hits = Vec::with_capacity(tokens.len());
    let mut mask = 0;
    for (i, token) in tokens.iter().enumerate() {
        if let Some(pos) = lower.find(token) {
            hits.push((pos, token));
            mask |= 1 << i;
        }
    }
    let Some(base) = fallback_file_score(rel_path, tokens, mask) else {
        return Vec::new();
    };
    let max_score = base + hits.len() as i32 * 55 + 80;
    let mut best_in_file: Vec<(i32, usize, usize, &str)> = Vec::with_capacity(2);
    let (mut cursor, mut line_no) = (0, 1);
    // Keep only the first unscored occurrence per token. Repetitions within
    // a line cannot raise its score or change its first matching column.
    while let Some(first) = hits.iter().map(|&(pos, _)| pos).min() {
        let start = lower[..first].rfind('\n').map_or(0, |p| p + 1);
        let end = lower[first..].find('\n').map_or(lower.len(), |p| first + p);
        line_no += memchr::memchr_iter(b'\n', &lower.as_bytes()[cursor..start]).count();
        cursor = end;
        let mut line_score = base;
        hits.retain_mut(|(pos, token)| {
            if *pos >= end {
                return true;
            }
            line_score += 55;
            let Some(next) = lower[end..].find(token.as_str()) else {
                return false;
            };
            *pos = end + next;
            true
        });
        if best_in_file.len() == 2 && line_score + 80 <= best_in_file[1].0 {
            continue;
        }
        let mut line = &text[start..end];
        if end < text.len() {
            line = line.strip_suffix('\r').unwrap_or(line);
        }
        let score = line_score
            + match crate::rank::match_line_rank(line) {
                0 => 80,
                1 => 25,
                2 => 5,
                _ => -20,
            };
        // Lines arrive in order, so earlier lines win ties.
        let rank = best_in_file.partition_point(|entry| entry.0 >= score);
        if rank < 2 {
            best_in_file.truncate(1);
            best_in_file.insert(rank, (score, line_no, first - start, line));
            if best_in_file.len() == 2 && best_in_file[1].0 == max_score {
                break;
            }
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

/// Also returns `(candidate files, files actually scored)`.
fn fallback_multiword_lexical_search_with_stats(
    root: &Path,
    pattern: &str,
    sub_path: Option<&str>,
    glob: Option<&str>,
    max_results: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<SearchMatch>, (usize, usize))> {
    let mut tokens = extract_multiword_tokens(pattern);
    if tokens.len() < 2 {
        return Ok((Vec::new(), (0, 0)));
    }
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let redacted = Mutex::new(Vec::new());
    let scope = collect_walk_files(&canon_root, sub_path, glob, &redacted, cancel)?;
    let walked = &scope.files;
    if scope.indices().len() == 0 {
        return Ok((Vec::new(), (0, 0)));
    }
    let k = max_results.clamp(1, 30);

    let candidates = if sub_path.is_none()
        && glob.is_none()
        && walked.len() >= crate::trigram::TRIGRAM_MIN_FILES
    {
        // This scorer matches ASCII-lowercased tokens, without Unicode case
        // folding. Keep indexable tokens first so both masks use the same bits.
        tokens.sort_by_key(|t| t.len() < 3);
        let n = tokens.partition_point(|t| t.len() >= 3);
        let terms = tokens[..n].iter().map(String::as_str);
        crate::trigram::query_literal_files(&canon_root, walked, terms, cancel).map(|indexed| {
            let hits = indexed.hits;
            if n == tokens.len() {
                return hits;
            }
            // Short tokens can match the body even if a long token only
            // appears in the path. Such files have no index entry.
            let short = (1u64 << tokens.len()) - (1u64 << n);
            let mut files: Vec<_> = (0..walked.len()).map(|i| (i, short)).collect();
            for (i, mask) in hits {
                files[i].1 |= mask;
            }
            files
        })
    } else {
        None
    };
    let ordered: Vec<_> = if let Some(hits) = candidates {
        let mut order: Vec<_> = hits
            .into_iter()
            .filter_map(|(i, mask)| {
                let base = fallback_file_score(&walked[i].rel_path, &tokens, mask)?;
                Some((base + mask.count_ones() as i32 * 55 + 80, i))
            })
            .collect();
        order.sort_unstable_by_key(|&(upper, i)| (std::cmp::Reverse(upper), i));
        order
    } else {
        scope.indices().map(|i| (i32::MAX, i)).collect()
    };

    let rank = |a: &(i32, SearchMatch), b: &(i32, SearchMatch)| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.path.cmp(&b.1.path))
            .then_with(|| a.1.line.cmp(&b.1.line))
    };
    let keep_best = |results: &mut Vec<_>| {
        if results.len() > k {
            results.select_nth_unstable_by(k - 1, rank);
            results.truncate(k);
        }
    };
    let mut scored: Vec<(i32, SearchMatch)> = Vec::new();
    let mut files_scored = 0;
    let io_bucket = olem_proto::current_disk_io_bucket();
    // Files with the same bound must all be checked, even if they can only
    // tie the current last result. Process each such group in one parallel pass.
    for group in ordered.chunk_by(|a, b| a.0 == b.0) {
        if scored.len() == k && scored[k - 1].0 > group[0].0 {
            break;
        }
        let winners = group
            .par_iter()
            .try_fold(Vec::new, |mut local, &(_, i)| {
                check_scan(cancel)?;
                let _guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                let file = &walked[i];
                if let Some(text) = try_load_search_text(&file.abs_path)
                    .with_context(|| format!("stage=search_read path={}", file.rel_path))?
                {
                    local.extend(score_fallback_file(&file.rel_path, &text, &tokens));
                    if local.len() >= 2 * k {
                        keep_best(&mut local);
                    }
                }
                Ok::<_, anyhow::Error>(local)
            })
            .try_reduce(Vec::new, |mut a, b| {
                a.extend(b);
                keep_best(&mut a);
                Ok(a)
            })?;
        files_scored += group.len();
        scored.extend(winners);
        scored.sort_unstable_by(rank);
        scored.truncate(k);
    }
    check_scan(cancel)?;
    Ok((
        scored.into_iter().map(|(_, m)| m).collect(),
        (ordered.len(), files_scored),
    ))
}

fn override_matches_entry(ov: &ignore::overrides::Override, abs_path: &Path) -> bool {
    let rel = abs_path.strip_prefix(ov.path()).unwrap_or(abs_path);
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
    !fm.is_ignore() && (ov.num_whitelists() == 0 || fm.is_whitelist() || ancestor_whitelisted)
}

#[derive(Default)]
struct WalkBatch {
    files: Vec<WalkedFileEntry>,
    redacted: Vec<String>,
    dirs: Vec<(PathBuf, FileStamp)>,
    ignores: Vec<(PathBuf, Option<FileStamp>)>,
    overflow: bool,
}

impl WalkBatch {
    fn watch_dir(
        &mut self,
        entry: ignore::DirEntry,
        root: &Path,
        has_git: bool,
        count: &std::sync::atomic::AtomicUsize,
    ) {
        if self.overflow {
            return;
        }
        if count.fetch_add(1, Ordering::Relaxed) >= WALK_CACHE_MAX_WATCHED_DIRS {
            self.overflow = true;
            return;
        }
        let depth = entry.depth();
        let dir = entry.into_path();
        let Some(stamp) = path_stamp(&dir) else {
            self.overflow = true;
            return;
        };
        if dir != root {
            for name in [".gitignore", ".ignore"] {
                let path = dir.join(name);
                if let Some(stamp) = path_stamp(&path) {
                    self.ignores.push((path, Some(stamp)));
                }
            }
            if !has_git
                && depth <= 2
                && let Some(path) = olem_proto::git::git_exclude_path(&dir)
            {
                let stamp = path_stamp(&path);
                self.ignores.push((path, stamp));
            }
        }
        self.dirs.push((dir, stamp));
    }
}

// One handoff per worker, never a shared lock per file.
struct WalkWorker<'a> {
    collected: &'a Mutex<Vec<WalkBatch>>,
    batch: WalkBatch,
}

impl Drop for WalkWorker<'_> {
    fn drop(&mut self) {
        self.collected
            .lock()
            .expect("walk collector poisoned")
            .push(std::mem::take(&mut self.batch));
    }
}

// Globs select positions in the sorted walk. Both content and filename
// queries can use the same path strings and the same posting IDs.
struct FileSelection {
    files: Arc<Vec<WalkedFileEntry>>,
    selected: Option<Vec<usize>>,
}

impl FileSelection {
    fn indices(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        let len = self.selected.as_ref().map_or(self.files.len(), Vec::len);
        (0..len).map(|i| self.selected.as_ref().map_or(i, |ids| ids[i]))
    }
}

fn collect_walk_files(
    canon_root: &Path,
    sub_path: Option<&str>,
    glob: Option<&str>,
    redacted_paths: &Mutex<Vec<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<FileSelection> {
    let mut sub = sub_path.map(str::to_owned);
    let search_root = if let Some(path) = sub_path {
        resolve_safe_path_with_canon(canon_root, path)
            .or_else(|| {
                if path.is_empty() || path.starts_with('.') || path.contains(['/', '\\']) {
                    return None;
                }
                let mut hits = ["crates", "packages", "src", "apps", "libs"]
                    .into_iter()
                    .filter_map(|prefix| {
                        let name = format!("{prefix}/{path}");
                        Some((resolve_safe_path_with_canon(canon_root, &name)?, name))
                    });
                let (found, name) = hits.next()?;
                if hits.next().is_some() {
                    return None;
                }
                sub = Some(name);
                Some(found)
            })
            .with_context(|| format!("path '{path}' is outside workspace or does not exist"))?
    } else {
        canon_root.to_owned()
    };
    let filter = if let Some(glob) = glob {
        let base = if search_root.is_file() {
            search_root.parent().unwrap_or(&search_root)
        } else {
            &search_root
        };
        let mut builder = OverrideBuilder::new(base);
        builder
            .add(glob)
            .with_context(|| format!("invalid glob '{glob}'"))?;
        Some(builder.build()?)
    } else {
        None
    };
    let files = walk_scope(canon_root, sub, search_root, redacted_paths, cancel)?;
    let selected = filter.map(|ov| {
        let included = |&i: &usize| override_matches_entry(&ov, &files[i].abs_path);
        if files.len() >= 2048 {
            (0..files.len()).into_par_iter().filter(included).collect()
        } else {
            (0..files.len()).filter(included).collect()
        }
    });
    Ok(FileSelection { files, selected })
}

fn walk_scope(
    canon_root: &Path,
    resolved_sub: Option<String>,
    search_root: PathBuf,
    redacted_paths: &Mutex<Vec<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<Arc<Vec<WalkedFileEntry>>> {
    let is_root_walk = resolved_sub.is_none();
    let cache_key = (canon_root.to_path_buf(), resolved_sub);

    let cached = WALK_CACHE
        .read()
        .ok()
        .and_then(|guard| guard.get(&cache_key).cloned());
    if let Some(entry) = cached
        && is_walk_entry_fresh(canon_root, is_root_walk, &entry)
    {
        if !entry.redacted_paths.is_empty()
            && let Ok(mut rguard) = redacted_paths.lock()
        {
            rguard.extend(entry.redacted_paths.iter().cloned());
        }
        return Ok(Arc::clone(&entry.files));
    }

    if search_root.is_file() {
        let rel = rel_slash_string(canon_root, &search_root);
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

    let walk_gen = crate::fswatch::next_walk_gen();
    let has_git = canon_root.join(".git").exists();
    let extra_ignore = Arc::new(olem_proto::load_workspace_ignore_config(canon_root));
    let mut builder = repo_walker(
        canon_root,
        &search_root,
        Arc::clone(&extra_ignore),
        true,
        |_, _, _| true,
    );

    // Watch ancestor directories & ignore files between `canon_root` and `search_root`, plus git
    // exclude, global gitignore, and `[ignore]` config files.
    let mut base_ignores: Vec<(PathBuf, Option<FileStamp>)> = Vec::new();
    for d in search_root.ancestors() {
        for ign_name in [".gitignore", ".ignore"] {
            let p = d.join(ign_name);
            base_ignores.push((p.clone(), path_stamp(&p)));
        }
        if let Some(excl) = olem_proto::git::git_exclude_path(d) {
            base_ignores.push((excl.clone(), path_stamp(&excl)));
        }
        if d == canon_root {
            break;
        }
    }
    for global_ign in olem_proto::resolve_global_gitignore_candidates() {
        let st = path_stamp(&global_ign);
        base_ignores.push((global_ign, st));
    }
    for cfg_path in &extra_ignore.watched_config_paths {
        base_ignores.push((cfg_path.clone(), path_stamp(cfg_path)));
    }

    let collector = Mutex::new(Vec::new());
    let dir_counter = std::sync::atomic::AtomicUsize::new(0);
    let walk_failure = OnceLock::new();

    const UNMANAGED_SIBLING_FILE_QUOTA: usize = 256;
    let unmanaged_quotas: HashMap<_, _> = if is_root_walk && !has_git {
        olem_proto::discover_container_topology(canon_root)
            .unmanaged_top_dirs
            .iter()
            .cloned()
            .map(|dir| (dir, std::sync::atomic::AtomicUsize::new(0)))
            .collect()
    } else {
        HashMap::new()
    };

    let mut local_redacted = Vec::new();
    let (entries, dirs) = inspect_walk_root(canon_root, &search_root, &mut local_redacted)
        .with_context(|| format!("stage=search_walk root={}", search_root.display()))?;
    // 小目录遍历完成时，其他线程常常仍在等待任务。文件内容的并行扫描不受影响。
    let threads = if !is_root_walk && dirs <= 1 && entries <= 128 {
        1
    } else {
        rayon::current_num_threads().clamp(2, 8)
    };
    builder.threads(threads).build_parallel().run(|| {
        let mut worker = WalkWorker {
            collected: &collector,
            batch: WalkBatch::default(),
        };
        let (dir_count, failure, root, quotas) =
            (&dir_counter, &walk_failure, &search_root, &unmanaged_quotas);
        Box::new(move |entry_res| {
            let acc = &mut worker.batch;
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                let _ = failure.set("explore scan cancelled".to_string());
                return ignore::WalkState::Quit;
            }
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    let _ = failure.set(format!("stage=search_walk {err}"));
                    return ignore::WalkState::Quit;
                }
            };
            let Some(ft) = entry.file_type() else {
                return ignore::WalkState::Continue;
            };
            if !quotas.is_empty()
                && let Ok(rel_p) = entry.path().strip_prefix(canon_root)
                && let Some(first) = rel_p.components().next()
                && let Some(counter) = quotas.get(first.as_os_str().to_string_lossy().as_ref())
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
                acc.watch_dir(entry, root, has_git, dir_count);
            } else if ft.is_file() {
                let path = entry.into_path();
                let rel = rel_slash_string(canon_root, &path);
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
        })
    });

    if let Some(message) = walk_failure.into_inner() {
        anyhow::bail!(message);
    }
    check_scan(cancel)?;

    let batches = collector
        .into_inner()
        .map_err(|_| anyhow::anyhow!("stage=search_walk file collector failed"))?;
    let total_files: usize = batches.iter().map(|b| b.files.len()).sum();
    let mut files = Vec::with_capacity(total_files);
    let mut watched_dirs = Vec::new();
    let mut watched_ignores = base_ignores;
    let cache_overflow = batches.iter().any(|b| b.overflow);

    for batch in batches {
        files.extend(batch.files);
        local_redacted.extend(batch.redacted);
        if !cache_overflow {
            watched_dirs.extend(batch.dirs);
            watched_ignores.extend(batch.ignores);
        }
    }

    if files.len() >= 2048 {
        files.par_sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    } else {
        files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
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
        let request_watch = is_root_walk
            && (!cfg!(target_os = "macos")
                || watched_dirs.len() >= WALK_WATCH_MIN_DIRS
                || files_arc.len() >= crate::trigram::TRIGRAM_MIN_FILES
                || crate::fswatch::root_watcher_health(canon_root).is_some());
        let watch_seq = if request_watch {
            crate::fswatch::ensure_root_watcher_with_gen(canon_root, Some(&watched_dirs), walk_gen)
        } else {
            None
        };
        if let Ok(mut guard) = WALK_CACHE.write() {
            if guard.len() >= WALK_CACHE_MAX_ENTRIES {
                guard.clear();
            }
            guard.insert(
                cache_key,
                Arc::new(CachedWalkEntry {
                    watched_dirs,
                    watched_ignores,
                    files: Arc::clone(&files_arc),
                    redacted_paths: local_redacted,
                    watch_seq: AtomicU64::new(watch_seq.unwrap_or(0)),
                    watch_start_failed: request_watch && watch_seq.is_none(),
                    // The initial walk predates watcher registration. Verify the
                    // directory stamps once before trusting event-only refreshes.
                    verified_epoch: AtomicU64::new(0),
                }),
            );
        }
    }

    Ok(files_arc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_project::write_file;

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

    #[test]
    fn walk_invalidation_epoch_is_scoped_to_canonical_root() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let first_root = std::fs::canonicalize(first.path()).unwrap();
        let second_root = std::fs::canonicalize(second.path()).unwrap();
        let first_before = current_walk_invalidation_epoch(&first_root);
        let second_before = current_walk_invalidation_epoch(&second_root);

        invalidate_walk_cache_for_root(first.path());

        assert_eq!(current_walk_invalidation_epoch(&first_root), first_before + 1);
        assert_eq!(current_walk_invalidation_epoch(&second_root), second_before);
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
    fn regex_positions_survive_crlf_clipping_and_byte_matches_inside_unicode() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = "中".repeat(900);
        std::fs::write(
            dir.path().join("input.txt"),
            format!("{prefix} alpha alpha\r\né\n"),
        )
        .unwrap();
        let queries = [r"alpha\r?\n", r"(?-u:\xA9)|\Anever"].map(|pattern| ExploreQuery::Regex {
            pattern: pattern.into(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: None,
            max_results: None,
        });
        let result = execute_explore(
            dir.path(),
            &ExploreRequest {
                queries: queries.into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(result.results.len(), 2);
        for (item, expected) in result
            .results
            .iter()
            .zip([(1, 908, "alpha alpha"), (2, 1, "é")])
        {
            let ExploreResultItem::Matches {
                matches,
                total_matches: 1,
                ..
            } = item
            else {
                panic!("{item:?}")
            };
            assert_eq!(matches.len(), 1);
            let hit = &matches[0];
            assert_eq!((hit.line, hit.column), (expected.0, expected.1));
            assert!(hit.text.ends_with(expected.2) && hit.text.len() <= MAX_MATCH_LINE_BYTES + 6);
        }
    }

    #[test]
    fn sparse_hits_preserve_line_numbers_and_count_across_output_modes() {
        let dir = tempfile::tempdir().unwrap();
        let body = format!("中x x\r\n{}éx\n\nx", "plain\r\n".repeat(100_000));
        std::fs::write(dir.path().join("sparse.txt"), body).unwrap();
        let req = serde_json::from_value(serde_json::json!({"queries":[
            {"kind":"lexical", "pattern":"x"},
            {"kind":"regex", "pattern":r"x\z"},
            {"kind":"lexical", "pattern":"x", "output_mode":"count"},
            {"kind":"lexical", "pattern":"x", "output_mode":"files_with_matches"}
        ]}))
        .unwrap();
        let response = execute_explore(dir.path(), &req).unwrap();
        assert_eq!(response.results.len(), 4);
        for (i, result) in response.results.iter().enumerate() {
            // Single queries on large files scan forward. The batch shares one line index.
            let single =
                execute_explore_indexed(dir.path(), &[(i, req.queries[i].clone())]).unwrap();
            assert_eq!(
                serde_json::to_value(&single.results[0]).unwrap(),
                serde_json::to_value(result).unwrap()
            );
            let ExploreResultItem::Matches {
                total_matches,
                count_truncated,
                matches,
                files,
                ..
            } = result
            else {
                panic!("{result:?}");
            };
            assert_eq!((*total_matches, *count_truncated), (3, false));
            if i < 2 {
                let positions: Vec<_> = matches
                    .iter()
                    .map(|m| (m.line, m.column, m.text.as_str()))
                    .collect();
                assert_eq!(
                    positions,
                    [
                        (1, if i == 0 { 2 } else { 4 }, "中x x"),
                        (100_002, 2, "éx"),
                        (100_004, 1, "x")
                    ]
                );
            } else {
                assert!(matches.is_empty());
            }
            if i == 3 {
                assert_eq!(files, &["sparse.txt"]);
            }
        }
    }

    #[test]
    fn empty_word_boundaries_do_not_join_matches_across_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("input.txt"), "a\n\n\na\r\r\n").unwrap();
        let request: ExploreRequest = serde_json::from_value(serde_json::json!({
            "queries": [{"kind": "regex", "pattern": r"\b\n*"}]
        }))
        .unwrap();
        let result = execute_explore(dir.path(), &request).unwrap();
        let ExploreResultItem::Matches {
            matches,
            total_matches,
            ..
        } = &result.results[0]
        else {
            panic!("{result:?}")
        };
        assert_eq!(*total_matches, 2);
        assert_eq!(
            matches
                .iter()
                .map(|m| (m.line, m.column, m.text.as_str()))
                .collect::<Vec<_>>(),
            [(1, 1, "a"), (4, 1, "a")]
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
    fn python_headers_and_anonymous_variadics_match_definitions_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = "account_identity.py";
        let source = r#"class AccountIdentity:
    def __init__(self, value):
        self.value = value

    def display(self):
        return self.value

class OtherAccount(AccountIdentity):
    pass

def telegram_display_name(user):
    return user.first_name or "Anonymous"

def normalize_name(a: str, b: str) -> str:
    return a + b

def empty(): pass
async def read_name(user, fallback=""): return fallback
telegram_display_name("test")
example = "class NotAClass: def bogus(x)"
print("$$$")
print("ordinary")
print("$NAME")
"#;
        std::fs::write(dir.path().join(file), source).unwrap();
        let cases: &[(&str, &[usize])] = &[
            ("class $NAME:", &[1, 8]),
            ("class AccountIdentity:", &[1]),
            ("class $NAME($$$):", &[8]),
            ("def $NAME($$$)", &[2, 5, 11, 14, 17, 18]),
            ("def $NAME($$$):  \n", &[2, 5, 11, 14, 17, 18]),
            ("def telegram_display_name($$$)", &[11]),
            ("def $NAME($$$ARGS)", &[2, 5, 11, 14, 17, 18]),
            ("async def $NAME($$$):", &[18]),
            ("def $NAME($$$) -> $RET:\n    $$$BODY", &[14]),
            ("class $NAME:\n    $$$", &[1]),
            ("def empty(): pass", &[17]),
            ("print(\"$$$\")", &[21]),
            ("print(\"$NAME\")", &[23]),
            ("telegram_display_name($$$)", &[19]),
        ];
        for lang in [Some("python"), None] {
            let queries = cases
                .iter()
                .map(|(pattern, _)| ExploreQuery::Ast {
                    pattern: pattern.to_string(),
                    lang: lang.map(String::from),
                    path: Some(file.to_owned()),
                    glob: None,
                    max_results: None,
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
            assert_eq!(response.results.len(), cases.len());
            for (item, (pattern, expected)) in response.results.iter().zip(cases) {
                let ExploreResultItem::Matches { matches, .. } = item else {
                    panic!("{item:?}")
                };
                let mut lines: Vec<_> = matches.iter().map(|m| m.line).collect();
                lines.sort_unstable();
                assert_eq!(lines, *expected, "pattern={pattern:?} lang={lang:?}");
            }
        }
    }

    #[test]
    fn ast_literal_identifiers_do_not_turn_into_captures() {
        let dir = tempfile::tempdir().unwrap();
        for (lang, path, source, name) in [
            (
                "gdscript",
                "player.gd",
                "func run():\n    other(1)\n    _ANY(2)\n",
                "_ANY",
            ),
            (
                "rust",
                "lib.rs",
                "fn run() {\n    other(1);\n    µVALUE(2);\n}\n",
                "µVALUE",
            ),
        ] {
            std::fs::write(dir.path().join(path), source).unwrap();
            let queries = [name, "$FUNC"].map(|callee| ExploreQuery::Ast {
                pattern: format!("{callee}($ARG)"),
                lang: Some(lang.to_owned()),
                path: Some(path.to_owned()),
                glob: None,
                max_results: None,
            });
            let response = execute_explore(
                dir.path(),
                &ExploreRequest {
                    queries: queries.into(),
                    ..Default::default()
                },
            )
            .unwrap();
            let lines = response
                .results
                .iter()
                .map(|item| {
                    let ExploreResultItem::Matches { matches, .. } = item else {
                        panic!("{item:?}")
                    };
                    matches.iter().map(|m| m.line).collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            assert_eq!(lines, [vec![3], vec![2, 3]], "{lang}");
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

    #[cfg(unix)]
    #[test]
    fn token_fallback_reports_which_file_could_not_be_searched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("visible.py"), "print(42)\n").unwrap();
        let hidden = dir.path().join("hidden.rs");
        std::fs::write(&hidden, "fn zebra_quartz() {}\n").unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&hidden).is_ok() {
            return; // A privileged process can still read this file.
        }
        let err =
            fallback_multiword_lexical_search(dir.path(), "zebra quartz", None, None, 10, None)
                .unwrap_err();
        assert!(format!("{err:#}").contains("hidden.rs"));

        // The same unreadable Rust file must not fail a Python-only search.
        let query = ExploreQuery::Ast {
            pattern: "print($VALUE)".into(),
            lang: Some("python".into()),
            path: None,
            glob: None,
            max_results: None,
        };
        let response = execute_explore_indexed(dir.path(), &[(3, query)]).unwrap();
        assert!(
            matches!(
                response.results.as_slice(),
                [ExploreResultItem::Matches {
                    query_index: 3,
                    total_matches: 1,
                    ..
                }]
            ),
            "{:?}",
            response.results
        );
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
        // An indexed word in the path plus a two-letter word only in the body.
        write_old("special/sky.txt", b"xy\n");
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
        let walked = collect_walk_files(&root, None, None, &redacted, None)
            .unwrap()
            .files;
        assert!(walked.len() >= crate::trigram::TRIGRAM_MIN_FILES);
        let mut tris = Vec::new();
        crate::trigram::extract_literal_trigrams("zebra", false, &mut tris);
        assert!(
            crate::trigram::query_candidate_files(&root, &walked, true, &[tris], None).is_some(),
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
            "sky xy",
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
    fn scoped_walk_preserves_ignores_and_sensitive_paths_when_the_directory_grows() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let scope = root.join("src");
        std::fs::create_dir_all(scope.join("one")).unwrap();
        std::fs::write(scope.join(".ignore"), ".env\nexcluded.rs\n").unwrap();
        std::fs::write(scope.join(".env"), "SECRET=hidden").unwrap();
        std::fs::write(scope.join("excluded.rs"), "ignored").unwrap();
        std::fs::write(scope.join("one/a.rs"), "visible").unwrap();
        let check = |expected: &[&str]| {
            let redacted = Mutex::new(Vec::new());
            let found =
                collect_walk_files(&root, Some("src"), Some("*.rs"), &redacted, None).unwrap();
            let paths: Vec<_> = found
                .indices()
                .map(|i| found.files[i].rel_path.as_str())
                .collect();
            assert_eq!(paths, expected);
            assert_eq!(redacted.into_inner().unwrap(), ["src/.env"]);
        };
        check(&["src/one/a.rs"]);
        std::fs::create_dir(scope.join("two")).unwrap();
        std::fs::write(scope.join("two/b.rs"), "visible").unwrap();
        check(&["src/one/a.rs", "src/two/b.rs"]);
        std::fs::remove_dir_all(scope.join("one")).unwrap();
        check(&["src/two/b.rs"]);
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
        {
            assert!(crate::fswatch::root_watcher_health(&root).is_none());
            if !crate::fswatch::watcher_disabled() {
                assert_eq!(watcher_issue(&root), None);
            }
        }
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
    fn only_rust_files_in_a_ranked_pool_need_test_ranges_in_the_final_batch() {
        let file = WalkedFileEntry {
            abs_path: "lib.rs".into(),
            rel_path: "lib.rs".into(),
            grammar: GrammarId::Rust,
        };
        let queries = ["single", "many"].map(|pattern| CompiledQuery {
            query_index: 0,
            pattern_raw: pattern,
            max_results: scan_cap(1, None),
            result_cap: 1,
            output_mode: SearchOutputMode::Content,
            matcher: CompiledMatcher::PlainLiteral(memchr::memmem::Finder::new(pattern)),
        });
        let plan = FileQueries::new(&queries);
        let results = [QueryResults::default(), QueryResults::default()];
        let mut scanned = [
            "#[test] fn single() {}",
            "#[cfg(test)] mod m {\nfn many_a() {}\nfn many_b() {}\nfn many_c() {}\n}",
            "#[test] fn many_d() {}\n#[test] fn many_e() {}",
            "#[test] fn many_f() {}",
        ]
        .map(|source| {
            scan_file(&file, u64::MAX, &plan, &results, || {
                Ok(Some((Arc::from(source), None, None)))
            })
            .unwrap()
        });
        assert!(scanned.iter().flatten().all(|s| s.test_ranges.is_empty()));
        prepare_ranking(&mut scanned, &queries, &results, true, None).unwrap();
        let [single, first, boundary, beyond] = scanned.map(Option::unwrap);
        assert!(single.test_ranges.is_empty());
        assert_eq!(first.test_ranges, [(1, 5)]);
        assert_eq!(boundary.test_ranges, [(1, 1), (2, 2)]);
        assert_eq!(boundary.found[0].1.spans.len(), 1);
        assert_eq!(boundary.found[0].1.count, 2);
        assert!(beyond.test_ranges.is_empty());
        assert!(beyond.found[0].1.spans.is_empty());
        assert_eq!(beyond.found[0].1.count, 1);
    }

    #[test]
    fn ranking_keeps_duplicate_and_omitted_counts_beyond_the_candidate_limit() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("lib.rs"),
            "fn run() {\n    marker();\n    marker();\n}\n#[test]\nfn marker_test() {}\n",
        );
        write_file(dir.path().join("z.rs"), &"// marker\n".repeat(7));
        let req = serde_json::from_value(serde_json::json!({"queries":[
            {"kind":"lexical", "pattern":"marker", "max_results":2}
        ]}))
        .unwrap();
        let response = execute_explore(dir.path(), &req).unwrap();
        let ExploreResultItem::Matches {
            matches,
            total_matches: 10,
            count_truncated: false,
            not_shown,
            ..
        } = &response.results[0]
        else {
            panic!("{response:?}");
        };
        assert_eq!(
            matches
                .iter()
                .map(|m| (m.path.as_str(), m.line))
                .collect::<Vec<_>>(),
            [("lib.rs", 2), ("z.rs", 1)]
        );
        assert_eq!(
            not_shown,
            &[
                ("z.rs".into(), 4),
                ("lib.rs".into(), 2),
                ("(other files)".into(), 2)
            ]
        );
    }

    #[test]
    fn rust_test_attributes_do_not_consume_adjacent_production_items() {
        let source = r###"const DOC: &str = r#"
#[cfg(test)]
mod fixture { }
"#;
#[cfg(test)] #[allow(dead_code)] fn local() { let _ = "{"; }
fn visible() {}
#[cfg(all(unix, test))]
/* a comment with { /* and another */ */
fn unix_only() {
    let c = '\u{7d}';
}
#[cfg(any(test, windows))]
fn shared() {}
#[tokio::test(flavor = "multi_thread")]
async fn standalone() { }
#[cfg ( test )]
mod other;
fn after() {}
"###;
        assert_eq!(
            rust_cfg_test_line_ranges(source),
            [(5, 5), (9, 11), (15, 15), (17, 17)]
        );
        for prefix in source.match_indices('\n').map(|(i, _)| &source[..i]) {
            assert_eq!(
                has_rust_test_item(prefix),
                !rust_cfg_test_line_ranges(prefix).is_empty(),
                "{prefix:?}"
            );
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
        write_file(
            root.join("src/a_store.rs"),
            "pub fn init() {}\n\n#[cfg(test)]\nmod tests {\n    fn test_dedup_a() {}\n    fn test_dedup_b() {}\n}\n",
        );
        write_file(
            root.join("src/z_engine.rs"),
            "pub fn lookup_dedup() -> bool { true }\n",
        );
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
        let st = crate::test_git::run(root, &["init", "-q"]);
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
    fn vcs_output_redacts_a_token_that_straddles_the_display_limit() {
        let prefix = "x".repeat(16 * 1024 - 15);
        let text = format!("{prefix} ghp_{}\nmore text", "b".repeat(30));
        let output = bounded_git_output(text);
        assert!(!output.contains("ghp_"));
        assert!(output.contains("truncated"));
    }

    #[test]
    fn vcs_output_redacts_short_credentials_before_returning() {
        let token: String = [115u8, 107, 45, 112, 114, 111, 106, 45]
            .into_iter()
            .chain((0..24).map(|_| b'a'))
            .map(char::from)
            .collect();
        let text = format!("commit message Authorization: Bearer {token}");
        let output = bounded_git_output(text);
        assert!(!output.contains(&token), "{output}");
        assert!(
            output.contains(olem_proto::redact::REDACTED_MARKER),
            "{output}"
        );
    }

    #[test]
    fn check_ignore_output_scrubs_sensitive_paths() {
        let redacted = Mutex::new(Vec::new());
        let output = scrub_git_output_sensitive_files(".env\nsrc/lib.rs\n", &redacted);
        assert!(!output.contains(".env"), "{output}");
        assert!(output.contains("src/lib.rs"), "{output}");
        assert_eq!(redacted.lock().unwrap().as_slice(), &[".env".to_string()]);
    }

    #[test]
    fn check_ignore_output_scrubs_sensitive_paths_with_spaces() {
        let redacted = Mutex::new(Vec::new());
        let (output, did_redact) = scrub_check_ignore_output(
            "my dir/.env\nmy dir/notes.txt\nsource\tmy dir/.ssh/id_rsa with space\n",
            &redacted,
        );
        assert!(did_redact);
        assert!(!output.contains(".env"), "{output}");
        assert!(!output.contains("id_rsa"), "{output}");
        assert!(output.contains("my dir/notes.txt"), "{output}");
    }

    #[test]
    fn readonly_git_diff_check_discloses_truncation_after_removing_source_lines() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
        std::fs::write(root.join("file.txt"), "base\n").unwrap();
        assert!(crate::test_git::run(root, &["add", "file.txt"]).success());
        let text = format!("base\n{}  \nnext finding  \n", "x".repeat(70_000));
        std::fs::write(root.join("file.txt"), text).unwrap();
        let output = execute_readonly_git(
            &olem_proto::normalize_canon_path(root),
            "diff --check",
            &Mutex::new(Vec::new()),
        )
        .unwrap();
        assert!(output.contains("file.txt:2:"), "{output}");
        assert!(output.contains("truncated"), "{output}");
        assert!(!output.contains("xxxx"));
    }

    #[test]
    fn readonly_git_diff_check_reports_findings_without_echoing_file_contents() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
        for path in ["file with spaces.txt", "clean.txt", ".env"] {
            std::fs::write(root.join(path), "base\n").unwrap();
        }
        assert!(crate::test_git::run(root, &["add", "-f", "."]).success());
        let redacted = Mutex::new(Vec::new());
        let canon_root = olem_proto::normalize_canon_path(root);
        let query = |args| execute_readonly_git(&canon_root, args, &redacted);
        assert!(query("diff --check").unwrap().is_empty());
        std::fs::write(root.join("file with spaces.txt"), "base\nchanged  \n").unwrap();
        std::fs::write(root.join(".env"), "private_value  \n").unwrap();
        let findings = query("diff --check").unwrap();
        assert!(findings.contains("file with spaces.txt:2:"), "{findings}");
        assert!(!findings.contains("private_value") && !findings.contains(".env:"));
        assert!(redacted.lock().unwrap().iter().any(|p| p == ".env"));
        assert!(query("diff --check -- clean.txt").unwrap().is_empty());
        assert!(query("diff --check -- .env").is_err());
        assert!(query("diff --check invalid-revision --").is_err());
        assert!(query("diff --check --no-patch").is_err());
        assert!(query("diff --check -- --quiet").unwrap().is_empty());
        assert!(query("log --check").is_err());
        assert!(crate::test_git::run(root, &["add", "file with spaces.txt"]).success());
        let staged = query("diff --cached --check -- 'file with spaces.txt'").unwrap();
        assert!(staged.contains("file with spaces.txt:2:"), "{staged}");
        assert!(query("diff --check").unwrap().contains("issues found"));
    }

    #[test]
    fn readonly_git_log_allows_pickaxe_s_and_g_while_rejecting_flag_values() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
        assert!(crate::test_git::run(root, &["config", "user.name", "Test"]).success());
        assert!(crate::test_git::run(root, &["config", "user.email", "t@t.local"]).success());
        std::fs::write(root.join("lib.rs"), "pub fn pickaxe_marker() {}\n").unwrap();
        assert!(crate::test_git::run(root, &["add", "lib.rs"]).success());
        assert!(
            crate::test_git::run(root, &["commit", "-q", "-m", "add pickaxe_marker"]).success()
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
        fs::write(
            root.join("src/main.rs"),
            "const S: &str = \"SHARED_TOKEN_XYZ\";\n",
        )
        .unwrap();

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
    fn git_aggregate_reports_failed_subrepos_alongside_successful_results() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for name in ["ready", "empty"] {
            assert!(crate::test_git::run(root, &["init", "-q", name]).success());
        }
        assert!(
            crate::test_git::run(
                &root.join("ready"),
                &[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=t@example.org",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    "ready_marker"
                ]
            )
            .success()
        );
        let result =
            execute_readonly_git(root, "log --oneline -1", &Mutex::new(Vec::new())).unwrap();
        assert!(result.contains("ready_marker"), "{result}");
        assert!(
            result.contains("[empty]") && result.contains("exited"),
            "{result}"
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
                assert!(crate::test_git::run(&sub, args).success());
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
        let top_walk = collect_walk_files(
            &olem_proto::normalize_canon_path(root),
            None,
            None,
            &Mutex::new(Vec::new()),
            None,
        )
        .unwrap()
        .files;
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
        .unwrap()
        .files;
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

        let ExploreResultItem::Git {
            output: status_out, ..
        } = &resp.results[0]
        else {
            panic!("expected aggregated git status, got {:?}", resp.results[0]);
        };
        assert!(
            status_out.contains("=== subrepo: repo_a/ ===")
                && status_out.contains("M src/lib.rs")
                && status_out.contains("=== subrepo: repo_b/ ===")
                && status_out.contains("(clean)"),
            "unexpected aggregated git status:\n{status_out}"
        );

        let ExploreResultItem::Git {
            output: log_out, ..
        } = &resp.results[1]
        else {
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
    fn file_cache_replacement_and_stale_reads_do_not_evict_a_hot_file() {
        let paths: Vec<_> = (0..)
            .map(|i| PathBuf::from(format!("file-{i}")))
            .filter(|path| path_shard_index(path, FILE_CACHE_SHARDS) == 0)
            .take(3)
            .collect();
        let cache: FileCache<_, _> = FileCache::new(4, 3, 12);
        let [a, b, c] = paths.as_slice() else {
            unreachable!()
        };
        cache.insert(a, 1, "old", 6);
        cache.insert(b, 1, "cold", 6);
        cache.insert(a, 2, "hot", 4);
        assert_eq!(cache.get(b, 2), None);
        cache.insert(c, 1, "new", 5);
        assert_eq!(cache.get(b, 1), None);
        assert_eq!(cache.get(a, 1), None);
        assert_eq!(cache.get(a, 2), Some("hot"));
        assert_eq!(cache.get(c, 1), Some("new"));
        assert_eq!(cache.shards[0].read().unwrap().total_bytes, 9);
    }

    #[test]
    fn large_binary_and_oversize_files_avoid_full_disk_reads() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();

        // 1. >32 MB sparse file: rejected via metadata without reading the body.
        let oversize = dir.path().join("model.gguf");
        let f = std::fs::File::create(&oversize).unwrap();
        f.set_len((MAX_SEARCHABLE_FILE_BYTES + 8192) as u64)
            .unwrap();
        drop(f);
        let io_before = olem_proto::snapshot_disk_io();
        assert!(
            load_cached_search_entry_with_stamp(&oversize)
                .unwrap()
                .is_none()
        );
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
        assert!(
            load_cached_search_entry_with_stamp(&big_bin)
                .unwrap()
                .is_none()
        );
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
            let shard = &TEXT_FILES.shards[path_shard_index(&big_bin, TEXT_SHARDS)];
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
        assert!(
            load_cached_search_entry_with_stamp(&big_bin)
                .unwrap()
                .is_none()
        );
        let mut text_body = String::from("needle_after_binary_rewrite\n");
        text_body.push_str(&"x".repeat(600 * 1024));
        std::fs::write(&big_bin, &text_body).unwrap();
        let (reloaded, _, _) = load_cached_search_entry_with_stamp(&big_bin)
            .unwrap()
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
            .unwrap()
            .expect("UTF-16 LE text file must not be rejected as binary");
        assert!(decoded_u16.contains("utf16_searchable_marker"));

        // 4. Streaming cached_file_blake3 matches direct blake3::hash.
        let expected_hash = *blake3::hash(&u16_bytes).as_bytes();
        assert_eq!(
            cached_file_blake3(&utf16_path, true).unwrap(),
            expected_hash
        );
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
        fs::write(
            root.join("src/lib.rs"),
            "pub fn real_fn() { /* NEEDLE_2 */ }\n",
        )
        .unwrap();

        for (rel, body) in [
            (".svn/pristine/app.rs.svn-base", "NEEDLE_2\n"),
            (".idea/workspace.xml", "NEEDLE_2\n"),
            (".vscode/settings.json", "NEEDLE_2\n"),
            (".hg/store/app.rs.i", "NEEDLE_2\n"),
            (".terraform/providers/x.json", "NEEDLE_2\n"),
            (".pytest_cache/v/cache/lastfailed", "NEEDLE_2\n"),
            (".cursor/rules.md", "NEEDLE_2\n"),
            ("CVS/Entries", "NEEDLE_2\n"),
            (
                "custom_cache/CACHEDIR.TAG",
                "Signature: 8a477f597d28d172789f06886806bc55\n",
            ),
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
            fs::write(root.join(format!(".venv/lib/site_{i:04}.py")), "NEEDLE_2\n").unwrap();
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
        assert!(crate::test_git::run(groot, &["init", "-q"]).success());
        write_file(groot.join(".gitignore"), "");
        write_file(groot.join("Cargo.toml"), "[package]\nname=\"demo\"\n");
        write_file(groot.join("target/out.txt"), "NEEDLE_3\n");
        write_file(groot.join("src/lib.rs"), "const A: &str = \"NEEDLE_3\";\n");
        write_file(
            groot.join("src/target/mod.rs"),
            "const B: &str = \"NEEDLE_3\";\n",
        );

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

    #[test]
    fn multiline_regex_counts_consecutive_matches_and_combined_dotall_flags() {
        let count_hits = |text: &str, pattern: &str| {
            let matcher = compile_text_matcher(pattern, false, true, false).unwrap();
            let q = CompiledQuery {
                query_index: 0,
                pattern_raw: pattern,
                max_results: 20,
                result_cap: 20,
                output_mode: SearchOutputMode::Content,
                matcher: CompiledMatcher::Text {
                    matcher,
                    search_whole_file: true,
                    fixed_strings: false,
                    case_sensitive: true,
                },
            };
            text_hits(&q, text, &build_line_ends(text.as_bytes())).count
        };

        assert_eq!(count_hits("foo\nbar\nfoo\nbar\nfoo\nbar\n", r"foo\nbar"), 3);
        assert_eq!(count_hits("alpha\nalpha\nalpha\n", r"(?s)alpha"), 3);
        assert_eq!(count_hits("alpha\nmid\nbeta\n", r"(?is)ALPHA.*BETA"), 1);
        assert_eq!(count_hits("alpha\nmid\nbeta\n", r"(?ms)alpha.*beta"), 1);
        assert_eq!(count_hits("alpha\nmid\nbeta\n", r"(?s:alpha.*beta)"), 1);
    }
}
