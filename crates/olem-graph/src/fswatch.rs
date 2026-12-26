use olem_proto::{Lock as Mutex, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::search::{FileStamp, now_monotonic_ms};

const MAX_WATCHED_ROOTS: usize = 8;
const MAX_EVENT_RING_LEN: usize = 4096;
#[cfg(any(target_os = "linux", windows))]
const MAX_DRAIN_ITERATIONS: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct WatchEventRecord {
    pub seq: u64,
    pub abs_path: PathBuf,
    pub is_structural: bool,
    pub is_ignore_file: bool,
}

#[derive(Debug)]
pub(crate) enum WatchDelta {
    /// Platform watcher not active or incomplete for this root; caller must check metadata.
    Unsupported,
    /// Caller's `since_seq` fell behind the ring buffer or kernel queue overflowed; full reconcile required.
    Overflow(u64),
    /// Exact ordered filesystem events since `since_seq` (`empty` means zero changes occurred!).
    Events {
        latest_seq: u64,
        events: Vec<WatchEventRecord>,
    },
}

impl WatchDelta {
    pub(crate) fn sequence(&self) -> Option<u64> {
        match *self {
            Self::Events { latest_seq, .. } | Self::Overflow(latest_seq) => Some(latest_seq),
            Self::Unsupported => None,
        }
    }
}

// A root can be evicted and watched again. Its new ring must reject every
// cursor from the old ring, even if neither has recorded an event yet.
fn next_watch_sequence() -> u64 {
    static SEQUENCE: AtomicU64 = AtomicU64::new(1);
    SEQUENCE.fetch_add(1, Ordering::Relaxed)
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
struct WatchRing {
    latest_seq: u64,
    oldest_cursor: u64,
    observed: bool,
    overflows: u64,
    records: VecDeque<WatchEventRecord>,
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
impl WatchRing {
    fn new() -> Self {
        let latest_seq = next_watch_sequence();
        Self {
            latest_seq,
            oldest_cursor: latest_seq,
            observed: false,
            overflows: 0,
            records: VecDeque::with_capacity(256),
        }
    }

    fn push_event(&mut self, abs_path: PathBuf, is_structural: bool, is_ignore_file: bool) {
        if let Some(back) = self.records.back_mut()
            && back.abs_path == abs_path
            && !self.observed
        {
            back.is_structural |= is_structural;
            back.is_ignore_file |= is_ignore_file;
            return;
        }
        self.latest_seq = next_watch_sequence();
        self.observed = false;
        if self.records.len() >= MAX_EVENT_RING_LEN {
            self.oldest_cursor = self.records.pop_front().unwrap().seq;
        }
        self.records.push_back(WatchEventRecord {
            seq: self.latest_seq,
            abs_path,
            is_structural,
            is_ignore_file,
        });
    }

    fn observe_latest_seq(&mut self) -> u64 {
        self.observed = true;
        self.latest_seq
    }

    fn delta(&mut self, since: u64) -> WatchDelta {
        let latest_seq = self.observe_latest_seq();
        if !(self.oldest_cursor..=latest_seq).contains(&since) {
            return WatchDelta::Overflow(latest_seq);
        }
        let start = self.records.partition_point(|record| record.seq <= since);
        let events = self.records.range(start..).cloned().collect();
        WatchDelta::Events { latest_seq, events }
    }

    fn mark_overflow(&mut self) {
        self.overflows += 1;
        self.reset();
    }

    fn reset(&mut self) {
        self.records.clear();
        self.latest_seq = next_watch_sequence();
        self.oldest_cursor = self.latest_seq;
    }
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
const MAX_PENDING_DIR_PREFIXES: usize = 64;

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
#[derive(Debug, PartialEq, Eq)]
enum WatchVerdict {
    Accept,
    Drop,
    Overflow,
}

#[derive(Debug, PartialEq, Eq)]
enum DirSetVerdict {
    Stale,
    Unchanged,
    Changed,
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
#[derive(Default)]
struct DirFilter {
    known_dirs: Option<HashSet<PathBuf>>,
    known_gen: u64,
    pending_dir_prefixes: Vec<(PathBuf, u64)>,
}

static WALK_GEN: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_walk_gen() -> u64 {
    WALK_GEN.fetch_add(1, Ordering::Relaxed)
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
impl DirFilter {
    #[cfg(test)]
    fn set_known<'a>(&mut self, dirs: impl Iterator<Item = &'a Path>) -> bool {
        matches!(self.set_known_gen_result(dirs, next_walk_gen()), DirSetVerdict::Changed)
    }

    #[cfg(test)]
    fn set_known_gen<'a>(&mut self, dirs: impl Iterator<Item = &'a Path>, walk_gen: u64) -> bool {
        matches!(self.set_known_gen_result(dirs, walk_gen), DirSetVerdict::Changed)
    }

    fn set_known_gen_result<'a>(
        &mut self,
        dirs: impl Iterator<Item = &'a Path>,
        walk_gen: u64,
    ) -> DirSetVerdict {
        if walk_gen < self.known_gen {
            return DirSetVerdict::Stale;
        }
        let next = dirs.map(Path::to_owned).collect();
        let changed = self.known_dirs.as_ref() != Some(&next);
        self.known_dirs = Some(next);
        self.known_gen = walk_gen;
        self.pending_dir_prefixes.retain(|(_, g)| *g > walk_gen);
        if changed {
            DirSetVerdict::Changed
        } else {
            DirSetVerdict::Unchanged
        }
    }

    fn judge(
        &mut self,
        canon_root: &Path,
        abs_path: &Path,
        is_dir_create: bool,
        is_ignore_file: bool,
    ) -> WatchVerdict {
        let Some(known) = self.known_dirs.as_ref() else {
            return WatchVerdict::Accept;
        };
        if known.contains(abs_path)
            || self
                .pending_dir_prefixes
                .iter()
                .any(|(prefix, _)| abs_path.starts_with(prefix))
        {
            return WatchVerdict::Accept;
        }
        if abs_path.parent().is_some_and(|p| known.contains(p)) {
            if is_dir_create {
                if self.pending_dir_prefixes.len() >= MAX_PENDING_DIR_PREFIXES {
                    return WatchVerdict::Overflow;
                }
                self.pending_dir_prefixes
                    .push((abs_path.to_owned(), next_walk_gen()));
            }
            return WatchVerdict::Accept;
        }
        if is_ignore_file
            && (is_git_info_exclude_path(canon_root, abs_path)
                || is_olem_config_path(canon_root, abs_path)
                || abs_path.file_name().is_some_and(|n| n == "CACHEDIR.TAG"))
        {
            return WatchVerdict::Accept;
        }
        WatchVerdict::Drop
    }
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
struct WatchSharedState {
    canon_root: PathBuf,
    healthy: AtomicBool,
    last_access_ms: AtomicU64,
    ring: Mutex<WatchRing>,
    dir_filter: Mutex<DirFilter>,
    ignore_cfg: RwLock<olem_proto::WorkspaceIgnoreConfig>,
    has_root_gi: AtomicBool,
    /// Short-lived `ancestor dir -> pruned?` verdicts so event bursts (checkouts, builds) under
    /// the same directories skip repeated `CACHEDIR.TAG` / fingerprint `stat` probes.
    ancestor_verdicts: Mutex<HashMap<PathBuf, (bool, u64)>>,
    accepted: AtomicU64,
    dropped: AtomicU64,
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
impl WatchSharedState {
    fn new(canon_root: PathBuf, healthy: bool) -> Self {
        let ignore_cfg = olem_proto::load_workspace_ignore_config(&canon_root);
        let has_root_gi = olem_proto::root_has_gitignore_coverage(&canon_root);
        Self {
            canon_root,
            healthy: AtomicBool::new(healthy),
            last_access_ms: AtomicU64::new(now_monotonic_ms()),
            ring: Mutex::new(WatchRing::new()),
            dir_filter: Mutex::new(DirFilter::default()),
            ignore_cfg: RwLock::new(ignore_cfg),
            has_root_gi: AtomicBool::new(has_root_gi),
            ancestor_verdicts: Mutex::new(HashMap::new()),
            accepted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    fn refresh_ignore_config(&self) {
        *self.ignore_cfg.write() = olem_proto::load_workspace_ignore_config(&self.canon_root);
        self.has_root_gi.store(
            olem_proto::root_has_gitignore_coverage(&self.canon_root),
            Ordering::Relaxed,
        );
        self.ancestor_verdicts.lock().clear();
    }

    fn ancestor_is_pruned_cached(&self, dir: &Path, name: &str, has_root_gi: bool) -> bool {
        const TTL_MS: u64 = 3_000;
        const MAX_ENTRIES: usize = 4_096;
        let now = now_monotonic_ms();
        if let Some(&(pruned, at)) = self.ancestor_verdicts.lock().get(dir)
            && now.saturating_sub(at) < TTL_MS
        {
            return pruned;
        }
        let pruned = olem_proto::workspace_filter::is_generated_dir(
            &self.canon_root,
            dir,
            name,
            has_root_gi,
        );
        let mut cache = self.ancestor_verdicts.lock();
        if cache.len() >= MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(dir.to_path_buf(), (pruned, now));
        pruned
    }

    fn classify_path(&self, abs_path: &Path) -> (bool, bool) {
        let (ignore, is_ign) = {
            let cfg = self.ignore_cfg.read();
            let has_root_gi = self.has_root_gi.load(Ordering::Relaxed);
            should_ignore_watched_path_with_config(
                &self.canon_root,
                abs_path,
                has_root_gi,
                Some(&cfg),
                &mut |dir, name| self.ancestor_is_pruned_cached(dir, name, has_root_gi),
            )
        };
        if !ignore && is_ign {
            self.refresh_ignore_config();
        }
        (ignore, is_ign)
    }

    fn record_event(&self, path: PathBuf, structural: bool, new_dir: bool) -> WatchVerdict {
        let (ignore, is_ignore_file) = self.classify_path(&path);
        if ignore {
            return WatchVerdict::Drop;
        }
        let verdict =
            self.dir_filter
                .lock()
                .judge(&self.canon_root, &path, new_dir, is_ignore_file);
        match verdict {
            WatchVerdict::Accept => {
                self.accepted.fetch_add(1, Ordering::Relaxed);
                self.ring
                    .lock()
                    .push_event(path, structural, is_ignore_file);
            }
            WatchVerdict::Drop => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            WatchVerdict::Overflow => {}
        }
        verdict
    }

    fn known_generation(&self) -> u64 {
        self.dir_filter.lock().known_gen
    }

    fn set_known_dirs_with_gen_result(
        &self,
        dirs: &[(PathBuf, FileStamp)],
        walk_gen: u64,
    ) -> DirSetVerdict {
        self.refresh_ignore_config();
        self.dir_filter
            .lock()
            .set_known_gen_result(dirs.iter().map(|(p, _)| p.as_path()), walk_gen)
    }

    fn set_known_dirs_with_gen(&self, dirs: &[(PathBuf, FileStamp)], walk_gen: u64) -> bool {
        matches!(
            self.set_known_dirs_with_gen_result(dirs, walk_gen),
            DirSetVerdict::Changed
        )
    }
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
fn is_git_info_exclude_path(canon_root: &Path, abs_path: &Path) -> bool {
    abs_path
        .strip_prefix(canon_root)
        .is_ok_and(|rel| rel.ends_with(".git/info/exclude"))
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
fn is_olem_config_path(canon_root: &Path, abs_path: &Path) -> bool {
    abs_path
        .strip_prefix(canon_root)
        .is_ok_and(|rel| rel == Path::new(".olem/config.toml"))
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
fn should_ignore_watched_path_with_config(
    canon_root: &Path,
    abs_path: &Path,
    has_root_gi: bool,
    extra_ignore: Option<&olem_proto::WorkspaceIgnoreConfig>,
    ancestor_is_pruned: &mut dyn FnMut(&Path, &str) -> bool,
) -> (bool, bool) {
    let Ok(rel) = abs_path.strip_prefix(canon_root) else {
        return (true, false);
    };
    if rel == Path::new(".olem/config.toml") {
        return (false, true);
    }
    let fname = abs_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_cachedir_tag_event = fname == "CACHEDIR.TAG";
    let mut cur = canon_root.to_owned();
    let mut parts = rel.components();
    while let Some(part) = parts.next() {
        let std::path::Component::Normal(name) = part else {
            continue;
        };
        cur.push(name);
        let name = name.to_string_lossy();
        let s = name.as_ref();
        let remaining = parts.as_path();
        let is_leaf = remaining.as_os_str().is_empty();
        if s == ".git" && remaining == Path::new("info/exclude") {
            return (false, true);
        }
        if olem_proto::is_vcs_metadata_dir_name(s)
            || olem_proto::is_olem_internal_dir_name(s)
            || olem_proto::workspace_filter::is_default_ignored_dir_name(s)
        {
            return (true, false);
        }
        if let Some(cfg) = extra_ignore
            && (!is_leaf || cur.is_dir())
            && cfg.matches_dir(canon_root, &cur, s)
        {
            return (true, false);
        }
        // Keep `<dir>/CACHEDIR.TAG` creation/deletion events as ignore-file invalidations so
        // tagging/untagging a directory invalidates walk caches immediately, while still pruning
        // all regular events inside a `CACHEDIR.TAG` or fingerprinted build/cache directory.
        let tagged_parent = is_cachedir_tag_event && remaining == Path::new("CACHEDIR.TAG");
        if !is_leaf && !tagged_parent && ancestor_is_pruned(&cur, s) {
            return (true, false);
        }
        if is_leaf
            && olem_proto::is_fingerprint_candidate_dir_name(s)
            && cur.is_dir()
            && olem_proto::workspace_filter::is_generated_dir(canon_root, &cur, s, has_root_gi)
        {
            return (true, false);
        }
    }
    if fname.starts_with(".olem-tmp-")
        || fname.starts_with(".olem-rb-")
        || olem_proto::workspace_filter::is_atomic_staging_file_name(fname)
        || (olem_proto::is_junk_file_name(fname) && !olem_proto::is_sensitive_path(abs_path))
    {
        return (true, false);
    }
    let is_ignore = matches!(fname, ".gitignore" | ".ignore" | "exclude" | "CACHEDIR.TAG");
    (false, is_ignore)
}

#[cfg(test)]
fn should_ignore_watched_path(canon_root: &Path, abs_path: &Path) -> (bool, bool) {
    let has_root_gi = olem_proto::root_has_gitignore_coverage(canon_root);
    should_ignore_watched_path_with_config(
        canon_root,
        abs_path,
        has_root_gi,
        None,
        &mut |dir, name| {
            olem_proto::workspace_filter::is_generated_dir(canon_root, dir, name, has_root_gi)
        },
    )
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use libc::{c_char, c_double, c_void, size_t};
    use std::ffi::CStr;

    type CFIndex = isize;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFStringEncoding = u32;
    type FSEventStreamRef = *mut c_void;
    type ConstFSEventStreamRef = *const c_void;
    type FSEventStreamCreateFlags = u32;
    type FSEventStreamEventFlags = u32;
    type FSEventStreamEventId = u64;
    type DispatchQueueT = *mut c_void;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW: FSEventStreamEventId = 0xFFFF_FFFF_FFFF_FFFF;
    const K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: FSEventStreamCreateFlags = 0x0000_0002;
    const K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS: FSEventStreamCreateFlags = 0x0000_0010;

    const K_FS_EVENT_FLAG_MUST_SCAN_SUB_DIRS: FSEventStreamEventFlags = 0x0000_0001;
    const K_FS_EVENT_FLAG_HISTORY_DONE: FSEventStreamEventFlags = 0x0000_0010;
    const K_FS_EVENT_FLAG_ROOT_CHANGED: FSEventStreamEventFlags = 0x0000_0020;
    const K_FS_EVENT_FLAG_ITEM_CREATED: FSEventStreamEventFlags = 0x0000_0100;
    const K_FS_EVENT_FLAG_ITEM_REMOVED: FSEventStreamEventFlags = 0x0000_0200;
    const K_FS_EVENT_FLAG_ITEM_RENAMED: FSEventStreamEventFlags = 0x0000_0800;
    const K_FS_EVENT_FLAG_ITEM_IS_DIR: FSEventStreamEventFlags = 0x0002_0000;

    #[repr(C)]
    struct FSEventStreamContext {
        version: CFIndex,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
    }

    type FSEventStreamCallback = unsafe extern "C" fn(
        stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: size_t,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        event_ids: *const FSEventStreamEventId,
    );

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeArrayCallBacks: c_void;
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: CFStringEncoding,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFArrayCreate(
            allocator: CFAllocatorRef,
            values: *mut *const c_void,
            num_values: CFIndex,
            call_backs: *const c_void,
        ) -> CFArrayRef;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn FSEventStreamCreate(
            allocator: CFAllocatorRef,
            callback: FSEventStreamCallback,
            context: *mut FSEventStreamContext,
            paths_to_watch: CFArrayRef,
            since_when: FSEventStreamEventId,
            latency: c_double,
            flags: FSEventStreamCreateFlags,
        ) -> FSEventStreamRef;
        fn FSEventStreamSetDispatchQueue(stream_ref: FSEventStreamRef, q: DispatchQueueT);
        fn FSEventStreamStart(stream_ref: FSEventStreamRef) -> u8;
        fn FSEventStreamStop(stream_ref: FSEventStreamRef);
        fn FSEventStreamInvalidate(stream_ref: FSEventStreamRef);
        fn FSEventStreamRelease(stream_ref: FSEventStreamRef);
    }

    unsafe extern "C" {
        fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueueT;
        fn dispatch_release(object: *mut c_void);
    }

    unsafe extern "C" fn release_shared_state(info: *const c_void) {
        if !info.is_null() {
            unsafe {
                drop(Arc::from_raw(info as *const WatchSharedState));
            }
        }
    }

    unsafe extern "C" fn fsevents_callback(
        _stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: size_t,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        _event_ids: *const FSEventStreamEventId,
    ) {
        if client_callback_info.is_null() || event_paths.is_null() || event_flags.is_null() {
            return;
        }
        let state = unsafe { &*(client_callback_info as *const WatchSharedState) };
        let paths_ptr = event_paths as *const *const c_char;

        let mut saw_overflow = false;

        for i in 0..num_events {
            let flags = unsafe { *event_flags.add(i) };
            if (flags & K_FS_EVENT_FLAG_HISTORY_DONE) != 0 {
                continue;
            }
            if (flags & (K_FS_EVENT_FLAG_MUST_SCAN_SUB_DIRS | K_FS_EVENT_FLAG_ROOT_CHANGED)) != 0 {
                saw_overflow = true;
                break;
            }
            let c_ptr = unsafe { *paths_ptr.add(i) };
            if c_ptr.is_null() {
                continue;
            }
            let Ok(raw_str) = unsafe { CStr::from_ptr(c_ptr) }.to_str() else {
                continue;
            };
            let trimmed = raw_str.trim_end_matches('/');
            let ev_path = PathBuf::from(trimmed);
            let is_structural = (flags
                & (K_FS_EVENT_FLAG_ITEM_CREATED
                    | K_FS_EVENT_FLAG_ITEM_REMOVED
                    | K_FS_EVENT_FLAG_ITEM_RENAMED
                    | K_FS_EVENT_FLAG_ITEM_IS_DIR))
                != 0;
            let is_dir_create = (flags & K_FS_EVENT_FLAG_ITEM_IS_DIR) != 0
                && (flags & (K_FS_EVENT_FLAG_ITEM_CREATED | K_FS_EVENT_FLAG_ITEM_RENAMED)) != 0;
            if state.record_event(ev_path, is_structural, is_dir_create) == WatchVerdict::Overflow {
                saw_overflow = true;
                break;
            }
        }
        if saw_overflow {
            state.ring.lock().mark_overflow();
        }
    }

    pub(super) struct PlatformWatcher {
        pub shared: Arc<WatchSharedState>,
        stream: FSEventStreamRef,
        queue: DispatchQueueT,
    }

    // SAFETY: only Drop accesses the stream and serial queue after startup.
    // The callback owns a separate Arc to the synchronized shared state.
    unsafe impl Send for PlatformWatcher {}
    unsafe impl Sync for PlatformWatcher {}

    fn is_local_mount(root: &Path) -> bool {
        let Ok(c_root) = std::ffi::CString::new(root.as_os_str().as_encoded_bytes()) else {
            return true;
        };
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_root.as_ptr(), &mut st) } != 0 {
            return true;
        }
        st.f_flags & (libc::MNT_LOCAL as u32) != 0
    }

    impl PlatformWatcher {
        pub fn start(
            canon_root: &Path,
            dirs: Option<&[(PathBuf, FileStamp)]>,
            walk_gen: u64,
        ) -> Option<Self> {
            let root_str = canon_root.to_str()?;
            if !is_local_mount(canon_root) {
                return None;
            }
            let shared = Arc::new(WatchSharedState::new(canon_root.to_path_buf(), true));
            if let Some(d) = dirs {
                shared.set_known_dirs_with_gen(d, walk_gen);
            }

            unsafe {
                let cf_path = CFStringCreateWithBytes(
                    std::ptr::null(),
                    root_str.as_ptr(),
                    root_str.len() as CFIndex,
                    K_CF_STRING_ENCODING_UTF8,
                    0,
                );
                if cf_path.is_null() {
                    return None;
                }
                let mut values: [*const c_void; 1] = [cf_path];
                let cf_array = CFArrayCreate(
                    std::ptr::null(),
                    values.as_mut_ptr(),
                    1,
                    &kCFTypeArrayCallBacks as *const c_void,
                );
                CFRelease(cf_path);
                if cf_array.is_null() {
                    return None;
                }

                let raw_info = Arc::into_raw(Arc::clone(&shared)) as *mut c_void;
                let mut ctx = FSEventStreamContext {
                    version: 0,
                    info: raw_info,
                    retain: None,
                    release: Some(release_shared_state),
                    copy_description: None,
                };

                let stream = FSEventStreamCreate(
                    std::ptr::null(),
                    fsevents_callback,
                    &mut ctx as *mut FSEventStreamContext,
                    cf_array,
                    K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW,
                    0.0,
                    K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER
                        | K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS,
                );
                CFRelease(cf_array);
                if stream.is_null() {
                    drop(Arc::from_raw(raw_info as *const WatchSharedState));
                    return None;
                }

                let queue =
                    dispatch_queue_create(c"olem.fsevents.watch".as_ptr(), std::ptr::null());
                if queue.is_null() {
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    return None;
                }

                FSEventStreamSetDispatchQueue(stream, queue);
                if FSEventStreamStart(stream) == 0 {
                    FSEventStreamSetDispatchQueue(stream, std::ptr::null_mut());
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    dispatch_release(queue);
                    return None;
                }

                Some(Self {
                    shared,
                    stream,
                    queue,
                })
            }
        }

        pub fn sync_pending(&self) {
            // `kFSEventStreamCreateFlagNoDefer` + `latency = 0.0` pushes events directly onto
            // our serial GCD queue in ~10ms without blocking callers on volume-wide `FlushSync`.
        }

        #[allow(dead_code)]
        pub fn update_dirs(&self, dirs: &[(PathBuf, FileStamp)]) {
            self.update_dirs_with_gen(dirs, next_walk_gen());
        }

        pub fn update_dirs_with_gen(&self, dirs: &[(PathBuf, FileStamp)], walk_gen: u64) {
            self.shared.set_known_dirs_with_gen(dirs, walk_gen);
        }
    }

    impl Drop for PlatformWatcher {
        fn drop(&mut self) {
            self.shared.healthy.store(false, Ordering::Relaxed);
            unsafe {
                FSEventStreamStop(self.stream);
                FSEventStreamSetDispatchQueue(self.stream, std::ptr::null_mut());
                FSEventStreamInvalidate(self.stream);
                FSEventStreamRelease(self.stream);
                dispatch_release(self.queue);
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    struct Inotify {
        file: File,
        dirs: HashMap<i32, PathBuf>,
    }

    pub(super) struct PlatformWatcher {
        pub shared: Arc<WatchSharedState>,
        inner: Mutex<Option<Inotify>>,
    }

    pub(super) fn fs_magic_distrusts_events(magic: i64) -> bool {
        matches!(
            magic,
            0x6969
                | 0x517B
                | 0xFF53_4D42
                | 0xFE53_4D42
                | 0x0102_1997
                | 0x6573_5546
                | 0x5346_414F
                | 0x00C3_6400
                | 0x0BD0_0BD0
                | 0x786F_4256
        )
    }

    fn root_on_untrusted_fs(root: &Path) -> bool {
        let Ok(c_root) = CString::new(root.as_os_str().as_bytes()) else {
            return false;
        };
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_root.as_ptr(), &mut st) } != 0 {
            return false;
        }
        fs_magic_distrusts_events((st.f_type as i64) & 0xFFFF_FFFF)
    }

    const STRUCTURAL: u32 = libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;
    const INTEREST: u32 = STRUCTURAL | libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_ATTRIB;

    impl Inotify {
        fn subscribe(dirs: &[(PathBuf, FileStamp)]) -> io::Result<Self> {
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the successful call returned a fresh descriptor owned by this watcher.
            let file = unsafe { File::from_raw_fd(fd) };
            let mut paths = HashMap::with_capacity(dirs.len());
            for (path, _) in dirs {
                let name = CString::new(path.as_os_str().as_bytes())?;
                let wd =
                    unsafe { libc::inotify_add_watch(file.as_raw_fd(), name.as_ptr(), INTEREST) };
                if wd < 0 {
                    return Err(io::Error::last_os_error());
                }
                paths.insert(wd, path.clone());
            }
            Ok(Self { file, dirs: paths })
        }

        fn drain(&mut self, shared: &WatchSharedState) -> io::Result<bool> {
            let mut buf = [0u8; 16 * 1024];
            for _ in 0..MAX_DRAIN_ITERATIONS {
                let mut bytes = match self.file.read(&mut buf) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                    Err(e) => return Err(e),
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => &buf[..n],
                };
                while !bytes.is_empty() {
                    // Linux returns complete inotify records. A byte array does not
                    // guarantee the alignment of the native header.
                    let (header, rest) = bytes.split_at(size_of::<libc::inotify_event>());
                    let ev = unsafe {
                        header
                            .as_ptr()
                            .cast::<libc::inotify_event>()
                            .read_unaligned()
                    };
                    let (name, tail) = rest.split_at(ev.len as usize);
                    bytes = tail;
                    if ev.mask & (libc::IN_Q_OVERFLOW | libc::IN_IGNORED | libc::IN_UNMOUNT) != 0 {
                        return Ok(false);
                    }
                    let dir = &self.dirs[&ev.wd];
                    let name = name.split(|b| *b == 0).next().unwrap();
                    let path = dir.join(OsStr::from_bytes(name));
                    let directory = ev.mask & libc::IN_ISDIR != 0;
                    let added = directory && ev.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0;
                    let structural = directory || ev.mask & STRUCTURAL != 0;
                    match shared.record_event(path, structural, added) {
                        WatchVerdict::Overflow => return Ok(false),
                        // A moved-in subtree may already contain files. Require a
                        // full directory walk before declaring a clean window.
                        WatchVerdict::Accept
                            if added
                                || ev.mask & (libc::IN_MOVE_SELF | libc::IN_DELETE_SELF) != 0 =>
                        {
                            shared.healthy.store(false, Ordering::Release);
                        }
                        _ => {}
                    }
                }
            }
            // Continuous writes must not hold up the caller indefinitely.
            Ok(false)
        }
    }

    impl PlatformWatcher {
        pub fn start(
            root: &Path,
            dirs: Option<&[(PathBuf, FileStamp)]>,
            walk_gen: u64,
        ) -> Option<Self> {
            let dirs = dirs?;
            if root_on_untrusted_fs(root) {
                return None;
            }
            let watcher = Self {
                shared: Arc::new(WatchSharedState::new(root.to_owned(), false)),
                inner: Mutex::new(None),
            };
            watcher.update_dirs_with_gen(dirs, walk_gen);
            Some(watcher)
        }

        pub fn update_dirs(&self, dirs: &[(PathBuf, FileStamp)]) {
            self.update_dirs_with_gen(dirs, next_walk_gen());
        }

        pub fn update_dirs_with_gen(&self, dirs: &[(PathBuf, FileStamp)], walk_gen: u64) {
            // inotify subscribes to inodes. Drain renames before deciding whether
            // the same path set still covers the current directory tree.
            self.sync_pending();
            let mut inner = self.inner.lock();
            let verdict = self
                .shared
                .set_known_dirs_with_gen_result(dirs, walk_gen);
            if verdict == DirSetVerdict::Stale {
                return;
            }
            if verdict == DirSetVerdict::Unchanged
                && self.shared.healthy.load(Ordering::Acquire)
            {
                return;
            }
            if inner.take().is_some() {
                self.shared.ring.lock().reset();
            }
            match Inotify::subscribe(dirs) {
                Ok(watch) => *inner = Some(watch),
                Err(error) => olem_proto::log_daemon_event(
                    "warn",
                    "inotify_subscribe_failed",
                    &format!("root={} error={error}", self.shared.canon_root.display()),
                ),
            }
            self.shared
                .healthy
                .store(inner.is_some(), Ordering::Release);
        }

        pub fn sync_pending(&self) {
            let mut inner = self.inner.lock();
            let Some(watch) = inner.as_mut() else { return };
            match watch.drain(&self.shared) {
                Ok(true) => return,
                Ok(false) => {}
                Err(error) => olem_proto::log_daemon_event(
                    "warn",
                    "inotify_read_failed",
                    &format!("root={} error={error}", self.shared.canon_root.display()),
                ),
            }
            self.shared.healthy.store(false, Ordering::Release);
            self.shared.ring.lock().mark_overflow();
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_notify_records(buf: &[u8]) -> Option<Vec<(u32, String)>> {
    const HEADER: usize = 12;
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            buf.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        if !off.is_multiple_of(4) {
            return None;
        }
        let (next, action, name_len) = (word(off)?, word(off + 4)?, word(off + 8)? as usize);
        if name_len % 2 != 0 {
            return None;
        }
        let name_start = off + HEADER;
        let name = buf.get(name_start..name_start.checked_add(name_len)?)?;
        let units: Vec<u16> = name
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        out.push((action, String::from_utf16(&units).ok()?));
        if next == 0 {
            return Some(out);
        }
        let next = next as usize;
        if !next.is_multiple_of(4) || next < HEADER + name_len {
            return None;
        }
        off = off.checked_add(next)?;
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::mem::ManuallyDrop;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
        FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
        FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, GetVolumePathNameW,
        OPEN_EXISTING, ReadDirectoryChangesW,
    };
    use windows_sys::Win32::System::IO::{
        CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
    };

    const DRIVE_REMOTE: u32 = 4;
    const NOTIFY_BUF_WORDS: usize = 16 * 1024;
    const NOTIFY_BUF_BYTES: usize = NOTIFY_BUF_WORDS * 4;

    struct WinInner {
        dir: HANDLE,
        port: HANDLE,
        overlapped: ManuallyDrop<Box<OVERLAPPED>>,
        buf: ManuallyDrop<Box<[u32; NOTIFY_BUF_WORDS]>>,
        armed: bool,
        rel_dirs: HashMap<String, PathBuf>,
    }

    pub(super) struct PlatformWatcher {
        pub shared: Arc<WatchSharedState>,
        inner: Mutex<WinInner>,
    }

    // SAFETY: the raw handles/buffers are only touched under `inner`'s lock; HANDLEs are process-wide.
    unsafe impl Send for PlatformWatcher {}
    unsafe impl Sync for PlatformWatcher {}

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn is_remote_drive(root: &Path) -> bool {
        let wide = wide_path(root);
        let mut volume = [0u16; 1024];
        unsafe {
            GetVolumePathNameW(wide.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) != 0
                && GetDriveTypeW(volume.as_ptr()) == DRIVE_REMOTE
        }
    }

    fn rel_key(canon_root: &Path, dir: &Path) -> Option<String> {
        let rel = dir.strip_prefix(canon_root).ok()?;
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        Some(parts.join("\\"))
    }

    impl WinInner {
        fn arm(&mut self) -> bool {
            **self.overlapped = unsafe { std::mem::zeroed() };
            let mut returned = 0u32;
            let ok = unsafe {
                ReadDirectoryChangesW(
                    self.dir,
                    self.buf.as_mut_ptr().cast(),
                    NOTIFY_BUF_BYTES as u32,
                    1,
                    FILE_NOTIFY_CHANGE_FILE_NAME
                        | FILE_NOTIFY_CHANGE_DIR_NAME
                        | FILE_NOTIFY_CHANGE_SIZE
                        | FILE_NOTIFY_CHANGE_LAST_WRITE
                        | FILE_NOTIFY_CHANGE_CREATION,
                    &mut returned,
                    &mut **self.overlapped,
                    None,
                )
            };
            self.armed = ok != 0;
            self.armed
        }

        fn close(&mut self) {
            if self.dir != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.dir);
                    CloseHandle(self.port);
                }
                self.dir = INVALID_HANDLE_VALUE;
                self.port = null_mut();
            }
        }
    }

    impl PlatformWatcher {
        pub fn start(
            canon_root: &Path,
            dirs: Option<&[(PathBuf, FileStamp)]>,
            walk_gen: u64,
        ) -> Option<Self> {
            if is_remote_drive(canon_root) {
                return None;
            }
            let wide = wide_path(canon_root);
            let dir = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    null_mut(),
                )
            };
            if dir == INVALID_HANDLE_VALUE {
                return None;
            }
            let port = unsafe { CreateIoCompletionPort(dir, null_mut(), 0, 1) };
            if port.is_null() {
                unsafe { CloseHandle(dir) };
                return None;
            }
            let watcher = Self {
                shared: Arc::new(WatchSharedState::new(canon_root.to_path_buf(), true)),
                inner: Mutex::new(WinInner {
                    dir,
                    port,
                    overlapped: ManuallyDrop::new(Box::new(unsafe { std::mem::zeroed() })),
                    buf: ManuallyDrop::new(Box::new([0u32; NOTIFY_BUF_WORDS])),
                    armed: false,
                    rel_dirs: HashMap::new(),
                }),
            };
            if !watcher.inner.lock().arm() {
                return None;
            }
            if let Some(d) = dirs {
                watcher.update_dirs_with_gen(d, walk_gen);
            }
            Some(watcher)
        }

        pub fn update_dirs(&self, dirs: &[(PathBuf, FileStamp)]) {
            self.update_dirs_with_gen(dirs, next_walk_gen());
        }

        pub fn update_dirs_with_gen(&self, dirs: &[(PathBuf, FileStamp)], walk_gen: u64) {
            let mut inner = self.inner.lock();
            if self.shared.set_known_dirs_with_gen(dirs, walk_gen) {
                inner.rel_dirs = dirs
                    .iter()
                    .filter_map(|(p, _)| Some((rel_key(&self.shared.canon_root, p)?, p.clone())))
                    .collect();
            }
        }

        pub fn sync_pending(&self) {
            if !self.shared.healthy.load(Ordering::Acquire) {
                return;
            }
            let root = &self.shared.canon_root;
            let mut overflow = false;
            {
                let mut g = self.inner.lock();
                let mut iterations = 0usize;
                while !overflow {
                    iterations += 1;
                    if iterations > MAX_DRAIN_ITERATIONS {
                        overflow = true;
                        break;
                    }
                    let (mut bytes, mut key, mut ov) = (0u32, 0usize, null_mut::<OVERLAPPED>());
                    let ok = unsafe {
                        GetQueuedCompletionStatus(g.port, &mut bytes, &mut key, &mut ov, 0)
                    };
                    if ok == 0 && ov.is_null() {
                        break;
                    }
                    g.armed = false;
                    let bytes = bytes as usize;
                    let records = (ok != 0 && bytes > 0 && bytes <= NOTIFY_BUF_BYTES)
                        .then(|| {
                            let raw: &[u8] = unsafe {
                                std::slice::from_raw_parts(g.buf.as_ptr().cast::<u8>(), bytes)
                            };
                            parse_notify_records(raw)
                        })
                        .flatten();
                    let Some(records) = records else {
                        overflow = true;
                        if !g.arm() {
                            self.shared.healthy.store(false, Ordering::Release);
                            g.close();
                        }
                        break;
                    };
                    for (action, rel) in records {
                        let (parent, leaf) = rel.rsplit_once('\\').unwrap_or(("", rel.as_str()));
                        let abs = match g.rel_dirs.get(&parent.to_lowercase()) {
                            Some(known) => known.join(leaf),
                            None => root.join(&rel),
                        };
                        let created =
                            matches!(action, FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME);
                        let is_structural = created
                            || matches!(action, FILE_ACTION_REMOVED | FILE_ACTION_RENAMED_OLD_NAME);
                        let added_dir = created && abs.is_dir();
                        if self.shared.record_event(abs, is_structural, added_dir)
                            == WatchVerdict::Overflow
                        {
                            overflow = true;
                            break;
                        }
                    }
                    if !g.arm() {
                        self.shared.healthy.store(false, Ordering::Release);
                        g.close();
                        break;
                    }
                }
                if overflow {
                    self.shared.ring.lock().mark_overflow();
                }
            }
        }
    }

    impl Drop for PlatformWatcher {
        fn drop(&mut self) {
            self.shared.healthy.store(false, Ordering::Relaxed);
            let mut g = self.inner.lock();
            let mut drained = true;
            if g.armed && g.dir != INVALID_HANDLE_VALUE {
                unsafe { CancelIoEx(g.dir, null()) };
                let (mut bytes, mut key, mut ov) = (0u32, 0usize, null_mut::<OVERLAPPED>());
                let ok = unsafe {
                    GetQueuedCompletionStatus(g.port, &mut bytes, &mut key, &mut ov, 1000)
                };
                drained = ok != 0 || !ov.is_null();
            }
            if drained {
                unsafe {
                    ManuallyDrop::drop(&mut g.overlapped);
                    ManuallyDrop::drop(&mut g.buf);
                }
            }
            g.close();
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub(super) struct PlatformWatcher {
        pub shared: Arc<WatchSharedState>,
    }

    impl PlatformWatcher {
        pub fn start(
            _canon_root: &Path,
            _dirs: Option<&[(PathBuf, FileStamp)]>,
            _walk_gen: u64,
        ) -> Option<Self> {
            None
        }
        pub fn update_dirs(&self, _dirs: &[(PathBuf, FileStamp)]) {}
        pub fn update_dirs_with_gen(&self, _dirs: &[(PathBuf, FileStamp)], _walk_gen: u64) {}
        pub fn sync_pending(&self) {}
    }
}

fn watcher_registry() -> &'static Mutex<HashMap<PathBuf, Arc<platform::PlatformWatcher>>> {
    static REG: OnceLock<Mutex<HashMap<PathBuf, Arc<platform::PlatformWatcher>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn root_watcher_health(canon_root: &Path) -> Option<bool> {
    watcher_registry()
        .lock()
        .get(canon_root)
        .map(|w| w.shared.healthy.load(Ordering::Acquire))
}

pub(crate) fn watcher_disabled() -> bool {
    static DISABLED: OnceLock<bool> = OnceLock::new();
    *DISABLED.get_or_init(|| {
        std::env::var("OLEM_DISABLE_FSWATCH")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    })
}

/// Starts or updates the filesystem watcher and returns its current sequence.
pub(crate) fn ensure_root_watcher(
    canon_root: &Path,
    dirs: Option<&[(PathBuf, FileStamp)]>,
) -> Option<u64> {
    ensure_root_watcher_with_gen(canon_root, dirs, next_walk_gen())
}

pub(crate) fn ensure_root_watcher_with_gen(
    canon_root: &Path,
    dirs: Option<&[(PathBuf, FileStamp)]>,
    walk_gen: u64,
) -> Option<u64> {
    if watcher_disabled() {
        return None;
    }
    let existing = {
        let guard = watcher_registry().lock();
        guard.get(canon_root).cloned()
    };
    if let Some(w) = existing {
        w.shared
            .last_access_ms
            .store(now_monotonic_ms(), Ordering::Relaxed);
        if let Some(d) = dirs {
            w.update_dirs_with_gen(d, walk_gen);
        }
        if !w.shared.healthy.load(Ordering::Acquire) {
            return None;
        }
        w.sync_pending();
        if !w.shared.healthy.load(Ordering::Acquire) {
            return None;
        }
        let mut rguard = w.shared.ring.lock();
        return Some(rguard.observe_latest_seq());
    }

    let started = Arc::new(platform::PlatformWatcher::start(canon_root, dirs, walk_gen)?);
    if !started.shared.healthy.load(Ordering::Acquire) {
        return None;
    }
    let cur_seq = {
        let mut rguard = started.shared.ring.lock();
        rguard.observe_latest_seq()
    };

    let mut guard = watcher_registry().lock();
    if let Some(current) = guard.get(canon_root)
        && current.shared.healthy.load(Ordering::Acquire)
        && current.shared.known_generation() >= walk_gen
    {
        let mut rguard = current.shared.ring.lock();
        return Some(rguard.observe_latest_seq());
    }
    if guard.len() >= MAX_WATCHED_ROOTS
        && !guard.contains_key(canon_root)
        && let Some(victim) = guard
            .iter()
            .min_by_key(|(_, v)| v.shared.last_access_ms.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone())
    {
        guard.remove(&victim);
    }
    guard.insert(canon_root.to_path_buf(), started);
    Some(cur_seq)
}

/// Ensures a native OS watcher is attached to `canon_root` and returns the current sequence number
/// for `olem-verify` freeze-window taint fast-path checking.
pub fn ensure_verify_watch_seq(canon_root: &Path) -> Option<u64> {
    ensure_root_watcher(canon_root, None)
}

/// Only a synchronously drained inotify queue can prove a clean verification
/// window. Asynchronous or incomplete coverage requires a metadata check.
pub fn verify_watch_window_clean(canon_root: &Path, since_seq: u64) -> Option<bool> {
    match query_watch_delta(canon_root, since_seq) {
        WatchDelta::Events { events, .. } if !events.is_empty() => Some(false),
        WatchDelta::Events { .. } => cfg!(target_os = "linux").then_some(true),
        WatchDelta::Overflow(_) => Some(false),
        WatchDelta::Unsupported => None,
    }
}

/// Returns events delivered since the cursor. Native callbacks can lag behind
/// external writes. Edits through the engine also invalidate the walk directly.
pub(crate) fn query_watch_delta(canon_root: &Path, since_seq: u64) -> WatchDelta {
    let watcher = {
        let guard = watcher_registry().lock();
        guard.get(canon_root).cloned()
    };
    let Some(w) = watcher else {
        return WatchDelta::Unsupported;
    };
    if !w.shared.healthy.load(Ordering::Acquire) {
        return WatchDelta::Unsupported;
    }
    w.shared
        .last_access_ms
        .store(now_monotonic_ms(), Ordering::Relaxed);
    w.sync_pending();

    w.shared.ring.lock().delta(since_seq)
}

#[cfg(test)]
mod notify_parser_tests {
    use super::parse_notify_records;

    #[test]
    fn new_watcher_must_not_reuse_the_previous_watchers_cursor() {
        use super::{WatchDelta, WatchRing};
        let mut old = WatchRing::new();
        let last = old.observe_latest_seq();
        let mut next = WatchRing::new();
        assert!(
            next.observe_latest_seq() > last,
            "old observations cannot prove a new watch window clean"
        );
        assert!(matches!(next.delta(last), WatchDelta::Overflow(_)));

        // Initial reconciliation must establish a boundary for consecutive writes to the same file.
        next.push_event("a.rs".into(), false, false);
        let cursor = next.delta(0).sequence().unwrap();
        next.push_event("a.rs".into(), false, false);
        assert!(
            matches!(next.delta(cursor), WatchDelta::Events { events, .. } if events.len() == 1)
        );
        next.mark_overflow();
        assert!(matches!(next.delta(cursor), WatchDelta::Overflow(_)));
    }

    fn record(next: u32, action: u32, name: &str) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = Vec::new();
        out.extend(next.to_le_bytes());
        out.extend(action.to_le_bytes());
        out.extend((units.len() as u32).to_le_bytes());
        out.extend(units);
        out
    }

    #[test]
    fn parses_chained_records() {
        let mut first = record(0, 1, "sub\\a.rs");
        let next = first.len().next_multiple_of(4);
        first.resize(next, 0);
        first[..4].copy_from_slice(&(next as u32).to_le_bytes());
        first.extend(record(0, 3, "b.rs"));
        assert_eq!(
            parse_notify_records(&first).unwrap(),
            [(1, "sub\\a.rs".to_string()), (3, "b.rs".to_string())]
        );
    }

    #[test]
    fn rejects_malformed_buffers() {
        assert!(parse_notify_records(&[]).is_none());
        assert!(parse_notify_records(&record(0, 1, "a.rs")[..14]).is_none());
        let mut overlong = record(0, 1, "a.rs");
        overlong[8..12].copy_from_slice(&64u32.to_le_bytes());
        assert!(parse_notify_records(&overlong).is_none());
        let mut odd = record(0, 1, "a.rs");
        odd[8..12].copy_from_slice(&7u32.to_le_bytes());
        assert!(parse_notify_records(&odd).is_none());
        let mut past_end = record(4096, 1, "a.rs");
        past_end.extend([0u8; 8]);
        assert!(parse_notify_records(&past_end).is_none());
        let mut unaligned = record(10, 1, "a.rs");
        unaligned.extend([0u8; 16]);
        assert!(parse_notify_records(&unaligned).is_none());
        let mut overlapping = record(12, 1, "a.rs");
        overlapping.extend([0u8; 16]);
        assert!(parse_notify_records(&overlapping).is_none());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_fs_magic_tests {
    #[test]
    fn replacing_a_directory_keeps_its_new_descendants_under_watch() {
        use super::{ensure_root_watcher, query_watch_delta, verify_watch_window_clean};
        use crate::search::path_stamp;
        use std::fs;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let src = root.join("src");
        let nested = src.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(dir.path().join("next/nested")).unwrap();
        let watch = || {
            let dirs = [&root, &src, &nested].map(|p| (p.clone(), path_stamp(p).unwrap()));
            ensure_root_watcher(&root, Some(&dirs)).unwrap()
        };
        let before = watch();
        fs::rename(&src, dir.path().join("previous")).unwrap();
        fs::rename(dir.path().join("next"), &src).unwrap();
        let _ = query_watch_delta(&root, before);
        let after = watch();
        fs::write(nested.join("lib.rs"), "fn changed() {}").unwrap();
        assert_eq!(verify_watch_window_clean(&root, after), Some(false));
    }

    #[test]
    fn network_and_fuse_filesystems_are_distrusted() {
        for magic in [
            0x6969,
            0x517B,
            0xFF53_4D42,
            0xFE53_4D42,
            0x0102_1997,
            0x6573_5546,
            0x5346_414F,
            0x00C3_6400,
            0x0BD0_0BD0,
            0x786F_4256,
        ] {
            assert!(
                super::platform::fs_magic_distrusts_events(magic),
                "{magic:#x}"
            );
        }
        for magic in [0xEF53, 0x0102_1994, 0x5846_5342, 0x9123_683E] {
            assert!(
                !super::platform::fs_magic_distrusts_events(magic),
                "{magic:#x}"
            );
        }
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux", windows)))]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn native_watcher_delivers_file_modify_and_create_events_synchronously() {
        let dir = tempdir().unwrap();
        let canon = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(canon.join("sub")).unwrap();
        fs::write(canon.join("sub/a.rs"), "pub fn init() {}\n").unwrap();

        let d0 = crate::search::path_stamp(&canon).unwrap();
        let d1 = crate::search::path_stamp(&canon.join("sub")).unwrap();
        let dirs = vec![(canon.clone(), d0), (canon.join("sub"), d1)];

        let seq0 = ensure_root_watcher(&canon, Some(&dirs)).expect("watcher starts");
        assert_eq!(crate::search::watcher_issue(&canon), None);
        // Quiet poll latency check
        let t0 = std::time::Instant::now();
        match query_watch_delta(&canon, seq0) {
            WatchDelta::Events { events, .. } => assert!(events.is_empty()),
            other => panic!("unexpected initial delta: {other:?}"),
        }
        let quiet_us = t0.elapsed().as_micros();
        eprintln!("FSEvents quiet sync_pending: {quiet_us} us");
        assert!(
            quiet_us < 20_000,
            "quiet sync_pending took too long: {quiet_us} us"
        );

        // Modify existing file & create new file, then immediately query delta!
        fs::write(canon.join("sub/a.rs"), "pub fn updated_now() {}\n").unwrap();
        fs::write(canon.join("sub/created.rs"), "pub fn brand_new() {}\n").unwrap();

        let mut events_got = Vec::new();
        let edit_t0 = std::time::Instant::now();
        for _ in 0..200 {
            if let WatchDelta::Events { latest_seq, events } = query_watch_delta(&canon, seq0)
                && latest_seq > seq0
                && events.iter().any(|e| e.abs_path.ends_with("sub/a.rs"))
                && events
                    .iter()
                    .any(|e| e.abs_path.ends_with("sub/created.rs"))
            {
                events_got = events;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        eprintln!(
            "FSEvents delivery latency: {} ms ({} events)",
            edit_t0.elapsed().as_millis(),
            events_got.len()
        );
        assert!(
            !events_got.is_empty(),
            "expected FSEvents delivery within 400ms"
        );
        let watcher = watcher_registry().lock()[&canon].clone();
        watcher.shared.healthy.store(false, Ordering::Release);
        assert_eq!(
            crate::search::watcher_issue(&canon),
            Some(olem_proto::WatcherIssue::Stopped)
        );
    }

    #[test]
    fn watcher_filter_prunes_nested_vcs_and_noise_but_keeps_nested_git_exclude() {
        let root = PathBuf::from("/tmp/container_ws");

        assert_eq!(
            should_ignore_watched_path(&root, &root.join("backend/.git/objects/aa/bb")),
            (true, false)
        );
        assert_eq!(
            should_ignore_watched_path(&root, &root.join("backend/.git/info/exclude")),
            (false, true)
        );
        assert_eq!(
            should_ignore_watched_path(&root, &root.join("legacy/.svn/pristine/ab/abcd.svn-base")),
            (true, false)
        );
        assert_eq!(
            should_ignore_watched_path(&root, &root.join("frontend/node_modules/pkg/index.js")),
            (true, false)
        );
        assert_eq!(
            should_ignore_watched_path(&root, &root.join("ml/__pycache__/mod.cpython-312.pyc")),
            (true, false)
        );
        assert_eq!(
            should_ignore_watched_path(&root, &root.join("backend/src/main.rs")),
            (false, false)
        );

        let mut filter = DirFilter::default();
        let known = [root.clone(), root.join("backend")];
        filter.set_known(known.iter().map(PathBuf::as_path));
        assert_eq!(
            filter.judge(&root, &root.join("backend/.git/info/exclude"), false, true),
            WatchVerdict::Accept
        );
        assert_eq!(
            filter.judge(&root, &root.join("backend/.git/index.lock"), false, false),
            WatchVerdict::Drop
        );
    }

    #[test]
    fn watcher_filter_prunes_fingerprints_cachedir_tag_and_extra_dirs_while_keeping_tag_invalidation()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src/target")).unwrap();
        std::fs::create_dir_all(root.join("target/debug")).unwrap();
        std::fs::create_dir_all(root.join("build/debug")).unwrap();
        std::fs::create_dir_all(root.join("build/scripts")).unwrap();
        std::fs::create_dir_all(root.join("dist")).unwrap();
        std::fs::create_dir_all(root.join("obj/Debug")).unwrap();
        std::fs::create_dir_all(root.join("coverage")).unwrap();
        std::fs::create_dir_all(root.join("my_cache/sub")).unwrap();
        std::fs::create_dir_all(root.join("generated")).unwrap();
        std::fs::create_dir_all(root.join(".olem")).unwrap();

        std::fs::write(root.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        std::fs::write(root.join(".gitignore"), "node_modules/\n").unwrap();
        std::fs::write(
            root.join("my_cache/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        std::fs::write(root.join("coverage/index.html"), "<html/>\n").unwrap();
        std::fs::write(root.join("dist/app.js"), "console.log(1);\n").unwrap();
        std::fs::write(
            root.join(".olem/config.toml"),
            "[ignore]\nextra_dirs = [\"generated\"]\n",
        )
        .unwrap();

        let state = WatchSharedState::new(root.to_path_buf(), true);

        // High-confidence build/cache dirs, CACHEDIR.TAG subtrees, and extra_dirs are ignored
        // even before `known_dirs` is populated (e.g. watcher started with `dirs = None`).
        for ignored in [
            "target/debug/out.o",
            "build/debug/gen.rs",
            "dist/app.js",
            "obj/Debug/x.cs",
            "coverage/index.html",
            "my_cache/sub/blob.o",
            "generated/code.rs",
        ] {
            assert_eq!(
                state.classify_path(&root.join(ignored)),
                (true, false),
                "expected watcher to ignore {ignored}"
            );
        }

        // Adding/removing `CACHEDIR.TAG` and editing `.olem/config.toml` propagate as ignore-file
        // invalidations, and `DirFilter::judge` accepts them even if their parent isn't in `known_dirs`.
        assert_eq!(
            state.classify_path(&root.join("my_cache/CACHEDIR.TAG")),
            (false, true)
        );
        assert_eq!(
            state.classify_path(&root.join(".olem/config.toml")),
            (false, true)
        );

        let mut filter = DirFilter::default();
        let known = [root.to_path_buf(), root.join("src")];
        filter.set_known(known.iter().map(PathBuf::as_path));
        assert_eq!(
            filter.judge(root, &root.join("my_cache/CACHEDIR.TAG"), false, true),
            WatchVerdict::Accept
        );
        assert_eq!(
            filter.judge(root, &root.join(".olem/config.toml"), false, true),
            WatchVerdict::Accept
        );

        // Cached "not pruned" ancestor verdicts are invalidated as soon as a `CACHEDIR.TAG`
        // creation event arrives, so later events under the newly tagged dir are dropped.
        std::fs::create_dir_all(root.join("late_cache/sub")).unwrap();
        assert_eq!(
            state.classify_path(&root.join("late_cache/sub/blob.o")),
            (false, false)
        );
        std::fs::write(
            root.join("late_cache/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        assert_eq!(
            state.classify_path(&root.join("late_cache/CACHEDIR.TAG")),
            (false, true)
        );
        assert_eq!(
            state.classify_path(&root.join("late_cache/sub/blob.o")),
            (true, false)
        );

        // Legitimate source paths are not ignored.
        for kept in ["src/lib.rs", "src/target/mod.rs"] {
            assert_eq!(
                state.classify_path(&root.join(kept)),
                (false, false),
                "expected watcher to keep {kept}"
            );
        }
    }

    #[test]
    fn stale_walk_set_known_cannot_permanently_blind_watcher_to_new_directory() {
        let root = PathBuf::from("/tmp/stale_walk_root");
        let mut filter = DirFilter::default();
        let old_dirs = [root.clone()];

        // (a) A directory created while walk `g1` is in flight survives when `g1` finishes.
        let g0 = next_walk_gen();
        assert!(filter.set_known_gen(old_dirs.iter().map(PathBuf::as_path), g0));
        let g1 = next_walk_gen();
        assert_eq!(
            filter.judge(&root, &root.join("pkg"), true, false),
            WatchVerdict::Accept
        );
        assert!(!filter.set_known_gen(old_dirs.iter().map(PathBuf::as_path), g1));
        assert_eq!(
            filter.judge(&root, &root.join("pkg/new.rs"), false, false),
            WatchVerdict::Accept
        );

        // (b) A stale older walk `g1` arriving after newer walk `g2` cannot un-know `pkg2`.
        let g2 = next_walk_gen();
        let new_dirs = [root.clone(), root.join("pkg2")];
        assert!(filter.set_known_gen(new_dirs.iter().map(PathBuf::as_path), g2));
        assert_eq!(
            filter.set_known_gen_result(old_dirs.iter().map(PathBuf::as_path), g1),
            DirSetVerdict::Stale
        );
        assert_eq!(
            filter.judge(&root, &root.join("pkg2/new.rs"), false, false),
            WatchVerdict::Accept
        );
    }
}
