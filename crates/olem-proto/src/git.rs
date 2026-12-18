use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Strips Windows Win32 verbatim prefixes (`\\?\C:\...` and `\\?\UNC\server\share`) from a path string.
pub fn strip_windows_verbatim_prefix_str(s: &str) -> Option<String> {
    if s.as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(br"\\?\UNC\"))
    {
        return Some(format!(r"\\{}", &s[8..]));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some(rest.to_string());
        }
    }
    None
}

/// Fallibly canonicalizes `path` and strips Windows verbatim UNC `\\?\` prefixes so
/// external toolchains (`cmd.exe`, `git`, `cargo`, `node`) and equality/prefix checks behave uniformly.
pub fn try_normalize_canon_path(path: &Path) -> std::io::Result<PathBuf> {
    fs::canonicalize(path).map(strip_windows_verbatim_prefix)
}

/// Canonicalizes `path` when possible and strips Windows verbatim UNC `\\?\` prefixes so
/// external toolchains (`cmd.exe`, `git`, `cargo`, `node`) and prefix checks behave uniformly.
pub fn normalize_canon_path(path: &Path) -> PathBuf {
    try_normalize_canon_path(path)
        .unwrap_or_else(|_| strip_windows_verbatim_prefix(path.to_path_buf()))
}

#[cfg(windows)]
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    strip_windows_verbatim_prefix_str(&path.to_string_lossy())
        .map(PathBuf::from)
        .unwrap_or(path)
}

#[cfg(not(windows))]
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    path
}

/// Returns the current user's home directory with platform-native environment precedence:
/// - On Windows: prefers non-empty `%USERPROFILE%`, falling back to non-empty `HOME`.
/// - On Unix: prefers non-empty `$HOME`, falling back to non-empty `USERPROFILE`.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
    }
}

/// Returns `true` when `raw` is a Windows drive-relative path such as `C:foo.txt` or `C:`
/// (drive prefix without a following `\` or `/`).
pub fn is_drive_relative_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'/' | b'\\'))
}

/// Returns `true` when any non-drive path segment contains an NTFS Alternate Data Stream
/// separator (`:`), such as `foo.txt::$DATA` or `dir/file:stream`.
pub fn has_ntfs_ads_str(raw: &str) -> bool {
    let rest = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(raw);
    let bytes = rest.as_bytes();
    let after_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &rest[2..]
    } else {
        rest
    };
    after_drive.contains(':')
}

/// Returns `true` when any path component matches a Windows reserved DOS device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extensions).
pub fn has_windows_reserved_device_name(path: &Path) -> bool {
    for comp in path.components() {
        if let std::path::Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            let base = s.split(['.', ':']).next().unwrap_or("").trim_end_matches(' ');
            if is_windows_reserved_device_stem(base) {
                return true;
            }
        }
    }
    false
}

fn is_windows_reserved_device_stem(stem: &str) -> bool {
    let bytes = stem.as_bytes();
    match bytes.len() {
        3 => {
            stem.eq_ignore_ascii_case("CON")
                || stem.eq_ignore_ascii_case("PRN")
                || stem.eq_ignore_ascii_case("AUX")
                || stem.eq_ignore_ascii_case("NUL")
        }
        4 => {
            matches!(bytes[3], b'1'..=b'9')
                && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
        }
        _ => false,
    }
}

/// Strips `base` from `path`, matching case-insensitively (and without `\\?\` mismatch) on Windows.
pub fn strip_prefix_platform(path: &Path, base: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(base) {
        return Some(rel.to_path_buf());
    }
    #[cfg(windows)]
    {
        let norm_p = strip_windows_verbatim_prefix(path.to_path_buf());
        let norm_b = strip_windows_verbatim_prefix(base.to_path_buf());
        if let Ok(rel) = norm_p.strip_prefix(&norm_b) {
            return Some(rel.to_path_buf());
        }
        let p_comps: Vec<_> = norm_p.components().collect();
        let b_comps: Vec<_> = norm_b.components().collect();
        if b_comps.len() <= p_comps.len()
            && b_comps.iter().zip(p_comps.iter()).all(|(bc, pc)| {
                bc.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&pc.as_os_str().to_string_lossy())
            })
        {
            let mut out = PathBuf::new();
            for c in &p_comps[b_comps.len()..] {
                out.push(c.as_os_str());
            }
            return Some(out);
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Compares two paths for equality (case-insensitive and verbatim-normalized on Windows).
pub fn paths_eq_platform(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(windows)]
    {
        let na = strip_windows_verbatim_prefix(a.to_path_buf());
        let nb = strip_windows_verbatim_prefix(b.to_path_buf());
        na.to_string_lossy()
            .replace('/', r"\")
            .eq_ignore_ascii_case(&nb.to_string_lossy().replace('/', r"\"))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Renames `src` to `dst`, retrying briefly on Windows transient sharing/AV-scanner violations.
pub fn rename_with_windows_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        const BACKOFF_MS: &[u64] = &[2, 4, 8, 16, 32];
        let mut last_err = None;
        for (attempt, &delay_ms) in std::iter::once(&0u64).chain(BACKOFF_MS.iter()).enumerate() {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(code)
                            if code == ERROR_SHARING_VIOLATION as i32
                                || code == ERROR_ACCESS_DENIED as i32
                    ) =>
                {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "rename failed")
        }))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

/// Removes `path`, retrying briefly on Windows transient sharing/AV-scanner violations.
pub fn remove_file_with_windows_retry(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        const BACKOFF_MS: &[u64] = &[2, 4, 8, 16, 32];
        let mut last_err = None;
        for (attempt, &delay_ms) in std::iter::once(&0u64).chain(BACKOFF_MS.iter()).enumerate() {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            match fs::remove_file(path) {
                Ok(()) => return Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(code)
                            if code == ERROR_SHARING_VIOLATION as i32
                                || code == ERROR_ACCESS_DENIED as i32
                    ) =>
                {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "remove_file failed")
        }))
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(path)
    }
}

/// Returns `true` when `path` resolves to the supplied `home` directory after canonical normalization.
pub fn is_user_home_dir_with_home(path: &Path, home: Option<&Path>) -> bool {
    let Some(home) = home.filter(|h| !h.as_os_str().is_empty()) else {
        return false;
    };
    paths_eq_platform(&normalize_canon_path(path), &normalize_canon_path(home))
}

/// Returns `true` when `path` resolves to the current user's `$HOME` / `%USERPROFILE%` directory.
pub fn is_user_home_dir(path: &Path) -> bool {
    let home = user_home_dir();
    is_user_home_dir_with_home(path, home.as_deref())
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_windows_drive_prefix(bytes: &[u8]) -> bool {
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || matches!(bytes[2], b'/' | b'\\'))
}

fn format_windows_drive_path(raw: &str, windows_platform: bool) -> String {
    let with_sep = if raw.len() == 2 {
        format!("{raw}/")
    } else {
        raw.to_string()
    };
    if windows_platform {
        with_sep.replace('/', r"\")
    } else {
        with_sep
    }
}

fn decode_file_uri_path_part(path_part: &str, windows_platform: bool) -> Option<String> {
    let decoded = percent_decode_utf8(path_part)?;
    let bytes = decoded.as_bytes();
    if bytes.first() == Some(&b'/') && is_windows_drive_prefix(&bytes[1..]) {
        return Some(format_windows_drive_path(&decoded[1..], windows_platform));
    }
    if windows_platform && decoded.starts_with("//") && !decoded.starts_with("///") {
        return Some(decoded.replace('/', r"\"));
    }
    Some(decoded)
}

/// Parses a `file://` URI (including Windows drive letters, percent-encoding, and WSL/SMB UNC hosts)
/// or plain filesystem path into a platform-appropriate path string. Rejects non-`file://` URI schemes.
pub fn parse_file_uri_str_for_platform(raw: &str, windows_platform: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file://"))
    {
        let rest = trimmed[7..].split(['?', '#']).next().unwrap_or("");
        if rest.starts_with('/') {
            return decode_file_uri_path_part(rest, windows_platform);
        }
        if rest
            .as_bytes()
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"localhost/"))
        {
            return decode_file_uri_path_part(&rest[9..], windows_platform);
        }
        let decoded = percent_decode_utf8(rest)?;
        if decoded.is_empty() {
            return None;
        }
        if is_windows_drive_prefix(decoded.as_bytes()) {
            return Some(format_windows_drive_path(&decoded, windows_platform));
        }
        return Some(if windows_platform {
            format!(r"\\{}", decoded.replace('/', r"\"))
        } else {
            format!("//{decoded}")
        });
    }
    if trimmed
        .as_bytes()
        .get(..6)
        .is_some_and(|p| p[..5].eq_ignore_ascii_case(b"file:") && p[5] == b'/')
    {
        let rest = trimmed[5..].split(['?', '#']).next().unwrap_or("");
        return decode_file_uri_path_part(rest, windows_platform);
    }
    if let Some((scheme, _)) = trimmed.split_once("://")
        && scheme.len() >= 2
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Parses a `file://` URI or plain filesystem path into a `PathBuf` for the current platform.
pub fn parse_file_uri_or_path(raw: &str) -> Option<PathBuf> {
    parse_file_uri_str_for_platform(raw, cfg!(windows)).map(PathBuf::from)
}

/// Service discovery metadata written atomically to `<common_dir>/olem/daemon.json` by the
/// active `LeaderLock` holder so clients across hosts with differing `TMPDIR` always locate
/// the running single-writer daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonDiscoveryRecord {
    pub endpoint: String,
    pub pid: u32,
    pub version: String,
    pub protocol_version: u32,
    pub repo_id: String,
    pub started_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoIdentity {
    pub worktree_root: PathBuf,
    pub common_dir: PathBuf,
    pub git_dir: PathBuf,
    pub repo_id: String,
    pub worktree_id: String,
    pub is_git_repo: bool,
    pub is_linked_worktree: bool,
}

static UNWRITABLE_WORKSPACE_COMMON_DIRS: OnceLock<
    crate::sync_id::Lock<std::collections::HashSet<PathBuf>>,
> = OnceLock::new();
static WRITE_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

fn unwritable_workspace_common_dirs()
-> &'static crate::sync_id::Lock<std::collections::HashSet<PathBuf>> {
    UNWRITABLE_WORKSPACE_COMMON_DIRS
        .get_or_init(|| crate::sync_id::Lock::new(std::collections::HashSet::new()))
}

fn is_io_unwritable_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    )
}

fn is_existing_ancestor_unwritable(path: &Path) -> bool {
    let Some(existing) = path.ancestors().find(|anc| fs::symlink_metadata(anc).is_ok()) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(existing.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is a valid NUL-terminated path string; `access` is read-only.
        let rc = unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return is_io_unwritable_error(&err)
                || matches!(
                    err.raw_os_error(),
                    Some(libc::EACCES | libc::EROFS | libc::EPERM)
                );
        }
        false
    }
    #[cfg(windows)]
    {
        fs::metadata(existing).is_ok_and(|m| m.permissions().readonly())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = existing;
        false
    }
}

fn probe_dir_writable(dir: &Path) -> std::io::Result<()> {
    let seq = WRITE_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".wprobe-{}-{seq}", std::process::id()));
    let _file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// Shared user-level cache root for Olem (`OLEM_CACHE_DIR` -> OS cache dir -> `temp_dir/olem-cache`).
pub fn olem_cache_root() -> PathBuf {
    if let Ok(d) = std::env::var("OLEM_CACHE_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d);
    }
    #[cfg(target_os = "macos")]
    if let Ok(h) = std::env::var("HOME")
        && !h.trim().is_empty()
    {
        return PathBuf::from(h).join("Library/Caches/olem");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(x) = std::env::var("XDG_CACHE_HOME")
            && !x.trim().is_empty()
        {
            return PathBuf::from(x).join("olem");
        }
        if let Ok(h) = std::env::var("HOME")
            && !h.trim().is_empty()
        {
            return PathBuf::from(h).join(".cache/olem");
        }
    }
    #[cfg(windows)]
    if let Ok(l) = std::env::var("LOCALAPPDATA")
        && !l.trim().is_empty()
    {
        return PathBuf::from(l).join("olem").join("cache");
    }
    std::env::temp_dir().join("olem-cache")
}

/// Parent directory for externalized non-Git workspace state (`<cache>/workspaces`),
/// keeping SVN/Hg/P4 and non-Git directories completely free of `.olem-data` pollution.
pub fn non_git_workspaces_root() -> PathBuf {
    let primary = if let Ok(d) = std::env::var("OLEM_WORKSPACE_DATA_DIR")
        && !d.trim().is_empty()
    {
        PathBuf::from(d)
    } else {
        olem_cache_root().join("workspaces")
    };
    if is_existing_ancestor_unwritable(&primary) {
        return std::env::temp_dir().join("olem-workspaces");
    }
    primary
}

fn resolve_non_git_workspace_common_dir(repo_id: &str) -> PathBuf {
    let prefix = &repo_id[..16];
    let primary_common = non_git_workspaces_root().join(prefix);
    let known_unwritable = unwritable_workspace_common_dirs()
        .lock()
        .contains(&primary_common);
    if known_unwritable || is_existing_ancestor_unwritable(&primary_common.join("olem")) {
        return std::env::temp_dir().join("olem-workspaces").join(prefix);
    }
    primary_common
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NonGitWorkspaceMeta {
    worktree_root: PathBuf,
    repo_id: String,
    last_used_epoch_secs: u64,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_non_git_workspace_meta(common_dir: &Path, worktree_root: &Path, repo_id: &str) {
    let meta_path = common_dir.join("workspace.json");
    if let Ok(m) = fs::metadata(&meta_path)
        && let Ok(mod_t) = m.modified()
        && mod_t.elapsed().is_ok_and(|d| d < Duration::from_secs(60))
    {
        return;
    }
    let meta = NonGitWorkspaceMeta {
        worktree_root: worktree_root.to_path_buf(),
        repo_id: repo_id.to_string(),
        last_used_epoch_secs: current_unix_secs(),
    };
    if let Ok(bytes) = serde_json::to_vec(&meta) {
        let tmp = common_dir.join(format!("workspace.json.tmp-{}", std::process::id()));
        if fs::write(&tmp, bytes).is_ok() {
            let _ = rename_with_windows_retry(&tmp, &meta_path);
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// Removes stale/orphaned externalized non-Git workspace state directories under
/// `non_git_workspaces_root()`, skipping any entry that still has a live daemon PID.
pub fn gc_stale_non_git_workspaces(max_scan: usize, max_age_secs: u64) -> usize {
    gc_stale_non_git_workspaces_in(&non_git_workspaces_root(), None, max_scan, max_age_secs)
}

fn olem_dir_has_active_or_pending_tx(olem_dir: &Path) -> bool {
    if LeaderLock::is_locked(olem_dir.join("daemon.lock")) {
        return true;
    }
    match TxLock::is_held(olem_dir.join("tx.lock")) {
        Ok(false) => {}
        Ok(true) | Err(_) => return true,
    }
    let tx_dir = olem_dir.join("tx");
    let entries = match fs::read_dir(&tx_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let path = entry.path();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("journal" | "receipt"))
            || fname.starts_with(".preparing-")
            || fname.starts_with(".committed-")
        {
            return true;
        }
    }
    false
}

pub fn gc_stale_non_git_workspaces_in(
    base_dir: &Path,
    skip_repo_prefix: Option<&str>,
    max_scan: usize,
    max_age_secs: u64,
) -> usize {
    let Ok(rd) = fs::read_dir(base_dir) else {
        return 0;
    };
    let now = current_unix_secs();
    let mut removed = 0usize;
    for entry in rd.flatten().take(max_scan) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(skip) = skip_repo_prefix
            && path.file_name().and_then(|n| n.to_str()) == Some(skip)
        {
            continue;
        }
        let meta_path = path.join("workspace.json");
        let Ok(raw) = fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_str::<NonGitWorkspaceMeta>(&raw) else {
            continue;
        };
        // Never remove an entry that still has a live daemon process.
        let olem_dir = path.join("olem");
        let daemon_json = olem_dir.join("daemon.json");
        if let Ok(d_raw) = fs::read_to_string(&daemon_json)
            && let Ok(rec) = serde_json::from_str::<DaemonDiscoveryRecord>(&d_raw)
            && is_pid_alive(rec.pid)
        {
            continue;
        }
        // Never remove an entry with an active leader/tx lock or pending recovery journals/receipts.
        if olem_dir_has_active_or_pending_tx(&olem_dir) {
            continue;
        }
        let missing_root = !meta.worktree_root.exists();
        let expired = max_age_secs > 0
            && now.saturating_sub(meta.last_used_epoch_secs) > max_age_secs;
        if (missing_root || expired) && fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

impl RepoIdentity {
    pub fn olem_data_dir(&self) -> PathBuf {
        self.common_dir.join("olem")
    }

    /// Legacy `v0.1.10` in-tree state directory (`<worktree_root>/.olem-data/olem`) for non-Git
    /// workspaces prior to externalizing non-Git workspace state under the user cache directory.
    pub fn legacy_in_tree_olem_data_dir(&self) -> Option<PathBuf> {
        (!self.is_git_repo).then(|| self.worktree_root.join(".olem-data").join("olem"))
    }

    /// Returns `<worktree_root>/.olem-data/olem` ONLY when that legacy directory already exists.
    pub fn existing_legacy_in_tree_olem_data_dir(&self) -> Option<PathBuf> {
        self.legacy_in_tree_olem_data_dir().filter(|d| d.is_dir())
    }

    /// Returns `<worktree_root>/.olem-data/olem/olem.db` ONLY when that legacy SQLite file exists.
    pub fn existing_legacy_in_tree_db_path(&self) -> Option<PathBuf> {
        self.existing_legacy_in_tree_olem_data_dir()
            .map(|d| d.join("olem.db"))
            .filter(|p| p.is_file())
    }

    /// Returns `(legacy_tx_lock_path, legacy_tx_dir)` ONLY when a legacy in-tree `.olem-data/olem/tx`
    /// directory already exists on disk for this non-Git workspace (never creates `.olem-data`).
    pub fn existing_legacy_in_tree_tx_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let olem_dir = self.legacy_in_tree_olem_data_dir()?;
        let tx_dir = olem_dir.join("tx");
        tx_dir.is_dir().then(|| (olem_dir.join("tx.lock"), tx_dir))
    }

    /// Ensures `olem_data_dir()` exists and is writable on disk.
    ///
    /// For non-Git workspaces whose external cache directory is unwritable inside a strict OS
    /// sandbox (`PermissionDenied` / `ReadOnlyFilesystem`), falls back cleanly to
    /// `std::env::temp_dir()/olem-workspaces/<id>/olem` and updates `common_dir`/`git_dir` in place
    /// so subsequent paths stay consistent.
    pub fn ensure_olem_data_dir_in_place(&mut self) -> std::io::Result<PathBuf> {
        let dir = self.olem_data_dir();
        let prep_res = fs::create_dir_all(&dir).and_then(|()| {
            if self.is_git_repo {
                Ok(())
            } else {
                probe_dir_writable(&dir)
            }
        });
        match prep_res {
            Ok(()) => {}
            Err(err) if !self.is_git_repo && is_io_unwritable_error(&err) => {
                let fb_common = std::env::temp_dir()
                    .join("olem-workspaces")
                    .join(&self.repo_id[..16]);
                if self.common_dir == fb_common {
                    return Err(err);
                }
                unwritable_workspace_common_dirs()
                    .lock()
                    .insert(self.common_dir.clone());
                self.common_dir = fb_common.clone();
                self.git_dir = fb_common;
                let fb_dir = self.olem_data_dir();
                fs::create_dir_all(&fb_dir)?;
                probe_dir_writable(&fb_dir)?;
            }
            Err(err) => return Err(err),
        }
        if !self.is_git_repo {
            write_non_git_workspace_meta(&self.common_dir, &self.worktree_root, &self.repo_id);
            static LAZY_GC_ONCE: OnceLock<()> = OnceLock::new();
            let base = self.common_dir.parent().map(Path::to_path_buf);
            let skip = self.repo_id[..16].to_string();
            LAZY_GC_ONCE.get_or_init(move || {
                if let Some(b) = base {
                    let _ = gc_stale_non_git_workspaces_in(&b, Some(&skip), 32, 30 * 86_400);
                }
            });
        }
        Ok(self.olem_data_dir())
    }

    pub fn db_path(&self) -> PathBuf {
        self.olem_data_dir().join("olem.db")
    }

    pub fn l0_cache_path(&self) -> PathBuf {
        self.olem_data_dir()
            .join(format!("l0-{}.cache", &self.worktree_id[..16]))
    }

    pub fn trigram_index_path(&self) -> PathBuf {
        self.olem_data_dir()
            .join(format!("trigram-{}.idx", &self.worktree_id[..16]))
    }

    pub fn l0_stamp_path(&self) -> PathBuf {
        self.olem_data_dir()
            .join(format!("l0-{}.stamp", &self.worktree_id[..16]))
    }

    pub fn default_ipc_endpoint(&self) -> PathBuf {
        #[cfg(unix)]
        {
            // Keyed by protocol version + common_dir `repo_id` (< 104 bytes Unix socket limit).
            std::env::temp_dir().join(format!(
                "olem-p{}-{}.sock",
                crate::DAEMON_PROTOCOL_VERSION,
                &self.repo_id[..16]
            ))
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!(
                r"\\.\pipe\olem-p{}-{}",
                crate::DAEMON_PROTOCOL_VERSION,
                &self.repo_id[..16]
            ))
        }
    }

    /// Legacy v0.1.x (protocol v2) default IPC endpoint before the `p{version}` prefix was added.
    pub fn legacy_v2_ipc_endpoint(&self) -> PathBuf {
        #[cfg(unix)]
        {
            std::env::temp_dir().join(format!("olem-{}.sock", &self.repo_id[..16]))
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!(r"\\.\pipe\olem-{}", &self.repo_id[..16]))
        }
    }

    pub fn daemon_info_path(&self) -> PathBuf {
        self.olem_data_dir().join("daemon.json")
    }

    pub fn daemon_log_dir(&self) -> PathBuf {
        self.olem_data_dir().join("logs")
    }

    pub fn daemon_log_path(&self) -> PathBuf {
        self.daemon_log_dir().join("daemon.log")
    }

    fn read_live_discovery_at(&self, info_path: &Path) -> Option<DaemonDiscoveryRecord> {
        let raw = fs::read_to_string(info_path).ok()?;
        let rec: DaemonDiscoveryRecord = serde_json::from_str(&raw).ok()?;
        if rec.repo_id != self.repo_id || !is_pid_alive(rec.pid) {
            return None;
        }
        if !crate::endpoint_exists(Path::new(&rec.endpoint)) {
            return None;
        }
        Some(rec)
    }

    /// Reads the live daemon discovery record for this repository regardless of `protocol_version`,
    /// so upgrade, stop, and doctor paths can detect and retire an older-protocol daemon.
    pub fn read_any_live_daemon_discovery(&self) -> Option<DaemonDiscoveryRecord> {
        self.read_live_discovery_at(&self.daemon_info_path())
            .or_else(|| {
                self.legacy_in_tree_olem_data_dir()
                    .and_then(|d| self.read_live_discovery_at(&d.join("daemon.json")))
            })
    }

    pub fn read_live_daemon_discovery(&self) -> Option<DaemonDiscoveryRecord> {
        self.read_any_live_daemon_discovery()
            .filter(|rec| rec.protocol_version == crate::DAEMON_PROTOCOL_VERSION)
    }

    /// Reads the PID recorded inside `<common_dir>/olem/daemon.lock`, if present and numeric.
    pub fn read_daemon_lock_pid(&self) -> Option<u32> {
        fs::read_to_string(self.lock_path())
            .ok()?
            .lines()
            .next()?
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&pid| pid > 0)
    }

    pub fn write_daemon_discovery(&self, rec: &DaemonDiscoveryRecord) -> Result<()> {
        let info_path = self.daemon_info_path();
        if let Some(parent) = info_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = info_path.with_extension(format!("json.tmp.{}", std::process::id()));
        let payload = serde_json::to_vec_pretty(rec)?;
        fs::write(&tmp_path, payload)?;
        rename_with_windows_retry(&tmp_path, &info_path)?;
        Ok(())
    }

    pub fn remove_daemon_discovery_if_pid(&self, expected_pid: u32) {
        let info_path = self.daemon_info_path();
        if let Ok(raw) = fs::read_to_string(&info_path)
            && let Ok(rec) = serde_json::from_str::<DaemonDiscoveryRecord>(&raw)
            && rec.pid == expected_pid
        {
            let _ = fs::remove_file(&info_path);
        }
    }

    pub fn socket_path(&self) -> PathBuf {
        if let Some(rec) = self.read_live_daemon_discovery() {
            return PathBuf::from(rec.endpoint);
        }
        self.default_ipc_endpoint()
    }

    pub fn lock_path(&self) -> PathBuf {
        self.olem_data_dir().join("daemon.lock")
    }

    pub fn spawn_lock_path(&self) -> PathBuf {
        self.olem_data_dir().join("spawn.lock")
    }

    pub fn tx_lock_path(&self) -> PathBuf {
        self.olem_data_dir().join("tx.lock")
    }

    pub fn tx_dir(&self) -> PathBuf {
        self.olem_data_dir().join("tx")
    }

    pub fn continuity_path(&self) -> PathBuf {
        self.olem_data_dir()
            .join(format!("continuity-{}.txt", &self.worktree_id[..16]))
    }

    pub fn compact_flag_path(&self) -> PathBuf {
        self.olem_data_dir()
            .join(format!("compact-{}.flag", &self.worktree_id[..16]))
    }

    pub fn tee_dir(&self) -> PathBuf {
        self.olem_data_dir().join("tee")
    }
}

/// Exclusive non-blocking OS file lock (`flock(LOCK_EX | LOCK_NB)`) held on `<common_dir>/olem/daemon.lock`
/// for the entire lifetime of the single-writer repository daemon.
pub struct LeaderLock {
    file: File,
    path: PathBuf,
}

impl LeaderLock {
    pub fn try_acquire(lock_path: impl AsRef<Path>) -> Result<Option<Self>> {
        let path = lock_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create lock dir {}", parent.display()))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open lock file {}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            use std::os::fd::AsRawFd;
            let fd = file.as_fd().as_raw_fd();
            // SAFETY: fd is a valid open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Ok(None);
                }
                return Err(err).with_context(|| format!("flock failed on {}", path.display()));
            }
        }

        #[cfg(windows)]
        {
            if !win_try_lock_exclusive(&file)? {
                return Ok(None);
            }
        }

        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.sync_all();

        Ok(Some(Self { file, path }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Non-destructively checks whether another handle currently holds the exclusive leader lock.
    pub fn is_locked(lock_path: impl AsRef<Path>) -> bool {
        let path = lock_path.as_ref();
        let Ok(file) = OpenOptions::new().read(true).write(true).open(path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::fd::{AsFd, AsRawFd};
            let fd = file.as_fd().as_raw_fd();
            // SAFETY: fd is a valid open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                unsafe {
                    let _ = libc::flock(fd, libc::LOCK_UN);
                }
                false
            } else {
                let err = std::io::Error::last_os_error();
                err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
            }
        }
        #[cfg(windows)]
        {
            match win_try_lock_exclusive(&file) {
                Ok(true) => {
                    win_unlock_exclusive(&file);
                    false
                }
                Ok(false) => true,
                Err(_) => false,
            }
        }
    }
}

impl Drop for LeaderLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            use std::os::fd::AsRawFd;
            let fd = self.file.as_fd().as_raw_fd();
            unsafe {
                let _ = libc::flock(fd, libc::LOCK_UN);
            }
        }
        #[cfg(windows)]
        {
            win_unlock_exclusive(&self.file);
        }
    }
}

/// Exclusive OS file lock (`flock`) protecting `<common_dir>/olem/tx/` so journal recovery
/// and multi-file edit commits never race across processes or worktrees.
pub struct TxLock {
    file: File,
    path: PathBuf,
}

impl TxLock {
    /// Probe an existing lock without creating a file or replacing the owner's PID.
    pub fn is_held(path: impl AsRef<Path>) -> std::io::Result<bool> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        #[cfg(windows)]
        {
            match win_try_lock_exclusive(&file)? {
                true => {
                    win_unlock_exclusive(&file);
                    Ok(false)
                }
                false => Ok(true),
            }
        }
        #[cfg(not(windows))]
        {
            match file.try_lock() {
                Ok(()) => Ok(false),
                Err(fs::TryLockError::WouldBlock) => Ok(true),
                Err(fs::TryLockError::Error(err)) => Err(err),
            }
        }
    }

    pub fn acquire(lock_path: impl AsRef<Path>, timeout: std::time::Duration) -> Result<Self> {
        Self::acquire_cancellable(lock_path, timeout, None)
    }

    pub fn acquire_cancellable(
        lock_path: impl AsRef<Path>,
        timeout: std::time::Duration,
        cancel_state: Option<&std::sync::atomic::AtomicU8>,
    ) -> Result<Self> {
        use std::sync::atomic::Ordering;
        if cancel_state.is_some_and(|s| s.load(Ordering::Acquire) == 1) {
            anyhow::bail!("transaction lock acquisition cancelled because client disconnected");
        }
        let path = lock_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create tx lock dir {}", parent.display()))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open tx lock file {}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::fd::{AsFd, AsRawFd};
            let fd = file.as_fd().as_raw_fd();
            let deadline = std::time::Instant::now() + timeout;
            loop {
                if cancel_state.is_some_and(|s| s.load(Ordering::Acquire) == 1) {
                    anyhow::bail!(
                        "transaction lock acquisition cancelled because client disconnected"
                    );
                }
                // SAFETY: fd is a valid open file descriptor owned by `file`.
                let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                let contended = err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN);
                if !contended {
                    return Err(err)
                        .with_context(|| format!("flock failed on tx lock {}", path.display()));
                }
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "timed out acquiring transaction lock {} after {}ms",
                        path.display(),
                        timeout.as_millis()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }

        #[cfg(windows)]
        {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                if cancel_state.is_some_and(|s| s.load(Ordering::Acquire) == 1) {
                    anyhow::bail!(
                        "transaction lock acquisition cancelled because client disconnected"
                    );
                }
                if win_try_lock_exclusive(&file)
                    .with_context(|| format!("LockFileEx failed on tx lock {}", path.display()))?
                {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "timed out acquiring transaction lock {} after {}ms",
                        path.display(),
                        timeout.as_millis()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }

        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());

        Ok(Self { file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TxLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::{AsFd, AsRawFd};
            let fd = self.file.as_fd().as_raw_fd();
            unsafe {
                let _ = libc::flock(fd, libc::LOCK_UN);
            }
        }
        #[cfg(windows)]
        {
            win_unlock_exclusive(&self.file);
        }
    }
}

#[cfg(windows)]
const WIN_LOCK_OFFSET_LOW: u32 = 0xFFFF_0000;

#[cfg(windows)]
fn win_try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle();
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = WIN_LOCK_OFFSET_LOW;
    // SAFETY: `handle` is an open file handle and `overlapped` lives for the non-blocking call.
    let ok = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(windows)]
fn win_unlock_exclusive(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle();
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = WIN_LOCK_OFFSET_LOW;
    unsafe {
        let _ = UnlockFileEx(handle, 0, 1, 0, &mut overlapped);
    }
}

#[cfg(any(windows, test))]
fn windows_filetime_100ns_to_unix(ticks: i64) -> Option<(i64, i64)> {
    const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF_100NS {
        return None;
    }
    let rel = ticks - EPOCH_DIFF_100NS;
    let secs = rel / 10_000_000;
    let nanos = (rel % 10_000_000) * 100;
    Some((secs, nanos))
}

/// Queries OS-level file identity `(dev, ino, ctime_secs, ctime_nanos)` without following symlinks.
/// Uses `lstat` on Unix and NTFS `(dwVolumeSerialNumber, nFileIndex, ChangeTime)` on Windows.
pub fn query_file_os_identity(path: &Path) -> Option<(u64, u64, i64, i64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).ok()?;
        let ino = meta.ino();
        if ino == 0 {
            return None;
        }
        Some((meta.dev(), ino, meta.ctime(), meta.ctime_nsec()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FileBasicInfo, GetFileInformationByHandle,
            GetFileInformationByHandleEx, OPEN_EXISTING,
        };

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_READ_ATTRIBUTES` queries metadata without
        // reading data or updating access times; `FILE_FLAG_BACKUP_SEMANTICS` allows opening
        // directories; `FILE_FLAG_OPEN_REPARSE_POINT` avoids following symlinks.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return None;
        }

        let mut bhfi: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok_bhfi = unsafe { GetFileInformationByHandle(handle, &mut bhfi) };

        let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        let ok_basic = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast::<core::ffi::c_void>(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };

        unsafe {
            let _ = CloseHandle(handle);
        }

        if ok_bhfi == 0 || ok_basic == 0 {
            return None;
        }
        let dev = u64::from(bhfi.dwVolumeSerialNumber);
        let ino = (u64::from(bhfi.nFileIndexHigh) << 32) | u64::from(bhfi.nFileIndexLow);
        if ino == 0 {
            return None;
        }
        let (ctime_secs, ctime_nanos) = windows_filetime_100ns_to_unix(basic.ChangeTime)?;
        Some((dev, ino, ctime_secs, ctime_nanos))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// OS-level process identity combining PID with process creation/start timestamp to prevent
/// PID-reuse false positives when reconciling orphaned operations after daemon crashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_token: u64,
}

/// Captures `(pid, start_token)` for a currently running OS process, or `None` if absent/inaccessible.
pub fn capture_process_identity(pid: u32) -> Option<ProcessIdentity> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let read = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if read == size {
            let start_token = info
                .pbi_start_tvsec
                .wrapping_mul(1_000_000)
                .wrapping_add(info.pbi_start_tvusec);
            return Some(ProcessIdentity { pid, start_token });
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = raw.rsplit_once(") ")?.1;
        // Field 3 is state (index 0 after ") "); field 22 (starttime) is index 19.
        let start_token = after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()?;
        Some(ProcessIdentity { pid, start_token })
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut exit_code: u32 = 0;
            let mut created: FILETIME = std::mem::zeroed();
            let mut exited: FILETIME = std::mem::zeroed();
            let mut kernel: FILETIME = std::mem::zeroed();
            let mut user: FILETIME = std::mem::zeroed();
            let alive = GetExitCodeProcess(h, &mut exit_code) != 0
                && exit_code == (STILL_ACTIVE as u32)
                && GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) != 0;
            let _ = CloseHandle(h);
            if alive {
                let start_token =
                    ((created.dwHighDateTime as u64) << 32) | (created.dwLowDateTime as u64);
                Some(ProcessIdentity { pid, start_token })
            } else {
                None
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        is_pid_alive(pid).then_some(ProcessIdentity {
            pid,
            start_token: 0,
        })
    }
}

/// Checks whether the exact same OS process (matching both PID and creation timestamp) is still alive.
pub fn is_same_process_alive(identity: ProcessIdentity) -> bool {
    capture_process_identity(identity.pid)
        .is_some_and(|cur| cur.start_token == identity.start_token)
}

/// Checks whether a local OS process `pid` is still alive (`kill(pid, 0)` on Unix, `OpenProcess` on Windows).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: signal 0 only checks process existence/permission without delivering a signal.
        let rc = unsafe { libc::kill(pid as i32, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, GetLastError, STILL_ACTIVE,
        };
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut exit_code);
            let _ = CloseHandle(h);
            ok != 0 && exit_code == (STILL_ACTIVE as u32)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

/// Sends a termination signal (`SIGTERM` on Unix, `TerminateProcess` on Windows)
/// to a verified non-self local PID.
pub fn terminate_pid_gracefully(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: caller verified `pid` identity via repo-scoped handshake/discovery and non-self check.
        unsafe { libc::kill(pid as i32, libc::SIGTERM) == 0 }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        // SAFETY: caller verified `pid` identity via repo-scoped handshake/discovery and non-self check.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 0) != 0;
            let _ = CloseHandle(h);
            ok
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Returns the parent process ID (`getppid` on Unix, Toolhelp snapshot on Windows).
pub fn current_parent_pid() -> Option<u32> {
    #[cfg(unix)]
    {
        let ppid = unsafe { libc::getppid() };
        (ppid > 1).then_some(ppid as u32)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };

        let self_pid = std::process::id();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return None;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == self_pid {
                        if entry.th32ParentProcessID > 0 {
                            found = Some(entry.th32ParentProcessID);
                        }
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
            found
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Zero-`gix` (<0.1ms) Git common_dir & worktree discovery for synchronous `<12ms` CLI hooks,
/// supporting both main worktrees (`.git` directory) and linked worktrees (`.git` file + `commondir`).
pub fn discover_repo_fast(start: &Path) -> RepoIdentity {
    let canonical_start = normalize_canon_path(start);
    let mut cur: Option<&Path> = Some(canonical_start.as_path());
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::metadata(&dot_git) {
            if meta.is_dir() {
                let worktree_root = dir.to_path_buf();
                let common_dir = normalize_canon_path(&dot_git);
                let git_dir = common_dir.clone();
                let repo_id = blake3::hash(common_dir.to_string_lossy().as_bytes())
                    .to_hex()
                    .to_string();
                let worktree_id = blake3::hash(worktree_root.to_string_lossy().as_bytes())
                    .to_hex()
                    .to_string();
                return RepoIdentity {
                    worktree_root,
                    common_dir,
                    git_dir,
                    repo_id,
                    worktree_id,
                    is_git_repo: true,
                    is_linked_worktree: false,
                };
            } else if meta.is_file()
                && let Ok(raw) = fs::read_to_string(&dot_git)
                && let Some(rest) = raw.trim().strip_prefix("gitdir:")
            {
                let gd_raw = PathBuf::from(rest.trim());
                let gd_resolved = if gd_raw.is_absolute() {
                    gd_raw
                } else {
                    dir.join(gd_raw)
                };
                let git_dir = normalize_canon_path(&gd_resolved);
                let common_dir = if let Ok(cd_str) = fs::read_to_string(git_dir.join("commondir")) {
                    let cd_raw = PathBuf::from(cd_str.trim());
                    let cd_resolved = if cd_raw.is_absolute() {
                        cd_raw
                    } else {
                        git_dir.join(cd_raw)
                    };
                    normalize_canon_path(&cd_resolved)
                } else {
                    git_dir.clone()
                };
                let worktree_root = dir.to_path_buf();
                let repo_id = blake3::hash(common_dir.to_string_lossy().as_bytes())
                    .to_hex()
                    .to_string();
                let worktree_id = blake3::hash(worktree_root.to_string_lossy().as_bytes())
                    .to_hex()
                    .to_string();
                return RepoIdentity {
                    worktree_root,
                    common_dir,
                    git_dir,
                    repo_id,
                    worktree_id,
                    is_git_repo: true,
                    is_linked_worktree: true,
                };
            }
        }
        cur = dir.parent();
    }

    let fallback_root = strip_workspace_plugin_dir(&canonical_start);
    let repo_id = blake3::hash(fallback_root.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    let fallback_common = resolve_non_git_workspace_common_dir(&repo_id);
    RepoIdentity {
        worktree_root: fallback_root,
        common_dir: fallback_common.clone(),
        git_dir: fallback_common,
        repo_id: repo_id.clone(),
        worktree_id: repo_id,
        is_git_repo: false,
        is_linked_worktree: false,
    }
}

fn strip_workspace_plugin_dir(path: &Path) -> PathBuf {
    let Some(plugins_dir) = path.parent() else {
        return path.to_path_buf();
    };
    if plugins_dir.file_name().and_then(|s| s.to_str()) != Some("plugins") {
        return path.to_path_buf();
    }
    let Some(cust_dir) = plugins_dir.parent() else {
        return path.to_path_buf();
    };
    let is_workspace_cust = matches!(
        cust_dir.file_name().and_then(|s| s.to_str()),
        Some(".agents" | ".agent" | "_agents" | "_agent")
    );
    if !is_workspace_cust {
        return path.to_path_buf();
    }
    if let Some(ws_root) = cust_dir.parent()
        && ws_root.is_dir()
    {
        return ws_root.to_path_buf();
    }
    path.to_path_buf()
}

/// Runs a read-only `git` plumbing command in `workdir` and returns its stdout on success.
/// Mirrors an isolated repository open: user/system gitconfig is ignored (OS sandboxes such as
/// Seatbelt / Landlock that deny `$HOME` never hit `EPERM`), pathspecs are literal, no optional
/// index locks are taken, and no console window is allocated on Windows.
pub fn git_readonly(workdir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Option<Vec<u8>> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new("git");
    cmd.current_dir(workdir)
        .args(["-c", "safe.directory=*"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::proc_exec::configure_no_window_std(&mut cmd, false);
    let mut child = cmd.spawn().ok()?;
    let pipe = child.stdin.take();
    let out = std::thread::scope(|scope| {
        if let (Some(input), Some(mut pipe)) = (stdin, pipe) {
            scope.spawn(move || pipe.write_all(input));
        }
        child.wait_with_output()
    })
    .ok()?;
    out.status.success().then_some(out.stdout)
}

/// Discovers Git repository identity using zero-dependency `.git` directory/file resolution,
/// correctly resolving `common_dir` for both main repos and linked Git worktrees.
pub fn discover_repo(start: &Path) -> RepoIdentity {
    discover_repo_fast(start)
}

fn read_offset_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let mut c = *buf.first()?;
    let mut val = usize::from(c & 0x7f);
    let mut i = 0;
    while c & 0x80 != 0 {
        i += 1;
        if i > 8 {
            return None;
        }
        c = *buf.get(i)?;
        val = ((val + 1) << 7) | usize::from(c & 0x7f);
    }
    Some((val, i + 1))
}

/// Parses entry paths of a `.git/index` file (`DIRC` v2-v4). Returns `None` for layouts that
/// need the shared index (split index `link` extension) or for corrupt data.
fn parse_git_index_paths(data: &[u8], hash_len: usize) -> Option<Vec<Vec<u8>>> {
    let be32 =
        |at: usize| Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize);
    if data.get(..4)? != b"DIRC" {
        return None;
    }
    let version = be32(4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = be32(8)?;
    let mut paths: Vec<Vec<u8>> = Vec::with_capacity(count.min(1 << 20));
    let mut pos = 12;
    for _ in 0..count {
        let flags_at = pos + 40 + hash_len;
        let flags = u16::from_be_bytes(data.get(flags_at..flags_at + 2)?.try_into().ok()?);
        let mut p = flags_at + 2;
        if version >= 3 && flags & 0x4000 != 0 {
            p += 2;
        }
        let mut path = Vec::new();
        if version == 4 {
            let (strip, n) = read_offset_varint(data.get(p..)?)?;
            let prev = paths.last().map_or(&[][..], |v| v.as_slice());
            path.extend_from_slice(&prev[..prev.len().checked_sub(strip)?]);
            p += n;
        }
        let end = p + data.get(p..)?.iter().position(|&b| b == 0)?;
        path.extend_from_slice(&data[p..end]);
        pos = if version == 4 {
            end + 1
        } else {
            pos + ((end - pos + 8) & !7)
        };
        paths.push(path);
    }
    while data.len().saturating_sub(pos) > hash_len {
        if data.get(pos..pos + 4)? == b"link" {
            return None;
        }
        pos += 8 + be32(pos + 4)?;
    }
    Some(paths)
}

fn read_repo_index_paths(repo: &RepoIdentity) -> Vec<Vec<u8>> {
    let sha256 = fs::read_to_string(repo.common_dir.join("config"))
        .is_ok_and(|c| c.to_ascii_lowercase().contains("objectformat = sha256"));
    fs::read(repo.git_dir.join("index"))
        .ok()
        .and_then(|data| parse_git_index_paths(&data, if sha256 { 32 } else { 20 }))
        .or_else(|| {
            let out = git_readonly(&repo.worktree_root, &["ls-files", "-z"], None)?;
            Some(
                out.split(|&b| b == 0)
                    .filter(|p| !p.is_empty())
                    .map(<[u8]>::to_vec)
                    .collect(),
            )
        })
        .unwrap_or_default()
}

fn collect_repo_index_rel_paths(
    repo: &RepoIdentity,
    sub_root: &Path,
    mount_prefix: Option<&str>,
    out: &mut Vec<String>,
) {
    let canon_workdir = normalize_canon_path(&repo.worktree_root);
    let sub_prefix: Option<String> = if paths_eq_platform(sub_root, &canon_workdir) {
        None
    } else if let Some(sub) = strip_prefix_platform(sub_root, &canon_workdir) {
        if sub.as_os_str().is_empty() {
            None
        } else {
            Some(format!("{}/", sub.to_string_lossy().replace('\\', "/")))
        }
    } else {
        return;
    };

    for p_bytes in read_repo_index_paths(repo) {
        let Ok(raw_rel) = std::str::from_utf8(&p_bytes) else {
            continue;
        };
        let stripped = match sub_prefix.as_deref() {
            Some(sp) => match raw_rel.strip_prefix(sp) {
                Some(rest) => rest,
                None => continue,
            },
            None => raw_rel,
        };
        if stripped.is_empty()
            || stripped.split('/').any(|seg| {
                seg == ".."
                    || crate::workspace_filter::is_vcs_metadata_dir_name(seg)
                    || crate::workspace_filter::is_olem_internal_dir_name(seg)
            })
        {
            continue;
        }
        let full_rel = match mount_prefix {
            Some(mp) => format!("{mp}/{stripped}"),
            None => stripped.to_string(),
        };
        if out.last().is_some_and(|prev| prev == &full_rel) {
            continue;
        }
        out.push(full_rel);
    }
}

/// Returns slash-normalized workspace-relative paths of all files tracked in `.git/index`
/// under `canon_root` (supporting both direct Git repos / subdirectories and multi-repo
/// containers with nested Git subrepos). Excludes VCS metadata and `.olem-data` segments.
pub fn collect_git_tracked_rel_paths(canon_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let repo = discover_repo_fast(canon_root);
    if repo.is_git_repo {
        collect_repo_index_rel_paths(&repo, canon_root, None, &mut out);
        return out;
    }
    let topo = crate::subrepo::discover_container_topology(canon_root);
    for sub in &topo.subrepos {
        if sub.vcs == crate::workspace_filter::VcsKind::Git {
            let sub_repo = discover_repo_fast(&sub.abs_root);
            if sub_repo.is_git_repo {
                collect_repo_index_rel_paths(
                    &sub_repo,
                    &normalize_canon_path(&sub.abs_root),
                    Some(&sub.rel_prefix),
                    &mut out,
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_parser_matches_git_ls_files_for_all_index_versions() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalize_canon_path(dir.path());
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q"]);
        for rel in ["a.rs", "src/deep/b.rs", "src/deep/c.rs", "src/e f.txt", "z/\u{4e2d}.md"] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, rel).unwrap();
        }
        git(&["add", "-A"]);
        git(&["update-index", "--skip-worktree", "a.rs"]);
        let repo = discover_repo_fast(&root);
        let want = git_readonly(&root, &["ls-files", "-z"], None).unwrap();
        let want: Vec<&[u8]> = want.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
        assert_eq!(want.len(), 5);
        for version in ["2", "3", "4"] {
            git(&["update-index", "--index-version", version]);
            let data = fs::read(repo.git_dir.join("index")).unwrap();
            let got = parse_git_index_paths(&data, 20).unwrap();
            assert_eq!(got, want, "index v{version}");
        }
        assert_eq!(collect_git_tracked_rel_paths(&root.join("src")), ["deep/b.rs", "deep/c.rs", "e f.txt"]);
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\E:\wd").as_deref(),
            Some(r"E:\wd")
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\c:\Users\HappyBoy").as_deref(),
            Some(r"c:\Users\HappyBoy")
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\UNC\wsl.localhost\Ubuntu\home\dev\repo")
                .as_deref(),
            Some(r"\\wsl.localhost\Ubuntu\home\dev\repo")
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\unc\server\share\proj").as_deref(),
            Some(r"\\server\share\proj")
        );
        assert_eq!(strip_windows_verbatim_prefix_str(r"E:\wd"), None);
        assert_eq!(strip_windows_verbatim_prefix_str("/Users/kim/repo"), None);
    }

    #[test]
    fn parse_file_uri_handles_unix_windows_unc_and_rejects_other_schemes() {
        assert_eq!(
            parse_file_uri_str_for_platform("file:///Users/kim/my%20repo", false).as_deref(),
            Some("/Users/kim/my repo")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file://localhost/Users/kim/repo", false).as_deref(),
            Some("/Users/kim/repo")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file:/Users/kim/repo", false).as_deref(),
            Some("/Users/kim/repo")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file:///E:/wd", true).as_deref(),
            Some(r"E:\wd")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file:///e%3A/wd/wd_web", true).as_deref(),
            Some(r"e:\wd\wd_web")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file://E:/wd", true).as_deref(),
            Some(r"E:\wd")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file://localhost/C:/Users/HappyBoy", true).as_deref(),
            Some(r"C:\Users\HappyBoy")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file://wsl.localhost/Ubuntu/home/u/repo", true)
                .as_deref(),
            Some(r"\\wsl.localhost\Ubuntu\home\u\repo")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file:////server/share/dir", true).as_deref(),
            Some(r"\\server\share\dir")
        );
        assert_eq!(
            parse_file_uri_str_for_platform(r"E:\wd", true).as_deref(),
            Some(r"E:\wd")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("https://example.com/repo", false),
            None
        );
        assert_eq!(
            parse_file_uri_str_for_platform("http://localhost:8080/x", true),
            None
        );
        // Non-ASCII / multibyte boundaries at byte indices 5, 7, 8, 10 must never panic
        for cjk in ["/home/张三", "/tmp/日本", "/a/é/b", "日本/repo", "file:é"] {
            assert_eq!(
                parse_file_uri_str_for_platform(cjk, false).as_deref(),
                Some(cjk)
            );
            assert_eq!(strip_windows_verbatim_prefix_str(cjk), None);
        }
        assert_eq!(
            parse_file_uri_str_for_platform("file:///tmp/日本/a.rs", false).as_deref(),
            Some("/tmp/日本/a.rs")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file://张三host/share/日本", false).as_deref(),
            Some("//张三host/share/日本")
        );
        assert_eq!(
            parse_file_uri_str_for_platform("file:/tmp/日本", false).as_deref(),
            Some("/tmp/日本")
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\UNC\server\张三").as_deref(),
            Some(r"\\server\张三")
        );
        assert_eq!(
            windows_filetime_100ns_to_unix(116_444_736_000_000_000),
            None
        );
        assert_eq!(
            windows_filetime_100ns_to_unix(
                116_444_736_000_000_000 + 1_700_000_000 * 10_000_000 + 123_456_7
            ),
            Some((1_700_000_000, 123_456_700))
        );
    }

    #[test]
    fn windows_path_security_helpers_catch_drive_relative_ads_and_devices() {
        assert!(is_drive_relative_path("C:foo.txt"));
        assert!(is_drive_relative_path("c:"));
        assert!(!is_drive_relative_path(r"C:\foo.txt"));
        assert!(!is_drive_relative_path("C:/foo.txt"));
        assert!(!is_drive_relative_path("src/lib.rs"));

        assert!(has_ntfs_ads_str(".env::$DATA"));
        assert!(has_ntfs_ads_str(r"C:\repo\.env:secret"));
        assert!(has_ntfs_ads_str(r"\\?\C:\repo\lib.rs:zone"));
        assert!(!has_ntfs_ads_str(r"C:\repo\src\lib.rs"));
        assert!(!has_ntfs_ads_str(r"\\?\C:\repo\src\lib.rs"));
        assert!(!has_ntfs_ads_str(r"\\?\UNC\server\share\lib.rs"));

        for bad in ["CON", "con.txt", "NUL", "aux.rs", "PRN ", "COM1", "lpt9.log", "src/nul.txt"] {
            assert!(
                has_windows_reserved_device_name(Path::new(bad)),
                "{bad} should be rejected as reserved device name"
            );
        }
        for ok in ["src/console.rs", "src/null.rs", "com10.txt", "lpt0.rs", "config.toml"] {
            assert!(
                !has_windows_reserved_device_name(Path::new(ok)),
                "{ok} should be allowed"
            );
        }
    }

    #[test]
    fn non_git_workspace_externalizes_state_and_gcs_dead_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let svn_ws = tmp.path().join("svn_project");
        fs::create_dir_all(svn_ws.join(".svn/pristine")).unwrap();
        fs::write(svn_ws.join("main.rs"), "fn main() {}\n").unwrap();

        let mut repo = discover_repo_fast(&svn_ws);
        assert!(!repo.is_git_repo);
        assert!(
            !repo.common_dir.starts_with(&repo.worktree_root),
            "non-git state must live outside workspace root, got {}",
            repo.common_dir.display()
        );
        assert!(
            !svn_ws.join(".olem-data").exists(),
            "discover_repo_fast must never pollute SVN root with .olem-data"
        );

        let gc_base = tmp.path().join("gc_workspaces");
        let dead_entry = gc_base.join("dead000011112222");
        let live_entry = gc_base.join("live000011112222");
        let active_daemon_entry = gc_base.join("daem000011112222");
        fs::create_dir_all(dead_entry.join("olem")).unwrap();
        fs::create_dir_all(live_entry.join("olem")).unwrap();
        fs::create_dir_all(active_daemon_entry.join("olem")).unwrap();

        write_non_git_workspace_meta(
            &dead_entry,
            &tmp.path().join("deleted_workspace_does_not_exist"),
            "dead000011112222",
        );
        write_non_git_workspace_meta(&live_entry, &svn_ws, "live000011112222");
        write_non_git_workspace_meta(
            &active_daemon_entry,
            &tmp.path().join("deleted_but_daemon_alive"),
            "daem000011112222",
        );
        let live_rec = DaemonDiscoveryRecord {
            repo_id: "daem000011112222".into(),
            endpoint: String::new(),
            pid: std::process::id(),
            version: "0.1.0".into(),
            protocol_version: crate::DAEMON_PROTOCOL_VERSION,
            started_at_epoch_secs: 0,
        };
        fs::write(
            active_daemon_entry.join("olem/daemon.json"),
            serde_json::to_vec(&live_rec).unwrap(),
        )
        .unwrap();

        let removed = gc_stale_non_git_workspaces_in(&gc_base, None, 32, 30 * 86_400);
        assert_eq!(removed, 1);
        assert!(!dead_entry.exists(), "dead entry must be pruned");
        assert!(live_entry.exists(), "existing workspace entry must remain");
        assert!(
            active_daemon_entry.exists(),
            "entry with live daemon PID must never be pruned"
        );

        // Verify ensure_olem_data_dir_in_place keeps SVN working copy clean.
        repo.common_dir = gc_base.join(&repo.repo_id[..16]);
        repo.git_dir = repo.common_dir.clone();
        let data_dir = repo.ensure_olem_data_dir_in_place().unwrap();
        assert!(data_dir.is_dir());
        assert!(repo.common_dir.join("workspace.json").is_file());
        assert!(!svn_ws.join(".olem-data").exists());
    }

    #[test]
    fn gc_preserves_expired_non_git_workspace_with_pending_tx_or_held_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let live_ws = tmp.path().join("still_exists_ws");
        fs::create_dir_all(&live_ws).unwrap();

        let gc_base = tmp.path().join("gc_tx_base");
        let clean_expired = gc_base.join("aaaa000011112222");
        let journal_expired = gc_base.join("bbbb000011112222");
        let locked_expired = gc_base.join("cccc000011112222");
        fs::create_dir_all(clean_expired.join("olem")).unwrap();
        fs::create_dir_all(journal_expired.join("olem/tx")).unwrap();
        fs::create_dir_all(locked_expired.join("olem")).unwrap();

        for (dir, id) in [
            (&clean_expired, "aaaa000011112222"),
            (&journal_expired, "bbbb000011112222"),
            (&locked_expired, "cccc000011112222"),
        ] {
            let meta = NonGitWorkspaceMeta {
                worktree_root: live_ws.clone(),
                repo_id: id.to_string(),
                last_used_epoch_secs: 1,
            };
            fs::write(
                dir.join("workspace.json"),
                serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();
        }
        fs::write(
            journal_expired.join("olem/tx/prepared-crash.journal"),
            b"pending",
        )
        .unwrap();
        let _held_tx = TxLock::acquire(
            locked_expired.join("olem/tx.lock"),
            Duration::from_secs(2),
        )
        .unwrap();

        let removed = gc_stale_non_git_workspaces_in(&gc_base, None, 32, 30 * 86_400);
        assert_eq!(removed, 1, "only the clean expired workspace should be pruned");
        assert!(!clean_expired.exists());
        assert!(
            journal_expired.exists(),
            "expired workspace with pending recovery journal must be preserved"
        );
        assert!(
            locked_expired.exists(),
            "expired workspace with active TxLock must be preserved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn readonly_workspace_subdir_fallback_does_not_redirect_writable_sibling() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let shared_base = tmp.path().join("shared_workspaces");
        let ws_a = tmp.path().join("ws_a");
        let ws_b = tmp.path().join("ws_b");
        fs::create_dir_all(&shared_base).unwrap();
        fs::create_dir_all(&ws_a).unwrap();
        fs::create_dir_all(&ws_b).unwrap();

        let mut repo_a = discover_repo_fast(&ws_a);
        let mut repo_b = discover_repo_fast(&ws_b);
        let state_a = shared_base.join(&repo_a.repo_id[..16]);
        let state_b = shared_base.join(&repo_b.repo_id[..16]);
        repo_a.common_dir = state_a.clone();
        repo_a.git_dir = state_a.clone();
        repo_b.common_dir = state_b.clone();
        repo_b.git_dir = state_b.clone();

        repo_a.ensure_olem_data_dir_in_place().unwrap();
        repo_b.ensure_olem_data_dir_in_place().unwrap();

        let olem_a = state_a.join("olem");
        fs::set_permissions(&olem_a, fs::Permissions::from_mode(0o555)).unwrap();
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = Restore(olem_a.clone());

        if probe_dir_writable(&olem_a).is_ok() {
            // Running as root where 0555 remains writable.
            return;
        }

        // Workspace A falls back to temp_dir()/olem-workspaces/<id_a>.
        let fb_a = repo_a.ensure_olem_data_dir_in_place().unwrap();
        assert!(
            fb_a.starts_with(std::env::temp_dir().join("olem-workspaces")),
            "expected workspace A to fall back to temp dir, got {}",
            fb_a.display()
        );
        assert!(
            unwritable_workspace_common_dirs()
                .lock()
                .contains(&state_a),
            "workspace A state dir must be recorded individually"
        );
        assert!(
            !unwritable_workspace_common_dirs()
                .lock()
                .contains(&shared_base),
            "shared parent workspaces root must NOT be poisoned"
        );

        // Workspace B must stay on its original writable state directory.
        let dir_b = repo_b.ensure_olem_data_dir_in_place().unwrap();
        assert_eq!(repo_b.common_dir, state_b);
        assert_eq!(dir_b, state_b.join("olem"));
    }
}
