use crate::binary::ByteReader;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Strips Windows Win32 verbatim prefixes (`\\?\C:\...`, `\\?\UNC\server\share`,
/// `//?/C:/...`, and `//?/UNC/server/share`) from a path string.
pub fn strip_windows_verbatim_prefix_str(s: &str) -> Option<String> {
    if s.as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(br"\\?\UNC\"))
    {
        return Some(format!(r"\\{}", &s[8..]));
    }
    if s.as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"//?/UNC/"))
    {
        return Some(format!("//{}", &s[8..]));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some(rest.to_string());
        }
    }
    None
}

/// Strips `prefix` from a slash-normalized path string, case-insensitively on Windows.
pub fn strip_prefix_platform_str<'a>(
    path: &'a str,
    prefix: &str,
    windows: bool,
) -> Option<&'a str> {
    if windows {
        if path.len() >= prefix.len()
            && path.is_char_boundary(prefix.len())
            && path[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            Some(&path[prefix.len()..])
        } else {
            None
        }
    } else {
        path.strip_prefix(prefix)
    }
}

/// Use slash separators for paths read from the filesystem. On Unix a
/// backslash belongs to the filename, so replacing it would merge distinct files.
pub fn slash_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.into_owned()
    }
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
            let base = s
                .split(['.', ':'])
                .next()
                .unwrap_or("")
                .trim_end_matches(' ');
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

fn retry_windows_sharing_error(mut op: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    #[cfg(windows)]
    for delay_ms in [2, 4, 8, 16, 32] {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        match op() {
            Err(err)
                if matches!(
                    err.raw_os_error().map(|n| n as u32),
                    Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
                ) =>
            {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            result => return result,
        }
    }
    op()
}

pub fn rename_with_windows_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    retry_windows_sharing_error(|| fs::rename(src, dst))
}

pub fn remove_file_with_windows_retry(path: &Path) -> std::io::Result<()> {
    retry_windows_sharing_error(|| fs::remove_file(path))
}

/// Create a new staging file with no interval of broader Unix permissions.
pub fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Publish a complete, user-private file in one rename. A failed write leaves the old file intact.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(crate::next_unique_id(".olem-tmp"));
    let mut file = create_private_file(&tmp)?;
    let result = file.write_all(bytes);
    drop(file);
    if let Err(err) = result.and_then(|_| rename_with_windows_retry(&tmp, path)) {
        let _ = remove_file_with_windows_retry(&tmp);
        return Err(err);
    }
    Ok(())
}

pub fn write_json_atomic(path: &Path, value: &impl Serialize) -> std::io::Result<()> {
    write_bytes_atomic(path, &serde_json::to_vec(value)?)
}

/// Publish an already synced sibling without overwriting a competing creator.
/// The destination never names a partially written file.
#[cfg(windows)]
pub fn publish_new_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    let wide = |path: &Path| -> std::io::Result<Vec<u16>> {
        let mut buf: Vec<_> = path.as_os_str().encode_wide().collect();
        if buf.contains(&0) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        buf.push(0);
        Ok(buf)
    };
    let (src, dst) = (wide(src)?, wide(dst)?);
    retry_windows_sharing_error(|| {
        // Both strings are NUL-terminated. No REPLACE_EXISTING or COPY_ALLOWED.
        if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })
}

#[cfg(not(windows))]
pub fn publish_new_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let from = CString::new(src.as_os_str().as_bytes())?;
        let to = CString::new(dst.as_os_str().as_bytes())?;
        // Both paths are live C strings. Each platform tests absence and
        // changes the directory entry in the same filesystem operation.
        #[cfg(target_vendor = "apple")]
        let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if !err.raw_os_error().is_some_and(|code| {
            [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP, libc::ENOTSUP].contains(&code)
        }) {
            return Err(err);
        }
    }
    fs::hard_link(src, dst)?;
    // The link is already visible. A stale stage must not make the caller
    // roll back earlier files as though publication had failed.
    if let Err(err) = fs::remove_file(src) {
        crate::log_daemon_event(
            "warn",
            "apply_temp_cleanup",
            &format!("path={src:?} error={err}"),
        );
    }
    Ok(())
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
    let Some(existing) = path
        .ancestors()
        .find(|anc| fs::symlink_metadata(anc).is_ok())
    else {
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
    if let Err(err) = write_json_atomic(&meta_path, &meta) {
        crate::log_daemon_event(
            "warn",
            "workspace_meta_write_failed",
            &format!("path={} error={err}", meta_path.display()),
        );
    }
}

/// Removes stale/orphaned externalized non-Git workspace state directories under
/// `non_git_workspaces_root()`, skipping any entry that still has a live daemon PID.
pub fn gc_stale_non_git_workspaces(max_scan: usize, max_age_secs: u64) -> usize {
    gc_stale_non_git_workspaces_in(&non_git_workspaces_root(), None, max_scan, max_age_secs)
}

fn olem_dir_has_active_or_pending_tx(olem_dir: &Path) -> bool {
    for lock in ["daemon.lock", "tx.lock"] {
        if !matches!(TxLock::is_held(olem_dir.join(lock)), Ok(false)) {
            return true;
        }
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

// Directory iteration order is unspecified. Resume by name so a removed entry
// or a new process cannot send every bounded scan back to the same prefix.
fn workspace_gc_batch(
    base_dir: &Path,
    skip_repo_prefix: Option<&str>,
    max_scan: usize,
) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(base_dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if Some(name.as_str()) != skip_repo_prefix && entry.file_type()?.is_dir() {
            names.push(name);
        }
    }
    if names.len() > max_scan {
        let cursor = base_dir.join(".gc-cursor");
        names.sort_unstable();
        match fs::read_to_string(&cursor) {
            Ok(last) => {
                let start = names.partition_point(|name| name <= &last);
                names.rotate_left(start);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        names.truncate(max_scan);
        write_bytes_atomic(&cursor, names[max_scan - 1].as_bytes())?;
    }
    Ok(names)
}

pub fn gc_stale_non_git_workspaces_in(
    base_dir: &Path,
    skip_repo_prefix: Option<&str>,
    max_scan: usize,
    max_age_secs: u64,
) -> usize {
    if max_scan == 0 {
        return 0;
    }
    let names = match workspace_gc_batch(base_dir, skip_repo_prefix, max_scan) {
        Ok(names) => names,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                crate::log_daemon_event(
                    "warn",
                    "workspace_gc_scan_failed",
                    &format!("path={} error={e}", base_dir.display()),
                );
            }
            return 0;
        }
    };
    let now = current_unix_secs();
    let mut removed = 0usize;
    for name in names {
        let path = base_dir.join(name);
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
        let Ok(root_exists) = meta.worktree_root.try_exists() else {
            continue;
        };
        let expired =
            max_age_secs > 0 && now.saturating_sub(meta.last_used_epoch_secs) > max_age_secs;
        if (!root_exists || expired) && fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// The project path is also present in older non-Git `workspace.json` files.
#[derive(Serialize, Deserialize)]
pub struct ProjectRecord {
    pub worktree_root: PathBuf,
}

/// Private Git worktree records. Non-Git projects already have `workspace.json`.
pub fn project_index_dir() -> PathBuf {
    olem_cache_root().join("projects")
}

impl RepoIdentity {
    /// Record actual use, never a lookup by doctor or the global overview.
    pub fn remember_project(&self) {
        if !self.is_git_repo {
            write_non_git_workspace_meta(&self.common_dir, &self.worktree_root, &self.repo_id);
            return;
        }
        // Independent, atomic records keep concurrent clients from losing updates.
        let file = project_index_dir().join(format!("{}.json", self.worktree_id));
        if !file.is_file()
            && let Err(error) = write_json_atomic(
                &file,
                &ProjectRecord {
                    worktree_root: self.worktree_root.clone(),
                },
            )
        {
            crate::log_daemon_event(
                "warn",
                "project_index_write_failed",
                &format!("path={} error={error}", file.display()),
            );
        }
    }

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
        self.remember_project();
        if !self.is_git_repo {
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

    pub fn prewarm_lock_path(&self) -> PathBuf {
        self.olem_data_dir()
            .join(format!("prewarm-{}.lock", &self.worktree_id[..8]))
    }

    /// The hook and the daemon can refresh the same map concurrently. Publish the
    /// stamp last so a failed refresh cannot certify an older or incomplete map.
    pub fn write_l0_cache(&self, rendered: &str, stamp: Option<&str>) -> Result<()> {
        let map = self.l0_cache_path();
        let marker = self.l0_stamp_path();
        let _writer = try_lock_file(&map.with_extension("lock"))?
            .with_context(|| format!("another writer is updating {}", map.display()))?;
        if let Err(error) = remove_file_with_windows_retry(&marker)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error).with_context(|| format!("invalidate {}", marker.display()));
        }
        write_bytes_atomic(&map, rendered.as_bytes())
            .with_context(|| format!("write {}", map.display()))?;
        if let Some(stamp) = stamp {
            write_bytes_atomic(&marker, stamp.as_bytes())
                .with_context(|| format!("write {}", marker.display()))?;
        }
        Ok(())
    }

    pub fn default_ipc_endpoint(&self) -> PathBuf {
        let name = format!("olem-p{}-{}", crate::DAEMON_PROTOCOL_VERSION, &self.repo_id[..16]);
        #[cfg(unix)]
        {
            // New endpoints use the owner-only runtime directory. The path-length fallback
            // is stable across clients that set different TMPDIR values.
            crate::ipc::unix_socket_path(&std::env::temp_dir(), &format!("{name}.sock"))
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!(r"\\.\pipe\{name}"))
        }
    }

    /// Published versioned endpoints remain in the shared temp directory so
    /// clients can probe daemons started before the private-directory migration.
    pub fn ipc_endpoint_for_protocol(&self, protocol: u32) -> PathBuf {
        let name = format!("olem-p{protocol}-{}", &self.repo_id[..16]);
        #[cfg(unix)]
        {
            std::env::temp_dir().join(format!("{name}.sock"))
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!(r"\\.\pipe\{name}"))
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
        let info = self.daemon_info_path();
        write_bytes_atomic(&info, &serde_json::to_vec_pretty(rec)?)
            .with_context(|| format!("failed to publish daemon discovery at {}", info.display()))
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

    pub fn tee_dir(&self) -> PathBuf {
        self.olem_data_dir().join("tee")
    }
}

fn open_lock_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create lock dir {}", parent.display()))?;
    }
    File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("failed to open lock file {}", path.display()))
}

#[cfg(not(windows))]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(err)) => Err(err),
    }
}

/// Keep the returned guard for the duration of the lease. Contention returns None.
/// Unlike daemon and transaction locks, a plain lease never writes to the lock file.
pub fn try_lock_file(path: &Path) -> Result<Option<LeaderLock>> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    for _ in 0..4 {
        let file = open_lock_file(path)?;
        let acquired = try_lock_exclusive(&file)
            .with_context(|| format!("failed to lock {}", path.display()))?;
        if !acquired {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            let fd_meta = file.metadata()?;
            match fs::metadata(path) {
                Ok(path_meta)
                    if path_meta.dev() == fd_meta.dev() && path_meta.ino() == fd_meta.ino() => {}
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err).with_context(|| format!("failed to stat {}", path.display()));
                }
            }
        }
        return Ok(Some(LeaderLock {
            file,
            path: path.to_owned(),
        }));
    }
    Ok(None)
}

/// Exclusive OS lock. Daemon and transaction owners also record a diagnostic PID.
pub struct LeaderLock {
    file: File,
    path: PathBuf,
}

impl LeaderLock {
    pub fn try_acquire(lock_path: impl AsRef<Path>) -> Result<Option<Self>> {
        Ok(try_lock_file(lock_path.as_ref())?.map(Self::record_pid))
    }

    fn record_pid(mut self) -> Self {
        if let Err(err) = self
            .file
            .set_len(0)
            .and_then(|_| writeln!(self.file, "{}", std::process::id()))
        {
            crate::log_daemon_event(
                "warn",
                "lock_pid_write_failed",
                &format!("path={} error={err}", self.path.display()),
            );
        }
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_locked(lock_path: impl AsRef<Path>) -> bool {
        let path = lock_path.as_ref();
        TxLock::is_held(path).unwrap_or_else(|err| {
            crate::log_daemon_event(
                "warn",
                "lock_probe_failed",
                &format!("path={} error={err}", path.display()),
            );
            false
        })
    }
}

impl Drop for LeaderLock {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        if let Err(error) = self.file.unlock() {
            crate::log_daemon_event(
                "warn",
                "lock_release_failed",
                &format!("path={} error={error}", self.path.display()),
            );
        }
        #[cfg(windows)]
        win_unlock_exclusive(&self.file);
    }
}

/// Exclusive lease covering journal recovery and multi-file edit commits.
pub struct TxLock(LeaderLock);

impl TxLock {
    /// Probe an existing lock without creating a file or replacing the owner's PID.
    pub fn is_held(path: impl AsRef<Path>) -> std::io::Result<bool> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        let acquired = try_lock_exclusive(&file)?;
        if acquired {
            #[cfg(not(windows))]
            file.unlock()?;
            #[cfg(windows)]
            win_unlock_exclusive(&file);
        }
        Ok(!acquired)
    }

    pub fn acquire(lock_path: impl AsRef<Path>, timeout: Duration) -> Result<Self> {
        Self::acquire_cancellable(lock_path, timeout, None)
    }

    pub fn acquire_cancellable(
        lock_path: impl AsRef<Path>,
        timeout: Duration,
        cancel_state: Option<&std::sync::atomic::AtomicU8>,
    ) -> Result<Self> {
        let check_cancel = || -> Result<()> {
            anyhow::ensure!(
                cancel_state.is_none_or(|s| s.load(Ordering::Acquire) != 1),
                "transaction lock acquisition cancelled because client disconnected"
            );
            Ok(())
        };
        check_cancel()?;
        let path = lock_path.as_ref();
        let file = open_lock_file(path)?;
        let started = std::time::Instant::now();
        loop {
            check_cancel()?;
            if try_lock_exclusive(&file)
                .with_context(|| format!("failed to acquire transaction lock {}", path.display()))?
            {
                return Ok(Self(
                    LeaderLock {
                        file,
                        path: path.to_owned(),
                    }
                    .record_pid(),
                ));
            }
            if started.elapsed() >= timeout {
                anyhow::bail!(
                    "timed out acquiring transaction lock {} after {}ms",
                    path.display(),
                    timeout.as_millis()
                );
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

// Windows locks deny reads in the locked range. Keep the PID readable to other
// processes and contend on the same sentinel byte as existing daemons.
#[cfg(windows)]
const WIN_LOCK_OFFSET_LOW: u32 = 0xFFFF_0000;

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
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
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        if pid_i32 <= 0 {
            return false;
        }
        // SAFETY: signal 0 only checks process existence/permission without delivering a signal.
        let rc = unsafe { libc::kill(pid_i32, 0) };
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
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        if pid_i32 <= 1 {
            return false;
        }
        // SAFETY: caller verified `pid` identity via repo-scoped handshake/discovery and non-self check.
        unsafe { libc::kill(pid_i32, libc::SIGTERM) == 0 }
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

// A .git file can belong to a worktree or a submodule. Only the former
// normally has a separate commondir. Absolute paths replace the base in join.
fn git_dirs(root: &Path) -> Option<(PathBuf, PathBuf, bool)> {
    let dot_git = root.join(".git");
    let meta = fs::metadata(&dot_git).ok()?;
    if meta.is_dir() {
        let git_dir = normalize_canon_path(&dot_git);
        return Some((git_dir.clone(), git_dir, false));
    }
    if !meta.is_file() {
        return None;
    }
    let marker = fs::read_to_string(dot_git).ok()?;
    let git_dir = normalize_canon_path(&root.join(marker.trim().strip_prefix("gitdir:")?.trim()));
    let common = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(path) => normalize_canon_path(&git_dir.join(path.trim())),
        Err(_) => git_dir.clone(),
    };
    Some((git_dir, common, true))
}

/// Looks only at `root`. The search walker already visits each ancestor.
pub fn git_exclude_path(root: &Path) -> Option<PathBuf> {
    let (_, common, _) = git_dirs(root)?;
    Some(common.join("info").join("exclude"))
}

fn path_id(path: &Path) -> String {
    blake3::hash(path.to_string_lossy().as_bytes())
        .to_hex()
        .to_string()
}

/// Resolves the nearest worktree without a subprocess, including linked worktrees.
pub fn discover_repo_fast(start: &Path) -> RepoIdentity {
    let start = normalize_canon_path(start);
    for dir in start.ancestors() {
        if let Some(repo) = git_worktree(dir) {
            return repo;
        }
        // A checkout inside a Git repository is an independent workspace.
        if dir.join(".svn/wc.db").is_file() {
            break;
        }
    }
    let root = strip_workspace_plugin_dir(&start);
    let repo_id = path_id(root);
    let common_dir = resolve_non_git_workspace_common_dir(&repo_id);
    RepoIdentity {
        worktree_root: root.to_owned(),
        git_dir: common_dir.clone(),
        common_dir,
        worktree_id: repo_id.clone(),
        repo_id,
        is_git_repo: false,
        is_linked_worktree: false,
    }
}

pub use discover_repo_fast as discover_repo;

fn git_worktree(root: &Path) -> Option<RepoIdentity> {
    let (git_dir, common_dir, is_linked_worktree) = git_dirs(root)?;
    Some(RepoIdentity {
        worktree_root: root.to_owned(),
        worktree_id: path_id(root),
        repo_id: path_id(&common_dir),
        common_dir,
        git_dir,
        is_git_repo: true,
        is_linked_worktree,
    })
}

fn strip_workspace_plugin_dir(path: &Path) -> &Path {
    if let Some(plugins) = path.parent()
        && plugins.ends_with("plugins")
        && let Some(parent) = plugins.parent()
        && matches!(
            parent.file_name().and_then(|s| s.to_str()),
            Some(".agents" | ".agent" | "_agents" | "_agent")
        )
        && let Some(root) = parent.parent()
        && root.is_dir()
    {
        return root;
    }
    path
}

/// Git hooks can export paths for another repository. Always let Git look up
/// the worktree, index, object database and history relative to the selected root.
pub fn git_command(root: &Path) -> std::process::Command {
    let mut cmd = crate::proc_exec::command_in("git", root);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_GRAFT_FILE",
        "GIT_SHALLOW_FILE",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat");
    cmd
}

/// Query status for literal paths in one bounded Git invocation. `check-ignore` uses
/// NUL-delimited stdin and returns 1 when no paths match.
pub fn git_path_status(
    root: &Path,
    command: &str,
    flags: &[&str],
    paths: &[&str],
) -> Result<String> {
    let ignore = command == "check-ignore";
    let mut cmd = git_command(root);
    cmd.arg(command)
        .args(flags)
        .env("GIT_LITERAL_PATHSPECS", if ignore { "0" } else { "1" });
    let input = if ignore {
        cmd.args(["--no-index", "-z", "--stdin"]);
        Some((paths.join("\0") + "\0").into_bytes())
    } else {
        cmd.arg("--").args(paths);
        None
    };
    let output =
        crate::proc_exec::run_bounded(&mut cmd, Duration::from_secs(3), 1024 * 1024, input)
            .map_err(|e| anyhow::anyhow!("stage=git_{command} {e}"))?;
    anyhow::ensure!(
        !output.timed_out
            && output.truncated_bytes == 0
            && (output.success || (ignore && output.exit_code == 1)),
        "stage=git_{command} exit={} timeout={} truncated_bytes={}",
        output.exit_code,
        output.timed_out,
        output.truncated_bytes
    );
    String::from_utf8(output.stdout)
        .map_err(|_| anyhow::anyhow!("stage=git_{command} invalid path encoding"))
}

/// Runs a read-only `git` plumbing command in `workdir` and returns its stdout on success.
/// Mirrors an isolated repository open: user/system gitconfig is ignored (OS sandboxes such as
/// Seatbelt / Landlock that deny `$HOME` never hit `EPERM`), pathspecs are literal, no optional
/// index locks are taken, and no console window is allocated on Windows.
pub fn git_readonly(workdir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Option<Vec<u8>> {
    try_git_readonly(workdir, args, stdin.map(<[u8]>::to_vec)).ok()
}

/// Use this for complete, machine-readable Git results. A timeout, non-zero exit
/// or truncated stream is an error, never a partial file list.
pub fn try_git_readonly(workdir: &Path, args: &[&str], stdin: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let command = args.first().context("missing Git subcommand")?;
    let started = std::time::Instant::now();
    let out = crate::git_snapshot::run_local_git(workdir, args, stdin, 64 * 1024 * 1024)?;
    anyhow::ensure!(
        out.success && !out.timed_out && out.truncated_bytes == 0,
        "stage=git_read git {command} exit={} timeout={} truncated_bytes={} elapsed_ms={}: {}",
        out.exit_code,
        out.timed_out,
        out.truncated_bytes,
        started.elapsed().as_millis(),
        crate::git_snapshot::output_error(&out.stderr)
    );
    Ok(out.stdout)
}

fn read_offset_varint(input: &mut ByteReader<'_>) -> Option<usize> {
    let mut byte = input.u8()?;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        byte = input.u8()?;
        value = value.checked_add(1)?.checked_mul(128)? | usize::from(byte & 0x7f);
    }
    Some(value)
}

/// Read entry paths from a DIRC v2-v4 index. Delegate unknown required
/// extensions (including split and sparse indexes) and invalid layouts to Git.
fn parse_git_index_paths(data: &[u8], hash_len: usize) -> Option<Vec<Vec<u8>>> {
    let mut input = ByteReader(data.get(..data.len().checked_sub(hash_len)?)?);
    let be32 = |r: &mut ByteReader<'_>| Some(u32::from_be_bytes(r.array()?) as usize);
    let signature = input.array::<4>()?;
    let version = be32(&mut input)?;
    let count = be32(&mut input)?;
    let fixed = 40 + hash_len;
    if &signature != b"DIRC" || !(2..=4).contains(&version) || count > input.0.len() / (fixed + 3) {
        return None;
    }
    let mut paths = Vec::<Vec<u8>>::with_capacity(count);
    for _ in 0..count {
        let entry_len = input.0.len();
        input.0.split_off(..fixed)?;
        let flags = u16::from_be_bytes(input.array()?);
        if version >= 3 && flags & 0x4000 != 0 {
            input.array::<2>()?;
        }
        let prefix = if version == 4 {
            let strip = read_offset_varint(&mut input)?;
            let previous = paths.last().map_or(&[][..], Vec::as_slice);
            &previous[..previous.len().checked_sub(strip)?]
        } else {
            &[]
        };
        let end = input.0.iter().position(|&b| b == 0)?;
        let len = prefix.len() + end;
        if len == 0 || len.min(0xfff) != usize::from(flags & 0xfff) {
            return None;
        }
        let mut path = Vec::with_capacity(len);
        path.extend_from_slice(prefix);
        path.extend_from_slice(&input.0[..end]);
        paths.push(path);
        input.0.split_off(..end + 1)?;
        if version != 4 {
            let used = entry_len - input.0.len();
            input.0.split_off(..used.next_multiple_of(8) - used)?;
        }
    }
    while !input.0.is_empty() {
        if !input.array::<4>()?[0].is_ascii_uppercase() {
            return None;
        }
        let size = be32(&mut input)?;
        input.0.split_off(..size)?;
    }
    Some(paths)
}

fn read_repo_index_paths(repo: &RepoIdentity) -> Result<Vec<Vec<u8>>> {
    let data = match fs::read(repo.git_dir.join("index")) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    // Index versions do not encode the object ID width. Path lengths, padding
    // and the trailer must all match before accepting either layout.
    if let Some(paths) =
        parse_git_index_paths(&data, 20).or_else(|| parse_git_index_paths(&data, 32))
    {
        return Ok(paths);
    }
    let out = try_git_readonly(&repo.worktree_root, &["ls-files", "-z"], None)?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

enum Checkout<'a> {
    Git(&'a RepoIdentity),
    Svn,
}

// A workspace may start below a checkout or contain independent Git and SVN projects.
fn visit_checkouts(
    root: &Path,
    include_svn: bool,
    mut visit: impl FnMut(Checkout<'_>, &Path, &str) -> Result<()>,
) -> Result<()> {
    if include_svn && crate::svn::working_copy_root(root).is_some() {
        return visit(Checkout::Svn, root, "");
    }
    if let Some(repo) = root.ancestors().find_map(git_worktree) {
        return visit(Checkout::Git(&repo), root, "");
    }
    if crate::has_any_vcs_marker(root) {
        return Ok(());
    }
    crate::subrepo::visit_projects(root, None, |name, path, vcs, _| {
        if vcs == Some(crate::VcsKind::Git) {
            let repo = git_worktree(&path)
                .with_context(|| format!("stage=git_index invalid .git in {path:?}"))?;
            visit(Checkout::Git(&repo), &path, &format!("{name}/"))?;
        } else if include_svn
            && vcs == Some(crate::VcsKind::Svn)
            && path.join(".svn/wc.db").is_file()
        {
            visit(Checkout::Svn, &path, &format!("{name}/"))?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Only consult Git, even when a sibling project uses SVN.
pub fn detect_git_changed_files(root: &Path) -> Result<Vec<String>> {
    changed_files(root, false)
}

/// Local changes in Git and SVN projects, relative to `root`.
pub fn detect_changed_files(root: &Path) -> Result<Vec<String>> {
    changed_files(root, true)
}

fn changed_files(root: &Path, include_svn: bool) -> Result<Vec<String>> {
    let root = normalize_canon_path(root);
    let mut files = Vec::new();
    visit_checkouts(&root, include_svn, |checkout, dir, mount| {
        let Checkout::Git(repo) = checkout else {
            files.extend(
                crate::svn::changed_files(dir)?
                    .into_iter()
                    .map(|path| format!("{mount}{path}")),
            );
            return Ok(());
        };
        // A rename counts as both a deletion and an addition.
        let raw = try_git_readonly(
            dir,
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
                "--",
                ".",
            ],
            None,
        )
        .with_context(|| format!("git status failed in {}", dir.display()))?;
        for entry in raw.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let path = std::str::from_utf8(entry.get(3..).context("truncated git status entry")?)
                .context("non-UTF-8 path in git status")?;
            let absolute = repo.worktree_root.join(path);
            let rel = strip_prefix_platform(&absolute, &root)
                .with_context(|| format!("git path outside project: {}", absolute.display()))?;
            files.push(slash_path(&rel));
        }
        Ok(())
    })?;
    Ok(files)
}

/// Git index paths only, including nested Git worktrees.
pub fn try_collect_git_tracked_rel_paths(root: &Path) -> Result<Vec<String>> {
    collect_tracked_paths(root, false)
}

/// Tracked inputs for verification, including paths excluded by the directory walk.
pub fn try_collect_tracked_rel_paths(root: &Path) -> Result<Vec<String>> {
    collect_tracked_paths(root, true)
}

fn collect_tracked_paths(root: &Path, include_svn: bool) -> Result<Vec<String>> {
    let root = normalize_canon_path(root);
    let mut out = Vec::new();
    visit_checkouts(&root, include_svn, |checkout, dir, mount| {
        let mut add = |mut rel: String| {
            if rel.is_empty()
                || rel.split('/').any(|seg| {
                    seg == ".."
                        || crate::is_vcs_metadata_dir_name(seg)
                        || crate::is_olem_internal_dir_name(seg)
                })
            {
                return;
            }
            rel.insert_str(0, mount);
            if out.last() != Some(&rel) {
                out.push(rel);
            }
        };
        let Checkout::Git(repo) = checkout else {
            let paths = crate::svn::tracked_paths(dir)
                .with_context(|| format!("stage=svn_status root={dir:?}"))?;
            paths.into_iter().for_each(add);
            return Ok(());
        };
        let sub =
            strip_prefix_platform(dir, &repo.worktree_root).context("project outside worktree")?;
        let mut prefix = slash_path(&sub);
        if !prefix.is_empty() {
            prefix.push('/');
        }
        let paths = read_repo_index_paths(repo)
            .with_context(|| format!("stage=git_index path={:?}", repo.git_dir.join("index")))?;
        for path in paths {
            if !path.starts_with(prefix.as_bytes()) {
                continue;
            }
            let mut rel = String::from_utf8(path)
                .with_context(|| format!("stage=git_index non-UTF-8 path in {:?}", repo.git_dir))?;
            rel.drain(..prefix.len());
            add(rel);
        }
        Ok(())
    })?;
    Ok(out)
}

/// Returns workspace-relative paths for directly tracked files and nested Git projects.
pub fn collect_git_tracked_rel_paths(root: &Path) -> Vec<String> {
    try_collect_git_tracked_rel_paths(root).unwrap_or_else(|error| {
        eprintln!("stage=git_index root={root:?} error={error:#}");
        Vec::new()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn plain_lease_releases_a_forked_descriptor_without_rewriting_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exec.lock");
        fs::write(&path, "owner").unwrap();
        let lock = try_lock_file(&path).unwrap().unwrap();
        let _inherited = lock.file.try_clone().unwrap();
        assert!(try_lock_file(&path).unwrap().is_none());
        drop(lock);
        assert!(try_lock_file(&path).unwrap().is_some());
        assert_eq!(fs::read_to_string(path).unwrap(), "owner");
    }

    #[test]
    fn probes_and_contended_lock_attempts_never_replace_the_owners_pid() {
        let dir = crate::TempDirGuard::new("pid-lock").unwrap();
        let path = dir.path().join("shared.lock");
        assert!(!TxLock::is_held(&path).unwrap());
        assert!(!path.exists());
        let owner = TxLock::acquire(&path, Duration::ZERO).unwrap();
        fs::write(&path, "1234\n").unwrap();
        assert!(LeaderLock::is_locked(&path));
        assert!(LeaderLock::try_acquire(&path).unwrap().is_none());
        assert!(TxLock::acquire(&path, Duration::ZERO).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "1234\n");
        drop(owner);
        let leader = LeaderLock::try_acquire(&path).unwrap().unwrap();
        assert!(TxLock::is_held(&path).unwrap());
        assert_eq!(
            fs::read_to_string(&path).unwrap().trim(),
            std::process::id().to_string()
        );
        drop(leader);
        assert!(!LeaderLock::is_locked(&path));
    }

    #[test]
    fn index_parser_matches_git_ls_files_for_all_index_versions() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalize_canon_path(dir.path());
        let git = |args: &[&str]| {
            let ok = crate::test_git::run(&root, args).success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q"]);
        for rel in [
            "a.rs",
            "src/deep/b.rs",
            "src/deep/c.rs",
            "src/e f.txt",
            "z/\u{4e2d}.md",
        ] {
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
            assert!(parse_git_index_paths(&data[..data.len() - 1], 20).is_none());
            let mut overrun = data.clone();
            overrun.splice(data.len() - 20..data.len() - 20, *b"TREE\0\0\0\x10");
            assert!(parse_git_index_paths(&overrun, 20).is_none());
        }
        assert_eq!(
            collect_git_tracked_rel_paths(&root.join("src")),
            ["deep/b.rs", "deep/c.rs", "e f.txt"]
        );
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
                116_444_736_000_000_000 + 1_700_000_000 * 10_000_000 + 1_234_567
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

        for bad in [
            "CON",
            "con.txt",
            "NUL",
            "aux.rs",
            "PRN ",
            "COM1",
            "lpt9.log",
            "src/nul.txt",
        ] {
            assert!(
                has_windows_reserved_device_name(Path::new(bad)),
                "{bad} should be rejected as reserved device name"
            );
        }
        for ok in [
            "src/console.rs",
            "src/null.rs",
            "com10.txt",
            "lpt0.rs",
            "config.toml",
        ] {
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
    fn workspace_gc_advances_past_retained_entries_and_wraps_after_deletion() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("workspaces");
        let live = tmp.path().join("live");
        fs::create_dir(&live).unwrap();
        fs::create_dir_all(base.join("a-no-record")).unwrap();
        write_non_git_workspace_meta(&base.join("b-live"), &live, "b-live");
        for name in ["c-current", "d-missing", "e-missing"] {
            write_non_git_workspace_meta(&base.join(name), &tmp.path().join(name), name);
        }
        let collect = |limit| gc_stale_non_git_workspaces_in(&base, Some("c-current"), limit, 0);
        assert_eq!(collect(0), 0);
        assert_eq!(collect(2), 0);
        assert_eq!(collect(2), 2);
        assert!(!base.join("d-missing").exists());
        assert!(!base.join("e-missing").exists());
        fs::remove_dir(&live).unwrap();
        assert_eq!(collect(1), 0);
        assert_eq!(collect(1), 1);
        assert!(!base.join("b-live").exists());
        assert!(base.join("a-no-record").is_dir());
        assert!(base.join("c-current/workspace.json").is_file());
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
        let _held_tx =
            TxLock::acquire(locked_expired.join("olem/tx.lock"), Duration::from_secs(2)).unwrap();

        let removed = gc_stale_non_git_workspaces_in(&gc_base, None, 32, 30 * 86_400);
        assert_eq!(
            removed, 1,
            "only the clean expired workspace should be pruned"
        );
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
            unwritable_workspace_common_dirs().lock().contains(&state_a),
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

    #[cfg(unix)]
    #[test]
    fn pid_validation_rejects_negative_cast_and_special_pids() {
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX));
        assert!(!is_pid_alive((i32::MAX as u32) + 1));
        assert!(!terminate_pid_gracefully(0));
        assert!(!terminate_pid_gracefully(1));
        assert!(!terminate_pid_gracefully(u32::MAX));
        assert!(!terminate_pid_gracefully(0x8000_0000));
        assert!(!terminate_pid_gracefully(std::process::id()));
    }
}
