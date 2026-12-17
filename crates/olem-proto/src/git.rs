use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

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

impl RepoIdentity {
    pub fn olem_data_dir(&self) -> PathBuf {
        self.common_dir.join("olem")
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

    /// Reads the live daemon discovery record for this repository regardless of `protocol_version`,
    /// so upgrade, stop, and doctor paths can detect and retire an older-protocol daemon.
    pub fn read_any_live_daemon_discovery(&self) -> Option<DaemonDiscoveryRecord> {
        let raw = fs::read_to_string(self.daemon_info_path()).ok()?;
        let rec: DaemonDiscoveryRecord = serde_json::from_str(&raw).ok()?;
        if rec.repo_id != self.repo_id || !is_pid_alive(rec.pid) {
            return None;
        }
        if !crate::endpoint_exists(Path::new(&rec.endpoint)) {
            return None;
        }
        Some(rec)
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
    let fallback_common = fallback_root.join(".olem-data");
    let repo_id = blake3::hash(fallback_root.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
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

/// Opens a Git repository in strictly isolated mode (`gix::open::Options::isolated()`),
/// ignoring `$HOME` / `$XDG_CONFIG_HOME` / system gitconfig & gitattributes files so
/// OS-sandboxed processes (Seatbelt / Landlock default-denying `$HOME`) never hit `EPERM`.
pub fn discover_gix_repo_isolated(start: &Path) -> Option<gix::Repository> {
    if let Ok((repo_path, _trust)) = gix::discover::upwards(start) {
        let (git_dir, _worktree_dir) = repo_path.into_repository_and_work_tree_directories();
        if let Ok(repo) = gix::open_opts(git_dir, gix::open::Options::isolated()) {
            return Some(repo);
        }
    }
    for anc in start.ancestors() {
        let dot_git = anc.join(".git");
        if dot_git.is_dir()
            && let Ok(repo) = gix::open_opts(&dot_git, gix::open::Options::isolated())
        {
            return Some(repo);
        }
    }
    None
}

/// Opens a Git repository starting at `start`, falling back to `discover_gix_repo_isolated`
/// when OS sandboxes (macOS Seatbelt / Linux Landlock) deny reading `$HOME` git files (`EPERM`).
pub fn discover_gix_repo(start: &Path) -> Option<gix::Repository> {
    gix::discover(start)
        .ok()
        .or_else(|| discover_gix_repo_isolated(start))
}

/// Discovers Git repository identity using zero-`gix` `.git` directory/file resolution,
/// correctly resolving `common_dir` for both main repos and linked Git worktrees.
pub fn discover_repo(start: &Path) -> RepoIdentity {
    discover_repo_fast(start)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
