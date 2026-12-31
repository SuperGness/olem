use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// Check the file selected by a native tool lookup, including symlink targets.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

#[derive(Clone, Copy)]
pub enum JavaRunner {
    Maven(&'static str),
    Gradle {
        command: &'static str,
        manifest: &'static str,
    },
}

pub(crate) fn java_manifest(root: &Path) -> Option<&'static str> {
    ["pom.xml", "build.gradle", "build.gradle.kts"]
        .into_iter()
        .find(|name| root.join(name).is_file())
}

impl JavaRunner {
    pub fn detect(root: &Path) -> Option<Self> {
        let wrapper = |unix, windows, fallback| {
            let path = if cfg!(windows) { windows } else { unix };
            if root.join(path).is_file() {
                path
            } else {
                fallback
            }
        };
        Some(match java_manifest(root)? {
            "pom.xml" => Self::Maven(wrapper("./mvnw", r".\mvnw.cmd", "mvn")),
            manifest => Self::Gradle {
                command: wrapper("./gradlew", r".\gradlew.bat", "gradle"),
                manifest,
            },
        })
    }
}

/// Return the status a shell would report, including Unix signal termination.
pub fn shell_exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

/// Splits a POSIX shell command line into words, respecting single quotes,
/// double quotes (with `\"`, `\\`, `\$`, `` \` ``, and line continuations), and
/// backslash escapes outside quotes. Returns `None` on unclosed quotes or a
/// trailing lone backslash.
pub fn split_posix_shell_words(input: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' | '\n' | '\r' => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(c);
                }
                if !closed {
                    return None;
                }
            }
            '"' => {
                in_word = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            let next = chars.next()?;
                            match next {
                                '\n' => {}
                                '"' | '\\' | '$' | '`' => current.push(next),
                                other => {
                                    current.push('\\');
                                    current.push(other);
                                }
                            }
                        }
                        other => current.push(other),
                    }
                }
                if !closed {
                    return None;
                }
            }
            '\\' => {
                let next = chars.next()?;
                if next != '\n' {
                    in_word = true;
                    current.push(next);
                }
            }
            other => {
                in_word = true;
                current.push(other);
            }
        }
    }
    if in_word {
        words.push(current);
    }
    Some(words)
}

/// Quote one argument for the shell that will execute a verification command.
pub fn quote_shell_arg(arg: &str) -> String {
    quote_shell_arg_for_platform(arg, cfg!(windows))
}

pub fn quote_shell_arg_for_platform(arg: &str, windows: bool) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return arg.to_owned();
    }
    if !windows {
        return format!("'{}'", arg.replace('\'', "'\\''"));
    }
    // cmd.exe parses quote parity before the CRT interprets backslashes.
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut slashes = 0;
    let mut quoted = true;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        let count = match ch {
            '"' => slashes * 2 + 1,
            '%' if quoted => slashes * 2,
            _ => slashes,
        };
        out.extend(std::iter::repeat_n('\\', count));
        slashes = 0;
        match ch {
            '%' if quoted => out.push_str(r#""^%""#),
            '%' => out.push_str("^%"),
            '"' => {
                quoted = !quoted;
                out.push('"');
            }
            _ => {
                if !quoted && matches!(ch, '&' | '|' | '<' | '>' | '(' | ')' | '^' | '!') {
                    out.push('^');
                }
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// Captures essential client toolchain environment variables so a detached long-lived daemon
/// always executes verification commands with the caller's active `PATH` and language toolchains.
pub fn capture_client_toolchain_env() -> BTreeMap<String, String> {
    const KEYS: &[&str] = &[
        "PATH",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTFLAGS",
        "GOPATH",
        "GOCACHE",
        "GOROOT",
        "NPM_CONFIG_CACHE",
        "PNPM_HOME",
        "VIRTUAL_ENV",
        "PYENV_ROOT",
        "NVM_DIR",
        "VOLTA_HOME",
        "PATHEXT",
        "CONDA_PREFIX",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
    ];
    let mut map = BTreeMap::new();
    for &k in KEYS {
        if let Ok(v) = std::env::var(k)
            && !v.trim().is_empty()
        {
            map.insert(k.to_string(), v);
        }
    }
    map
}

/// Prevents Windows from allocating or flashing a console window (or opening Windows Terminal
/// via ConPTY) when a detached daemon or headless host spawns a console-subsystem subprocess.
/// Set `new_process_group = true` to also isolate the child into its own process group.
#[inline]
pub fn configure_no_window_std(cmd: &mut StdCommand, new_process_group: bool) -> &mut StdCommand {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        let flags = if new_process_group {
            CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        } else {
            CREATE_NO_WINDOW
        };
        cmd.creation_flags(flags);
    }
    #[cfg(not(windows))]
    {
        let _ = new_process_group;
    }
    cmd
}

/// Tokio counterpart to [`configure_no_window_std`].
#[inline]
pub fn configure_no_window_tokio(
    cmd: &mut tokio::process::Command,
    new_process_group: bool,
) -> &mut tokio::process::Command {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        let flags = if new_process_group {
            CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        } else {
            CREATE_NO_WINDOW
        };
        cmd.creation_flags(flags);
    }
    #[cfg(not(windows))]
    {
        let _ = new_process_group;
    }
    cmd
}

#[derive(Debug, Clone, Copy, Default)]
pub struct JobQuotaLimits {
    pub process_memory_bytes: Option<usize>,
    pub active_processes: Option<u32>,
    pub cpu_time_limit_ms: Option<u64>,
    pub isolate_ui: bool,
}

/// Cross-platform child process-tree supervisor guard.
/// - On Unix: tracks the leader PID (spawned with `process_group(0)`) for `kill(-pid, SIGKILL)`.
/// - On Windows: creates a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
///   plus optional memory/process/CPU/UI restrictions so child trees (`cargo`, `rustc`, `node`, `pytest`)
///   cannot leak orphans or exceed quotas, plus a duplicated process handle for bounded exit wait.
pub struct ProcessTreeGuard {
    #[cfg(unix)]
    pgid: Option<u32>,
    #[cfg(windows)]
    job_handle: isize,
    #[cfg(windows)]
    proc_handle: isize,
}

impl ProcessTreeGuard {
    #[cfg(windows)]
    pub fn attach_windows_raw_handle(
        proc_raw_handle: std::os::windows::io::RawHandle,
        quotas: JobQuotaLimits,
    ) -> Self {
        use windows_sys::Win32::Foundation::{CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle};
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_LIMIT_PROCESS_TIME, JOBOBJECT_BASIC_UI_RESTRICTIONS,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        const UI_RESTRICT_ALL: u32 = 0x0000_00FF;

        unsafe {
            let mut dup_proc: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
            let cur = GetCurrentProcess();
            let dup_ok = DuplicateHandle(
                cur,
                proc_raw_handle,
                cur,
                &mut dup_proc,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            );
            let proc_handle = if dup_ok != 0 && !dup_proc.is_null() {
                dup_proc as isize
            } else {
                0
            };

            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                crate::log_daemon_event(
                    "warn",
                    "windows_job_object",
                    &format!("CreateJobObjectW failed: {}", std::io::Error::last_os_error()),
                );
                return Self {
                    job_handle: 0,
                    proc_handle,
                };
            }

            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mem) = quotas.process_memory_bytes {
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                ext.ProcessMemoryLimit = mem;
            }
            if let Some(procs) = quotas.active_processes {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                ext.BasicLimitInformation.ActiveProcessLimit = procs;
            }
            if let Some(cpu_ms) = quotas.cpu_time_limit_ms {
                flags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
                // PerProcessUserTimeLimit is in 100-nanosecond ticks (1 ms = 10_000 ticks).
                ext.BasicLimitInformation.PerProcessUserTimeLimit = i64::try_from(cpu_ms)
                    .unwrap_or(i64::MAX / 10_000)
                    .saturating_mul(10_000);
            }
            ext.BasicLimitInformation.LimitFlags = flags;

            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                crate::log_daemon_event(
                    "warn",
                    "windows_job_object",
                    &format!(
                        "SetInformationJobObject(ExtendedLimit) failed: {}",
                        std::io::Error::last_os_error()
                    ),
                );
            }

            if quotas.isolate_ui {
                let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                    UIRestrictionsClass: UI_RESTRICT_ALL,
                };
                if SetInformationJobObject(
                    job,
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                ) == 0
                {
                    crate::log_daemon_event(
                        "warn",
                        "windows_job_object",
                        &format!(
                            "SetInformationJobObject(BasicUIRestrictions) failed: {}",
                            std::io::Error::last_os_error()
                        ),
                    );
                }
            }

            if AssignProcessToJobObject(job, proc_raw_handle) == 0 {
                crate::log_daemon_event(
                    "warn",
                    "windows_job_object",
                    &format!(
                        "AssignProcessToJobObject failed: {}",
                        std::io::Error::last_os_error()
                    ),
                );
                let _ = CloseHandle(job);
                return Self {
                    job_handle: 0,
                    proc_handle,
                };
            }

            Self {
                job_handle: job as isize,
                proc_handle,
            }
        }
    }

    pub fn attach_std_child(child: &std::process::Child, quotas: JobQuotaLimits) -> Self {
        #[cfg(unix)]
        {
            let _ = quotas;
            Self {
                pgid: Some(child.id()),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            Self::attach_windows_raw_handle(child.as_raw_handle(), quotas)
        }
    }

    pub fn attach_tokio_child(child: &tokio::process::Child, quotas: JobQuotaLimits) -> Self {
        #[cfg(unix)]
        {
            let _ = quotas;
            Self { pgid: child.id() }
        }
        #[cfg(windows)]
        {
            if let Some(raw) = child.raw_handle() {
                Self::attach_windows_raw_handle(raw, quotas)
            } else {
                Self {
                    job_handle: 0,
                    proc_handle: 0,
                }
            }
        }
    }

    pub fn kill_tree(&self) {
        #[cfg(unix)]
        if let Some(pid) = self.pgid
            && let Ok(pgid) = i32::try_from(pid)
            && pgid > 1
            && let Some(neg_pgid) = pgid.checked_neg()
        {
            unsafe {
                let _ = libc::kill(neg_pgid, libc::SIGKILL);
            }
        }
        #[cfg(windows)]
        {
            if self.job_handle != 0 {
                use windows_sys::Win32::System::JobObjects::TerminateJobObject;
                unsafe {
                    let _ = TerminateJobObject(self.job_handle as _, 124);
                }
            } else if self.proc_handle != 0 {
                use windows_sys::Win32::System::Threading::TerminateProcess;
                unsafe {
                    let _ = TerminateProcess(self.proc_handle as _, 124);
                }
            }
        }
    }

    /// Waits up to `timeout` for the attached process tree to exit after termination so file
    /// handles inside temporary snapshots/worktrees are released before cleanup.
    pub fn wait_terminated(&self, timeout: Duration) {
        #[cfg(windows)]
        if self.job_handle != 0 || self.proc_handle != 0 {
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
            // A job object becomes signaled only after every process in the job exits. Waiting on
            // the leader alone leaves inherited stdout/stderr pipe handles open in descendants.
            let handle = if self.job_handle != 0 {
                self.job_handle
            } else {
                self.proc_handle
            };
            unsafe {
                let _ = WaitForSingleObject(handle as _, ms);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = timeout;
        }
    }
}

impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            if self.job_handle != 0 {
                unsafe {
                    let _ = CloseHandle(self.job_handle as _);
                }
            }
            if self.proc_handle != 0 {
                unsafe {
                    let _ = CloseHandle(self.proc_handle as _);
                }
            }
        }
    }
}

/// Resolves a command program on Windows by searching `.exe`, `.cmd`, `.bat`, `.com` (avoiding
/// extensionless POSIX shims such as npm's `#!/bin/sh` wrapper). On non-Windows returns `None`.
pub fn resolve_windows_command_program(program: &str, cwd: &Path) -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let trimmed = program.trim();
        if trimmed.is_empty() {
            return None;
        }
        let exts = windows_command_extensions();
        let has_sep = trimmed.contains('\\') || trimmed.contains('/');
        let p = Path::new(trimmed);
        let has_win_ext = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.iter().any(|cand| cand.eq_ignore_ascii_case(e)));
        if has_sep {
            let base = if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            };
            if has_win_ext && base.is_file() {
                return Some(base);
            }
            for ext in &exts {
                let mut os = base.as_os_str().to_os_string();
                os.push(".");
                os.push(ext);
                let cand = std::path::PathBuf::from(os);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            return base.is_file().then_some(base);
        }
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            if has_win_ext {
                let cand = dir.join(trimmed);
                if cand.is_file() {
                    return Some(cand);
                }
                continue;
            }
            for ext in &exts {
                let cand = dir.join(format!("{trimmed}.{ext}"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = (program, cwd);
        None
    }
}

#[cfg(windows)]
fn windows_command_extensions() -> Vec<String> {
    let mut exts = vec![
        "exe".to_string(),
        "cmd".to_string(),
        "bat".to_string(),
        "com".to_string(),
    ];
    if let Ok(pathext) = std::env::var("PATHEXT") {
        let mut ordered = Vec::new();
        for tok in pathext.split(';') {
            let ext = tok.trim().trim_start_matches('.').to_ascii_lowercase();
            if matches!(ext.as_str(), "exe" | "cmd" | "bat" | "com") && !ordered.contains(&ext) {
                ordered.push(ext);
            }
        }
        for fallback in exts {
            if !ordered.contains(&fallback) {
                ordered.push(fallback);
            }
        }
        exts = ordered;
    }
    // Always prefer native `.exe` before `.cmd`/`.bat` shims in the same directory.
    if let Some(pos) = exts.iter().position(|e| e == "exe")
        && pos > 0
    {
        exts.remove(pos);
        exts.insert(0, "exe".to_string());
    }
    exts
}

/// Builds a Win32 `REPARSE_DATA_BUFFER` payload for `IO_REPARSE_TAG_MOUNT_POINT` (NTFS junction).
#[cfg(any(windows, test))]
pub(crate) fn build_mount_point_reparse_buffer(target: &Path) -> std::io::Result<Vec<u8>> {
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    let raw = target.to_string_lossy().replace('/', r"\");
    let print_name = crate::strip_windows_verbatim_prefix_str(&raw).unwrap_or(raw);
    let sub_name = if let Some(unc_rest) = print_name.strip_prefix(r"\\") {
        format!(r"\??\UNC\{unc_rest}")
    } else {
        format!(r"\??\{print_name}")
    };
    let sub_u16: Vec<u16> = sub_name.encode_utf16().collect();
    let print_u16: Vec<u16> = print_name.encode_utf16().collect();
    let sub_bytes = sub_u16.len().checked_mul(2).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "junction target too long")
    })?;
    let print_bytes = print_u16.len().checked_mul(2).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "junction target too long")
    })?;
    let path_buf_bytes = sub_bytes + 2 + print_bytes + 2;
    let reparse_data_len = 8 + path_buf_bytes;
    if reparse_data_len > u16::MAX as usize
        || sub_bytes > u16::MAX as usize
        || print_bytes > u16::MAX as usize
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "junction target exceeds reparse buffer limit",
        ));
    }
    let mut buf = Vec::with_capacity(8 + reparse_data_len);
    buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend_from_slice(&(reparse_data_len as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buf.extend_from_slice(&(sub_bytes as u16).to_le_bytes()); // SubstituteNameLength
    buf.extend_from_slice(&((sub_bytes + 2) as u16).to_le_bytes()); // PrintNameOffset
    buf.extend_from_slice(&(print_bytes as u16).to_le_bytes()); // PrintNameLength
    for u in &sub_u16 {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    for u in &print_u16 {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    Ok(buf)
}

/// Creates an unprivileged Windows NTFS directory junction (`link` -> `target`).
/// Unlike `symlink_dir`, NTFS junctions do NOT require Administrator privileges or Developer Mode.
#[cfg(windows)]
pub fn create_windows_junction(target: &Path, link: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;

    let abs_target = crate::normalize_canon_path(target);
    let reparse_buf = build_mount_point_reparse_buffer(&abs_target)?;

    let link_wide: Vec<u16> = link
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    if unsafe { CreateDirectoryW(link_wide.as_ptr(), std::ptr::null()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let handle = unsafe {
        CreateFileW(
            link_wide.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let err = std::io::Error::last_os_error();
        let _ = std::fs::remove_dir(link);
        return Err(err);
    }
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_REPARSE_POINT,
            reparse_buf.as_ptr().cast(),
            reparse_buf.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    let last_err = if ok == 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if let Some(err) = last_err {
        let _ = std::fs::remove_dir(link);
        return Err(err);
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct BoundedOutput {
    pub exit_code: i32,
    pub success: bool,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated_bytes: usize,
}

/// Identifies which standard output stream produced a chunk for an async command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOutputStream {
    Stdout,
    Stderr,
}

pub type CommandOutputFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;

/// Callback used by [`run_command_bounded_async`] while draining child pipes.
/// [`CommandOutputSink::on_chunk`] is awaited so slow output consumers can be preempted by deadlines.
pub trait CommandOutputSink: Send {
    fn on_chunk<'a>(&'a mut self, stream: CommandOutputStream, bytes: &'a [u8]) -> CommandOutputFuture<'a>;

    fn on_stream_end(&mut self, _stream: CommandOutputStream) -> Result<()> {
        Ok(())
    }

    fn on_tick(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Sink for callers that only need the bounded output returned by the runner.
#[derive(Default)]
pub struct NullCommandOutputSink;

impl CommandOutputSink for NullCommandOutputSink {
    fn on_chunk<'a>(
        &'a mut self,
        _stream: CommandOutputStream,
        _bytes: &'a [u8],
    ) -> CommandOutputFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

async fn record_async_chunk(
    index: usize,
    bytes: &[u8],
    open: &mut [bool; 2],
    capture: &mut [Vec<u8>; 2],
    omitted: &mut [usize; 2],
    max_stream_bytes: Option<usize>,
    sink: &mut (dyn CommandOutputSink + '_),
) -> Result<()> {
    let stream = if index == 0 {
        CommandOutputStream::Stdout
    } else {
        CommandOutputStream::Stderr
    };
    if bytes.is_empty() {
        open[index] = false;
        sink.on_stream_end(stream)?;
        return Ok(());
    }
    sink.on_chunk(stream, bytes).await?;
    let keep = max_stream_bytes
        .map(|limit| bytes.len().min(limit.saturating_sub(capture[index].len())))
        .unwrap_or(0);
    if keep > 0 {
        capture[index].extend_from_slice(&bytes[..keep]);
    }
    if max_stream_bytes.is_some() {
        omitted[index] = omitted[index].saturating_add(bytes.len() - keep);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn drain_async_pipes(
    stdout: &mut tokio::process::ChildStdout,
    stderr: &mut tokio::process::ChildStderr,
    open: &mut [bool; 2],
    capture: &mut [Vec<u8>; 2],
    omitted: &mut [usize; 2],
    max_stream_bytes: Option<usize>,
    sink: &mut (dyn CommandOutputSink + '_),
) -> Result<()> {
    use tokio::io::AsyncReadExt;

    let (mut out_buf, mut err_buf) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while open[0] || open[1] {
        let (index, result) = tokio::select! {
            result = stdout.read(&mut out_buf), if open[0] => (0, result),
            result = stderr.read(&mut err_buf), if open[1] => (1, result),
            _ = tick.tick() => {
                sink.on_tick()?;
                continue;
            }
        };
        let buffer = if index == 0 { &out_buf } else { &err_buf };
        let n = result.with_context(|| match index {
            0 => "read command stdout",
            _ => "read command stderr",
        })?;
        record_async_chunk(
            index,
            &buffer[..n],
            open,
            capture,
            omitted,
            max_stream_bytes,
            sink,
        )
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn drive_async_child(
    stdout: &mut tokio::process::ChildStdout,
    stderr: &mut tokio::process::ChildStderr,
    child: &mut tokio::process::Child,
    open: &mut [bool; 2],
    capture: &mut [Vec<u8>; 2],
    omitted: &mut [usize; 2],
    max_stream_bytes: Option<usize>,
    sink: &mut (dyn CommandOutputSink + '_),
) -> Result<std::process::ExitStatus> {
    use tokio::io::AsyncReadExt;

    // Pipe write ends are inherited by background descendants. Wait for the leader
    // concurrently with pipe reads so a lingering descendant cannot turn a clean exit
    // into a deadline timeout, and bound post-exit draining to a short grace window.
    let mut child_status: Option<std::process::ExitStatus> = None;
    let mut grace_until: Option<tokio::time::Instant> = None;
    let (mut out_buf, mut err_buf) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if !open[0] && !open[1] {
            return match child_status {
                Some(status) => Ok(status),
                None => child.wait().await.context("wait for async command"),
            };
        }
        let grace = async move {
            match grace_until {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(grace);
        let (index, result) = tokio::select! {
            result = stdout.read(&mut out_buf), if open[0] => (0, result),
            result = stderr.read(&mut err_buf), if open[1] => (1, result),
            status = child.wait(), if child_status.is_none() => {
                child_status = Some(status.context("wait for async command")?);
                grace_until = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                continue;
            }
            _ = &mut grace => {
                return match child_status {
                    Some(status) => Ok(status),
                    None => child.wait().await.context("wait for async command"),
                };
            }
            _ = tick.tick() => {
                sink.on_tick()?;
                continue;
            }
        };
        let buffer = if index == 0 { &out_buf } else { &err_buf };
        let n = result.with_context(|| match index {
            0 => "read command stdout",
            _ => "read command stderr",
        })?;
        let delivery = tokio::time::Instant::now();
        record_async_chunk(
            index,
            &buffer[..n],
            open,
            capture,
            omitted,
            max_stream_bytes,
            sink,
        )
        .await?;
        // Sink backpressure must not consume the post-exit pipe-draining allowance.
        if let Some(at) = &mut grace_until {
            *at += delivery.elapsed();
        }
    }
}

async fn reap_async_child_after_kill(
    child: &mut tokio::process::Child,
    tree_guard: &ProcessTreeGuard,
) {
    tree_guard.kill_tree();
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
    #[cfg(windows)]
    tree_guard.wait_terminated(Duration::from_millis(100));
}

/// Error returned when [`run_command_bounded_async`] fails before spawning the child process.
#[derive(Debug)]
pub struct CommandSpawnError(pub std::io::Error);

impl std::fmt::Display for CommandSpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed to spawn async command: {}", self.0)
    }
}

impl std::error::Error for CommandSpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

struct AsyncChildGuard {
    tree_guard: ProcessTreeGuard,
    disarmed: bool,
}

impl AsyncChildGuard {
    fn new(child: &tokio::process::Child, quotas: JobQuotaLimits) -> Self {
        Self {
            tree_guard: ProcessTreeGuard::attach_tokio_child(child, quotas),
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for AsyncChildGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.tree_guard.kill_tree();
        #[cfg(windows)]
        self.tree_guard.wait_terminated(Duration::from_millis(200));
    }
}

/// Starts and supervises a prepared Tokio command.
///
/// The command is placed in a process group or Windows Job Object, all standard streams are
/// piped, and the child process tree is reaped on success, I/O failure, timeout, or drop. The sink
/// receives every drained byte, while the returned per-stream captures hold at most
/// `max_stream_bytes` of child output per stream plus a short truncation marker.
pub async fn run_command_bounded_async(
    cmd: &mut tokio::process::Command,
    deadline: tokio::time::Instant,
    quotas: JobQuotaLimits,
    max_stream_bytes: Option<usize>,
    sink: &mut dyn CommandOutputSink,
) -> Result<BoundedOutput> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    configure_no_window_tokio(cmd, true);

    let mut child = cmd.spawn().map_err(CommandSpawnError)?;
    let mut guard = AsyncChildGuard::new(&child, quotas);
    let mut stdout = child.stdout.take().context("missing child stdout")?;
    let mut stderr = child.stderr.take().context("missing child stderr")?;
    let mut open = [true, true];
    let mut capture = [Vec::new(), Vec::new()];
    let mut omitted = [0usize, 0usize];

    let drive = drive_async_child(
        &mut stdout,
        &mut stderr,
        &mut child,
        &mut open,
        &mut capture,
        &mut omitted,
        max_stream_bytes,
        sink,
    );

    let (status, timed_out) = match tokio::time::timeout_at(deadline, drive).await {
        Ok(Ok(status)) => {
            // EOF does not imply the group is empty. Background children may
            // have redirected both pipes. Target the group, never the reaped PID.
            guard.tree_guard.kill_tree();
            #[cfg(windows)]
            guard.tree_guard.wait_terminated(Duration::from_millis(100));
            guard.disarm();
            if open[0] || open[1] {
                let drained = tokio::time::timeout(
                    Duration::from_millis(250),
                    drain_async_pipes(
                        &mut stdout,
                        &mut stderr,
                        &mut open,
                        &mut capture,
                        &mut omitted,
                        max_stream_bytes,
                        sink,
                    ),
                )
                .await;
                if let Ok(result) = drained {
                    result?;
                }
            }
            (Some(status), false)
        }
        Ok(Err(err)) => {
            reap_async_child_after_kill(&mut child, &guard.tree_guard).await;
            guard.disarm();
            return Err(err);
        }
        Err(_) => {
            reap_async_child_after_kill(&mut child, &guard.tree_guard).await;
            guard.disarm();
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                drain_async_pipes(
                    &mut stdout,
                    &mut stderr,
                    &mut open,
                    &mut capture,
                    &mut omitted,
                    max_stream_bytes,
                    sink,
                ),
            )
            .await;
            (None, true)
        }
    };

    for (index, omitted_bytes) in omitted.iter().copied().enumerate() {
        // A deadline can interrupt a pipe read before EOF. Preserve the hard byte cap for that
        // partial stream and omit the diagnostic marker in that case.
        if max_stream_bytes.is_some() && omitted_bytes > 0 && !timed_out && !open[index] {
            capture[index].extend_from_slice(
                format!("\n...[truncated {omitted_bytes} excessive output bytes]...\n").as_bytes(),
            );
        }
    }
    let (success, exit_code) = match status {
        Some(status) => (status.success(), shell_exit_code(status)),
        None => (false, 124),
    };
    let [stdout, stderr] = capture;
    Ok(BoundedOutput {
        exit_code,
        success: success && !timed_out,
        timed_out,
        stdout,
        stderr,
        truncated_bytes: omitted.into_iter().sum(),
    })
}

pub(crate) fn capture_pipe(
    mut reader: impl Read + Send + 'static,
    stream: &'static str,
    limit: usize,
    done: mpsc::Sender<Result<()>>,
) -> Arc<crate::Lock<(Vec<u8>, usize)>> {
    // A descendant can outlive the process group and retain a pipe. Keep the
    // partial output available without waiting indefinitely for EOF.
    let sink = Arc::new(crate::Lock::new((Vec::with_capacity(limit.min(8192)), 0)));
    let capture = Arc::clone(&sink);
    std::thread::spawn(move || {
        let mut buf = [0; 8192];
        let result = loop {
            let count = match reader.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(count) => count,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(err).context(stream),
            };
            let (bytes, omitted) = &mut *capture.lock();
            let keep = count.min(limit - bytes.len());
            bytes.extend_from_slice(&buf[..keep]);
            *omitted += count - keep;
        };
        let _ = done.send(result);
    });
    sink
}

// An escaped descendant or concurrent fork can retain a write end after group cleanup.
#[cfg(unix)]
struct ReleasablePipe<R> {
    inner: R,
    released: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(unix)]
impl<R: Read + std::os::fd::AsRawFd> Read for ReleasablePipe<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let mut fds = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            match unsafe { libc::poll(&mut fds, 1, 20) } {
                0 if self.released.load(std::sync::atomic::Ordering::Relaxed) => return Ok(0),
                0 => {}
                -1 => {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
                _ => return self.inner.read(buf),
            }
        }
    }
}

/// Runs a synchronous external command (`git`, `rust-analyzer scip`, etc.) in an isolated
/// process group / Win32 Job Object with hard wall-clock timeout and streaming byte cap.
pub fn run_command_bounded_sync(
    program: &str,
    args: &[String],
    cwd: &Path,
    envs: &[(&str, &str)],
    timeout: Duration,
    max_stream_bytes: usize,
) -> Result<BoundedOutput> {
    run_bounded(
        command_in(program, cwd)
            .args(args)
            .envs(envs.iter().copied()),
        timeout,
        max_stream_bytes,
        None,
    )
}

/// Same as [`run_command_bounded_sync`], but pipes `stdin_bytes` to the child's stdin from a
/// helper thread and then closes it.
pub fn run_command_bounded_sync_with_stdin(
    program: &str,
    args: &[String],
    cwd: &Path,
    envs: &[(&str, &str)],
    timeout: Duration,
    max_stream_bytes: usize,
    stdin_bytes: &[u8],
) -> Result<BoundedOutput> {
    run_bounded(
        command_in(program, cwd)
            .args(args)
            .envs(envs.iter().copied()),
        timeout,
        max_stream_bytes,
        Some(stdin_bytes.to_vec()),
    )
}

pub(crate) fn command_in(program: &str, cwd: &Path) -> StdCommand {
    let mut cmd = match resolve_windows_command_program(program, cwd) {
        Some(path) => StdCommand::new(path),
        None => StdCommand::new(program),
    };
    cmd.current_dir(cwd);
    cmd
}

/// Runs a prepared command with the same timeout, output limits and process
/// group cleanup as run_command_bounded_sync. Replaces all three standard streams.
pub fn run_bounded(
    cmd: &mut StdCommand,
    timeout: Duration,
    max_stream_bytes: usize,
    stdin_bytes: Option<Vec<u8>>,
) -> Result<BoundedOutput> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    configure_no_window_std(cmd, true);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{program}`"))?;
    let tree_guard = ProcessTreeGuard::attach_std_child(&child, JobQuotaLimits::default());

    let deadline = Instant::now() + timeout;
    let (tx, rx) = mpsc::channel();
    let mut pending = 2;
    let (stdout, stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    #[cfg(unix)]
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(unix)]
    let (stdout, stderr) = (
        ReleasablePipe {
            inner: stdout,
            released: Arc::clone(&released),
        },
        ReleasablePipe {
            inner: stderr,
            released: Arc::clone(&released),
        },
    );
    let out = capture_pipe(stdout, "stdout", max_stream_bytes, tx.clone());
    let err = capture_pipe(stderr, "stderr", max_stream_bytes, tx.clone());
    let stdin_broken_pipe = stdin_bytes
        .as_ref()
        .map(|_| std::sync::Arc::new(std::sync::Mutex::new(None::<anyhow::Error>)));
    if let Some(bytes) = stdin_bytes {
        pending += 1;
        let bp = std::sync::Arc::clone(stdin_broken_pipe.as_ref().unwrap());
        let mut stdin = child.stdin.take().unwrap();
        std::thread::spawn(move || {
            let result = match stdin.write_all(&bytes) {
                Ok(()) => Ok(()),
                // Early child exit closes the pipe: keep the real error when the child
                // failed, and surface it when exit 0 would otherwise hide lost input.
                Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                    *bp.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(anyhow::Error::new(err).context("stdin"));
                    Ok(())
                }
                Err(err) => Err(err).context("stdin"),
            };
            drop(stdin);
            let _ = tx.send(result);
        });
    }

    let mut failure = None;
    let mut drain = |until: Instant| {
        while pending > 0 {
            let Ok(result) = rx.recv_timeout(until.saturating_duration_since(Instant::now()))
            else {
                return false;
            };
            if let Err(err) = result {
                failure.get_or_insert(err);
            }
            pending -= 1;
        }
        true
    };
    let mut drained = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Let readers finish before sweeping descendants of an exited leader.
                drained = drain(deadline.min(Instant::now() + Duration::from_millis(80)));
                break Some(status);
            }
            Ok(None) => {}
            Err(err) => {
                tree_guard.kill_tree();
                let _ = child.kill();
                let _ = child.wait();
                return Err(err.into());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            break None;
        }
        if drained {
            std::thread::sleep((deadline - now).min(Duration::from_millis(1)));
        } else {
            drained = drain(deadline.min(now + Duration::from_millis(5)));
        }
    };
    let timed_out = status.is_none();
    // POSIX keeps a process group ID reserved while any member survives and returns ESRCH
    // for an empty group; skipping this lets redirected background daemons leak forever.
    tree_guard.kill_tree();
    if timed_out {
        let _ = child.kill();
        child
            .wait()
            .with_context(|| format!("failed to reap {program} after timeout"))?;
    }
    if !drained {
        // Drain buffered bytes, but do not wait indefinitely for holders outside the group.
        #[cfg(unix)]
        released.store(true, std::sync::atomic::Ordering::Relaxed);
        // Give a normal Windows process tree enough time for the job to signal and close inherited
        // pipe handles under concurrent CI load. Timeout cleanup remains shorter and bounded.
        let grace = Duration::from_millis(if timed_out { 100 } else { 250 });
        // TerminateJobObject is asynchronous. Wait for the whole job before the final pipe drain,
        // otherwise an exited leader can leave descendants holding stdout/stderr open.
        tree_guard.wait_terminated(grace);
        drained = drain(Instant::now() + grace);
    }
    if let Some(exit) = status {
        if let Some(error) = failure {
            return Err(error).with_context(|| format!("stage=child_io program={program} {exit}"));
        }
        if exit.success()
            && let Some(bp_err) = stdin_broken_pipe
                .as_ref()
                .and_then(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).take())
        {
            return Err(bp_err).with_context(|| format!("stage=child_io program={program} {exit}"));
        }
        anyhow::ensure!(
            drained,
            "stage=child_io program={program} {exit} pipes still open after process cleanup"
        );
    }
    let (stdout, out_omitted) = std::mem::take(&mut *out.lock());
    let (stderr, err_omitted) = std::mem::take(&mut *err.lock());
    let (success, exit_code) = match status {
        Some(st) => (st.success(), st.code().unwrap_or(-1)),
        None => (false, 124),
    };

    Ok(BoundedOutput {
        exit_code,
        success,
        timed_out,
        stdout,
        stderr,
        truncated_bytes: out_omitted + err_omitted,
    })
}

const MAX_DAEMON_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Rotates `<common_dir>/olem/logs/daemon.log` -> `daemon.log.1` when exceeding 2 MB
/// and opens the log file in append mode.
fn open_rotating_daemon_log(log_path: &Path) -> Result<std::fs::File> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::metadata(log_path)
        && meta.len() >= MAX_DAEMON_LOG_BYTES
    {
        let rotated = log_path.with_extension("log.1");
        let _ = std::fs::remove_file(&rotated);
        let _ = std::fs::rename(log_path, &rotated);
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .with_context(|| format!("failed to open daemon log {}", log_path.display()))?;
    Ok(file)
}

/// Spawns `olem daemon` detached from the caller's terminal/process group (`setsid` on Unix,
/// `DETACHED_PROCESS | CREATE_NO_WINDOW` on Windows) with stderr directed to rotating `daemon.log`.
pub fn spawn_detached_daemon(
    olem_bin: &Path,
    root: &Path,
    socket_path: &Path,
    log_path: &Path,
) -> Result<()> {
    let stderr_target = match open_rotating_daemon_log(log_path) {
        Ok(f) => Stdio::from(f),
        Err(_) => Stdio::null(),
    };
    let mut cmd = StdCommand::new(olem_bin);
    cmd.arg("daemon")
        .arg("--root")
        .arg(root)
        .arg("--socket")
        .arg(socket_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_target);

    #[cfg(target_os = "macos")]
    cmd.env("MallocLargeCache", "0");

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        // Redirecting stdio does not exclude other inheritable handles from
        // CreateProcess. The daemon must not keep the MCP client's pipes open.
        for handle in [
            std::io::stdin().as_raw_handle(),
            std::io::stdout().as_raw_handle(),
            std::io::stderr().as_raw_handle(),
        ] {
            // SAFETY: the standard streams own these handles throughout spawn.
            unsafe {
                if GetFileType(handle) == FILE_TYPE_PIPE
                    && SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) == 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to prevent daemon inheritance of a stdio pipe");
                }
            }
        }
        // Avoid `DETACHED_PROCESS`: keeping a hidden console via `CREATE_NO_WINDOW` lets child
        // tools (`cargo`, `npm`, `pytest`) inherit it silently instead of flashing console windows.
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn olem daemon ({})", olem_bin.display()))?;
    // Spawn a lightweight reaper thread so if this daemon exits while the parent MCP process
    // remains alive, its exit status is reaped immediately (zero `<defunct>` zombie processes).
    let _ = std::thread::Builder::new()
        .name("olem-daemon-reaper".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

/// Returns retained freed allocator pages back to the OS kernel after large burst allocations
/// (macOS `libsystem_malloc` Nano/Small/Large zones via `malloc_zone_pressure_relief`, Linux glibc
/// via `malloc_trim`), preventing multi-GB post-indexing RSS retention in long-lived daemons.
pub fn release_process_freed_memory() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: libc::size_t) -> libc::c_int;
        }
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn trivial_command_reports_success() {
        let args = vec!["-c".to_string(), "exit 0".to_string()];
        let out = run_command_bounded_sync(
            "sh",
            &args,
            &std::env::temp_dir(),
            &[],
            Duration::from_secs(5),
            1024,
        )
        .unwrap();

        assert!(out.success);
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn stdin_bytes_round_trip_through_cat() {
        let payload = b"line one\nline two\n".repeat(20_000);
        let out = run_command_bounded_sync_with_stdin(
            "cat",
            &[],
            &std::env::temp_dir(),
            &[],
            Duration::from_secs(10),
            4 * 1024 * 1024,
            &payload,
        )
        .unwrap();
        assert!(out.success);
        assert_eq!(out.stdout, payload);
    }

    #[test]
    fn early_success_cannot_hide_a_partial_stdin_batch() {
        let result = run_command_bounded_sync_with_stdin(
            "sh",
            &["-c".into(), "exec 0<&-; printf done".into()],
            &std::env::temp_dir(),
            &[],
            Duration::from_secs(2),
            1024,
            &vec![b'x'; 2 * 1024 * 1024],
        );
        let err = result.expect_err("the child did not receive the input batch");
        assert!(format!("{err:#}").contains("stdin"), "{err:#}");
    }

    #[test]
    fn timeout_still_kills_and_reports_124() {
        let args = vec!["-c".to_string(), "sleep 5".to_string()];
        let out = run_command_bounded_sync(
            "sh",
            &args,
            &std::env::temp_dir(),
            &[],
            Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success);
        assert_eq!(out.exit_code, 124);
    }

    #[test]
    fn exit0_with_lingering_grandchild_holding_stdout_succeeds_and_sweeps_group() {
        let start = Instant::now();
        let args = vec![
            "-c".to_string(),
            "printf ok; sleep 10 & echo $! >&2; exit 0".to_string(),
        ];
        let out = run_command_bounded_sync(
            "sh",
            &args,
            &std::env::temp_dir(),
            &[],
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(1200),
            "took too long: {:?}",
            start.elapsed()
        );
        assert!(out.success, "expected clean exit 0, got: {out:?}");
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"ok");
        if let Ok(pid_str) = std::str::from_utf8(&out.stderr)
            && let Ok(bg_pid) = pid_str.trim().parse::<u32>()
        {
            std::thread::sleep(Duration::from_millis(20));
            assert!(
                !crate::is_pid_alive(bg_pid),
                "lingering same-group grandchild {bg_pid} should have been swept"
            );
        }
    }

    #[test]
    fn exit0_with_redirected_descendant_sweeps_process_group() {
        let start = Instant::now();
        let args = vec![
            "-c".to_string(),
            "sleep 30 >/dev/null 2>&1 & echo $!; exit 0".to_string(),
        ];
        let out = run_command_bounded_sync(
            "sh",
            &args,
            &std::env::temp_dir(),
            &[],
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert!(start.elapsed() < Duration::from_millis(1500), "took {:?}", start.elapsed());
        assert!(out.success && !out.timed_out && out.exit_code == 0);
        let pid: libc::pid_t = std::str::from_utf8(&out.stdout).unwrap().trim().parse().unwrap();
        let gone_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < gone_deadline && !pid_gone_or_zombie(pid) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let alive = !pid_gone_or_zombie(pid);
        if alive {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        assert!(!alive, "redirected descendant {pid} leaked");
    }

    #[test]
    fn timeout_returns_promptly_when_setsid_descendant_keeps_stdout_open() {
        // Use python3 if present to create a real setsid grandchild that escapes the process group
        // while keeping stdout FD open; verify run_command_bounded_sync returns near the 200ms
        // timeout instead of hanging for 5s on reader join, then clean up the helper PID.
        let probe = StdCommand::new("python3").arg("--version").output();
        if !probe.is_ok_and(|o| o.status.success()) {
            return;
        }
        let start = Instant::now();
        let script = r#"
import os, sys, time
pid = os.fork()
if pid == 0:
    os.setsid()
    sys.stdout.write("escaped\n")
    sys.stdout.flush()
    time.sleep(5)
    os._exit(0)
sys.stderr.write(str(pid) + "\n")
sys.stderr.flush()
time.sleep(5)
"#;
        let args = vec!["-c".to_string(), script.to_string()];
        let out = run_command_bounded_sync(
            "python3",
            &args,
            &std::env::temp_dir(),
            &[],
            Duration::from_millis(200),
            1024,
        )
        .unwrap();
        let elapsed = start.elapsed();
        let bg_pid = std::str::from_utf8(&out.stderr)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok());
        if let Some(pid) = bg_pid {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        assert!(out.timed_out && !out.success);
        assert_eq!(out.exit_code, 124);
        assert!(
            elapsed < Duration::from_millis(1500),
            "bounded runner hung waiting on escaped pipe holder: {elapsed:?}"
        );
    }

    #[test]
    fn exit0_keeps_leader_output_when_a_process_outside_the_group_holds_the_pipes() {
        let probe = StdCommand::new("python3").arg("--version").output();
        if !probe.is_ok_and(|o| o.status.success()) {
            return;
        }
        let script = r#"
import os, sys, time
pid = os.fork()
if pid == 0:
    os.setsid()
    time.sleep(5)
    os._exit(0)
sys.stderr.write(str(pid))
sys.stdout.write("leader")
"#;
        let start = Instant::now();
        let result = run_command_bounded_sync(
            "python3",
            &["-c".to_string(), script.to_string()],
            &std::env::temp_dir(),
            &[],
            Duration::from_secs(4),
            1024,
        );
        let elapsed = start.elapsed();
        if let Ok(out) = &result
            && let Ok(pid) = String::from_utf8_lossy(&out.stderr).parse::<i32>()
        {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        let out = result.unwrap();
        assert!(out.success && !out.timed_out, "{out:?}");
        assert_eq!(out.stdout, b"leader");
        assert!(elapsed < Duration::from_millis(1500), "took {elapsed:?}");
    }
}

#[cfg(all(test, unix))]
fn pid_gone_or_zombie(pid: libc::pid_t) -> bool {
    if unsafe { libc::kill(pid, 0) } != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(end) = stat.rfind(')')
        && let Some(state) = stat[end + 1..].trim_start().chars().next()
        && matches!(state, 'Z' | 'X')
    {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        // kill(pid, 0) still succeeds for zombies until launchd reaps them.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                &mut info as *mut libc::proc_bsdinfo as *mut libc::c_void,
                std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
            )
        };
        if ret > 0 {
            return info.pbi_status == libc::SZOMB;
        }
    }
    false
}

#[cfg(all(test, unix))]
mod async_runner_tests {
    use super::*;

    #[derive(Default)]
    struct TestSink {
        bytes: Vec<u8>,
        ended: usize,
    }

    impl CommandOutputSink for TestSink {
        fn on_chunk<'a>(
            &'a mut self,
            _stream: CommandOutputStream,
            bytes: &'a [u8],
        ) -> CommandOutputFuture<'a> {
            self.bytes.extend_from_slice(bytes);
            Box::pin(async { Ok(()) })
        }

        fn on_stream_end(&mut self, _stream: CommandOutputStream) -> Result<()> {
            self.ended += 1;
            Ok(())
        }
    }

    #[tokio::test]
    async fn async_runner_reports_success_and_forwards_output() {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "printf out; printf err >&2"]);
        let mut sink = TestSink::default();
        let out = run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_secs(2),
            JobQuotaLimits::default(),
            Some(1024),
            &mut sink,
        )
        .await
        .unwrap();
        assert!(out.success);
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"out");
        assert_eq!(out.stderr, b"err");
        assert!(
            sink.bytes == b"outerr" || sink.bytes == b"errout",
            "unexpected stream order: {:?}",
            sink.bytes
        );
    }

    #[tokio::test]
    async fn async_runner_timeout_reaps_and_returns_124() {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "sleep 5"]);
        let mut sink = NullCommandOutputSink;
        let started = Instant::now();
        let out = run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_millis(100),
            JobQuotaLimits::default(),
            Some(1024),
            &mut sink,
        )
        .await
        .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.exit_code, 124);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn async_runner_bounds_returned_capture() {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "head -c 10000 /dev/zero"]);
        let mut sink = NullCommandOutputSink;
        let out = run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_secs(2),
            JobQuotaLimits::default(),
            Some(1024),
            &mut sink,
        )
        .await
        .unwrap();
        assert!(out.success);
        assert!(out.stdout.len() > 1024);
        assert!(out.stdout.len() <= 1024 + 128);
        assert!(out.truncated_bytes > 0);
    }

    #[tokio::test]
    async fn async_runner_drop_kills_process_group_descendants() {
        struct PidSink {
            tx: Option<tokio::sync::oneshot::Sender<libc::pid_t>>,
            buf: Vec<u8>,
        }

        impl CommandOutputSink for PidSink {
            fn on_chunk<'a>(
                &'a mut self,
                stream: CommandOutputStream,
                bytes: &'a [u8],
            ) -> CommandOutputFuture<'a> {
                if stream == CommandOutputStream::Stdout {
                    self.buf.extend_from_slice(bytes);
                    if let Some(pos) = self.buf.iter().position(|&b| b == b'\n')
                        && let Ok(text) = std::str::from_utf8(&self.buf[..pos])
                        && let Ok(pid) = text.trim().parse::<libc::pid_t>()
                        && let Some(tx) = self.tx.take()
                    {
                        let _ = tx.send(pid);
                    }
                }
                Box::pin(async { Ok(()) })
            }
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "sleep 30 & echo $!; wait"]);
        let mut sink = PidSink {
            tx: Some(tx),
            buf: Vec::new(),
        };
        let mut fut = Box::pin(run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_secs(10),
            JobQuotaLimits::default(),
            Some(1024),
            &mut sink,
        ));
        let pid = tokio::select! {
            _ = &mut fut => panic!("command exited before sending descendant pid"),
            pid = rx => pid.expect("descendant pid channel"),
        };
        drop(fut);
        assert_descendant_exited(pid).await;
    }

    #[tokio::test]
    async fn async_runner_cleans_up_redirected_descendants_after_leader_exit() {
        for code in [0, 17] {
            let mut cmd = tokio::process::Command::new("sh");
            cmd.args([
                "-c",
                &format!("sleep 30 >/dev/null 2>&1 & echo $!; exit {code}"),
            ]);
            let out = run_command_bounded_async(
                &mut cmd,
                tokio::time::Instant::now() + Duration::from_secs(2),
                JobQuotaLimits::default(),
                Some(1024),
                &mut NullCommandOutputSink,
            )
            .await
            .unwrap();
            assert_eq!(out.exit_code, code);
            let pid = std::str::from_utf8(&out.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert_descendant_exited(pid).await;
        }
    }

    #[tokio::test]
    async fn async_runner_nonredirected_background_descendant_does_not_cause_false_timeout() {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "sleep 30 & echo $!"]);
        let started = Instant::now();
        let mut sink = TestSink::default();
        let out = run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_secs(5),
            JobQuotaLimits::default(),
            Some(1024),
            &mut sink,
        )
        .await
        .unwrap();
        assert_eq!(sink.ended, 2);
        assert!(
            started.elapsed() < Duration::from_millis(2000),
            "took {:?}",
            started.elapsed()
        );
        assert!(
            !out.timed_out && out.success && out.exit_code == 0,
            "exit_code={} timed_out={}",
            out.exit_code,
            out.timed_out
        );
        let pid: libc::pid_t = std::str::from_utf8(&out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_descendant_exited(pid).await;
    }

    #[tokio::test]
    async fn async_runner_keeps_buffered_output_when_the_sink_is_slower_than_the_exit_grace() {
        #[derive(Default)]
        struct SlowSink {
            ended: usize,
        }

        impl CommandOutputSink for SlowSink {
            fn on_chunk<'a>(
                &'a mut self,
                _stream: CommandOutputStream,
                _bytes: &'a [u8],
            ) -> CommandOutputFuture<'a> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(())
                })
            }

            fn on_stream_end(&mut self, _stream: CommandOutputStream) -> Result<()> {
                self.ended += 1;
                Ok(())
            }
        }

        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "head -c 60000 /dev/zero; head -c 60000 /dev/zero >&2"]);
        let mut sink = SlowSink::default();
        let out = run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_secs(10),
            JobQuotaLimits::default(),
            Some(100_000),
            &mut sink,
        )
        .await
        .unwrap();
        assert!(out.success, "exit_code={}", out.exit_code);
        assert_eq!((out.stdout.len(), out.stderr.len()), (60000, 60000));
        assert_eq!(sink.ended, 2);
    }

    async fn assert_descendant_exited(pid: libc::pid_t) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if pid_gone_or_zombie(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if pid_gone_or_zombie(pid) {
            return;
        }
        unsafe {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
        panic!("descendant process {pid} survived run_command_bounded_async");
    }

    #[tokio::test]
    async fn async_runner_spawn_failure_returns_command_spawn_error() {
        let mut cmd = tokio::process::Command::new("/nonexistent-olem-binary-check");
        let mut sink = NullCommandOutputSink;
        let err = run_command_bounded_async(
            &mut cmd,
            tokio::time::Instant::now() + Duration::from_secs(2),
            JobQuotaLimits::default(),
            Some(1024),
            &mut sink,
        )
        .await
        .unwrap_err();
        assert!(err.downcast_ref::<CommandSpawnError>().is_some(), "{err:#}");
    }
}

#[cfg(test)]
mod reparse_tests {
    use super::*;

    #[test]
    fn mount_point_reparse_buffer_layout_matches_win32_spec() {
        let buf = build_mount_point_reparse_buffer(Path::new(r"\\?\C:\repo\node_modules")).unwrap();
        let tag = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let data_len = u16::from_le_bytes(buf[4..6].try_into().unwrap()) as usize;
        let sub_off = u16::from_le_bytes(buf[8..10].try_into().unwrap()) as usize;
        let sub_len = u16::from_le_bytes(buf[10..12].try_into().unwrap()) as usize;
        let print_off = u16::from_le_bytes(buf[12..14].try_into().unwrap()) as usize;
        let print_len = u16::from_le_bytes(buf[14..16].try_into().unwrap()) as usize;

        assert_eq!(tag, 0xA000_0003);
        assert_eq!(buf.len(), 8 + data_len);
        assert_eq!(sub_off, 0);
        assert_eq!(print_off, sub_len + 2);
        let sub_expected = r"\??\C:\repo\node_modules";
        let print_expected = r"C:\repo\node_modules";
        assert_eq!(sub_len, sub_expected.len() * 2);
        assert_eq!(print_len, print_expected.len() * 2);
        assert_eq!(data_len, 8 + sub_len + 2 + print_len + 2);

        let unc = build_mount_point_reparse_buffer(Path::new(r"\\?\UNC\srv\share\nm")).unwrap();
        let unc_sub_len = u16::from_le_bytes(unc[10..12].try_into().unwrap()) as usize;
        assert_eq!(unc_sub_len, r"\??\UNC\srv\share\nm".len() * 2);
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_ignores_broken_pipe_and_preserves_child_stderr_and_status() {
        let mut cmd = StdCommand::new("sh");
        cmd.args(["-c", "echo real-child-error >&2; exit 7"]);
        let out = run_bounded(
            &mut cmd,
            Duration::from_secs(5),
            64 * 1024,
            Some(vec![b'x'; 256 * 1024]),
        )
        .expect("BrokenPipe on stdin must not mask child exit status");
        assert_eq!(out.exit_code, 7);
        assert!(String::from_utf8_lossy(&out.stderr).contains("real-child-error"));
    }

    #[test]
    fn split_posix_shell_words_handles_quotes_escapes_and_errors() {
        assert_eq!(
            split_posix_shell_words("olem verify --root '/tmp/my repo' --cmd \"echo \\\"hi\\\"\""),
            Some(vec![
                "olem".into(),
                "verify".into(),
                "--root".into(),
                "/tmp/my repo".into(),
                "--cmd".into(),
                "echo \"hi\"".into(),
            ])
        );
        assert_eq!(split_posix_shell_words("unclosed 'quote"), None);
        assert_eq!(split_posix_shell_words("trailing\\"), None);
    }
}
