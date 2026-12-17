use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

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
        use windows_sys::Win32::Foundation::{
            CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle,
        };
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
                ext.BasicLimitInformation.PerProcessUserTimeLimit =
                    i64::try_from(cpu_ms).unwrap_or(i64::MAX / 10_000).saturating_mul(10_000);
            }
            ext.BasicLimitInformation.LimitFlags = flags;

            let _ = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );

            if quotas.isolate_ui {
                let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                    UIRestrictionsClass: UI_RESTRICT_ALL,
                };
                let _ = SetInformationJobObject(
                    job,
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                );
            }

            if AssignProcessToJobObject(job, proc_raw_handle) == 0 {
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
            && pid > 1
        {
            unsafe {
                let _ = libc::kill(-(pid as i32), libc::SIGKILL);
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

    /// Waits up to `timeout` for the attached Windows process handle to exit after termination
    /// so file handles inside temporary snapshots/worktrees are released before cleanup.
    pub fn wait_terminated(&self, timeout: Duration) {
        #[cfg(windows)]
        if self.proc_handle != 0 {
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
            unsafe {
                let _ = WaitForSingleObject(self.proc_handle as _, ms);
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
    if reparse_data_len > u16::MAX as usize || sub_bytes > u16::MAX as usize || print_bytes > u16::MAX as usize {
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

fn read_sync_pipe_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    sink: &std::sync::Mutex<(Vec<u8>, usize)>,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut guard) = sink.lock() {
                    let (out, omitted) = &mut *guard;
                    if out.len() + n <= max_bytes {
                        out.extend_from_slice(&buf[..n]);
                    } else {
                        let remain = max_bytes.saturating_sub(out.len());
                        if remain > 0 {
                            out.extend_from_slice(&buf[..remain]);
                        }
                        *omitted += n - remain;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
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
    run_command_bounded_inner(program, args, cwd, envs, timeout, max_stream_bytes, None)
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
    run_command_bounded_inner(
        program,
        args,
        cwd,
        envs,
        timeout,
        max_stream_bytes,
        Some(stdin_bytes.to_vec()),
    )
}

fn run_command_bounded_inner(
    program: &str,
    args: &[String],
    cwd: &Path,
    envs: &[(&str, &str)],
    timeout: Duration,
    max_stream_bytes: usize,
    stdin_bytes: Option<Vec<u8>>,
) -> Result<BoundedOutput> {
    let resolved_prog = resolve_windows_command_program(program, cwd);
    let mut cmd = match resolved_prog.as_deref() {
        Some(p) => StdCommand::new(p),
        None => StdCommand::new(program),
    };
    cmd.args(args)
        .current_dir(cwd)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    configure_no_window_std(&mut cmd, true);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{program}`"))?;
    let tree_guard = ProcessTreeGuard::attach_std_child(&child, JobQuotaLimits::default());

    let stdin_handle = match (child.stdin.take(), stdin_bytes) {
        (Some(mut pipe), Some(bytes)) => Some(std::thread::spawn(move || {
            use std::io::Write;
            let _ = pipe.write_all(&bytes);
        })),
        _ => None,
    };

    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_sink = std::sync::Arc::new(std::sync::Mutex::new((
        Vec::with_capacity(max_stream_bytes.min(8192)),
        0usize,
    )));
    let err_sink = std::sync::Arc::new(std::sync::Mutex::new((
        Vec::with_capacity(max_stream_bytes.min(8192)),
        0usize,
    )));
    let out_tx = done_tx.clone();
    let out_sink_bg = std::sync::Arc::clone(&out_sink);
    let out_handle = std::thread::spawn(move || {
        if let Some(s) = stdout_pipe {
            read_sync_pipe_bounded(s, max_stream_bytes, &out_sink_bg);
        }
        let _ = out_tx.send(());
    });
    let err_sink_bg = std::sync::Arc::clone(&err_sink);
    let err_handle = std::thread::spawn(move || {
        if let Some(s) = stderr_pipe {
            read_sync_pipe_bounded(s, max_stream_bytes, &err_sink_bg);
        }
        let _ = done_tx.send(());
    });

    let deadline = Instant::now() + timeout;
    let mut readers_remaining = 2usize;
    let mut status: Option<std::process::ExitStatus> = None;
    let mut timed_out = false;

    let drain_readers_until =
        |rx: &std::sync::mpsc::Receiver<()>, rem: &mut usize, until: Instant| {
            while *rem > 0 {
                let slice = until.saturating_duration_since(Instant::now());
                if slice.is_zero() {
                    break;
                }
                match rx.recv_timeout(slice) {
                    Ok(()) => *rem -= 1,
                    Err(_) => break,
                }
            }
        };

    loop {
        while readers_remaining > 0 && done_rx.try_recv().is_ok() {
            readers_remaining -= 1;
        }
        if status.is_none() {
            status = child.try_wait()?;
        }
        if status.is_some() {
            if readers_remaining > 0 {
                // Leader exited, but a descendant still holds stdout/stderr open: allow a short
                // drain window, then sweep the process group so lingering children don't turn a
                // clean exit into a false timeout or leak orphans.
                let grace = (Instant::now() + Duration::from_millis(80)).min(deadline);
                drain_readers_until(&done_rx, &mut readers_remaining, grace);
            }
            tree_guard.kill_tree();
            if readers_remaining > 0 {
                drain_readers_until(
                    &done_rx,
                    &mut readers_remaining,
                    Instant::now() + Duration::from_millis(50),
                );
            }
            break;
        }
        if readers_remaining == 0 {
            // Both pipes closed; poll leader exit briefly up to deadline.
            loop {
                match child.try_wait()? {
                    Some(st) => {
                        status = Some(st);
                        tree_guard.kill_tree();
                        break;
                    }
                    None if Instant::now() >= deadline => break,
                    None => std::thread::sleep(Duration::from_millis(1)),
                }
            }
            if status.is_some() {
                break;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            tree_guard.kill_tree();
            let _ = child.kill();
            let _ = child.wait();
            drain_readers_until(
                &done_rx,
                &mut readers_remaining,
                Instant::now() + Duration::from_millis(100),
            );
            break;
        }
        let poll_slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(5));
        if done_rx.recv_timeout(poll_slice).is_ok() {
            readers_remaining = readers_remaining.saturating_sub(1);
        }
    }

    // Join finished helpers; detach any helper still blocked on a pipe held open by a
    // session-escaped (`setsid`) descendant so bounded commands never hang indefinitely.
    if out_handle.is_finished() {
        let _ = out_handle.join();
    }
    if err_handle.is_finished() {
        let _ = err_handle.join();
    }
    if let Some(h) = stdin_handle
        && h.is_finished()
    {
        let _ = h.join();
    }
    let (stdout, out_omitted) = out_sink
        .lock()
        .map(|mut g| (std::mem::take(&mut g.0), g.1))
        .unwrap_or_default();
    let (stderr, err_omitted) = err_sink
        .lock()
        .map(|mut g| (std::mem::take(&mut g.0), g.1))
        .unwrap_or_default();
    let (success, exit_code) = match status {
        Some(st) => (st.success() && !timed_out, st.code().unwrap_or(-1)),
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
    if let Some(parent) = log_path.parent() {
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
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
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
}
