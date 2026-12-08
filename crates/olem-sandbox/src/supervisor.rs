use anyhow::{Context, Result};
use olem_proto::{CodeModeRequest, CodeModeResponse, CodeModeStatus};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::worker::{DEFAULT_COOP_TIMEOUT_MS, DEFAULT_KILL_TIMEOUT_MS, WorkerEnvelope};

fn resolve_olem_worker_bin() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("OLEM_WORKER_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }
    let exe = std::env::current_exe().context("cannot determine current_exe")?;
    let exe_name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if exe_name == "olem" || exe_name == "olem.exe" {
        return Ok(exe);
    }
    // Inside `cargo test`, `current_exe()` is `target/{debug,release}/deps/<test-bin>`.
    // Look for the compiled sibling `target/{debug,release}/olem`!
    if let Some(parent) = exe.parent() {
        let cand_same = parent.join("olem");
        if cand_same.is_file() {
            return Ok(cand_same);
        }
        if let Some(grandparent) = parent.parent() {
            let cand_up = grandparent.join("olem");
            if cand_up.is_file() {
                return Ok(cand_up);
            }
        }
    }
    anyhow::bail!(
        "could not locate `olem` worker binary (current_exe={}); set OLEM_WORKER_BIN or run `cargo build -p olem-cli`",
        exe.display()
    )
}

#[cfg(target_os = "macos")]
fn escape_sbpl(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn collect_worker_home_variants() -> Vec<PathBuf> {
    let mut raw: Vec<PathBuf> = Vec::new();
    if let Ok(h) = std::env::var("HOME")
        && !h.trim().is_empty()
    {
        raw.push(PathBuf::from(h));
    }
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            let cstr = std::ffi::CStr::from_ptr((*pw).pw_dir);
            if let Ok(s) = cstr.to_str()
                && !s.trim().is_empty()
            {
                raw.push(PathBuf::from(s));
            }
        }
    }
    let mut out = Vec::new();
    let mut push_u = |p: PathBuf| {
        if p != Path::new("/") && !out.contains(&p) {
            out.push(p);
        }
    };
    for hp in raw {
        push_u(hp.clone());
        if let Ok(canon) = std::fs::canonicalize(&hp) {
            push_u(canon.clone());
            if let Ok(rel) = canon.strip_prefix("/") {
                let df = Path::new("/System/Volumes/Data").join(rel);
                if df.exists() {
                    push_u(df);
                }
            }
        }
        if let Ok(rel) = hp.strip_prefix("/") {
            let df = Path::new("/System/Volumes/Data").join(rel);
            if df.exists() {
                push_u(df);
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn append_worker_ancestor_metadata(clauses: &mut String, target: &Path, home: &Path) {
    for p in [
        target.to_path_buf(),
        std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()),
    ] {
        if !p.starts_with(home) {
            continue;
        }
        let mut cur = Some(p.as_path());
        while let Some(anc) = cur {
            if !anc.starts_with(home) {
                break;
            }
            let s = escape_sbpl(anc);
            clauses.push_str(&format!("(allow file-read-metadata (literal \"{s}\")) "));
            if anc == home {
                break;
            }
            cur = anc.parent();
        }
    }
}

#[cfg(target_os = "macos")]
fn build_worker_seatbelt_profile(
    worktree_root: &Path,
    daemon_socket: Option<&Path>,
    db_path: Option<&Path>,
) -> String {
    let mut clauses = String::from(
        "(version 1) (allow default) \
         (deny network*) \
         (deny file-write*) \
         (allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\")) ",
    );

    let homes = collect_worker_home_variants();
    let cur_exe = std::env::current_exe().ok();
    for hp in &homes {
        let hs = escape_sbpl(hp);
        // Default-deny ALL `$HOME` reads and writes inside CodeMode worker!
        clauses.push_str(&format!(
            "(deny file-read* (subpath \"{hs}\")) \
             (deny file-write* (subpath \"{hs}\")) \
             (allow file-read-metadata (literal \"{hs}\")) "
        ));
        append_worker_ancestor_metadata(&mut clauses, worktree_root, hp);
        if let Some(ref exe) = cur_exe {
            append_worker_ancestor_metadata(&mut clauses, exe, hp);
            if exe.starts_with(hp) {
                let es = escape_sbpl(exe);
                clauses.push_str(&format!("(allow file-read* (literal \"{es}\")) "));
            }
        }
        if let Some(sock) = daemon_socket {
            append_worker_ancestor_metadata(&mut clauses, sock, hp);
        }
    }

    if let Some(sock) = daemon_socket {
        let s = escape_sbpl(sock);
        clauses.push_str(&format!(
            "(allow network-outbound (remote unix-socket (path-literal \"{s}\"))) "
        ));
        if let Ok(canon_sock) = std::fs::canonicalize(sock)
            && canon_sock != sock
        {
            let cs = escape_sbpl(&canon_sock);
            clauses.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal \"{cs}\"))) "
            ));
        }
    } else {
        // Standalone SQLite WAL read-only queries map `<db>-shm` inside the db parent directory
        let db_dir = db_path
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .or_else(|| {
                olem_proto::discover_repo(worktree_root)
                    .db_path()
                    .parent()
                    .map(Path::to_path_buf)
            });
        if let Some(dir) = db_dir {
            for hp in &homes {
                append_worker_ancestor_metadata(&mut clauses, &dir, hp);
            }
            let ds = escape_sbpl(&dir);
            clauses.push_str(&format!(
                "(allow file-read* (subpath \"{ds}\")) (allow file-write* (subpath \"{ds}\")) "
            ));
            if let Ok(canon_dir) = std::fs::canonicalize(&dir)
                && canon_dir != dir
            {
                let cds = escape_sbpl(&canon_dir);
                clauses.push_str(&format!(
                    "(allow file-read* (subpath \"{cds}\")) (allow file-write* (subpath \"{cds}\")) "
                ));
            }
        }
    }

    let repo_id = olem_proto::discover_repo(worktree_root);
    if repo_id.is_git_repo {
        for git_p in [&repo_id.git_dir, &repo_id.common_dir] {
            for hp in &homes {
                append_worker_ancestor_metadata(&mut clauses, git_p, hp);
            }
            let gs = escape_sbpl(git_p);
            clauses.push_str(&format!("(allow file-read* (subpath \"{gs}\")) "));
        }
    }

    let wt_s = escape_sbpl(worktree_root);
    clauses.push_str(&format!("(allow file-read* (subpath \"{wt_s}\"))"));
    if let Ok(wt_canon) = std::fs::canonicalize(worktree_root)
        && wt_canon != worktree_root
    {
        let wt_cs = escape_sbpl(&wt_canon);
        clauses.push_str(&format!(" (allow file-read* (subpath \"{wt_cs}\"))"));
    }
    clauses
}

#[cfg(target_os = "linux")]
fn apply_linux_worker_sandbox(
    worktree_root: &Path,
    olem_bin: &Path,
    standalone_db_dir: Option<&Path>,
    git_dirs: &[PathBuf],
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe {
        let cpu_lim = libc::rlimit {
            rlim_cur: 5,
            rlim_max: 5,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim);
        let core_lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &core_lim);
        let nofile_lim = libc::rlimit {
            rlim_cur: 256,
            rlim_max: 256,
        };
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_lim);
    }

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        ) as i32
    };
    if abi < 1 {
        return Ok(());
    }

    #[repr(C)]
    struct RulesetV1 {
        handled_access_fs: u64,
    }
    #[repr(C)]
    struct RulesetV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }
    #[repr(C)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }

    const ACCESS_FS_READ_EXEC: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const ACCESS_FS_WRITE_ALL: u64 = (1 << 1)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);
    const HANDLED_FS_ALL: u64 = ACCESS_FS_READ_EXEC | ACCESS_FS_WRITE_ALL;
    const HANDLED_NET_ALL: u64 = (1 << 0) | (1 << 1); // BIND_TCP | CONNECT_TCP

    unsafe {
        let ruleset_fd = if abi >= 4 {
            let attr = RulesetV4 {
                handled_access_fs: HANDLED_FS_ALL,
                handled_access_net: HANDLED_NET_ALL,
            };
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetV4,
                std::mem::size_of::<RulesetV4>(),
                0u32,
            ) as i32
        } else {
            let attr = RulesetV1 {
                handled_access_fs: HANDLED_FS_ALL,
            };
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetV1,
                std::mem::size_of::<RulesetV1>(),
                0u32,
            ) as i32
        };
        if ruleset_fd < 0 {
            return Ok(());
        }

        let add_rule = |p: &Path, access: u64| {
            if let Ok(cp) = CString::new(p.as_os_str().as_bytes()) {
                let fd = libc::open(cp.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                if fd >= 0 {
                    let pb = PathBeneath {
                        allowed_access: access,
                        parent_fd: fd,
                    };
                    let _ = libc::syscall(
                        libc::SYS_landlock_add_rule,
                        ruleset_fd,
                        1u32,
                        &pb as *const PathBeneath,
                        0u32,
                    );
                    let _ = libc::close(fd);
                }
            }
        };

        for sys in [
            "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libexec", "/etc", "/opt",
            "/proc", "/sys", "/run", "/var", "/tmp", "/nix",
        ] {
            let p = Path::new(sys);
            if p.exists() {
                add_rule(p, ACCESS_FS_READ_EXEC);
            }
        }
        add_rule(Path::new("/dev"), HANDLED_FS_ALL);
        add_rule(worktree_root, ACCESS_FS_READ_EXEC);
        if let Some(bin_dir) = olem_bin.parent() {
            add_rule(bin_dir, ACCESS_FS_READ_EXEC);
        }
        if let Some(db_dir) = standalone_db_dir {
            add_rule(db_dir, HANDLED_FS_ALL);
        }
        for gd in git_dirs {
            add_rule(gd, ACCESS_FS_READ_EXEC);
        }

        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let _ = libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32);
        let _ = libc::close(ruleset_fd);
    }
    Ok(())
}
#[cfg(target_os = "macos")]
pub(crate) fn apply_macos_worker_seatbelt(
    worktree_root: &Path,
    daemon_socket: Option<&Path>,
    db_path: Option<&Path>,
) {
    use std::ffi::CString;

    unsafe extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    let profile = build_worker_seatbelt_profile(worktree_root, daemon_socket, db_path);
    let Ok(c_profile) = CString::new(profile) else {
        return;
    };
    unsafe {
        let mut errbuf: *mut libc::c_char = std::ptr::null_mut();
        let rc = sandbox_init(c_profile.as_ptr(), 0, &mut errbuf);
        if rc != 0 && !errbuf.is_null() {
            sandbox_free_error(errbuf);
        }
    }
}

/// Spawns an isolated `olem __code-mode-worker` subprocess and enforces the two-stage deadline:
/// 1. `coop_timeout_ms` (default 500 ms): closes worker stdin to trigger cooperative interrupt.
/// 2. `kill_timeout_ms` (default 650 ms): sends hard `SIGKILL` and reaps child, returning to
///    caller within `< 700 ms`.
pub async fn run_code_mode(
    worktree_root: &Path,
    daemon_socket: Option<&Path>,
    db_path: Option<&Path>,
    req: CodeModeRequest,
) -> Result<CodeModeResponse> {
    let started = Instant::now();
    let coop_ms = req.coop_timeout_ms.unwrap_or(DEFAULT_COOP_TIMEOUT_MS);
    let kill_ms = req
        .kill_timeout_ms
        .unwrap_or(DEFAULT_KILL_TIMEOUT_MS)
        .max(coop_ms.saturating_add(50));

    let olem_bin = resolve_olem_worker_bin()?;
    let envelope = WorkerEnvelope {
        worktree_root: worktree_root.to_path_buf(),
        daemon_socket: daemon_socket.map(Path::to_path_buf),
        db_path: db_path.map(Path::to_path_buf),
        request: req,
    };
    let mut payload = serde_json::to_string(&envelope)?;
    payload.push('\n');

    #[cfg(target_os = "linux")]
    let disable_os_sandbox =
        std::env::var("OLEM_DISABLE_WORKER_SANDBOX").ok().as_deref() == Some("1");

    let mut cmd = Command::new(&olem_bin);
    cmd.arg("__code-mode-worker")
        .current_dir(worktree_root)
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);

    #[cfg(target_os = "linux")]
    if !disable_os_sandbox {
        let wt_for_sb = worktree_root.to_path_buf();
        let bin_for_sb = olem_bin.clone();
        let db_dir_for_sb = if daemon_socket.is_none() {
            db_path.and_then(Path::parent).map(Path::to_path_buf)
        } else {
            None
        };
        let repo_id = olem_proto::discover_repo(worktree_root);
        let git_dirs_for_sb = if repo_id.is_git_repo {
            vec![repo_id.git_dir, repo_id.common_dir]
        } else {
            Vec::new()
        };
        unsafe {
            cmd.pre_exec(move || {
                apply_linux_worker_sandbox(
                    &wt_for_sb,
                    &bin_for_sb,
                    db_dir_for_sb.as_deref(),
                    &git_dirs_for_sb,
                )
            });
        }
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", olem_bin.display()))?;
    let tree_guard = olem_proto::ProcessTreeGuard::attach_tokio_child(
        &child,
        olem_proto::JobQuotaLimits {
            process_memory_bytes: Some(256 * 1024 * 1024),
            active_processes: Some(4),
            isolate_ui: true,
        },
    );

    let mut stdin = child.stdin.take().context("missing worker stdin")?;
    let mut stdout = child.stdout.take().context("missing worker stdout")?;
    let mut stderr = child.stderr.take().context("missing worker stderr")?;

    stdin.write_all(payload.as_bytes()).await?;
    stdin.flush().await?;
    // Keep `stdin` open until `coop_ms` so dropping `stdin` signals cooperative cancel!

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf).await;
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf).await;
        buf
    });

    let coop_deadline = started + Duration::from_millis(coop_ms);
    let kill_deadline = started + Duration::from_millis(kill_ms);

    let mut killed = false;
    let exit_status =
        match tokio::time::timeout_at(tokio::time::Instant::from_std(coop_deadline), child.wait())
            .await
        {
            Ok(res) => {
                drop(stdin);
                Some(res?)
            }
            Err(_) => {
                // Stage 1 (500 ms): Close stdin to trigger cooperative interrupt inside worker!
                drop(stdin);
                match tokio::time::timeout_at(
                    tokio::time::Instant::from_std(kill_deadline),
                    child.wait(),
                )
                .await
                {
                    Ok(res) => Some(res?),
                    Err(_) => {
                        // Stage 2 (650 ms): Hard SIGKILL / Job termination + immediate reap!
                        killed = true;
                        tree_guard.kill_tree();
                        let _ = child.start_kill();
                        let _ = tokio::time::timeout(Duration::from_millis(40), child.wait()).await;
                        None
                    }
                }
            }
        };

    if killed {
        stdout_task.abort();
        stderr_task.abort();
        return Ok(CodeModeResponse {
            status: CodeModeStatus::TimedOutKilled,
            output: String::new(),
            truncated: false,
            js_heap_peak_bytes: 0,
            managed_heap_peak_bytes: 0,
            rss_bytes: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            sdk_calls: 0,
            error: Some(format!(
                "code_mode worker exceeded {kill_ms}ms hard deadline and was terminated via SIGKILL"
            )),
        });
    }

    let out_bytes = tokio::time::timeout(Duration::from_millis(30), stdout_task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let err_bytes = tokio::time::timeout(Duration::from_millis(30), stderr_task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    let out_str = String::from_utf8_lossy(&out_bytes);
    if let Some(first_line) = out_str.lines().find(|l| !l.trim().is_empty())
        && let Ok(mut parsed) = serde_json::from_str::<CodeModeResponse>(first_line.trim())
    {
        parsed.duration_ms = started.elapsed().as_millis() as u64;
        return Ok(parsed);
    }

    let err_str = String::from_utf8_lossy(&err_bytes).trim().to_string();
    Ok(CodeModeResponse {
        status: CodeModeStatus::RuntimeError,
        output: String::new(),
        truncated: false,
        js_heap_peak_bytes: 0,
        managed_heap_peak_bytes: 0,
        rss_bytes: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        sdk_calls: 0,
        error: Some(format!(
            "code_mode worker exited ({exit_status:?}) without JSON payload: {err_str}"
        )),
    })
}
