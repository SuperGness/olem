//! Install a Landlock policy without allocating or inspecting the environment after fork.
use anyhow::{Context, Result};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const SYSTEM_DIRS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libexec", "/etc", "/opt", "/proc",
    "/sys", "/run", "/var", "/tmp", "/nix",
];
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
pub const READ_EXEC: u64 = (1 << 0) | (1 << 2) | (1 << 3);
pub const READ_WRITE: u64 = ((1 << 13) - 1) | TRUNCATE;
pub const BUILD_TARGET: u64 = READ_WRITE | REFER;
const FILE_RIGHTS: u64 = (1 << 0) | (1 << 1) | (1 << 2) | TRUNCATE;

pub fn abi_version() -> i32 {
    const VERSION: u32 = 1;
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            VERSION,
        ) as i32
    }
}

pub struct Ruleset {
    fd: OwnedFd,
    handled_fs: u64,
}

impl Ruleset {
    pub fn new(abi: i32, deny_tcp: bool) -> io::Result<Self> {
        let handled_fs = match abi {
            1 => (1 << 13) - 1,
            2 => (1 << 14) - 1,
            _ => BUILD_TARGET,
        };
        // ABI 4 added handled_access_net after handled_access_fs.
        let attr = [handled_fs, if deny_tcp { 3 } else { 0 }];
        let len = if abi >= 4 {
            size_of_val(&attr)
        } else {
            size_of::<u64>()
        };
        let fd = unsafe {
            libc::syscall(libc::SYS_landlock_create_ruleset, attr.as_ptr(), len, 0u32) as i32
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful syscall returns a new close-on-exec ruleset descriptor.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            handled_fs,
        })
    }

    pub fn allow(&self, path: &Path, access: u64) -> Result<()> {
        #[repr(C)]
        struct PathBeneath {
            allowed_access: u64,
            parent_fd: i32,
        }
        let context = || format!("stage=landlock_rule path={}", path.display());
        let target = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)
        {
            Ok(file) => file,
            // Optional system and toolchain directories may be absent. Grant nothing.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e).with_context(context),
        };
        let mut allowed_access = access & self.handled_fs;
        if !target.metadata().with_context(context)?.is_dir() {
            allowed_access &= FILE_RIGHTS;
        }
        let rule = PathBeneath {
            allowed_access,
            parent_fd: target.as_raw_fd(),
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                1u32,
                &rule,
                0u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()).with_context(context);
        }
        Ok(())
    }

    pub fn attach(self, cmd: &mut tokio::process::Command) {
        // SAFETY: the command owns the descriptor. Only the two restriction
        // syscalls and errno reads remain between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                    || libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32)
                        < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}
