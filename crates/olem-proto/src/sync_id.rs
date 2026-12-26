use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{
    Mutex, MutexGuard, PoisonError, RwLock as StdRwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::time::{SystemTime, UNIX_EPOCH};

static UNIQUE_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Thin non-poisoning wrapper over `std::sync::Mutex` (drop-in replacement for `parking_lot::Mutex`).
#[derive(Debug, Default)]
#[repr(transparent)]
pub struct Lock<T>(Mutex<T>);

impl<T> Lock<T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self(Mutex::new(val))
    }

    #[inline]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        match self.0.try_lock() {
            Ok(g) => Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    #[inline]
    pub fn into_inner(self) -> T {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Thin non-poisoning wrapper over `std::sync::RwLock` (drop-in replacement for `parking_lot::RwLock`).
#[derive(Debug, Default)]
#[repr(transparent)]
pub struct RwLock<T>(StdRwLock<T>);

impl<T> RwLock<T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self(StdRwLock::new(val))
    }

    #[inline]
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Generates a collision-resistant unique identifier using PID, wall-clock nanos,
/// monotonic counter, and stack address entropy hashed with BLAKE3 (replaces `uuid`).
pub fn next_unique_id(prefix: &str) -> String {
    let seq = UNIQUE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let addr = (&seq as *const u64) as usize;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&pid.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    hasher.update(&addr.to_le_bytes());
    let hex = hasher.finalize().to_hex();
    if prefix.is_empty() {
        hex.as_str()[..24].to_string()
    } else {
        format!("{prefix}-{}", &hex.as_str()[..16])
    }
}

/// Atomic OS temporary directory created exclusively (`create_dir` fails on collision) and
/// removed automatically on `Drop` (replaces production `tempfile::TempDir`).
#[derive(Debug)]
pub struct TempDirGuard {
    path: PathBuf,
    keep: bool,
}

impl TempDirGuard {
    pub fn new(prefix: &str) -> std::io::Result<Self> {
        Self::new_in(std::env::temp_dir(), prefix)
    }

    pub fn new_in(base: impl AsRef<Path>, prefix: &str) -> std::io::Result<Self> {
        let base = base.as_ref();
        fs::create_dir_all(base)?;
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut private = builder;
            private.mode(0o700);
            private
        };
        for _ in 0..32 {
            let candidate = base.join(next_unique_id(prefix));
            match builder.create(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        keep: false,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp dir after 32 attempts",
        ))
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }

    pub fn close(mut self) -> std::io::Result<()> {
        self.keep = true;
        fs::remove_dir_all(&self.path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
