//! One cache per test executable, shared with the CLI and daemons it starts.
use std::sync::Mutex;
use tempfile::TempDir;

static DIRS: Mutex<Option<(TempDir, TempDir)>> = Mutex::new(None);

ctor::declarative::ctor! {
    #[ctor(unsafe)]
    fn isolate_cache() {
        // Siblings keep the cache outside the writable sandbox scratch directory
        // and leave room for Unix socket names, even in a re-executed test.
        let cache = tempfile::tempdir().expect("create isolated Olem test cache");
        let tmp = tempfile::tempdir().expect("create isolated test scratch directory");
        // SAFETY: this constructor runs before libtest starts worker threads.
        unsafe {
            std::env::set_var("OLEM_CACHE_DIR", cache.path());
            std::env::remove_var("OLEM_WORKSPACE_DATA_DIR");
            // Read-only cache tests use the system temporary directory as a fallback.
            #[cfg(unix)]
            std::env::set_var("TMPDIR", tmp.path());
            #[cfg(windows)]
            std::env::set_var("TMP", tmp.path());
        }
        *DIRS.lock().unwrap() = Some((cache, tmp));
    }
}

ctor::declarative::dtor! {
    #[dtor(unsafe)]
    fn remove_cache() {
        drop(DIRS.lock().unwrap().take());
    }
}
