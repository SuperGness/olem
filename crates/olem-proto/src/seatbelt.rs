//! Path expansion shared by the macOS verification and Code Mode sandboxes.
use std::fmt::Write;
use std::path::{Path, PathBuf};

pub fn escape_sbpl_string(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

pub fn path_raw_and_canon(p: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    std::iter::once(p.to_owned()).chain(p.canonicalize().ok().filter(|real| real != p))
}

// HOME can be supplied by a client. Always include the account directory, even if
// the environment points somewhere else. Use a private buffer across concurrent runs.
fn account_home() -> Option<String> {
    let mut buffer = vec![0; 4096];
    let mut record = std::mem::MaybeUninit::uninit();
    let mut result = std::ptr::null_mut();
    loop {
        // SAFETY: getpwuid_r initializes record and its strings in buffer on success.
        // The returned path is copied while both are still alive.
        unsafe {
            let code = libc::getpwuid_r(
                libc::getuid(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            );
            if code == libc::ERANGE {
                buffer.resize(buffer.len() * 2, 0);
                continue;
            }
            if code != 0 || result.is_null() || (*result).pw_dir.is_null() {
                crate::log_daemon_event(
                    "warn",
                    "sandbox_account_lookup_failed",
                    &format!("getpwuid_r code={code}"),
                );
                return None;
            }
            return std::ffi::CStr::from_ptr((*result).pw_dir)
                .to_str()
                .ok()
                .map(str::to_owned);
        }
    }
}

pub fn collect_macos_home_variants(extra_home: Option<&str>) -> Vec<PathBuf> {
    let home = std::env::var("HOME").ok();
    let account = account_home();
    let mut homes = Vec::new();
    let mut push = |path: PathBuf| {
        if path != Path::new("/") && !homes.contains(&path) {
            homes.push(path);
        }
    };
    for raw in [home.as_deref(), extra_home, account.as_deref()]
        .into_iter()
        .flatten()
    {
        if raw.trim().is_empty() {
            continue;
        }
        for path in path_raw_and_canon(Path::new(raw)) {
            if let Ok(rel) = path.strip_prefix("/") {
                let data = Path::new("/System/Volumes/Data").join(rel);
                if data.exists() {
                    push(data);
                }
            }
            push(path);
        }
    }
    homes
}

pub fn append_ancestor_metadata_allows(clauses: &mut String, target: &Path, home: &Path) {
    for path in path_raw_and_canon(target) {
        for parent in path.ancestors().take_while(|p| p.starts_with(home)) {
            let s = escape_sbpl_string(parent);
            write!(clauses, "(allow file-read-metadata (literal \"{s}\")) ").unwrap();
        }
    }
}

pub fn append_home_rules(clauses: &mut String, home: &Path, paths: &[&Path], exe: Option<&Path>) {
    let s = escape_sbpl_string(home);
    write!(clauses,
        "(deny file-read* (subpath \"{s}\")) (deny file-write* (subpath \"{s}\")) (allow file-read-metadata (literal \"{s}\")) "
    ).unwrap();
    for path in paths {
        append_ancestor_metadata_allows(clauses, path, home);
    }
    if let Some(exe) = exe {
        append_ancestor_metadata_allows(clauses, exe, home);
        if exe.starts_with(home) {
            let s = escape_sbpl_string(exe);
            write!(clauses, "(allow file-read* (literal \"{s}\")) ").unwrap();
        }
    }
}

pub fn append_read_write_allows(clauses: &mut String, dir: &Path) {
    for path in path_raw_and_canon(dir) {
        let s = escape_sbpl_string(&path);
        write!(
            clauses,
            "(allow file-read* (subpath \"{s}\")) (allow file-write* (subpath \"{s}\")) "
        )
        .unwrap();
    }
}
