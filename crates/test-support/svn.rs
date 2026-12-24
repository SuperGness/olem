use std::path::{Path, PathBuf};
use std::process::Command;

// Only included in the dedicated SVN integration test executables. Never use
// the developer's credentials, server settings or optional external diff tool.
#[cfg(unix)]
ctor::declarative::ctor! {
    #[ctor(unsafe)]
    fn isolate_svn_home() {
        let home = tempfile::tempdir().unwrap();
        // SAFETY: libtest has not created its worker threads yet.
        unsafe { std::env::set_var("HOME", home.path()); }
        *SVN_HOME.lock().unwrap() = Some(home);
    }
}
#[cfg(unix)]
static SVN_HOME: std::sync::Mutex<Option<tempfile::TempDir>> = std::sync::Mutex::new(None);
#[cfg(unix)]
ctor::declarative::dtor! {
    #[dtor(unsafe)]
    fn remove_home() {
        SVN_HOME.lock().unwrap().take();
    }
}

pub struct Fixture {
    pub tmp: tempfile::TempDir,
    pub root: PathBuf,
    pub repo: PathBuf,
}

impl Fixture {
    pub fn new() -> Option<Self> {
        for tool in ["svnadmin", "svn", "svnversion"] {
            if let Err(e) = Command::new(tool).arg("--version").output() {
                assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
                eprintln!("skipping SVN integration test: {tool} unavailable");
                return None;
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let root = tmp.path().join("wc");
        assert!(
            Command::new("svnadmin")
                .arg("create")
                .arg(&repo)
                .status()
                .unwrap()
                .success()
        );
        let path = repo.to_str().unwrap().replace('\\', "/");
        let url = format!("file:///{}", path.trim_start_matches('/'));
        run(tmp.path(), &["checkout", "-q", &url, "wc"]);
        Some(Self { tmp, root, repo })
    }
}

pub fn run(root: &Path, args: &[&str]) {
    let result = Command::new("svn")
        .current_dir(root)
        .arg("--non-interactive")
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "svn {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}
