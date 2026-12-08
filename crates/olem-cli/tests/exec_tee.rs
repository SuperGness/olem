#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn tee_path(root: &Path) -> std::path::PathBuf {
    olem_proto::discover_repo(root)
        .tee_dir()
        .join("last-fail.log")
}

#[test]
fn failing_exec_keeps_complete_buffered_tee_file() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["exec", "--root"])
        .arg(&root)
        .args(["--", "sh", "-c", "seq 1 200000; exit 3"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let tee = fs::read_to_string(tee_path(&root)).unwrap();
    let lines: Vec<&str> = tee.lines().collect();
    assert_eq!(lines.len(), 200_000);
    assert_eq!(lines.first(), Some(&"1"));
    assert_eq!(lines.last(), Some(&"200000"));
}

#[test]
fn tee_file_is_flushed_periodically_so_it_survives_a_killed_exec() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["exec", "--root"])
        .arg(&root)
        .args(["--", "sh", "-c", "echo before-hang-marker; sleep 30"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let path = tee_path(&root);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline
        && !fs::read_to_string(&path).is_ok_and(|t| t.contains("before-hang-marker"))
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "exec must still be running (hung command) while the tee is already on disk"
    );
    child.kill().unwrap();
    let _ = child.wait();
    let _ = Command::new("pkill").args(["-f", "sleep 30"]).status();
    let tee = fs::read_to_string(&path).unwrap_or_default();
    assert!(tee.contains("before-hang-marker"), "tee content: {tee:?}");
}
