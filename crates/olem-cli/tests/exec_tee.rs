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

#[test]
fn failing_exec_persists_a_redacted_tee_file() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["exec", "--root"])
        .arg(&root)
        .args([
            "--",
            "sh",
            "-c",
            "printf 'API_KEY=sk-test-secret-123\\npassword: plain-secret\\n'; exit 3",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let tee = fs::read_to_string(tee_path(&root)).unwrap();
    assert!(
        !tee.contains("sk-test-secret-123"),
        "tee leaked API key: {tee:?}"
    );
    assert!(
        !tee.contains("plain-secret"),
        "tee leaked password: {tee:?}"
    );
    assert!(
        tee.contains(olem_firewall::REDACTED_MARKER),
        "tee was not redacted: {tee:?}"
    );
}

#[test]
fn failing_exec_redacts_security_audit_markers_on_every_surface() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let env = concat!(
        "STRIPE_SECRET_KEY=sk_live_OlemSecretRun001AABBCCDD11223344\n",
        "GITHUB_TOKEN=ghp_OlemTokenRun0011234567890abcdefghij\n",
        "DB_PASSWORD=OLEM_PASSWORD_RUN_001\n",
        "RAW_SECRET=OlemSecretRun001\n",
        "RAW_TOKEN=OlemTokenRun001\n",
    );
    fs::write(root.join(".env"), env).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["exec", "--root"])
        .arg(&root)
        .args(["--", "sh", "-c", "cat .env; cat .env >&2; exit 3"])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let tee = fs::read_to_string(tee_path(&root)).unwrap();
    let surfaces = [
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        tee,
    ];
    for marker in [
        "sk_live_OlemSecretRun001AABBCCDD11223344",
        "ghp_OlemTokenRun0011234567890abcdefghij",
        "OLEM_PASSWORD_RUN_001",
        "OlemSecretRun001",
        "OlemTokenRun001",
    ] {
        assert!(
            surfaces.iter().all(|surface| !surface.contains(marker)),
            "security audit marker leaked: {marker:?}, surfaces: {surfaces:?}"
        );
    }
    assert!(surfaces[0].contains(olem_firewall::REDACTED_MARKER));
    assert!(surfaces[2].contains(olem_firewall::REDACTED_MARKER));
}

#[test]
fn failing_exec_redacts_ansi_split_secret_in_tee_file() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["exec", "--root"])
        .arg(&root)
        .args([
            "--",
            "sh",
            "-c",
            "printf '\\033[31mSTRIPE_SECRET_KEY=\\033[0msk_live_AnsiEdgeSecret9988776655443322\\n'; exit 3",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let tee = fs::read_to_string(tee_path(&root)).unwrap();
    assert!(
        !tee.contains("sk_live_AnsiEdgeSecret9988776655443322"),
        "ANSI-split secret leaked: {tee:?}"
    );
    assert!(!tee.contains('\u{1b}'), "ANSI escape leaked: {tee:?}");
    assert!(
        tee.contains(olem_firewall::REDACTED_MARKER),
        "ANSI-split secret was not redacted: {tee:?}"
    );
}
