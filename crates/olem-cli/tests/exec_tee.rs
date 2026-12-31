#![cfg(unix)]

#[path = "../../test-support/cache.rs"]
mod test_cache;

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn shell(root: &Path, script: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_olem"));
    cmd.args(["exec", "--root"])
        .arg(root)
        .args(["--", "sh", "-c", script]);
    cmd
}

fn tee_path(root: &Path) -> std::path::PathBuf {
    olem_proto::discover_repo(root)
        .tee_dir()
        .join("last-fail.log")
}

#[test]
fn first_exec_archives_safe_lines_and_gain_charges_only_the_requested_pages() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join(".git")).unwrap();
    let line = |name| format!("{} {name} {}\n", "x".repeat(540), "y".repeat(540));
    let first = line("FIRST");
    let second = line("SECOND");
    let hidden = "fixture_cookie_value";
    let log = format!("{first}{second}password={hidden}\nerror: check failed\n");
    fs::write(root.join("input.txt"), &log).unwrap();
    let output = shell(root, "cat input.txt; exit 17")
        .env_remove("OLEM_EXEC_STREAM")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(17), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!stdout.contains("FIRST") && !stdout.contains("SECOND") && !stdout.contains(hidden));
    let id = std::str::from_utf8(&output.stderr)
        .unwrap()
        .trim()
        .strip_prefix("spill_id=")
        .unwrap();
    let read = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_olem"))
            .args(["explore", "--root"])
            .arg(root)
            .args(["--spill-id", id, "--spill-limit", "1"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let page = &response["results"][0];
        assert_eq!(page["chunks"].as_array().unwrap().len(), 1);
        page["chunks"][0]["content"].as_str().unwrap().to_owned()
    };
    let page = read(&["--spill-offset", "1"]);
    assert!(page.contains("SECOND") && !page.contains("FIRST") && !page.contains(hidden));
    assert!(page.contains(olem_firewall::REDACTED_MARKER));
    assert_eq!(read(&["--spill-query", "FIRST"]), first);
    let logs = root.join("logs");
    fs::create_dir(&logs).unwrap();
    let mut gain = Command::new(env!("CARGO_BIN_EXE_olem"));
    gain.args(["gain", "--json", "--root"]).arg(root);
    for flag in [
        "--claude-dir",
        "--pi-dir",
        "--codex-dir",
        "--dsh-dir",
        "--agy-dir",
    ] {
        gain.arg(flag).arg(&logs);
    }
    let report = gain.output().unwrap();
    assert!(report.status.success(), "{report:?}");
    let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let local = &json["local_olem"];
    assert_eq!(local["raw_log_bytes"], log.len());
    assert_eq!(
        local["folded_log_bytes"],
        output.stdout.len() + output.stderr.len()
    );
    assert_eq!(local["spill_reads"], 2);
    assert_eq!(local["spill_read_bytes"], first.len() + page.len());
    assert!(local["net_saved_bytes"].as_i64().unwrap() < 0);
}

#[test]
fn successful_long_json_remains_retrievable_after_the_tee_is_removed() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join(".git")).unwrap();
    let json = serde_json::json!({"value": format!("{}INNER{}", "x".repeat(250), "y".repeat(250))});
    let log = format!("{json}\n");
    fs::write(root.join("input.txt"), &log).unwrap();
    let output = shell(root, "cat input.txt")
        .env_remove("OLEM_EXEC_STREAM")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!tee_path(root).exists());
    assert!(output.stdout.len() + output.stderr.len() < log.len());
    let id = std::str::from_utf8(&output.stderr)
        .unwrap()
        .trim()
        .strip_prefix("spill_id=")
        .unwrap();
    let page = olem_store::query_spill_readonly(
        &olem_proto::discover_repo(root).db_path(),
        id,
        None,
        0,
        1,
    )
    .unwrap();
    assert_eq!(page.chunks[0].content, log);
}

#[tokio::test]
async fn spill_failure_preserves_exit_code_and_safe_output() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join(".git")).unwrap();
    let db = olem_proto::discover_repo(root).db_path();
    let store = olem_store::StoreHandle::open(&db).unwrap();
    store.shutdown().await;
    rusqlite::Connection::open(&db).unwrap().execute_batch(
        "CREATE TRIGGER reject_spill BEFORE INSERT ON spills BEGIN SELECT RAISE(FAIL, 'spill fixture refused'); END;"
    ).unwrap();
    let hidden = "fixture_cookie_value";
    let log = format!(
        "error: before {}IMPORTANT{}\npassword={hidden}\n",
        "x".repeat(260),
        "y".repeat(260)
    );
    fs::write(root.join("input.txt"), log).unwrap();
    for code in [17, 0] {
        let output = shell(root, &format!("cat input.txt; exit {code}"))
            .env_remove("OLEM_EXEC_STREAM")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let text = std::str::from_utf8(&output.stdout).unwrap();
        let warnings = std::str::from_utf8(&output.stderr).unwrap();
        assert!(text.contains("IMPORTANT") && text.contains(olem_firewall::REDACTED_MARKER));
        assert!(!text.contains(hidden) && !warnings.contains(hidden));
        assert!(
            warnings.contains("spill fixture refused") && !warnings.contains("spill_id="),
            "{warnings}"
        );
        if code != 0 {
            assert!(warnings.contains("last-fail.log"));
            assert!(
                fs::read_to_string(tee_path(root))
                    .unwrap()
                    .contains("IMPORTANT")
            );
        }
    }
}

#[test]
fn a_small_failure_is_cheaper_to_show_than_to_fold_and_retrieve() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join(".git")).unwrap();
    let log = "PASS first_test.ts\nPASS second_test.ts\nerror: failed\n";
    let output = shell(root, &format!("printf '{log}'; exit 5"))
        .env_remove("OLEM_EXEC_STREAM")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(output.stdout, log.as_bytes());
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn closed_output_pipe_does_not_panic_or_claim_savings_for_undelivered_logs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join(".git")).unwrap();
    for (status, expected) in [(17, 17), (0, 128 + libc::SIGPIPE)] {
        let mut child = shell(
            root,
            &format!("while [ ! -e ready ]; do sleep 0.01; done; printf done; exit {status}"),
        )
        .env_remove("OLEM_EXEC_STREAM")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        drop(child.stdout.take());
        fs::write(root.join("ready"), "").unwrap();
        let out = child.wait_with_output().unwrap();
        fs::remove_file(root.join("ready")).unwrap();
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("stdout") && !err.contains("panicked"), "{err}");
    }
    let db = rusqlite::Connection::open(olem_proto::discover_repo(root).db_path()).unwrap();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM telemetry_events WHERE tool='olem_exec'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn unavailable_tee_warnings_are_counted_and_closed_stderr_preserves_the_failure() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join(".git")).unwrap();
    let repo = olem_proto::discover_repo(root);
    fs::create_dir_all(repo.olem_data_dir()).unwrap();
    fs::write(repo.tee_dir(), "not a directory").unwrap();
    let script = "printf 'complete\\n'; exit 17";
    // Close the reader before spawn. The lock warning can precede child output.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let broken = shell(root, script)
        .env_remove("OLEM_EXEC_STREAM")
        .stderr(writer)
        .output()
        .unwrap();
    assert_eq!(broken.status.code(), Some(17), "{broken:?}");
    assert_eq!(broken.stdout, b"complete\n");

    let normal = shell(root, script)
        .env_remove("OLEM_EXEC_STREAM")
        .output()
        .unwrap();
    assert_eq!(normal.status.code(), Some(17), "{normal:?}");
    assert_eq!(normal.stdout, broken.stdout);
    let warnings = std::str::from_utf8(&normal.stderr).unwrap();
    assert!(
        warnings.contains("cannot reserve last-fail.log"),
        "{warnings}"
    );
    assert!(
        warnings.contains("failed to write failure log"),
        "{warnings}"
    );
    assert!(!warnings.contains("failure log saved"), "{warnings}");
    let db = rusqlite::Connection::open(repo.db_path()).unwrap();
    let (count, bytes): (usize, usize) = db
        .query_row(
            "SELECT count(*), sum(folded_bytes) FROM telemetry_events WHERE tool='olem_exec'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (count, bytes),
        (1, normal.stdout.len() + normal.stderr.len())
    );
}

#[test]
fn leader_exit_sweeps_pipe_holding_descendant_without_false_timeout() {
    let dir = tempdir().unwrap();
    let started = Instant::now();
    let out = shell(dir.path(), "echo before-timeout; sleep 4 & exit 0")
        .env("OLEM_EXEC_TIMEOUT_SECS", "3")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "must not wait for the background descendant: {:?}",
        started.elapsed()
    );
    assert_eq!(out.stdout, b"before-timeout\n");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("timed out"),
        "{out:?}"
    );
    assert!(!tee_path(dir.path()).exists());
}

#[test]
fn foreground_command_past_deadline_reports_124_and_preserves_timeout_log() {
    let dir = tempdir().unwrap();
    let started = Instant::now();
    let out = shell(dir.path(), "echo before-timeout; sleep 5")
        .env("OLEM_EXEC_TIMEOUT_SECS", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(124), "{out:?}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "deadline timeout must return promptly: {:?}",
        started.elapsed()
    );
    let log = fs::read_to_string(tee_path(dir.path())).unwrap();
    assert!(
        log.contains("before-timeout") && log.contains("timed out"),
        "{log}"
    );
}

#[test]
fn failing_exec_keeps_complete_buffered_tee_file() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let out = shell(&root, "seq 1 200000; exit 3").output().unwrap();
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
    let mut child = shell(
        &root,
        "echo $$ > sleeper.pid; echo before-hang-marker; exec sleep 30",
    )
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
    let pid = fs::read_to_string(root.join("sleeper.pid")).unwrap();
    Command::new("kill").arg(pid.trim()).status().unwrap();
    let tee = fs::read_to_string(&path).unwrap_or_default();
    assert!(tee.contains("before-hang-marker"), "tee content: {tee:?}");
}

#[test]
fn concurrent_success_cannot_remove_the_reported_failure_log() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let command = |script: &str| {
        let mut cmd = shell(&root, script);
        cmd.env("OLEM_EXEC_TIMEOUT_SECS", "15");
        cmd
    };
    let mut slow = command("echo running; while [ ! -e ready ]; do sleep 0.1; done")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !tee_path(&root).exists() {
        assert!(Instant::now() < deadline, "still waiting for the first log");
        std::thread::sleep(Duration::from_millis(25));
    }
    let failed = command("echo unique-failure; seq 1 8000; exit 9")
        .output()
        .unwrap();
    fs::write(root.join("ready"), "").unwrap();
    assert!(slow.wait().unwrap().success());
    assert_eq!(failed.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    let log = stderr
        .lines()
        .find_map(|s| s.strip_prefix("[olem exec] raw failure log saved: "))
        .unwrap();
    assert!(fs::read_to_string(log).unwrap().contains("unique-failure"));
}

#[test]
fn failing_exec_persists_a_redacted_tee_file() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let out = shell(
        &root,
        "printf 'API_KEY=sk-test-secret-123\\npassword: plain-secret\\n'; exit 3",
    )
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

    let out = shell(&root, "cat .env; cat .env >&2; exit 3")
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
    let out = shell(&root, "printf '\\033[31mSTRIPE_SECRET_KEY=\\033[0msk_live_AnsiEdgeSecret9988776655443322\\n'; exit 3")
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

#[test]
fn spawn_failure_reports_exit_127_without_overwriting_previous_failure_log() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let first = shell(&root, "printf 'previous-real-failure\\n'; exit 9")
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(9));
    let before = fs::read_to_string(tee_path(&root)).unwrap();
    assert!(before.contains("previous-real-failure"), "{before:?}");

    let missing = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["exec", "--root"])
        .arg(&root)
        .args(["--", "/nonexistent-olem-exec-missing-binary"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(127), "{missing:?}");
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("failed to execute"), "{stderr}");
    let after = fs::read_to_string(tee_path(&root)).unwrap();
    assert_eq!(after, before, "spawn failure must not overwrite last-fail.log");
}
