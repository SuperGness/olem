use olem_host::DaemonClient;
use olem_proto::{DAEMON_PROTOCOL_VERSION, DaemonRequest, DaemonResponse, discover_repo};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use std::time::Duration;
use tempfile::tempdir;

fn init_git_repo(root: &std::path::Path) {
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "Phase2Test"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "p2@test.local"])
        .current_dir(root)
        .status()
        .unwrap();
}

#[tokio::test]
async fn issue4_5_6_daemon_survives_request_panic_discovers_across_tmpdir_and_cleans_up_on_sigterm()
{
    let dir = tempdir().unwrap();
    let repo_root = dir.path().join("repo");
    let tmp_a = dir.path().join("tmp_host_a");
    let tmp_b = dir.path().join("tmp_host_b");
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(&tmp_a).unwrap();
    fs::create_dir_all(&tmp_b).unwrap();
    init_git_repo(&repo_root);
    fs::write(
        repo_root.join("src/lib.rs"),
        "pub fn alive() -> i32 { 42 }\n",
    )
    .unwrap();

    let olem_bin = PathBuf::from(env!("CARGO_BIN_EXE_olem"));
    let host_a_sock = tmp_a.join("host-a-custom.sock");

    // 1. Spawn daemon under Host A's custom TMPDIR socket
    DaemonClient::ensure_running(&olem_bin, &repo_root, &host_a_sock)
        .await
        .unwrap();

    // Verify Pong carries version & protocol_version (#5)
    let daemon_pid = match DaemonClient::send(&host_a_sock, &DaemonRequest::Ping)
        .await
        .unwrap()
    {
        DaemonResponse::Pong {
            pid,
            version,
            protocol_version,
            ..
        } => {
            assert_eq!(version, env!("CARGO_PKG_VERSION"));
            assert_eq!(protocol_version, DAEMON_PROTOCOL_VERSION);
            pid
        }
        other => panic!("unexpected Pong: {other:?}"),
    };

    // 2. Host B with a completely different TMPDIR discovers Host A's daemon via `daemon.json` (#6)
    let out_status = Command::new(&olem_bin)
        .args(["status", "--root", repo_root.to_str().unwrap()])
        .env("TMPDIR", &tmp_b)
        .output()
        .unwrap();
    assert!(
        out_status.status.success(),
        "Host B status failed: {}",
        String::from_utf8_lossy(&out_status.stderr)
    );
    let status_json = String::from_utf8_lossy(&out_status.stdout);
    assert!(
        status_json.contains(&format!("\"pid\": {daemon_pid}")),
        "Host B must connect to Host A daemon pid {daemon_pid}, got: {status_json}"
    );

    // 3. Inject an intentional panic inside a daemon request (#4) -> daemon MUST survive!
    let panic_resp = DaemonClient::send(
        &host_a_sock,
        &DaemonRequest::KvGet {
            key: "__olem_debug_trigger_panic__".into(),
        },
    )
    .await
    .unwrap();
    match panic_resp {
        DaemonResponse::Error { message } => {
            assert!(
                message.contains("panicked"),
                "expected panic error, got: {message}"
            );
        }
        other => panic!("expected Error from panicked request, got: {other:?}"),
    }

    // Subsequent requests still succeed on the SAME daemon PID!
    match DaemonClient::send(&host_a_sock, &DaemonRequest::Ping)
        .await
        .unwrap()
    {
        DaemonResponse::Pong { pid, .. } => assert_eq!(pid, daemon_pid),
        other => panic!("daemon died after request panic: {other:?}"),
    }

    // Verify daemon log file captured output instead of `/dev/null` (#5)
    let repo = discover_repo(&repo_root);
    assert!(
        repo.daemon_log_path().exists(),
        "daemon.log should exist under <common_dir>/olem/logs/daemon.log"
    );

    // 4. Send SIGTERM (#5) -> daemon must gracefully clean up both socket and `daemon.json`!
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(daemon_pid as i32, libc::SIGTERM);
        }
        for _ in 0..50 {
            if !host_a_sock.exists() && !repo.daemon_info_path().exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(
            !host_a_sock.exists(),
            "SIGTERM must clean up daemon socket file"
        );
        assert!(
            !repo.daemon_info_path().exists(),
            "SIGTERM must clean up daemon.json"
        );
    }
    #[cfg(not(unix))]
    {
        DaemonClient::shutdown_if_running(&host_a_sock).await;
    }
}

#[cfg(unix)]
#[test]
fn issue7_olem_exec_streams_to_tee_log_and_enforces_timeout_with_folded_output() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path().join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    init_git_repo(&repo_root);

    let olem_bin = PathBuf::from(env!("CARGO_BIN_EXE_olem"));
    let out = Command::new(&olem_bin)
        .args([
            "exec",
            "--root",
            repo_root.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo progress_before_hang_marker; sleep 30",
        ])
        .env("OLEM_EXEC_TIMEOUT_SECS", "1")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(124));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("progress_before_hang_marker"),
        "olem exec must preserve partial output before timeout: {stdout}"
    );
    assert!(
        stdout.contains("timed out after 1s"),
        "olem exec must report timeout notice: {stdout}"
    );

    let repo = discover_repo(&repo_root);
    let tee_log = fs::read_to_string(repo.tee_dir().join("last-fail.log")).unwrap();
    assert!(tee_log.contains("progress_before_hang_marker"));
}
