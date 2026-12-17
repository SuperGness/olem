use olem_host::DaemonClient;
use olem_proto::{
    DAEMON_PROTOCOL_VERSION, DaemonDiscoveryRecord, DaemonRequest, DaemonResponse, IpcListener,
    LeaderLock, cleanup_endpoint_file, discover_repo,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn olem_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_olem"))
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn spawn_mock_v2_daemon(
    repo: olem_proto::RepoIdentity,
    release_lock_delay: Duration,
) -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>, PathBuf) {
    let endpoint = repo.legacy_v2_ipc_endpoint();
    let lock = LeaderLock::try_acquire(repo.lock_path())
        .unwrap()
        .expect("mock v2 daemon should acquire daemon.lock");
    cleanup_endpoint_file(&endpoint);
    let mut listener = IpcListener::bind(&endpoint).unwrap();
    let pid = std::process::id();
    repo.write_daemon_discovery(&DaemonDiscoveryRecord {
        endpoint: endpoint.to_string_lossy().into_owned(),
        pid,
        version: "0.1.5".to_string(),
        protocol_version: 2,
        repo_id: repo.repo_id.clone(),
        started_at_epoch_secs: now_epoch_secs(),
    })
    .unwrap();

    let shutdown_seen = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown_seen);
    let ep_task = endpoint.clone();
    let handle = tokio::spawn(async move {
        let _hold_lock = lock;
        loop {
            let Ok(stream) = listener.accept().await else {
                break;
            };
            let (r, mut w) = tokio::io::split(stream);
            let mut br = BufReader::new(r);
            let mut line = String::new();
            if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                continue;
            }
            let Ok(req) = serde_json::from_str::<DaemonRequest>(line.trim()) else {
                continue;
            };
            match req {
                DaemonRequest::Ping => {
                    let resp = DaemonResponse::Pong {
                        pid,
                        repo_id: repo.repo_id.clone(),
                        worktree_root: repo.worktree_root.clone(),
                        version: "0.1.5".to_string(),
                        protocol_version: 2,
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                }
                DaemonRequest::Shutdown => {
                    flag.store(true, Ordering::Release);
                    let mut out = serde_json::to_string(&DaemonResponse::ShutdownAck).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                    drop(listener);
                    cleanup_endpoint_file(&ep_task);
                    tokio::time::sleep(release_lock_delay).await;
                    break;
                }
                _ => {}
            }
        }
        cleanup_endpoint_file(&ep_task);
    });
    (handle, shutdown_seen, endpoint)
}

#[tokio::test]
async fn global_mcp_2025_11_25_retires_v2_daemon_and_runs_single_v3_daemon() {
    let dir = tempdir().unwrap();
    let root = olem_proto::normalize_canon_path(dir.path());
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        "pub fn upgrade_e2e_needle() -> u32 { 20251125 }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );

    let repo = discover_repo(&root);
    let (v2_task, v2_shutdown, v2_ep) =
        spawn_mock_v2_daemon(repo.clone(), Duration::from_millis(120)).await;

    // 1. `olem doctor --json` sees the active v2 daemon as outdated rather than offline.
    let doc_out = Command::new(olem_bin())
        .args(["doctor", "--root", root.to_str().unwrap(), "--json"])
        .output()
        .await
        .unwrap();
    assert!(
        doc_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["repository"]["daemon_running"], json!(true));
    assert_eq!(doc_json["repository"]["daemon_protocol_version"], json!(2));
    assert_eq!(doc_json["repository"]["daemon_up_to_date"], json!(false));

    // 2. Real `olem mcp --global` stdio session under MCP 2025-11-25.
    let mut child = Command::new(olem_bin())
        .args(["mcp", "--global", "--host", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 2a. initialize (2025-11-25)
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"e2e\",\"version\":\"1.0\"}}}\n",
        )
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).await.unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init_resp["result"]["capabilities"], json!({ "tools": {} }));

    // 2b. notifications/initialized + tools/list
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    line.clear();
    stdout.read_line(&mut line).await.unwrap();
    let list_resp: Value = serde_json::from_str(&line).unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "olem_explore"));

    // 2c. tools/call `olem_explore` triggers v2 retirement + v3 startup on the repo.
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "olem_explore",
            "arguments": {
                "worktree_root": root.to_string_lossy(),
                "queries": [{ "kind": "lexical", "pattern": "upgrade_e2e_needle" }]
            }
        }
    });
    stdin
        .write_all(format!("{}\n", serde_json::to_string(&call_req).unwrap()).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    line.clear();
    tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut line))
        .await
        .expect("olem_explore over global MCP must not time out")
        .unwrap();
    let call_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        call_resp["result"]["isError"],
        json!(false),
        "olem_explore returned error: {call_resp}"
    );
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("upgrade_e2e_needle"),
        "expected match in olem_explore response: {text}"
    );

    // 3. Verify v2 exited and exactly one v3 daemon is serving this repo.
    assert!(v2_shutdown.load(Ordering::Acquire));
    v2_task.await.unwrap();
    let v2_clean_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while olem_proto::endpoint_exists(&v2_ep) && tokio::time::Instant::now() < v2_clean_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !olem_proto::endpoint_exists(&v2_ep),
        "legacy v2 endpoint should be cleaned up"
    );

    let disc = repo
        .read_any_live_daemon_discovery()
        .expect("v3 daemon discovery record must exist");
    assert_eq!(disc.protocol_version, DAEMON_PROTOCOL_VERSION);
    match DaemonClient::send(&repo.socket_path(), &DaemonRequest::Ping)
        .await
        .unwrap()
    {
        DaemonResponse::Pong {
            pid,
            repo_id,
            protocol_version,
            ..
        } => {
            assert_eq!(pid, disc.pid);
            assert_eq!(repo_id, repo.repo_id);
            assert_eq!(protocol_version, DAEMON_PROTOCOL_VERSION);
        }
        other => panic!("expected v3 Pong, got {other:?}"),
    }

    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;

    // 4. `olem stop` cleanly stops the v3 daemon.
    let stop_out = Command::new(olem_bin())
        .args(["stop", "--root", root.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(stop_out.status.success());
    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while LeaderLock::is_locked(repo.lock_path()) && tokio::time::Instant::now() < stop_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !LeaderLock::is_locked(repo.lock_path()),
        "v3 daemon should release daemon.lock after `olem stop`"
    );
}

#[tokio::test]
async fn olem_stop_retires_running_legacy_v2_daemon() {
    let dir = tempdir().unwrap();
    let root = olem_proto::normalize_canon_path(dir.path());
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let repo = discover_repo(&root);
    let (v2_task, v2_shutdown, _v2_ep) =
        spawn_mock_v2_daemon(repo.clone(), Duration::from_millis(50)).await;

    let stop_out = Command::new(olem_bin())
        .args(["stop", "--root", root.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(stop_out.status.success());
    assert!(v2_shutdown.load(Ordering::Acquire));
    v2_task.await.unwrap();
    assert!(!LeaderLock::is_locked(repo.lock_path()));
}

#[tokio::test]
async fn global_mcp_honors_explicit_root_flag_over_process_cwd() {
    let dir = tempdir().unwrap();
    let other_cwd = dir.path().join("unrelated-cwd");
    let target_repo = dir.path().join("target-repo");
    std::fs::create_dir_all(&other_cwd).unwrap();
    std::fs::create_dir_all(target_repo.join("src")).unwrap();
    std::fs::write(
        target_repo.join("src/lib.rs"),
        "pub fn explicit_global_root_marker() -> u32 { 99 }\n",
    )
    .unwrap();

    let mut child = Command::new(olem_bin())
        .args([
            "mcp",
            "--global",
            "--direct",
            "--root",
            target_repo.to_str().unwrap(),
            "--host",
            "agy",
        ])
        .current_dir(&other_cwd)
        .env_remove("ANTIGRAVITY_WORKSPACE_ROOT")
        .env_remove("CLAUDE_PROJECT_DIR")
        .env_remove("CODEX_WORKSPACE_ROOT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    stdin
        .write_all(
            concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"e2e\",\"version\":\"1.0\"}}}\n",
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"queries\":[{\"kind\":\"lexical\",\"pattern\":\"explicit_global_root_marker\"}]}}}\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let mut line = String::new();
    stdout.read_line(&mut line).await.unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["id"], 1);

    line.clear();
    tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut line))
        .await
        .expect("olem_explore over --global --root must not time out")
        .unwrap();
    let call_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(call_resp["id"], 2);
    assert_eq!(call_resp["result"]["isError"], json!(false), "{call_resp}");
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("explicit_global_root_marker"),
        "expected match from explicit --root repo: {text}"
    );

    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_and_client_fallback_when_olem_cache_dir_is_readonly() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("non_git_ro_cache_ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(
        ws.join("main.rs"),
        "pub fn readonly_cache_daemon_marker() -> i32 { 7 }\n",
    )
    .unwrap();

    let ro_cache = tmp.path().join("ro_cache");
    std::fs::create_dir_all(&ro_cache).unwrap();
    std::fs::set_permissions(&ro_cache, std::fs::Permissions::from_mode(0o555)).unwrap();

    struct RestorePerms(PathBuf);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    let _restore = RestorePerms(ro_cache.clone());

    // Skip if running as root where chmod 0555 is still writable.
    if std::fs::create_dir(ro_cache.join("root_probe")).is_ok() {
        let _ = std::fs::remove_dir(ro_cache.join("root_probe"));
        return;
    }

    // Spawn `olem mcp` (daemon-backed, NOT `--direct`) so client spawns detached `olem daemon`
    // with `OLEM_CACHE_DIR` pointing at the read-only directory.
    let mut child = Command::new(olem_bin())
        .args(["mcp", "--root", ws.to_str().unwrap(), "--host", "agy"])
        .env("OLEM_CACHE_DIR", &ro_cache)
        .env_remove("OLEM_WORKSPACE_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    stdin
        .write_all(
            concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"e2e\",\"version\":\"1.0\"}}}\n",
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"queries\":[{\"kind\":\"lexical\",\"pattern\":\"readonly_cache_daemon_marker\"}]}}}\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut line))
        .await
        .expect("mcp initialize must not time out")
        .unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["id"], 1);

    line.clear();
    tokio::time::timeout(Duration::from_secs(20), stdout.read_line(&mut line))
        .await
        .expect("daemon-backed olem_explore under read-only OLEM_CACHE_DIR must not time out")
        .unwrap();
    let call_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(call_resp["id"], 2);
    assert_eq!(call_resp["result"]["isError"], json!(false), "{call_resp}");
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("readonly_cache_daemon_marker"),
        "expected match via daemon fallback state dir: {text}"
    );

    // Verify `olem status` sees the live daemon and reports the fallback temp workspace state dir.
    let status_out = Command::new(olem_bin())
        .args(["status", "--root", ws.to_str().unwrap()])
        .env("OLEM_CACHE_DIR", &ro_cache)
        .env_remove("OLEM_WORKSPACE_DATA_DIR")
        .output()
        .await
        .unwrap();
    assert!(
        status_out.status.success(),
        "olem status failed: stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let common_dir = status_json["common_dir"].as_str().unwrap_or("");
    assert!(
        common_dir.contains("olem-workspaces"),
        "daemon must run out of temp olem-workspaces fallback, got status={status_json}"
    );

    // Cleanly stop the spawned daemon and shut down the MCP process.
    let stop_out = Command::new(olem_bin())
        .args(["stop", "--root", ws.to_str().unwrap()])
        .env("OLEM_CACHE_DIR", &ro_cache)
        .env_remove("OLEM_WORKSPACE_DATA_DIR")
        .output()
        .await
        .unwrap();
    assert!(stop_out.status.success());

    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
}
