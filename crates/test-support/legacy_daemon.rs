//! Protocol 2 used JSON lines. Protocol 3 switched to length-prefixed frames.
use olem_proto::{
    DaemonDiscoveryRecord, DaemonRequest, DaemonResponse, IpcListener, LeaderLock,
    MAX_IPC_REQUEST_BYTES, MAX_IPC_RESPONSE_BYTES, RepoIdentity, read_ipc_frame_async,
    write_ipc_frame_async,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub fn spawn_mock_v2_daemon(
    repo: RepoIdentity,
    release_lock_delay: Option<Duration>,
) -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
    spawn_mock_daemon(repo, 2, release_lock_delay, Arc::default())
}

pub fn spawn_mock_daemon(
    repo: RepoIdentity,
    protocol: u32,
    release_lock_delay: Option<Duration>,
    active_sessions: Arc<AtomicUsize>,
) -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
    let (endpoint, version) = match protocol {
        2 => (repo.legacy_v2_ipc_endpoint(), "0.1.5"),
        3 => (repo.ipc_endpoint_for_protocol(3), "0.1.12"),
        4 => (repo.ipc_endpoint_for_protocol(4), "0.1.19"),
        _ => panic!("unsupported test protocol {protocol}"),
    };
    let lock = LeaderLock::try_acquire(repo.lock_path())
        .unwrap()
        .expect("mock daemon should acquire daemon.lock");
    let mut listener = IpcListener::bind(&endpoint).unwrap();
    let pid = std::process::id();
    repo.write_daemon_discovery(&DaemonDiscoveryRecord {
        endpoint: endpoint.to_string_lossy().into_owned(),
        pid,
        version: version.into(),
        protocol_version: protocol,
        repo_id: repo.repo_id.clone(),
        started_at_epoch_secs: olem_proto::now_epoch_ms() / 1000,
    })
    .unwrap();

    let shutdown_seen = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown_seen);
    let handle = tokio::spawn(async move {
        let _hold_lock = lock;
        loop {
            let mut socket = listener.accept().await.unwrap();
            let bytes = if protocol >= 3 {
                let Some(frame) = read_ipc_frame_async(&mut socket, MAX_IPC_REQUEST_BYTES)
                    .await
                    .unwrap()
                else {
                    continue;
                };
                frame
            } else {
                let mut line = Vec::new();
                if BufReader::new(&mut socket)
                    .read_until(b'\n', &mut line)
                    .await
                    .unwrap()
                    == 0
                {
                    continue;
                }
                line
            };
            let response = match serde_json::from_slice::<DaemonRequest>(&bytes).unwrap() {
                DaemonRequest::Ping => DaemonResponse::Pong {
                    pid,
                    repo_id: repo.repo_id.clone(),
                    worktree_root: repo.worktree_root.clone(),
                    version: version.into(),
                    protocol_version: protocol,
                },
                DaemonRequest::Status if protocol >= 3 => DaemonResponse::Status {
                    pid,
                    repo_id: repo.repo_id.clone(),
                    common_dir: repo.common_dir.clone(),
                    db_path: repo.db_path(),
                    active_sessions: active_sessions.load(Ordering::Acquire),
                    uptime_ms: 100,
                    diagnostics: None,
                },
                DaemonRequest::Shutdown => {
                    flag.store(true, Ordering::Release);
                    DaemonResponse::ShutdownAck
                }
                _ => continue,
            };
            let mut bytes = serde_json::to_vec(&response).unwrap();
            if protocol >= 3 {
                write_ipc_frame_async(&mut socket, &bytes, MAX_IPC_RESPONSE_BYTES)
                    .await
                    .unwrap();
            } else {
                bytes.push(b'\n');
                socket.write_all(&bytes).await.unwrap();
                socket.flush().await.unwrap();
            }
            if matches!(response, DaemonResponse::ShutdownAck)
                && let Some(delay) = release_lock_delay
            {
                drop(listener);
                tokio::time::sleep(delay).await;
                break;
            }
        }
    });
    (handle, shutdown_seen)
}
