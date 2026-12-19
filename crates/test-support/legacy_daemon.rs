//! Protocol v2 used newline-delimited JSON and held the leader lock across shutdown.
use olem_proto::{
    DaemonDiscoveryRecord, DaemonRequest, DaemonResponse, IpcListener, LeaderLock, RepoIdentity,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub fn spawn_mock_v2_daemon(
    repo: RepoIdentity,
    release_lock_delay: Option<Duration>,
) -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
    let endpoint = repo.legacy_v2_ipc_endpoint();
    let lock = LeaderLock::try_acquire(repo.lock_path())
        .unwrap()
        .expect("mock v2 daemon should acquire daemon.lock");
    let mut listener = IpcListener::bind(&endpoint).unwrap();
    let pid = std::process::id();
    repo.write_daemon_discovery(&DaemonDiscoveryRecord {
        endpoint: endpoint.to_string_lossy().into_owned(),
        pid,
        version: "0.1.5".to_string(),
        protocol_version: 2,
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
            let mut line = String::new();
            if BufReader::new(&mut socket)
                .read_line(&mut line)
                .await
                .unwrap()
                == 0
            {
                continue;
            }
            let response = match serde_json::from_str::<DaemonRequest>(&line).unwrap() {
                DaemonRequest::Ping => DaemonResponse::Pong {
                    pid,
                    repo_id: repo.repo_id.clone(),
                    worktree_root: repo.worktree_root.clone(),
                    version: "0.1.5".into(),
                    protocol_version: 2,
                },
                DaemonRequest::Shutdown => {
                    flag.store(true, Ordering::Release);
                    DaemonResponse::ShutdownAck
                }
                _ => continue,
            };
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            socket.write_all(&bytes).await.unwrap();
            socket.flush().await.unwrap();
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
