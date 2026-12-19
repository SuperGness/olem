#[path = "../../../test-support/git.rs"]
mod test_git;

use olem_host::{DaemonClient, DaemonServer, OlemEngine};
use olem_proto::{DaemonRequest, DaemonResponse};
use std::path::Path;
use std::time::Duration;

pub use test_git::run as git;

pub async fn start_daemon(
    engine: OlemEngine,
    socket: &Path,
    interval_ms: u64,
) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    let server = DaemonServer::new(engine, socket.to_owned());
    let task = tokio::spawn(server.serve());
    for _ in 0..50 {
        if let Ok(DaemonResponse::Pong { .. }) =
            DaemonClient::send(socket, &DaemonRequest::Ping).await
        {
            return task;
        }
        if task.is_finished() {
            panic!(
                "daemon exited during startup at {socket:?}: {:?}",
                task.await
            );
        }
        tokio::time::sleep(Duration::from_millis(interval_ms)).await;
    }
    task.abort();
    panic!("daemon did not respond to Ping at {socket:?} after 50 attempts");
}

pub async fn stop_daemon(socket: &Path, task: tokio::task::JoinHandle<anyhow::Result<()>>) {
    let response = DaemonClient::send(socket, &DaemonRequest::Shutdown)
        .await
        .unwrap();
    assert!(
        matches!(response, DaemonResponse::ShutdownAck),
        "{response:?}"
    );
    task.await.unwrap().unwrap();
}
