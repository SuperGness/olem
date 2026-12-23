#[path = "../../test-support/cache.rs"]
mod test_cache;

use olem_host::{DaemonClient, DaemonServer, DaemonSessionClient, OlemEngine};
use olem_proto::{
    DaemonRequest, DaemonResponse, ExploreRequest, ExploreResponse, ExploreResultItem,
    FileSliceResult, IpcListener, IpcStream, MAX_IPC_REQUEST_BYTES, MAX_IPC_RESPONSE_BYTES,
    read_ipc_frame_async, send_daemon_sync, write_ipc_frame_async,
};
use std::path::PathBuf;
use std::time::Duration;
use tempfile::{TempDir, tempdir};
use tokio::io::AsyncReadExt;

struct Server {
    _dir: TempDir,
    root: PathBuf,
    endpoint: PathBuf,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Server {
    async fn start() -> Self {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let text: String = (1..=60)
            .map(|i| format!("// original source line number {i:02}\n"))
            .collect();
        std::fs::write(root.join("sample.rs"), text).unwrap();
        let engine = OlemEngine::open(&root).unwrap();
        let endpoint = engine.repo.default_ipc_endpoint();
        let task = tokio::spawn(DaemonServer::new(engine, endpoint.clone()).serve());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(
                DaemonClient::send(&endpoint, &DaemonRequest::Ping).await,
                Ok(DaemonResponse::Pong { .. })
            ) {
                assert!(!task.is_finished(), "daemon exited during startup");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        Self {
            _dir: dir,
            root,
            endpoint,
            task,
        }
    }

    async fn send(&self, req: &DaemonRequest) -> DaemonResponse {
        DaemonClient::send(&self.endpoint, req).await.unwrap()
    }

    async fn pending(&self, sid: &str, start: usize) -> (IpcStream, DaemonRequest) {
        let mut stream = IpcStream::connect(&self.endpoint).await.unwrap();
        let req = read(sid, start);
        let mut resp = exchange(&mut stream, &req).await;
        let ack = resp.take_explore_ack(&req).unwrap();
        assert!(!source(resp).cache_hit);
        (stream, ack)
    }

    async fn stop(self) {
        assert!(matches!(
            self.send(&DaemonRequest::Shutdown).await,
            DaemonResponse::ShutdownAck
        ));
        self.task.await.unwrap().unwrap();
    }
}

fn read(sid: &str, start: usize) -> DaemonRequest {
    DaemonRequest::ExploreSession {
        session_id: sid.into(),
        request: ExploreRequest {
            read_files: vec![format!("sample.rs:{start}-{}", start + 9)],
            ..Default::default()
        },
    }
}

fn source(response: DaemonResponse) -> FileSliceResult {
    let DaemonResponse::Explore(mut resp) = response else {
        panic!("{response:?}")
    };
    assert!(resp.session_commit_token.is_none());
    let Some(ExploreResultItem::Slices { mut slices }) = resp.results.pop() else {
        panic!("{resp:?}")
    };
    assert_eq!(slices.len(), 1);
    let slice = slices.pop().unwrap();
    assert!(
        slice.cache_hit || slice.content.contains("original source"),
        "{slice:?}"
    );
    slice
}

async fn write(stream: &mut IpcStream, req: &DaemonRequest) {
    write_ipc_frame_async(
        stream,
        &serde_json::to_vec(req).unwrap(),
        MAX_IPC_REQUEST_BYTES,
    )
    .await
    .unwrap();
}

async fn exchange(stream: &mut IpcStream, req: &DaemonRequest) -> DaemonResponse {
    write(stream, req).await;
    let bytes = read_ipc_frame_async(stream, MAX_IPC_RESPONSE_BYTES)
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn disconnected_or_superseded_response_never_marks_source_read() {
    let server = Server::start().await;
    let req = read("header-only", 1);
    let mut stream = IpcStream::connect(&server.endpoint).await.unwrap();
    write(&mut stream, &req).await;
    assert!(stream.read_u32_le().await.unwrap() > 0);
    drop(stream);
    assert!(!source(server.send(&req).await).cache_hit);

    drop(server.pending("no-ack", 1).await);
    assert!(!source(server.send(&read("no-ack", 1)).await).cache_hit);

    let (mut stream, ack) = server.pending("superseded", 1).await;
    assert!(matches!(
        exchange(&mut stream, &DaemonRequest::Ping).await,
        DaemonResponse::Pong { .. }
    ));
    assert!(matches!(
        exchange(&mut stream, &ack).await,
        DaemonResponse::Error { .. }
    ));
    assert!(!source(server.send(&read("superseded", 1)).await).cache_hit);
    server.stop().await;
}

#[tokio::test]
async fn acknowledgement_is_single_use_and_bound_to_stream_session_and_response() {
    let server = Server::start().await;
    let (mut a, ack_a) = server.pending("shared", 1).await;
    let (mut b, ack_b) = server.pending("shared", 21).await;
    assert!(matches!(
        server.send(&ack_a).await,
        DaemonResponse::Error { .. }
    ));
    assert!(matches!(
        exchange(&mut b, &ack_b).await,
        DaemonResponse::SessionAck { .. }
    ));
    assert!(matches!(
        exchange(&mut b, &ack_b).await,
        DaemonResponse::Error { .. }
    ));
    assert!(source(server.send(&read("shared", 21)).await).cache_hit);
    // Inspect A without acknowledging this second copy.
    drop(server.pending("shared", 1).await);
    assert!(matches!(
        exchange(&mut a, &ack_a).await,
        DaemonResponse::SessionAck { .. }
    ));
    assert!(source(server.send(&read("shared", 1)).await).cache_hit);

    for sid in ["bad-token", "bad-session"] {
        let (mut stream, mut ack) = server.pending(sid, 1).await;
        let DaemonRequest::ExploreSessionAck {
            session_id, token, ..
        } = &mut ack
        else {
            unreachable!()
        };
        if sid == "bad-token" {
            *token += 1;
        } else {
            *session_id = "other".into();
        }
        assert!(matches!(
            exchange(&mut stream, &ack).await,
            DaemonResponse::Error { .. }
        ));
        assert!(!source(server.send(&read(sid, 1)).await).cache_hit);
    }
    server.stop().await;
}

#[tokio::test]
async fn attachment_acknowledges_disjoint_visible_lines_only_within_the_response() {
    let server = Server::start().await;
    let mut stream = IpcStream::connect(&server.endpoint).await.unwrap();
    let req = DaemonRequest::ExploreSession {
        session_id: "selected".into(),
        request: ExploreRequest {
            read_files: vec!["sample.rs:11-50".into()],
            internal_peek: true,
            ..Default::default()
        },
    };
    let mut response = exchange(&mut stream, &req).await;
    let mut ack = response.take_explore_ack(&req).unwrap();
    assert!(!source(response).cache_hit);
    // Rendering is still pending. A concurrent read must not observe this source.
    drop(server.pending("selected", 11).await);
    let DaemonRequest::ExploreSessionAck { delivered, .. } = &mut ack else {
        unreachable!()
    };
    *delivered = Some(vec![
        ("sample.rs".into(), 41, 60),
        ("other.rs".into(), 21, 40),
        ("sample.rs".into(), 17, 20),
        ("sample.rs".into(), 1, 18),
    ]);
    assert!(matches!(
        exchange(&mut stream, &ack).await,
        DaemonResponse::SessionAck { .. }
    ));
    for (start, expected) in [
        (1, false),
        (11, true),
        (21, false),
        (31, false),
        (41, true),
        (51, false),
    ] {
        assert_eq!(
            source(server.send(&read("selected", start)).await).cache_hit,
            expected,
            "L{start}"
        );
    }
    server.stop().await;
}

#[tokio::test]
async fn late_ack_and_stale_request_cannot_restore_previous_context() {
    let server = Server::start().await;
    let request = |epoch, start| {
        let mut req = read("branch", start);
        let DaemonRequest::ExploreSession { request, .. } = &mut req else {
            unreachable!()
        };
        request.read_context = olem_proto::ReadContext::Bound(epoch);
        req
    };
    let mut stream = IpcStream::connect(&server.endpoint).await.unwrap();
    let old = request(1, 1);
    let mut response = exchange(&mut stream, &old).await;
    let ack = response.take_explore_ack(&old).unwrap();
    assert!(!source(response).cache_hit);
    assert!(!source(server.send(&request(2, 21)).await).cache_hit);
    assert!(matches!(
        exchange(&mut stream, &ack).await,
        DaemonResponse::SessionAck { .. }
    ));
    assert!(!source(server.send(&request(2, 1)).await).cache_hit);
    assert!(!source(server.send(&request(1, 21)).await).cache_hit);
    assert!(source(server.send(&request(2, 21)).await).cache_hit);
    assert!(!source(server.send(&request(1, 41)).await).cache_hit);
    assert!(!source(server.send(&request(2, 41)).await).cache_hit);
    server.stop().await;
}

#[tokio::test]
async fn clearing_or_detaching_invalidates_pending_source() {
    let server = Server::start().await;
    for sid in ["clear", "detach"] {
        let (mut stream, ack) = server.pending(sid, 1).await;
        if sid == "clear" {
            let req = DaemonRequest::ClearSessionReads {
                session_id: Some(sid.into()),
                worktree_root: None,
                drop_spans: Vec::new(),
            };
            assert!(matches!(
                server.send(&req).await,
                DaemonResponse::ReadsCleared
            ));
        } else {
            let req = DaemonRequest::DetachSession {
                session_id: sid.into(),
            };
            assert!(matches!(
                server.send(&req).await,
                DaemonResponse::SessionAck { .. }
            ));
        }
        assert!(matches!(
            exchange(&mut stream, &ack).await,
            DaemonResponse::SessionAck { .. }
        ));
        assert!(!source(server.send(&read(sid, 1)).await).cache_hit);
    }
    server.stop().await;
}

#[tokio::test]
async fn implicit_clear_resets_plain_explore_without_touching_named_sessions() {
    let server = Server::start().await;
    let plain = DaemonRequest::Explore(ExploreRequest {
        read_files: vec!["sample.rs:1-10".into()],
        ..Default::default()
    });
    let named = read("named", 1);
    assert!(!source(server.send(&named).await).cache_hit);
    assert!(!source(server.send(&plain).await).cache_hit);
    let clear = DaemonRequest::ClearSessionReads {
        session_id: None,
        worktree_root: None,
        drop_spans: Vec::new(),
    };
    assert!(matches!(
        server.send(&clear).await,
        DaemonResponse::ReadsCleared
    ));
    assert!(!source(server.send(&plain).await).cache_hit);
    assert!(source(server.send(&named).await).cache_hit);
    server.stop().await;
}

#[tokio::test]
async fn detached_connection_cannot_implicitly_clear_a_reused_session_id() {
    let server = Server::start().await;
    let mut stream = IpcStream::connect(&server.endpoint).await.unwrap();
    let attach = DaemonRequest::AttachSession {
        session_id: "reused".into(),
        worktree_root: server.root.clone(),
        client_pid: None,
    };
    let detach = DaemonRequest::DetachSession {
        session_id: "reused".into(),
    };
    let clear = DaemonRequest::ClearSessionReads {
        session_id: None,
        worktree_root: None,
        drop_spans: vec![("sample.rs".into(), 1, 10)],
    };
    let request = read("reused", 1);
    assert!(matches!(
        exchange(&mut stream, &attach).await,
        DaemonResponse::SessionAck { .. }
    ));
    assert!(!source(server.send(&request).await).cache_hit);
    assert!(matches!(
        exchange(&mut stream, &clear).await,
        DaemonResponse::ReadsCleared
    ));
    assert!(!source(server.send(&request).await).cache_hit);
    assert!(matches!(
        exchange(&mut stream, &detach).await,
        DaemonResponse::SessionAck { .. }
    ));
    assert!(matches!(
        server.send(&attach).await,
        DaemonResponse::SessionAck { .. }
    ));
    assert!(!source(server.send(&request).await).cache_hit);
    assert!(matches!(
        exchange(&mut stream, &clear).await,
        DaemonResponse::ReadsCleared
    ));
    assert!(source(server.send(&request).await).cache_hit);
    server.stop().await;
}

#[tokio::test]
async fn pooled_and_synchronous_clients_consume_receipts_and_plain_explore_needs_none() {
    let server = Server::start().await;
    let client = DaemonSessionClient::new(
        server.root.clone(),
        server.endpoint.clone(),
        None,
        "pool".into(),
        None,
    );
    let req = read("pool", 1);
    assert!(!source(client.send(&req).await.unwrap()).cache_hit);
    assert!(matches!(
        client.send(&DaemonRequest::Ping).await.unwrap(),
        DaemonResponse::Pong { .. }
    ));
    assert!(source(client.send(&req).await.unwrap()).cache_hit);
    assert!(!source(client.send(&req).await.unwrap()).cache_hit);
    let endpoint = server.endpoint.clone();
    let resp = tokio::task::spawn_blocking(move || {
        send_daemon_sync(&endpoint, &read("sync", 1), Duration::from_secs(5)).unwrap()
    })
    .await
    .unwrap();
    assert!(!source(resp).cache_hit);
    assert!(source(server.send(&read("sync", 1)).await).cache_hit);
    let DaemonRequest::ExploreSession { request, .. } = req else {
        unreachable!()
    };
    assert!(!source(server.send(&DaemonRequest::Explore(request)).await).cache_hit);
    server.stop().await;
}

#[tokio::test]
async fn missing_receipt_keeps_the_decoded_response_without_replay() {
    let dir = tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let endpoint = olem_proto::discover_repo(&root).default_ipc_endpoint();
    let mut listener = IpcListener::bind(&endpoint).unwrap();
    let client = DaemonSessionClient::new(root, endpoint.clone(), None, "lost".into(), None);
    let task = tokio::spawn(async move {
        let mut stream = listener.accept().await.unwrap();
        let req = read_ipc_frame_async(&mut stream, MAX_IPC_REQUEST_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            serde_json::from_slice(&req).unwrap(),
            DaemonRequest::ExploreSession { .. }
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let reply = DaemonResponse::Explore(ExploreResponse {
            session_commit_token: Some(77),
            summary: Some("complete original response".into()),
            ..Default::default()
        });
        write_ipc_frame_async(
            &mut stream,
            &serde_json::to_vec(&reply).unwrap(),
            MAX_IPC_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        let ack = read_ipc_frame_async(&mut stream, MAX_IPC_REQUEST_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(serde_json::from_slice(&ack).unwrap(),
            DaemonRequest::ExploreSessionAck { session_id, token: 77, delivered: None } if session_id == "lost"));
        // Withhold the receipt until the client retires this connection.
        assert!(
            read_ipc_frame_async(&mut stream, MAX_IPC_REQUEST_BYTES)
                .await
                .unwrap()
                .is_none()
        );
        let mut next = listener.accept().await.unwrap();
        let req = read_ipc_frame_async(&mut next, MAX_IPC_REQUEST_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            serde_json::from_slice(&req).unwrap(),
            DaemonRequest::Ping
        ));
        let reply = serde_json::to_vec(&DaemonResponse::KvOk).unwrap();
        write_ipc_frame_async(&mut next, &reply, MAX_IPC_RESPONSE_BYTES)
            .await
            .unwrap();
    });
    let reply = client.send(&read("lost", 1)).await.unwrap();
    assert!(
        matches!(reply, DaemonResponse::Explore(r) if r.session_commit_token.is_none()
        && r.summary.as_deref() == Some("complete original response"))
    );
    assert!(matches!(
        client.send(&DaemonRequest::Ping).await.unwrap(),
        DaemonResponse::KvOk
    ));
    task.await.unwrap();
    olem_proto::cleanup_endpoint_file(&endpoint);
}
