use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_proto::encoding::truncate_chars;
use olem_proto::json_frame::{Framing, encode_jsonrpc_frame};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(test)]
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Notify, mpsc};
use tokio::task::{AbortHandle, Id, JoinError, JoinSet};

use crate::mcp::{ClientRoots, OlemMcpServer};

const MAX_STDIO_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_ACTIVE_CALLS: usize = 64;
const MAX_ACTIVE_BYTES: usize = 2 * MAX_STDIO_FRAME_BYTES;
const STDIO_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// MCP protocol versions supported by the lightweight stdio JSON-RPC server, newest first.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub const LATEST_MCP_PROTOCOL_VERSION: &str = SUPPORTED_MCP_PROTOCOL_VERSIONS[0];

/// Negotiates the MCP `initialize` protocol version per MCP lifecycle rules:
/// echo supported versions verbatim; negotiate unknown or omitted versions to the latest supported version.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested
        && let Some(&matched) = SUPPORTED_MCP_PROTOCOL_VERSIONS.iter().find(|&&v| v == req)
    {
        return matched;
    }
    LATEST_MCP_PROTOCOL_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

impl McpToolDef {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            input_schema,
            annotations: None,
        }
    }

    pub fn read_only(mut self) -> Self {
        self.annotations = Some(json!({ "readOnlyHint": true }));
        self
    }

    pub fn schema_as_json_value(&self) -> Value {
        self.input_schema.clone()
    }
}

#[derive(Debug, Clone)]
pub enum McpCallOutcome {
    Ok(String),
    ToolError(String),
    InvalidParams(String),
}

async fn read_jsonrpc_message<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(String, Framing)>> {
    olem_proto::json_frame::read(reader, MAX_STDIO_FRAME_BYTES).await
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn safe_rpc_detail(raw: &str) -> String {
    truncate_chars(&redact_secrets(raw).0, 1_000, "…")
}

struct ActiveCall {
    id: Value,
    tool_name: String,
    started_at: std::time::Instant,
    task: AbortHandle,
    framing: Framing,
    bytes: usize,
    _until_queued: crate::mcp::InFlightGuard,
}

async fn finish_call(
    done: Result<(Id, McpCallOutcome), JoinError>,
    calls: &mut Vec<ActiveCall>,
    tx: &mpsc::Sender<(Value, Framing)>,
) -> bool {
    // A cancelled request's JSON-RPC id may already belong to a newer call.
    let task_id = match &done {
        Ok((id, _)) => *id,
        Err(err) => err.id(),
    };
    let Some(pos) = calls.iter().position(|c| c.task.id() == task_id) else {
        return true;
    };
    let call = calls.swap_remove(pos);
    let result = |id, text: String, is_error: bool| {
        jsonrpc_ok(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": is_error
            }),
        )
    };
    let response = match done {
        Ok((_, McpCallOutcome::InvalidParams(msg))) => jsonrpc_err(call.id, -32602, msg),
        Ok((_, McpCallOutcome::Ok(text))) => result(call.id, text, false),
        Ok((_, McpCallOutcome::ToolError(text))) => result(call.id, text, true),
        Err(err) => {
            let elapsed_ms = call.started_at.elapsed().as_millis();
            let raw_detail = if err.is_panic() {
                olem_proto::panic_payload_message(err.into_panic().as_ref())
            } else {
                err.to_string()
            };
            let detail = safe_rpc_detail(&raw_detail);
            olem_proto::log_daemon_event(
                "error",
                "mcp_tool_panic",
                &format!(
                    "tool={} id={} elapsed_ms={elapsed_ms} error={detail}",
                    call.tool_name, call.id
                ),
            );
            jsonrpc_err(
                call.id,
                -32603,
                format!(
                    "stage=tool_call tool={} task={task_id} stopped unexpectedly ({detail}). Check operation status before retrying writes.",
                    call.tool_name
                ),
            )
        }
    };
    tx.send((response, call.framing)).await.is_ok()
}

fn reported_roots(message: &Map<String, Value>) -> ClientRoots {
    let Some(items) = message
        .get("result")
        .and_then(|r| r.get("roots"))
        .and_then(Value::as_array)
    else {
        return ClientRoots::Unavailable;
    };
    let mut paths = Vec::new();
    for item in items {
        if let Some(path) = item
            .get("uri")
            .and_then(Value::as_str)
            .and_then(olem_proto::parse_file_uri_or_path)
            && !paths.contains(&path)
        {
            paths.push(path);
        }
    }
    if !items.is_empty() && paths.is_empty() {
        return ClientRoots::Unavailable;
    }
    ClientRoots::Ready(paths.into())
}

/// Pure-std/tokio MCP stdio JSON-RPC 2.0 server loop (zero `rmcp` dependency).
pub async fn serve_stdio_jsonrpc(
    server: Arc<OlemMcpServer>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> Result<()> {
    serve_io_jsonrpc(
        server,
        tokio::io::stdin(),
        tokio::io::stdout(),
        shutdown_flag,
        shutdown_notify,
    )
    .await
}

/// Generic async reader/writer MCP JSON-RPC 2.0 server loop (shared by stdio transport and tests).
pub async fn serve_io_jsonrpc<R, W>(
    server: Arc<OlemMcpServer>,
    input: R,
    output: W,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(input);

    let (out_tx, mut out_rx) = mpsc::channel::<(Value, Framing)>(MAX_ACTIVE_CALLS);
    let mut writer_task = tokio::spawn(async move {
        let mut out = output;
        while let Some((message, framing)) = out_rx.recv().await {
            let frame = encode_jsonrpc_frame(&message, framing).context("stage=stdio_encode")?;
            drop(message);
            let write = async {
                out.write_all(&frame).await?;
                if out_rx.is_empty() {
                    out.flush().await?;
                }
                std::io::Result::Ok(())
            };
            tokio::time::timeout(STDIO_WRITE_TIMEOUT, write)
                .await
                .context("stage=stdio_write peer did not drain a response within 30s")?
                .with_context(|| format!("stage=stdio_write bytes={}", frame.len()))?;
        }
        anyhow::Ok(())
    });

    let mut calls = Vec::<ActiveCall>::new();
    let mut jobs = JoinSet::new();
    // The reader owns the latest roots/list request. A newer notification
    // invalidates both the previous paths and any outstanding reply.
    let mut supports_roots = false;
    let mut initial_roots = false;
    let mut pending_roots: Option<String> = None;
    let mut generation = 0u64;
    let mut refresh_roots = async |framing| {
        let updates = server.client_roots()?;
        generation += 1;
        let id = format!("olem-roots-{generation}");
        updates.send_replace(ClientRoots::Waiting(
            tokio::time::Instant::now() + Duration::from_millis(400),
        ));
        let request = json!({"jsonrpc": "2.0", "id": id, "method": "roots/list"});
        if out_tx.send((request, framing)).await.is_ok() {
            Some(id)
        } else {
            updates.send_replace(ClientRoots::Unavailable);
            None
        }
    };

    let mut writer_exit = None;
    let read_result = 'accept: loop {
        if shutdown_flag.load(Ordering::Acquire) {
            break Ok(());
        }
        // Keep the same read future while calls finish. Dropping read_line or
        // read_to_string after consuming a fragment would lose part of the frame.
        let next_msg = {
            let pending = read_jsonrpc_message(&mut reader);
            tokio::pin!(pending);
            loop {
                tokio::select! {
                    biased;
                    res = &mut writer_task => {
                        writer_exit = Some(res);
                        break 'accept Ok(());
                    }
                    _ = shutdown_notify.notified() => break 'accept Ok(()),
                    Some(done) = jobs.join_next_with_id() => {
                        if !finish_call(done, &mut calls, &out_tx).await {
                            break 'accept Ok(());
                        }
                    }
                    res = &mut pending => break res,
                }
            }
        };
        let (raw, framing) = match next_msg {
            Ok(Some(v)) => v,
            Ok(None) => break Ok(()),
            Err(err) => break Err(err).context("stage=stdio_read failed to read MCP request"),
        };
        let reply = 'reply: {
            let parsed: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    break 'reply jsonrpc_err(Value::Null, -32700, format!("parse error: {err}"));
                }
            };
            let Value::Object(mut obj) = parsed else {
                break 'reply jsonrpc_err(Value::Null, -32600, "invalid JSON-RPC request object");
            };
            let is_v2 = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
            if is_v2
                && !obj.contains_key("method")
                && (obj.contains_key("result") || obj.contains_key("error"))
            {
                if let Some(id) = obj.get("id").and_then(Value::as_str)
                    && pending_roots.as_deref() == Some(id)
                    && let Some(updates) = server.client_roots()
                {
                    pending_roots = None;
                    updates.send_replace(reported_roots(&obj));
                }
                continue 'accept;
            }
            let method = match obj.remove("method") {
                Some(Value::String(m)) => m,
                _ => String::new(),
            };
            let id_opt = obj.remove("id");

            if !is_v2
                || method.is_empty()
                || id_opt
                    .as_ref()
                    .is_some_and(|v| !(v.is_string() || v.is_i64() || v.is_u64()))
            {
                break 'reply jsonrpc_err(
                    Value::Null,
                    -32600,
                    "expected jsonrpc 2.0, a nonempty method, and an optional string or integer id",
                );
            }
            let params = obj.remove("params").unwrap_or(Value::Null);
            // Notifications have no `id` and MUST NOT produce a response.
            let Some(id) = id_opt else {
                if method == "notifications/cancelled"
                    && let Some(req_id) = params.get("requestId")
                {
                    if let Some(pos) = calls.iter().position(|c| c.id == *req_id) {
                        calls.swap_remove(pos).task.abort();
                    }
                } else if supports_roots
                    && (method == "notifications/roots/list_changed"
                        || (method == "notifications/initialized" && initial_roots))
                {
                    initial_roots = false;
                    pending_roots = refresh_roots(framing).await;
                }
                continue 'accept;
            };

            if calls.iter().any(|c| c.id == id) {
                break 'reply jsonrpc_err(id, -32600, "request id is already in use");
            }
            match method.as_str() {
                "initialize" => {
                    let requested_ver = params.get("protocolVersion").and_then(Value::as_str);
                    let negotiated_ver = negotiate_protocol_version(requested_ver);
                    supports_roots = server.is_dynamic()
                        && params
                            .get("capabilities")
                            .and_then(|c| c.get("roots"))
                            .is_some_and(Value::is_object);
                    initial_roots = supports_roots;
                    let srv_clone = Arc::clone(&server);
                    let instructions =
                        match tokio::task::spawn_blocking(move || srv_clone.build_instructions())
                            .await
                        {
                            Ok(instructions) => instructions,
                            Err(err) => {
                                let task_id = err.id();
                                let detail = if err.is_panic() {
                                    olem_proto::panic_payload_message(err.into_panic().as_ref())
                                } else {
                                    err.to_string()
                                };
                                break 'reply jsonrpc_err(
                                    id,
                                    -32603,
                                    format!(
                                        "stage=initialize task={task_id} failed: {}",
                                        safe_rpc_detail(&detail)
                                    ),
                                );
                            }
                        };
                    jsonrpc_ok(
                        id,
                        json!({
                            "protocolVersion": negotiated_ver,
                            "capabilities": { "tools": {} },
                            "serverInfo": {
                                "name": "olem",
                                "version": env!("CARGO_PKG_VERSION")
                            },
                            "instructions": instructions
                        }),
                    )
                }
                "ping" => jsonrpc_ok(id, json!({})),
                "tools/list" => jsonrpc_ok(id, json!({ "tools": server.tools() })),
                "tools/call" => {
                    let mut params_map = match params {
                        Value::Object(m) => m,
                        other => {
                            break 'reply jsonrpc_err(
                                id,
                                -32602,
                                format!(
                                    "tools/call params must be a JSON object, got {}",
                                    safe_rpc_detail(&other.to_string())
                                ),
                            );
                        }
                    };
                    let Some(tool_name) = params_map.remove("name").and_then(|v| match v {
                        Value::String(s) if !s.trim().is_empty() => Some(s),
                        _ => None,
                    }) else {
                        break 'reply jsonrpc_err(
                            id,
                            -32602,
                            "tools/call params.name must be a nonempty string",
                        );
                    };
                    let args: Map<String, Value> = match params_map.remove("arguments") {
                        Some(Value::Object(map)) => map,
                        None => Map::new(),
                        Some(_) => {
                            break 'reply jsonrpc_err(
                                id,
                                -32602,
                                "tools/call params.arguments must be a JSON object",
                            );
                        }
                    };
                    let meta = params_map.remove("_meta").unwrap_or(Value::Null);
                    if let Some(key) = params_map
                        .keys()
                        .next()
                        .or_else(|| obj.get_key_value("arguments").map(|(key, _)| key))
                    {
                        break 'reply jsonrpc_err(
                            id,
                            -32602,
                            format!(
                                "unexpected tools/call field '{key}'. Use params.name, params.arguments and optional params._meta"
                            ),
                        );
                    }
                    let active_bytes: usize = calls.iter().map(|c| c.bytes).sum();
                    if calls.len() == MAX_ACTIVE_CALLS
                        || active_bytes + raw.len() > MAX_ACTIVE_BYTES
                    {
                        break 'reply jsonrpc_err(
                            id,
                            -32000,
                            format!(
                                "stage=admission busy active={} bytes={active_bytes}. Request not started. Wait for in-flight calls to finish before retrying.",
                                calls.len()
                            ),
                        );
                    }
                    if initial_roots {
                        initial_roots = false;
                        pending_roots = refresh_roots(framing).await;
                    }
                    let srv = Arc::clone(&server);
                    let guard = server.acquire_in_flight();
                    let call_tool_name = tool_name.clone();
                    let request_id = if id.as_str().is_some_and(|s| s.len() > 128) {
                        Value::Null
                    } else {
                        id.clone()
                    };
                    let task = jobs.spawn(async move {
                        srv.call_tool(&tool_name, args, Some(&meta), Some(&request_id))
                            .await
                    });
                    calls.push(ActiveCall {
                        id,
                        tool_name: call_tool_name,
                        started_at: std::time::Instant::now(),
                        task,
                        framing,
                        bytes: raw.len(),
                        _until_queued: guard,
                    });
                    continue 'accept;
                }
                other => jsonrpc_err(id, -32601, format!("method not found: {other}")),
            }
        };
        // A closed queue means the writer has exited. Join it below to report its error.
        if out_tx.send((reply, framing)).await.is_err() {
            break Ok(());
        }
    };

    if pending_roots.is_some()
        && let Some(updates) = server.client_roots()
    {
        updates.send_replace(ClientRoots::Unavailable);
    }
    if let Some(exit) = writer_exit {
        return exit.context("MCP stdio writer task failed")?;
    }
    let drain = async {
        while let Some(done) = jobs.join_next_with_id().await {
            if !finish_call(done, &mut calls, &out_tx).await {
                break;
            }
        }
        drop(out_tx);
        (&mut writer_task).await
    };
    match tokio::time::timeout(STDIO_WRITE_TIMEOUT, drain).await {
        Ok(exit) => exit.context("MCP stdio writer task failed")??,
        Err(_) => {
            writer_task.abort();
            anyhow::bail!(
                "stage=stdio_drain timed out after 30s active={}",
                calls.len()
            )
        }
    }
    read_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::OlemEngine;
    use tempfile::tempdir;

    #[tokio::test]
    async fn fragmented_request_survives_concurrent_unicode_limits_and_invalid_ranges() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.rs"),
            "pub fn 处理订单() {}\npub fn tail() {}\n",
        )
        .unwrap();
        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(dir.path()).unwrap()));
        let (mut client, io) = tokio::io::duplex(8192);
        let (rx, tx) = tokio::io::split(io);
        let task = tokio::spawn(serve_io_jsonrpc(
            server,
            rx,
            tx,
            Arc::default(),
            Arc::default(),
        ));
        let args = [
            json!({"read_files":["a.rs#处理订单"]}),
            json!({"queries":[{"kind":"regex","pattern":"","path":"a.rs","max_results":usize::MAX}]}),
            json!({"queries":[{"kind":"read_files","paths":["a.rs", 37]}]}),
            json!({"queries":[{"kind":"read_files","paths":["a.rs","b.rs"],"start_line":1}]}),
            json!({"read_slices":[{"path":"a.rs","start_line":0}]}),
            json!({"read_files":["a.rs:2-1"]}),
            json!({"read_slices":[{"path":"a.rs","symbol":"tail","start_line":1}]}),
        ];
        let mut batch = Vec::new();
        for (i, arguments) in args.iter().enumerate() {
            batch.extend(
                encode_jsonrpc_frame(
                    &json!({"jsonrpc":"2.0","method":"tools/call",
                "id":i,"params":{"name":"olem_explore","arguments":arguments}}),
                    Framing::Newline,
                )
                .unwrap(),
            );
        }
        let ping = encode_jsonrpc_frame(
            &json!({"jsonrpc":"2.0","method":"ping","id":"订单"}),
            Framing::ContentLength,
        )
        .unwrap();
        let split = ping.iter().position(|&b| !b.is_ascii()).unwrap() + 1;
        batch.extend(&ping[..split]);
        client.write_all(&batch).await.unwrap();
        let mut reader = BufReader::new(client);
        let mut seen = [false; 7];
        let exchange = async {
            for _ in &args {
                let (raw, _) = read_jsonrpc_message(&mut reader).await.unwrap().unwrap();
                let msg: Value = serde_json::from_str(&raw).unwrap();
                let i = msg["id"].as_u64().unwrap() as usize;
                assert!(!std::mem::replace(&mut seen[i], true), "duplicate {msg}");
                assert_eq!(msg["result"]["isError"], i >= 2, "{msg}");
                if i == 0 {
                    assert!(raw.contains("处理订单"), "{raw}");
                }
            }
            reader.get_mut().write_all(&ping[split..]).await.unwrap();
            reader.get_mut().shutdown().await.unwrap();
            let (raw, framing) = read_jsonrpc_message(&mut reader).await.unwrap().unwrap();
            assert!(framing == Framing::ContentLength);
            assert_eq!(
                serde_json::from_str::<Value>(&raw).unwrap(),
                jsonrpc_ok(json!("订单"), json!({}))
            );
            assert!(read_jsonrpc_message(&mut reader).await.unwrap().is_none());
            task.await.unwrap().unwrap();
        };
        tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn incomplete_or_conflicting_content_length_never_delivers_a_request() {
        let header = "Content-Type: application/json\r\nContent-Length: 5\r\n\r\n";
        let frame = format!("{header}[123]");
        for end in "Content-Type:".len()..frame.len() {
            let mut reader = &frame.as_bytes()[..end];
            assert!(
                read_jsonrpc_message(&mut reader).await.is_err(),
                "end={end}"
            );
        }
        for wire in [
            "Content-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
            "Content-Length: 33554433\r\n\r\n",
            "Content-Length: -1\r\n\r\n",
            "Content-Type: application/json\r\n\r\n{}",
        ] {
            let error = read_jsonrpc_message(&mut wire.as_bytes())
                .await
                .expect_err("invalid Content-Length accepted");
            assert!(
                error.to_string().contains("Content-Length"),
                "{wire:?} {error}"
            );
        }
    }

    #[tokio::test]
    async fn lost_output_reports_the_writer_failure_instead_of_graceful_eof() {
        let dir = tempdir().unwrap();
        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(dir.path()).unwrap()));
        let (output, peer) = tokio::io::duplex(16);
        drop(peer);
        let wire = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let error = serve_io_jsonrpc(server, &wire[..], output, Arc::default(), Arc::default())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("stage=stdio_write"), "{error:#}");
    }

    #[tokio::test]
    async fn malformed_call_cannot_replace_requested_checks_with_default_verification() {
        let dir = tempdir().unwrap();
        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(dir.path()).unwrap()));
        let mut batch = Vec::new();
        for (i, params) in [
            json!({"name":"olem_verify","argumens":{"commands":["exit 27"]}}),
            json!({"name":"olem_verify","arguments":null}),
            json!({"name":"olem_verify"}),
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":params});
            if i == 2 {
                request["arguments"] = json!({"commands":["exit 27"]});
            }
            batch.extend(encode_jsonrpc_frame(&request, Framing::Newline).unwrap());
        }
        let (tx, mut rx) = tokio::io::duplex(8192);
        serve_io_jsonrpc(server, &batch[..], tx, Arc::default(), Arc::default())
            .await
            .unwrap();
        let mut wire = String::new();
        rx.read_to_string(&mut wire).await.unwrap();
        assert_eq!(wire.lines().count(), 3);
        for (i, line) in wire.lines().enumerate() {
            let response: Value = serde_json::from_str(line).unwrap();
            assert_eq!(response["id"], i);
            assert_eq!(response["error"]["code"], -32602, "{response}");
            assert!(line.contains("params.arguments"), "{response}");
        }
    }

    #[tokio::test]
    async fn overload_is_rejected_before_dispatch_and_cancelled_ids_can_be_reused() {
        let dir = tempdir().unwrap();
        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(dir.path()).unwrap()));
        let mut batch = Vec::new();
        for i in 0..=MAX_ACTIVE_CALLS {
            batch.extend(
                encode_jsonrpc_frame(
                    &json!({"jsonrpc":"2.0","id":i,
                "method":"tools/call","params":{"name":"unknown"}}),
                    Framing::Newline,
                )
                .unwrap(),
            );
        }
        batch.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":0}}\n");
        batch.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"ping\"}\n");
        let (tx, mut rx) = tokio::io::duplex(64 * 1024);
        serve_io_jsonrpc(server, &batch[..], tx, Arc::default(), Arc::default())
            .await
            .unwrap();
        let mut wire = String::new();
        rx.read_to_string(&mut wire).await.unwrap();
        let mut replies: Vec<Value> = wire
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        replies.sort_by_key(|r| r["id"].as_u64().unwrap());
        assert_eq!(replies.len(), MAX_ACTIVE_CALLS + 1);
        assert_eq!(replies[0], jsonrpc_ok(json!(0), json!({})));
        for (i, reply) in replies.iter().enumerate().skip(1) {
            assert_eq!(reply["id"], i);
            assert_eq!(
                reply["error"]["code"],
                if i == MAX_ACTIVE_CALLS {
                    -32000
                } else {
                    -32602
                }
            );
        }
    }

    #[test]
    fn protocol_version_negotiation_supports_2025_11_25_and_falls_back_to_latest() {
        assert_eq!(negotiate_protocol_version(Some("2025-11-25")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2025-03-26")), "2025-03-26");
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(negotiate_protocol_version(Some("2099-01-01")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(None), "2025-11-25");
    }

    fn probe_server() -> (tempfile::TempDir, Arc<OlemMcpServer>) {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn mcp_probe_marker() -> u32 { 42 }\n",
        )
        .unwrap();

        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(&root).unwrap()));
        (dir, server)
    }

    fn explore(id: u64, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "olem_explore", "arguments": arguments}
        })
    }

    fn start_client(
        server: Arc<OlemMcpServer>,
    ) -> (
        tokio::io::DuplexStream,
        BufReader<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let (writer, input) = tokio::io::duplex(64 * 1024);
        let (output, reader) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_io_jsonrpc(
            server,
            input,
            output,
            Arc::default(),
            Arc::default(),
        ));
        (writer, BufReader::new(reader), task)
    }

    async fn send(writer: &mut tokio::io::DuplexStream, message: Value) {
        let mut frame = serde_json::to_vec(&message).unwrap();
        frame.push(b'\n');
        writer.write_all(&frame).await.unwrap();
        writer.flush().await.unwrap();
    }

    async fn receive(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("timed out waiting for JSON-RPC response")
            .unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid response {line:?}: {e}"))
    }

    #[tokio::test]
    async fn io_jsonrpc_roundtrip_under_2025_11_25_initialize_list_and_call() {
        let (_dir, server) = probe_server();
        let (mut writer, mut reader, srv_task) = start_client(server);

        // 1. initialize with 2025-11-25
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"}
                }
            }),
        )
        .await;
        let init_resp = receive(&mut reader).await;
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(init_resp["result"]["capabilities"], json!({ "tools": {} }));
        let instructions = init_resp["result"]["instructions"].as_str().unwrap();
        assert_eq!(
            instructions.matches(crate::mcp::EXPLORE_QUERY_HINT).count(),
            1
        );
        assert!(!instructions.contains("lexical|regex pattern"));

        // 2. notifications/initialized must produce no response
        send(
            &mut writer,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;

        // 3. tools/list
        send(
            &mut writer,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        )
        .await;
        let list_resp = receive(&mut reader).await;
        assert_eq!(list_resp["id"], 2);
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        let tool = tools.iter().find(|t| t["name"] == "olem_explore").unwrap();
        let description = tool["description"].as_str().unwrap();
        assert_eq!(description, "Batch read/search/outline/spill queries");
        let fields = &tool["inputSchema"]["properties"]["queries"]["items"]["properties"];
        let kinds: Vec<_> = fields["kind"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| kind.as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            vec![
                "lexical", "regex", "ast", "files", "git", "svn", "outline", "spill",
            ]
        );

        // 4. tools/call (olem_explore)
        send(
            &mut writer,
            explore(
                3,
                json!({"queries": [{"kind": "lexical", "pattern": "mcp_probe_marker"}]}),
            ),
        )
        .await;
        let call_resp = receive(&mut reader).await;
        assert_eq!(call_resp["id"], 3);
        assert_eq!(call_resp["result"]["isError"], false, "{call_resp}");
        let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("mcp_probe_marker"),
            "expected probe marker in tool result: {text}"
        );

        // 5. Unknown future protocol version falls back to latest supported (2025-11-25)
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "initialize",
                "params": {
                    "protocolVersion": "2099-01-01"
                }
            }),
        )
        .await;
        let unknown_resp = receive(&mut reader).await;
        assert_eq!(unknown_resp["result"]["protocolVersion"], "2025-11-25");

        drop(writer);
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stdin_eof_drains_in_flight_tool_calls() {
        let (_dir, server) = probe_server();
        let (mut writer, mut reader, srv_task) = start_client(server);
        writer
            .write_all(
                concat!(
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}\n",
                    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"queries\":[{\"kind\":\"lexical\",\"pattern\":\"mcp_probe_marker\"}]}}}\n",
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        drop(writer);

        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        srv_task.await.unwrap().unwrap();

        let call_resp = out
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|v| v["id"] == 2)
            .unwrap_or_else(|| panic!("missing tools/call response in: {out}"));
        assert!(
            call_resp.to_string().contains("mcp_probe_marker"),
            "{call_resp}"
        );
    }

    fn path_to_file_uri(path: &std::path::Path) -> String {
        let s = path.to_string_lossy().replace('\\', "/");
        if s.starts_with('/') {
            format!("file://{s}")
        } else {
            format!("file:///{s}")
        }
    }

    #[tokio::test]
    async fn dynamic_mcp_discovers_and_refreshes_client_roots_over_jsonrpc() {
        let sandbox = tempdir().unwrap();
        let fake_home = sandbox.path().join("home");
        let repo_a = sandbox.path().join("repo-a");
        let repo_b = sandbox.path().join("repo-b");
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::create_dir_all(repo_a.join("src")).unwrap();
        std::fs::create_dir_all(repo_b.join("src")).unwrap();
        std::fs::write(
            repo_a.join("src/a.rs"),
            "pub fn only_in_repo_a() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            repo_b.join("src/b.rs"),
            "pub fn only_in_repo_b() -> u32 { 2 }\n",
        )
        .unwrap();

        let server = Arc::new(
            OlemMcpServer::via_dynamic_daemon(
                fake_home.clone(),
                None,
                "mcp-roots-test".into(),
                None,
                olem_proto::OlemMode::Full,
                olem_proto::HostKind::Agy,
            )
            .with_home_dir_override(fake_home.clone()),
        );

        let (mut writer, mut reader, srv_task) = start_client(server);

        // 1. initialize advertising `capabilities.roots`
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"roots": {"listChanged": true}},
                    "clientInfo": {"name": "orca-agy", "version": "1.0"}
                }
            }),
        )
        .await;
        let init_resp = receive(&mut reader).await;
        assert_eq!(init_resp["id"], 1);

        // 2. notifications/initialized triggers server -> client `roots/list`
        send(
            &mut writer,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;
        let roots_req = receive(&mut reader).await;
        assert_eq!(roots_req["method"], "roots/list");
        let roots_req_id = roots_req["id"].clone();

        // Reply with single root repo_a
        let roots_resp = json!({
            "jsonrpc": "2.0",
            "id": roots_req_id,
            "result": { "roots": [{ "uri": path_to_file_uri(&repo_a), "name": "repo-a" }] }
        });
        send(&mut writer, roots_resp).await;

        // 3. tools/call WITHOUT `cwd` routes automatically to repo_a!
        send(
            &mut writer,
            explore(
                2,
                json!({"queries": [{"kind": "lexical", "pattern": "only_in_repo_a"}]}),
            ),
        )
        .await;
        let call_a = receive(&mut reader).await;
        assert_eq!(call_a["id"], 2);
        assert_eq!(call_a["result"]["isError"], false, "{call_a}");
        assert!(
            call_a["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("only_in_repo_a")
        );

        // 4. Client notifies roots changed -> server requests fresh roots/list -> client returns 2 roots
        send(
            &mut writer,
            json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}),
        )
        .await;
        let roots_req2 = receive(&mut reader).await;
        assert_eq!(roots_req2["method"], "roots/list");
        let roots_resp2 = json!({
            "jsonrpc": "2.0",
            "id": roots_req2["id"],
            "result": {
                "roots": [
                    { "uri": path_to_file_uri(&repo_a), "name": "repo-a" },
                    { "uri": path_to_file_uri(&repo_b), "name": "repo-b" }
                ]
            }
        });
        send(&mut writer, roots_resp2).await;

        // 5. Ambiguous query across 2 roots without `cwd` fails fast with `[E_WORKSPACE_ROOT_REQUIRED]`
        send(
            &mut writer,
            explore(
                3,
                json!({"queries": [{"kind": "lexical", "pattern": "only_in_repo_b"}]}),
            ),
        )
        .await;
        let ambig = receive(&mut reader).await;
        assert_eq!(ambig["id"], 3);
        assert_eq!(ambig["result"]["isError"], true);
        let ambig_txt = ambig["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            ambig_txt.contains("[E_WORKSPACE_ROOT_REQUIRED]"),
            "{ambig_txt}"
        );

        // 6. Explicit `"cwd": repo_b` resolves cleanly to repo_b!
        let call_b_req = explore(
            4,
            json!({
                "cwd": repo_b.to_string_lossy(),
                "queries": [{ "kind": "lexical", "pattern": "only_in_repo_b" }]
            }),
        );
        send(&mut writer, call_b_req).await;
        let call_b = receive(&mut reader).await;
        assert_eq!(call_b["id"], 4);
        assert_eq!(call_b["result"]["isError"], false, "{call_b}");
        assert!(
            call_b["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("only_in_repo_b")
        );

        // 7. Relative path uniquely present in repo_b also disambiguates without `cwd`
        send(&mut writer, explore(5, json!({"read_files": ["src/b.rs"]}))).await;
        let rel_b = receive(&mut reader).await;
        assert_eq!(rel_b["id"], 5);
        assert_eq!(rel_b["result"]["isError"], false, "{rel_b}");
        assert!(
            rel_b["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("only_in_repo_b")
        );

        // A failed refresh and an out-of-order reply must not send an edit to the previous workspace.
        let change = json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"});
        send(&mut writer, change.clone()).await;
        let older = receive(&mut reader).await;
        send(&mut writer, change.clone()).await;
        let newer = receive(&mut reader).await;
        assert_ne!(older["id"], newer["id"]);
        send(
            &mut writer,
            jsonrpc_err(newer["id"].clone(), -32000, "roots changed"),
        )
        .await;
        send(
            &mut writer,
            jsonrpc_ok(
                older["id"].clone(),
                json!({
                    "roots": [{"uri": path_to_file_uri(&repo_a)}]
                }),
            ),
        )
        .await;
        let original = std::fs::read_to_string(repo_a.join("src/a.rs")).unwrap();
        send(&mut writer, json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "olem_apply", "arguments": {
                "edits": [{"path":"src/a.rs", "target":"only_in_repo_a", "replacement":"wrong_workspace"}]
            }}
        })).await;
        let denied = receive(&mut reader).await;
        assert_eq!(
            std::fs::read_to_string(repo_a.join("src/a.rs")).unwrap(),
            original
        );
        assert_eq!(denied["result"]["isError"], true, "{denied}");
        assert!(
            denied.to_string().contains("E_WORKSPACE_ROOT_REQUIRED"),
            "{denied}"
        );

        send(&mut writer, change).await;
        let retry = receive(&mut reader).await;
        send(
            &mut writer,
            jsonrpc_ok(
                retry["id"].clone(),
                json!({
                    "roots": [{"uri": path_to_file_uri(&repo_b)}]
                }),
            ),
        )
        .await;
        send(
            &mut writer,
            explore(7, json!({"read_files":["src/b.rs?fresh"]})),
        )
        .await;
        let recovered = receive(&mut reader).await;
        assert_eq!(recovered["result"]["isError"], false, "{recovered}");
        assert!(
            recovered.to_string().contains("only_in_repo_b"),
            "{recovered}"
        );

        // A peer that stops replying cannot silently select its last reported root.
        send(
            &mut writer,
            json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"}),
        )
        .await;
        let ignored = receive(&mut reader).await;
        assert_eq!(ignored["method"], "roots/list");
        send(&mut writer, explore(8, json!({"read_files":["src/b.rs"]}))).await;
        let timed_out = receive(&mut reader).await;
        assert_eq!(timed_out["result"]["isError"], true, "{timed_out}");
        assert!(
            timed_out.to_string().contains("stage=roots_list timed out"),
            "{timed_out}"
        );
        send(
            &mut writer,
            explore(9, json!({"cwd":repo_a, "read_files":["src/a.rs?fresh"]})),
        )
        .await;
        let explicit = receive(&mut reader).await;
        assert_eq!(explicit["result"]["isError"], false, "{explicit}");
        assert!(
            explicit.to_string().contains("only_in_repo_a"),
            "{explicit}"
        );

        drop(writer);
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn encode_and_writer_emit_one_write_per_jsonrpc_frame_for_both_framings() {
        use std::pin::Pin;
        use std::sync::atomic::AtomicUsize;
        use std::task::{Context, Poll};

        struct CountingWriter {
            buf: Arc<olem_proto::Lock<Vec<u8>>>,
            writes: Arc<AtomicUsize>,
            flushes: Arc<AtomicUsize>,
        }

        impl tokio::io::AsyncWrite for CountingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.writes.fetch_add(1, Ordering::Relaxed);
                self.buf.lock().extend_from_slice(data);
                Poll::Ready(Ok(data.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(&root).unwrap()));

        // 1. Newline framing: 1 ping -> 1 write_all + 1 flush
        let nl_buf = Arc::new(olem_proto::Lock::new(Vec::new()));
        let nl_writes = Arc::new(AtomicUsize::new(0));
        let nl_flushes = Arc::new(AtomicUsize::new(0));
        serve_io_jsonrpc(
            Arc::clone(&server),
            &b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"[..],
            CountingWriter {
                buf: Arc::clone(&nl_buf),
                writes: Arc::clone(&nl_writes),
                flushes: Arc::clone(&nl_flushes),
            },
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        )
        .await
        .unwrap();
        assert_eq!(
            nl_writes.load(Ordering::Relaxed),
            1,
            "newline response must emit 1 write"
        );
        assert_eq!(
            nl_flushes.load(Ordering::Relaxed),
            1,
            "newline response must flush once"
        );
        assert!(nl_buf.lock().ends_with(b"\n"));

        // 2. Content-Length framing: 1 ping -> 1 write_all (header+body combined) + 1 flush
        let cl_req = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";
        let cl_wire = format!(
            "Content-Length: {}\r\n\r\n{}",
            cl_req.len(),
            std::str::from_utf8(cl_req).unwrap()
        );
        let cl_buf = Arc::new(olem_proto::Lock::new(Vec::new()));
        let cl_writes = Arc::new(AtomicUsize::new(0));
        let cl_flushes = Arc::new(AtomicUsize::new(0));
        serve_io_jsonrpc(
            server,
            cl_wire.as_bytes(),
            CountingWriter {
                buf: Arc::clone(&cl_buf),
                writes: Arc::clone(&cl_writes),
                flushes: Arc::clone(&cl_flushes),
            },
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        )
        .await
        .unwrap();
        assert_eq!(
            cl_writes.load(Ordering::Relaxed),
            1,
            "Content-Length response must emit 1 combined write"
        );
        assert_eq!(cl_flushes.load(Ordering::Relaxed), 1);
        assert!(
            std::str::from_utf8(&cl_buf.lock())
                .unwrap()
                .starts_with("Content-Length: ")
        );
    }
}
