use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};

use crate::mcp::OlemMcpServer;

const MAX_STDIO_FRAME_BYTES: usize = 32 * 1024 * 1024;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    Newline,
    ContentLength,
}

async fn read_jsonrpc_message<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<(String, Framing)>> {
    let mut first_line = String::new();
    loop {
        first_line.clear();
        let n = (&mut *reader)
            .take(MAX_STDIO_FRAME_BYTES as u64 + 1)
            .read_line(&mut first_line)
            .await?;
        if n > MAX_STDIO_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stdio JSON-RPC line exceeds maximum frame bytes",
            ));
        }
        if n == 0 {
            return Ok(None);
        }
        let trimmed = first_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_header = trimmed.split_once(':').is_some_and(|(key, _)| {
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !is_header {
            return Ok(Some((first_line, Framing::Newline)));
        }
        let mut content_len = None;
        let mut header_bytes = 0usize;
        loop {
            header_bytes += first_line.len();
            if header_bytes > MAX_STDIO_FRAME_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stdio JSON-RPC headers exceed maximum frame bytes",
                ));
            }
            let header = first_line.trim();
            if header.is_empty() {
                break;
            }
            if let Some((key, value)) = header.split_once(':')
                && key.trim().eq_ignore_ascii_case("content-length")
            {
                if content_len.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "duplicate JSON-RPC Content-Length header",
                    ));
                }
                content_len = Some(value.trim().parse::<usize>().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid JSON-RPC Content-Length",
                    )
                })?);
            }
            first_line.clear();
            if (&mut *reader)
                .take((MAX_STDIO_FRAME_BYTES - header_bytes) as u64 + 1)
                .read_line(&mut first_line)
                .await?
                == 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading JSON-RPC headers",
                ));
            }
        }
        let len = content_len.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing Content-Length header in JSON-RPC frame",
            )
        })?;
        if len == 0 || len > MAX_STDIO_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("JSON-RPC Content-Length {len} out of bounds"),
            ));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await?;
        let text = String::from_utf8(body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        return Ok(Some((text, Framing::ContentLength)));
    }
}

fn encode_jsonrpc_frame(msg: &Value, framing: Framing) -> std::io::Result<Vec<u8>> {
    match framing {
        Framing::Newline => {
            let mut buf = Vec::with_capacity(256);
            serde_json::to_writer(&mut buf, msg)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            buf.push(b'\n');
            Ok(buf)
        }
        Framing::ContentLength => {
            use std::io::Write as _;
            let body = serde_json::to_vec(msg)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let mut buf = Vec::with_capacity(32 + body.len());
            write!(&mut buf, "Content-Length: {}\r\n\r\n", body.len())?;
            buf.extend_from_slice(&body);
            Ok(buf)
        }
    }
}

async fn send_encoded_jsonrpc(tx: &mpsc::Sender<Vec<u8>>, msg: &Value, framing: Framing) -> bool {
    match encode_jsonrpc_frame(msg, framing) {
        Ok(frame) => tx.send(frame).await.is_ok(),
        Err(_) => false,
    }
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

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let mut writer_task = tokio::spawn(async move {
        let mut out = output;
        while let Some(first_frame) = out_rx.recv().await {
            out.write_all(&first_frame)
                .await
                .context("write MCP stdio response")?;
            while let Ok(next_frame) = out_rx.try_recv() {
                out.write_all(&next_frame)
                    .await
                    .context("write MCP stdio response")?;
            }
            out.flush().await.context("flush MCP stdio response")?;
        }
        anyhow::Ok(())
    });

    let active_tasks: Arc<AsyncMutex<HashMap<String, tokio::task::AbortHandle>>> =
        Arc::new(AsyncMutex::new(HashMap::new()));
    let pending_client_reqs: Arc<olem_proto::Lock<HashMap<String, oneshot::Sender<Value>>>> =
        Arc::new(olem_proto::Lock::new(HashMap::new()));
    let client_supports_roots = Arc::new(AtomicBool::new(false));
    let needs_initial_roots_fetch = Arc::new(AtomicBool::new(false));
    let srv_req_seq = Arc::new(AtomicU64::new(1));

    let trigger_roots_refresh = |framing: Framing| {
        if !server.is_dynamic() || !client_supports_roots.load(Ordering::Acquire) {
            return;
        }
        let Some(generation) = server.begin_roots_refresh() else {
            return;
        };
        let req_id = format!("olem-roots-{}", srv_req_seq.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel::<Value>();
        pending_client_reqs.lock().insert(req_id.clone(), tx);
        let out_tx_c = out_tx.clone();
        let pending_c = Arc::clone(&pending_client_reqs);
        let srv_c = Arc::clone(&server);
        tokio::spawn(async move {
            let req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "roots/list"
            });
            let sent = send_encoded_jsonrpc(&out_tx_c, &req, framing).await;
            drop(out_tx_c);
            if !sent {
                pending_c.lock().remove(&req_id);
                srv_c.complete_roots_refresh(generation, None);
                return;
            }
            match tokio::time::timeout(Duration::from_millis(400), rx).await {
                Ok(Ok(msg)) => {
                    let roots_opt = msg
                        .get("result")
                        .and_then(|r| r.get("roots"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            let mut parsed: Vec<PathBuf> = Vec::new();
                            for item in arr {
                                if let Some(uri) = item.get("uri").and_then(Value::as_str)
                                    && let Some(p) = olem_proto::parse_file_uri_or_path(uri)
                                    && p.exists()
                                    && !parsed.contains(&p)
                                {
                                    parsed.push(p);
                                }
                            }
                            parsed
                        });
                    srv_c.complete_roots_refresh(generation, roots_opt);
                }
                _ => {
                    pending_c.lock().remove(&req_id);
                    srv_c.complete_roots_refresh(generation, None);
                }
            }
        });
    };

    let mut writer_exit = None;
    let mut clean_eof = false;
    let read_result = loop {
        if shutdown_flag.load(Ordering::Acquire) {
            break Ok(());
        }
        let next_msg = tokio::select! {
            biased;
            res = &mut writer_task => {
                writer_exit = Some(res);
                break Ok(());
            }
            _ = shutdown_notify.notified() => break Ok(()),
            res = read_jsonrpc_message(&mut reader) => res,
        };
        let (raw, framing) = match next_msg {
            Ok(Some(v)) => v,
            Ok(None) => {
                clean_eof = true;
                pending_client_reqs.lock().clear();
                server.abort_pending_roots_refresh();
                break Ok(());
            }
            Err(err) => break Err(err).context("read MCP stdio request"),
        };
        let parsed: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                let err_msg = jsonrpc_err(Value::Null, -32700, format!("parse error: {err}"));
                let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
                continue;
            }
        };
        let Value::Object(mut obj) = parsed else {
            let err_msg = jsonrpc_err(Value::Null, -32600, "invalid JSON-RPC request object");
            let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
            continue;
        };
        if obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
            && !obj.contains_key("method")
            && (obj.contains_key("result") || obj.contains_key("error"))
        {
            if let Some(id_val) = obj.get("id") {
                let key = id_val
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| id_val.to_string());
                if let Some(tx) = pending_client_reqs.lock().remove(&key) {
                    let _ = tx.send(Value::Object(obj));
                }
            }
            continue;
        }
        let is_v2 = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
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
            let err_msg = jsonrpc_err(
                Value::Null,
                -32600,
                "expected jsonrpc 2.0, a nonempty method, and an optional string or integer id",
            );
            let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
            continue;
        }
        let params = obj.remove("params").unwrap_or(Value::Null);
        // Notifications have no `id` and MUST NOT produce a response.
        let Some(id) = id_opt else {
            if method == "notifications/cancelled"
                && let Some(req_id) = params.get("requestId")
            {
                let key = req_id.to_string();
                if let Some(handle) = active_tasks.lock().await.remove(&key) {
                    handle.abort();
                }
            } else if method == "notifications/initialized" {
                if needs_initial_roots_fetch.swap(false, Ordering::AcqRel) {
                    trigger_roots_refresh(framing);
                }
            } else if method == "notifications/roots/list_changed" {
                needs_initial_roots_fetch.store(false, Ordering::Release);
                trigger_roots_refresh(framing);
            }
            continue;
        };

        let id_key = id.to_string();
        if active_tasks.lock().await.contains_key(&id_key) {
            let err_msg = jsonrpc_err(id, -32600, "request id is already in use");
            let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
            continue;
        }
        match method.as_str() {
            "initialize" => {
                let requested_ver = params.get("protocolVersion").and_then(Value::as_str);
                let negotiated_ver = negotiate_protocol_version(requested_ver);
                let supports_roots = params
                    .get("capabilities")
                    .and_then(|c| c.get("roots"))
                    .is_some_and(Value::is_object);
                client_supports_roots.store(supports_roots, Ordering::Release);
                needs_initial_roots_fetch
                    .store(supports_roots && server.is_dynamic(), Ordering::Release);
                let srv_clone = Arc::clone(&server);
                let instructions =
                    tokio::task::spawn_blocking(move || srv_clone.build_instructions())
                        .await
                        .unwrap_or_else(|_| server.base_instructions().to_string());
                let resp = jsonrpc_ok(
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
                );
                let _ = send_encoded_jsonrpc(&out_tx, &resp, framing).await;
            }
            "ping" => {
                let resp = jsonrpc_ok(id, json!({}));
                let _ = send_encoded_jsonrpc(&out_tx, &resp, framing).await;
            }
            "tools/list" => {
                let resp = jsonrpc_ok(id, json!({ "tools": server.tools() }));
                let _ = send_encoded_jsonrpc(&out_tx, &resp, framing).await;
            }
            "tools/call" => {
                let mut params_map = match params {
                    Value::Object(m) => m,
                    _ => Map::new(),
                };
                let Some(tool_name) = params_map.remove("name").and_then(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(s),
                    _ => None,
                }) else {
                    let err_msg = jsonrpc_err(
                        id,
                        -32602,
                        "tools/call params.name must be a nonempty string",
                    );
                    let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
                    continue;
                };
                let args: Map<String, Value> = match params_map.remove("arguments") {
                    Some(Value::Object(map)) => map,
                    Some(Value::Null) | None => Map::new(),
                    Some(_) => {
                        let err_msg = jsonrpc_err(
                            id,
                            -32602,
                            "tools/call params.arguments must be a JSON object",
                        );
                        let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
                        continue;
                    }
                };
                let meta = params_map.remove("_meta").unwrap_or(Value::Null);
                if needs_initial_roots_fetch.swap(false, Ordering::AcqRel) {
                    trigger_roots_refresh(framing);
                }
                let srv = Arc::clone(&server);
                let outer_in_flight = server.acquire_in_flight();
                let tx = out_tx.clone();
                let tasks_ref = Arc::clone(&active_tasks);
                let id_for_cleanup = id_key.clone();
                let mut tasks = active_tasks.lock().await;
                let join = tokio::spawn(async move {
                    let _in_flight_until_queued = outer_in_flight;
                    let outcome = srv
                        .handle_tool_call_with_meta(&tool_name, args, &meta)
                        .await;
                    let resp = match outcome {
                        McpCallOutcome::Ok(text) => jsonrpc_ok(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }),
                        ),
                        McpCallOutcome::ToolError(text) => jsonrpc_ok(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "isError": true
                            }),
                        ),
                        McpCallOutcome::InvalidParams(msg) => jsonrpc_err(id, -32602, msg),
                    };
                    let Ok(encoded_frame) = encode_jsonrpc_frame(&resp, framing) else {
                        tasks_ref.lock().await.remove(&id_for_cleanup);
                        return;
                    };
                    let permit = tx.reserve().await;
                    let mut tasks = tasks_ref.lock().await;
                    if tasks
                        .get(&id_for_cleanup)
                        .is_some_and(|h| h.id() == tokio::task::id())
                    {
                        tasks.remove(&id_for_cleanup);
                        if let Ok(permit) = permit {
                            permit.send(encoded_frame);
                        }
                    }
                });
                tasks.insert(id_key, join.abort_handle());
            }
            other => {
                let err_msg = jsonrpc_err(id, -32601, format!("method not found: {other}"));
                let _ = send_encoded_jsonrpc(&out_tx, &err_msg, framing).await;
            }
        }
    };

    pending_client_reqs.lock().clear();
    server.abort_pending_roots_refresh();
    drop(out_tx);
    let shutdown_signaled = shutdown_flag.load(Ordering::Acquire);
    if (clean_eof || shutdown_signaled) && writer_exit.is_none() {
        const EOF_DRAIN_GRACE: Duration = Duration::from_secs(30);
        tokio::select! {
            res = &mut writer_task => writer_exit = Some(res),
            _ = tokio::time::sleep(EOF_DRAIN_GRACE) => {}
            _ = shutdown_notify.notified(), if !shutdown_signaled => {}
        }
    }
    for (_, handle) in active_tasks.lock().await.drain() {
        handle.abort();
    }
    let write_result = match writer_exit {
        Some(result) => result,
        None => writer_task.await,
    };
    write_result.context("MCP stdio writer task failed")??;
    read_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::OlemEngine;
    use tempfile::tempdir;

    #[test]
    fn protocol_version_negotiation_supports_2025_11_25_and_falls_back_to_latest() {
        assert_eq!(negotiate_protocol_version(Some("2025-11-25")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2025-03-26")), "2025-03-26");
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(negotiate_protocol_version(Some("2099-01-01")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(None), "2025-11-25");
    }

    #[tokio::test]
    async fn io_jsonrpc_roundtrip_under_2025_11_25_initialize_list_and_call() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn mcp_probe_marker() -> u32 { 42 }\n",
        )
        .unwrap();

        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(&root).unwrap()));
        let (client_tx, server_rx) = tokio::io::duplex(64 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let srv_task = tokio::spawn(serve_io_jsonrpc(
            Arc::clone(&server),
            server_rx,
            server_tx,
            Arc::clone(&shutdown_flag),
            Arc::clone(&shutdown_notify),
        ));

        let mut writer = client_tx;
        let mut reader = BufReader::new(client_rx);

        // 1. initialize with 2025-11-25
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1.0\"}}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(init_resp["result"]["capabilities"], json!({ "tools": {} }));

        // 2. notifications/initialized must produce no response
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();

        // 3. tools/list
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let list_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(list_resp["id"], 2);
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "olem_explore"));

        // 4. tools/call (olem_explore)
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"queries\":[{\"kind\":\"lexical\",\"pattern\":\"mcp_probe_marker\"}]}}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let call_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call_resp["id"], 3);
        assert_eq!(call_resp["result"]["isError"], false, "{call_resp}");
        let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("mcp_probe_marker"),
            "expected probe marker in tool result: {text}"
        );

        // 5. Unknown future protocol version falls back to latest supported (2025-11-25)
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2099-01-01\"}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let unknown_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(unknown_resp["result"]["protocolVersion"], "2025-11-25");

        drop(writer);
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stdin_eof_drains_in_flight_tool_calls() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn mcp_probe_marker() -> u32 { 42 }\n",
        )
        .unwrap();

        let server = Arc::new(OlemMcpServer::direct(OlemEngine::open(&root).unwrap()));
        let (client_tx, server_rx) = tokio::io::duplex(64 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(serve_io_jsonrpc(
            Arc::clone(&server),
            server_rx,
            server_tx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        ));

        let mut writer = client_tx;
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
        BufReader::new(client_rx)
            .read_to_string(&mut out)
            .await
            .unwrap();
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

        let (client_tx, server_rx) = tokio::io::duplex(64 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(serve_io_jsonrpc(
            Arc::clone(&server),
            server_rx,
            server_tx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        ));

        let mut writer = client_tx;
        let mut reader = BufReader::new(client_rx);
        let mut line = String::new();

        // 1. initialize advertising `capabilities.roots`
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"roots\":{\"listChanged\":true}},\"clientInfo\":{\"name\":\"orca-agy\",\"version\":\"1.0\"}}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(init_resp["id"], 1);

        // 2. notifications/initialized triggers server -> client `roots/list`
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("expected roots/list request after notifications/initialized")
            .unwrap();
        let roots_req: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(roots_req["method"], "roots/list");
        let roots_req_id = roots_req["id"].clone();

        // Reply with single root repo_a
        let roots_resp = json!({
            "jsonrpc": "2.0",
            "id": roots_req_id,
            "result": { "roots": [{ "uri": path_to_file_uri(&repo_a), "name": "repo-a" }] }
        });
        writer
            .write_all(format!("{}\n", serde_json::to_string(&roots_resp).unwrap()).as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        // 3. tools/call WITHOUT `cwd` routes automatically to repo_a!
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"queries\":[{\"kind\":\"lexical\",\"pattern\":\"only_in_repo_a\"}]}}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let call_a: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call_a["id"], 2);
        assert_eq!(call_a["result"]["isError"], false, "{call_a}");
        assert!(
            call_a["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("only_in_repo_a")
        );

        // 4. Client notifies roots changed -> server requests fresh roots/list -> client returns 2 roots
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/roots/list_changed\"}\n")
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("expected second roots/list request after list_changed")
            .unwrap();
        let roots_req2: Value = serde_json::from_str(&line).unwrap();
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
        writer
            .write_all(format!("{}\n", serde_json::to_string(&roots_resp2).unwrap()).as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        // 5. Ambiguous query across 2 roots without `cwd` fails fast with `[E_WORKSPACE_ROOT_REQUIRED]`
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"queries\":[{\"kind\":\"lexical\",\"pattern\":\"only_in_repo_b\"}]}}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ambig: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ambig["id"], 3);
        assert_eq!(ambig["result"]["isError"], true);
        let ambig_txt = ambig["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            ambig_txt.contains("[E_WORKSPACE_ROOT_REQUIRED]"),
            "{ambig_txt}"
        );

        // 6. Explicit `"cwd": repo_b` resolves cleanly to repo_b!
        let call_b_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "olem_explore",
                "arguments": {
                    "cwd": repo_b.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "only_in_repo_b" }]
                }
            }
        });
        writer
            .write_all(format!("{}\n", serde_json::to_string(&call_b_req).unwrap()).as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let call_b: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call_b["id"], 4);
        assert_eq!(call_b["result"]["isError"], false, "{call_b}");
        assert!(
            call_b["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("only_in_repo_b")
        );

        // 7. Relative path uniquely present in repo_b also disambiguates without `cwd`
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"olem_explore\",\"arguments\":{\"read_files\":[\"src/b.rs\"]}}}\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let rel_b: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(rel_b["id"], 5);
        assert_eq!(rel_b["result"]["isError"], false, "{rel_b}");
        assert!(
            rel_b["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("only_in_repo_b")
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
