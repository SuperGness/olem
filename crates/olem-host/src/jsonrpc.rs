use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};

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
        }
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

async fn write_jsonrpc_message<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &Value,
    framing: Framing,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    match framing {
        Framing::Newline => {
            writer.write_all(&bytes).await?;
            writer.write_all(b"\n").await?;
        }
        Framing::ContentLength => {
            let hdr = format!("Content-Length: {}\r\n\r\n", bytes.len());
            writer.write_all(hdr.as_bytes()).await?;
            writer.write_all(&bytes).await?;
        }
    }
    writer.flush().await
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

    let (out_tx, mut out_rx) = mpsc::channel::<(Value, Framing)>(64);
    let mut writer_task = tokio::spawn(async move {
        let mut out = output;
        while let Some((msg, framing)) = out_rx.recv().await {
            write_jsonrpc_message(&mut out, &msg, framing)
                .await
                .context("write MCP stdio response")?;
        }
        anyhow::Ok(())
    });

    let active_tasks: Arc<AsyncMutex<HashMap<String, tokio::task::AbortHandle>>> =
        Arc::new(AsyncMutex::new(HashMap::new()));

    let mut writer_exit = None;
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
            Ok(None) => break Ok(()),
            Err(err) => break Err(err).context("read MCP stdio request"),
        };
        let parsed: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                let _ = out_tx
                    .send((
                        jsonrpc_err(Value::Null, -32700, format!("parse error: {err}")),
                        framing,
                    ))
                    .await;
                continue;
            }
        };
        let Some(obj) = parsed.as_object() else {
            let _ = out_tx
                .send((
                    jsonrpc_err(Value::Null, -32600, "invalid JSON-RPC request object"),
                    framing,
                ))
                .await;
            continue;
        };
        let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
        let id_opt = obj.get("id").cloned();

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || method.is_empty()
            || id_opt
                .as_ref()
                .is_some_and(|v| !(v.is_string() || v.is_i64() || v.is_u64()))
        {
            let _ = out_tx.send((jsonrpc_err(Value::Null, -32600,
                "expected jsonrpc 2.0, a nonempty method, and an optional string or integer id"), framing)).await;
            continue;
        }
        // Notifications have no `id` and MUST NOT produce a response.
        let Some(id) = id_opt else {
            if method == "notifications/cancelled"
                && let Some(req_id) = obj.get("params").and_then(|p| p.get("requestId"))
            {
                let key = req_id.to_string();
                if let Some(handle) = active_tasks.lock().await.remove(&key) {
                    handle.abort();
                }
            }
            continue;
        };

        if active_tasks.lock().await.contains_key(&id.to_string()) {
            let _ = out_tx
                .send((
                    jsonrpc_err(id, -32600, "request id is already in use"),
                    framing,
                ))
                .await;
            continue;
        }
        let params = obj.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => {
                let requested_ver = params.get("protocolVersion").and_then(Value::as_str);
                let negotiated_ver = negotiate_protocol_version(requested_ver);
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
                let _ = out_tx.send((resp, framing)).await;
            }
            "ping" => {
                let _ = out_tx.send((jsonrpc_ok(id, json!({})), framing)).await;
            }
            "tools/list" => {
                let resp = jsonrpc_ok(id, json!({ "tools": server.tools() }));
                let _ = out_tx.send((resp, framing)).await;
            }
            "tools/call" => {
                let Some(tool_name) = params
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    let _ = out_tx
                        .send((
                            jsonrpc_err(
                                id,
                                -32602,
                                "tools/call params.name must be a nonempty string",
                            ),
                            framing,
                        ))
                        .await;
                    continue;
                };
                let tool_name = tool_name.to_owned();
                let args: Map<String, Value> = match params.get("arguments") {
                    Some(Value::Object(map)) => map.clone(),
                    Some(Value::Null) | None => Map::new(),
                    Some(_) => {
                        let _ = out_tx
                            .send((
                                jsonrpc_err(
                                    id,
                                    -32602,
                                    "tools/call params.arguments must be a JSON object",
                                ),
                                framing,
                            ))
                            .await;
                        continue;
                    }
                };
                let srv = Arc::clone(&server);
                let tx = out_tx.clone();
                let tasks_ref = Arc::clone(&active_tasks);
                let id_key = id.to_string();
                let id_for_cleanup = id_key.clone();
                let mut tasks = active_tasks.lock().await;
                let join = tokio::spawn(async move {
                    let outcome = srv.handle_tool_call(&tool_name, args).await;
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
                    let permit = tx.reserve().await;
                    let mut tasks = tasks_ref.lock().await;
                    if tasks
                        .get(&id_for_cleanup)
                        .is_some_and(|h| h.id() == tokio::task::id())
                    {
                        tasks.remove(&id_for_cleanup);
                        if let Ok(permit) = permit {
                            permit.send((resp, framing));
                        }
                    }
                });
                tasks.insert(id_key, join.abort_handle());
            }
            other => {
                let _ = out_tx
                    .send((
                        jsonrpc_err(id, -32601, format!("method not found: {other}")),
                        framing,
                    ))
                    .await;
            }
        }
    };

    drop(out_tx);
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
        assert_eq!(call_resp["result"]["isError"], false);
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
}
