use anyhow::{Context, Result};
use olem_proto::SidecarBackend;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

const PROBE_TIMEOUT_MS: u64 = 150;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;
const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarConfig {
    pub endpoint: String,
    pub backend: SidecarBackend,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    pub timeout_ms: u64,
}

impl SidecarConfig {
    /// Resolves optional sidecar configuration from environment variables (`OLEM_SIDECAR_URL`,
    /// `OLEM_SIDECAR_BACKEND`, `OLEM_SIDECAR_MODEL`, `OLEM_SIDECAR_API_KEY`, `OLEM_SIDECAR_TIMEOUT_MS`)
    /// or `<repo>/.olem/config.toml` `[sidecar]` section.
    /// Returns `None` when unconfigured or explicitly disabled (`OLEM_SIDECAR_DISABLE=1`).
    pub fn from_env_or_repo(root: &Path) -> Option<Self> {
        if std::env::var("OLEM_SIDECAR_DISABLE")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        {
            return None;
        }

        if let Ok(url) = std::env::var("OLEM_SIDECAR_URL") {
            let trimmed = url.trim();
            if trimmed.is_empty() {
                return None;
            }
            let backend = std::env::var("OLEM_SIDECAR_BACKEND")
                .ok()
                .map(|s| SidecarBackend::from_str_lossy(&s))
                .unwrap_or(SidecarBackend::OpenAiCompatible);
            let model = std::env::var("OLEM_SIDECAR_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "olem-fast-apply".to_string());
            let api_key = std::env::var("OLEM_SIDECAR_API_KEY")
                .ok()
                .filter(|s| !s.trim().is_empty());
            let timeout_ms = std::env::var("OLEM_SIDECAR_TIMEOUT_MS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&v| v >= 200)
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS);
            return Some(Self {
                endpoint: trimmed.to_string(),
                backend,
                model,
                api_key,
                timeout_ms,
            });
        }

        load_sidecar_from_olem_config(root)
    }
}

fn load_sidecar_from_olem_config(root: &Path) -> Option<SidecarConfig> {
    let cfg_path = root.join(".olem/config.toml");
    let raw = fs::read_to_string(cfg_path).ok()?;
    let mut in_sidecar = false;
    let mut endpoint: Option<String> = None;
    let mut backend = SidecarBackend::OpenAiCompatible;
    let mut model = "olem-fast-apply".to_string();
    let mut api_key: Option<String> = None;
    let mut timeout_ms = DEFAULT_REQUEST_TIMEOUT_MS;

    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim();
            in_sidecar = sec == "sidecar";
            continue;
        }
        if !in_sidecar {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            match key {
                "endpoint" | "url" if !val.is_empty() => endpoint = Some(val.to_string()),
                "backend" if !val.is_empty() => backend = SidecarBackend::from_str_lossy(val),
                "model" if !val.is_empty() => model = val.to_string(),
                "api_key" if !val.is_empty() => api_key = Some(val.to_string()),
                "timeout_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && ms >= 200
                    {
                        timeout_ms = ms;
                    }
                }
                _ => {}
            }
        }
    }

    endpoint.map(|ep| SidecarConfig {
        endpoint: ep,
        backend,
        model,
        api_key,
        timeout_ms,
    })
}

/// Fast (<= 150ms) non-blocking TCP + HTTP/1.1 availability probe against `GET /v1/models`.
pub fn probe_sidecar_available(cfg: &SidecarConfig) -> bool {
    let Ok((host, port, base_path)) = parse_http_endpoint(&cfg.endpoint) else {
        return false;
    };
    let timeout = Duration::from_millis(PROBE_TIMEOUT_MS);
    let Ok(mut stream) = connect_with_timeout(&host, port, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let path = format!("{}/v1/models", base_path.trim_end_matches('/'));
    let auth = cfg
        .api_key
        .as_deref()
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}Connection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    let status = parse_http_status_code(&head).unwrap_or(0);
    (200..300).contains(&status)
}

/// Returns true if a sidecar is configured for `root` AND responds 2xx within 150ms.
pub fn is_sidecar_active(root: &Path) -> bool {
    SidecarConfig::from_env_or_repo(root).is_some_and(|cfg| probe_sidecar_available(&cfg))
}

/// Builds an OpenAI-compatible `/v1/chat/completions` JSON payload with backend-specific
/// extension parameters for `vllm`, `sglang`, `mlx`, `mindie`, or generic `openai_compatible`.
pub fn build_completion_payload(
    cfg: &SidecarConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
) -> Value {
    let mut payload = json!({
        "model": cfg.model,
        "temperature": 0.0,
        "max_tokens": max_tokens,
        "stream": false,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    });

    if let Some(obj) = payload.as_object_mut() {
        match cfg.backend {
            SidecarBackend::Vllm => {
                obj.insert("guided_decoding_backend".into(), json!("outlines"));
                obj.insert("repetition_penalty".into(), json!(1.0));
                obj.insert("top_k".into(), json!(-1));
                obj.insert("use_beam_search".into(), json!(false));
            }
            SidecarBackend::Sglang => {
                obj.insert("cache_salt".into(), json!("olem-sidecar"));
                obj.insert("top_k".into(), json!(-1));
                obj.insert("min_p".into(), json!(0.0));
            }
            SidecarBackend::Mlx => {
                obj.insert("repetition_penalty".into(), json!(1.0));
                obj.insert("repetition_context_size".into(), json!(20));
                obj.insert("xtc_probability".into(), json!(0.0));
            }
            SidecarBackend::MindIe => {
                obj.insert("do_sample".into(), json!(false));
                obj.insert("typical_p".into(), json!(1.0));
                obj.insert("watermark".into(), json!(false));
            }
            SidecarBackend::OpenAiCompatible => {}
        }
    }
    payload
}

/// Sends a synchronous HTTP/1.1 `POST /v1/chat/completions` request using `std::net::TcpStream`
/// (zero external HTTP/TLS crates) and returns `choices[0].message.content`.
pub fn post_chat_completion(
    cfg: &SidecarConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
) -> Result<String> {
    let (host, port, base_path) = parse_http_endpoint(&cfg.endpoint)?;
    let timeout = Duration::from_millis(cfg.timeout_ms.max(200));
    let mut stream = connect_with_timeout(&host, port, timeout)
        .with_context(|| format!("failed to connect to sidecar at {}", cfg.endpoint))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = build_completion_payload(cfg, system_prompt, user_prompt, max_tokens);
    let body_bytes = serde_json::to_vec(&payload)?;
    let path = format!("{}/v1/chat/completions", base_path.trim_end_matches('/'));
    let auth = cfg
        .api_key
        .as_deref()
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let header = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {auth}\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    let mut full_req = Vec::with_capacity(header.len() + body_bytes.len());
    full_req.extend_from_slice(header.as_bytes());
    full_req.extend_from_slice(&body_bytes);
    stream.write_all(&full_req)?;
    stream.flush()?;

    let raw_resp = read_http_response_bounded(&mut stream, MAX_HTTP_RESPONSE_BYTES)?;
    let (status_code, resp_body) = split_http_response(&raw_resp)?;
    if !(200..300).contains(&status_code) {
        let snippet = String::from_utf8_lossy(&resp_body);
        anyhow::bail!(
            "sidecar ({}) HTTP {status_code}: {}",
            cfg.backend.as_str(),
            snippet.chars().take(240).collect::<String>()
        );
    }

    let val: Value =
        serde_json::from_slice(&resp_body).context("invalid JSON response from sidecar")?;
    let content = val
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("sidecar response missing choices[0].message.content"))?;
    Ok(content.to_string())
}

/// Calls the configured inference sidecar to merge a lazy Fast Apply draft into the original file.
/// Returned code MUST still pass through `olem-edit`'s Tree-sitter AST gate & durable TxJournal!
pub fn merge_fast_apply_draft(
    cfg: &SidecarConfig,
    rel_path: &str,
    original: &str,
    draft: &str,
) -> Result<String> {
    let system_prompt = "You are a deterministic Fast Apply code merger. Apply the draft edit to the original file and output ONLY the complete merged file source with no prose.";
    let user_prompt =
        format!("<file path=\"{rel_path}\">\n{original}\n</file>\n<draft>\n{draft}\n</draft>");
    let raw = post_chat_completion(cfg, system_prompt, &user_prompt, 8_192)?;
    Ok(strip_markdown_code_fence(&raw))
}

fn strip_markdown_code_fence(s: &str) -> String {
    let trimmed = s.trim();
    if let Some(after_open) = trimmed.strip_prefix("```")
        && let Some(nl) = after_open.find('\n')
    {
        let body = &after_open[nl + 1..];
        if let Some(end_idx) = body.rfind("```") {
            return body[..end_idx].to_string();
        }
    }
    s.to_string()
}

fn parse_http_endpoint(endpoint: &str) -> Result<(String, u16, String)> {
    let trimmed = endpoint.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        anyhow::bail!(
            "sidecar endpoint requires plain http:// for local zero-dep client: {trimmed}"
        );
    } else {
        trimmed
    };

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        anyhow::bail!("empty host in sidecar endpoint '{endpoint}'");
    }

    if let Some(after_lb) = authority.strip_prefix('[') {
        let rb = after_lb
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("malformed IPv6 host in '{endpoint}'"))?;
        let host = after_lb[..rb].to_string();
        let tail = &after_lb[rb + 1..];
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .context("invalid port in sidecar endpoint")?
        } else {
            80
        };
        return Ok((host, port, base_path));
    }

    match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.is_empty() => {
            let port = p_str
                .parse::<u16>()
                .context("invalid port in sidecar endpoint")?;
            Ok((h.to_string(), port, base_path))
        }
        _ => Ok((authority.to_string(), 80, base_path)),
    }
}

fn connect_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve {host}:{port}"))?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow::anyhow!(
        "could not connect to {host}:{port}: {:?}",
        last_err
    ))
}

fn read_http_response_bounded(stream: &mut TcpStream, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > max_bytes {
                    anyhow::bail!("sidecar HTTP response exceeded {max_bytes} byte safety cap");
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !out.is_empty() {
                    break;
                }
                return Err(e.into());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

fn parse_http_status_code(header_str: &str) -> Option<u16> {
    let first_line = header_str.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let _http = parts.next()?;
    parts.next()?.parse::<u16>().ok()
}

fn split_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response (missing CRLFCRLF)"))?;
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let status = parse_http_status_code(&header_str)
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line"))?;
    let is_chunked = header_str.lines().any(|l| {
        if let Some((k, v)) = l.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&input[..crlf])
            .context("invalid UTF-8 in HTTP chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("invalid hex chunk size '{size_line}'"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            anyhow::bail!("truncated HTTP chunked body");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply_edits;
    use olem_proto::{ApplyRequest, EditStatus, FileEdit};
    use parking_lot::Mutex;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use tempfile::tempdir;

    fn spawn_mock_sidecar(
        reply_content: String,
        chunked: bool,
    ) -> (String, Arc<Mutex<Vec<Value>>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_c = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none()
                                && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                                for l in hdr.lines() {
                                    if let Some((k, v)) = l.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("content-length")
                                    {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(he) = header_end
                                && req_buf.len() >= he + content_len
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                if first_line.starts_with("GET /v1/models") {
                    let body = r#"{"data":[{"id":"mock-model"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    continue;
                }
                if first_line.starts_with("POST /v1/chat/completions") {
                    if let Some(he) = header_end
                        && let Ok(v) = serde_json::from_slice::<Value>(&req_buf[he..])
                    {
                        captured_c.lock().push(v);
                    }
                    let json_body = serde_json::to_string(&json!({
                        "choices": [{
                            "message": { "role": "assistant", "content": reply_content }
                        }]
                    }))
                    .unwrap();
                    if chunked {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            json_body.len(),
                            json_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                            json_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    break;
                }
            }
        });

        (format!("http://{addr}"), captured, handle)
    }

    #[test]
    fn sidecar_sends_exact_extension_params_for_vllm_sglang_mlx_and_mindie() {
        let cases = [
            (
                SidecarBackend::Vllm,
                "guided_decoding_backend",
                json!("outlines"),
            ),
            (SidecarBackend::Sglang, "cache_salt", json!("olem-sidecar")),
            (SidecarBackend::Mlx, "repetition_context_size", json!(20)),
            (SidecarBackend::MindIe, "do_sample", json!(false)),
        ];

        for (backend, expected_key, expected_val) in cases {
            let (endpoint, captured, handle) = spawn_mock_sidecar(
                "pub fn ok() -> i32 { 2 }\n".to_string(),
                backend == SidecarBackend::Sglang,
            );
            let cfg = SidecarConfig {
                endpoint,
                backend,
                model: format!("test-{}", backend.as_str()),
                api_key: None,
                timeout_ms: 2_000,
            };
            assert!(probe_sidecar_available(&cfg));
            let merged = merge_fast_apply_draft(
                &cfg,
                "src/lib.rs",
                "pub fn ok() -> i32 { 1 }\n",
                "// update to 2",
            )
            .unwrap();
            assert_eq!(merged, "pub fn ok() -> i32 { 2 }\n");
            let _ = handle.join();

            let reqs = captured.lock();
            assert_eq!(reqs.len(), 1);
            assert_eq!(
                reqs[0].get(expected_key),
                Some(&expected_val),
                "backend {:?} missing expected extension param `{expected_key}` in {:?}",
                backend,
                reqs[0]
            );
        }
    }

    #[test]
    fn fast_apply_draft_commits_valid_code_and_rejects_broken_ast_with_zero_disk_changes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let orig = "pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n";
        fs::write(root.join("src/lib.rs"), orig).unwrap();

        // 1. Valid sidecar output -> commits cleanly through olem-edit AST gate + TxJournal
        let (ep_ok, _, h_ok) = spawn_mock_sidecar(
            "```rust\npub fn calc(x: i32) -> i32 {\n    x + 2\n}\n```".to_string(),
            false,
        );
        fs::write(
            root.join(".olem/config.toml"),
            format!(
                "[sidecar]\nendpoint = \"{ep_ok}\"\nbackend = \"vllm\"\nmodel = \"qwen-fast\"\n"
            ),
        )
        .unwrap();

        let resp_ok = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![FileEdit::FastApplyDraft {
                    path: "src/lib.rs".into(),
                    draft: "// change x + 1 to x + 2".into(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let _ = h_ok.join();
        assert_eq!(
            resp_ok.edit_status,
            EditStatus::Committed,
            "resp={resp_ok:?}"
        );
        assert_eq!(
            fs::read_to_string(root.join("src/lib.rs")).unwrap(),
            "pub fn calc(x: i32) -> i32 {\n    x + 2\n}\n"
        );

        // 2. Syntax-broken sidecar output -> MUST be rejected by Tree-sitter AST gate (`AbortedAst`)!
        let (ep_bad, _, h_bad) = spawn_mock_sidecar(
            "pub fn calc(x: i32) -> i32 {\n    let broken = ((((;\n}\n".to_string(),
            false,
        );
        fs::write(
            root.join(".olem/config.toml"),
            format!(
                "[sidecar]\nendpoint = \"{ep_bad}\"\nbackend = \"mlx\"\nmodel = \"mlx-fast\"\n"
            ),
        )
        .unwrap();

        let resp_bad = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![FileEdit::FastApplyDraft {
                    path: "src/lib.rs".into(),
                    draft: "// broken merge".into(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let _ = h_bad.join();
        assert_eq!(
            resp_bad.edit_status,
            EditStatus::AbortedAst,
            "resp={resp_bad:?}"
        );
        assert!(!resp_bad.ast_diagnostics.is_empty());
        // Disk must stay at previous valid version!
        assert_eq!(
            fs::read_to_string(root.join("src/lib.rs")).unwrap(),
            "pub fn calc(x: i32) -> i32 {\n    x + 2\n}\n"
        );

        // 3. Unreachable/unconfigured sidecar -> FastApplyDraft fails gracefully while CPU ReplaceSymbolBody STILL works!
        fs::remove_file(root.join(".olem/config.toml")).unwrap();
        let resp_down = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![FileEdit::FastApplyDraft {
                    path: "src/lib.rs".into(),
                    draft: "// should fail".into(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resp_down.edit_status, EditStatus::AbortedConflict);

        let resp_cpu = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![FileEdit::ReplaceSymbolBody {
                    path: "src/lib.rs".into(),
                    symbol: "calc".into(),
                    replacement: "pub fn calc(x: i32) -> i32 {\n    x + 10\n}".into(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resp_cpu.edit_status, EditStatus::Committed);
        assert!(
            fs::read_to_string(root.join("src/lib.rs"))
                .unwrap()
                .contains("x + 10")
        );
    }
}
