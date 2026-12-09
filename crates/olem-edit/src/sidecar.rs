use anyhow::{Context, Result};
use olem_proto::SidecarBackend;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const PROBE_TIMEOUT_MS: u64 = 150;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;
const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarConfig {
    pub endpoint: String,
    pub backend: SidecarBackend,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    pub timeout_ms: u64,
}

impl std::fmt::Debug for SidecarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarConfig")
            .field("backend", &self.backend)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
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
    (|| -> Result<bool> {
        let deadline = request_deadline(PROBE_TIMEOUT_MS)?;
        let (host, port, base_path) = parse_http_endpoint(&cfg.endpoint)?;
        let mut stream = connect_with_deadline(&host, port, deadline)?;
        let path = format!("{}/v1/models", base_path.trim_end_matches('/'));
        let auth = authorization_header(cfg)?;
        let authority = http_authority(&host, port);
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n{auth}Connection: close\r\n\r\n");
        write_with_deadline(&mut stream, req.as_bytes(), deadline)?;
        // Availability is judged from the status line alone; the body may still be in flight.
        let mut reader = BufReader::new(DeadlineReader {
            stream: &mut stream,
            deadline,
            budget: MAX_HTTP_RESPONSE_BYTES,
        });
        let status = http_status(&http_line(&mut reader, &mut (64 * 1024))?)?;
        Ok((200..300).contains(&status))
    })()
    .unwrap_or(false)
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

/// Computes an absolute deadline from `cfg.timeout_ms` (clamped to >= 200ms) so multi-file
/// `FastApplyDraft` requests can share one total wall-clock budget.
pub fn compute_request_deadline(cfg: &SidecarConfig) -> Result<Instant> {
    request_deadline(cfg.timeout_ms.max(200))
}

/// Sends a synchronous HTTP/1.1 `POST /v1/chat/completions` request using `std::net::TcpStream`
/// (zero external HTTP/TLS crates) and returns `choices[0].message.content`.
pub fn post_chat_completion(
    cfg: &SidecarConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
) -> Result<String> {
    let deadline = compute_request_deadline(cfg)?;
    post_chat_completion_with_deadline(cfg, system_prompt, user_prompt, max_tokens, deadline)
}

/// Like [`post_chat_completion`], bounded by an externally shared total `deadline`.
pub fn post_chat_completion_with_deadline(
    cfg: &SidecarConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
    deadline: Instant,
) -> Result<String> {
    remaining(deadline)?;
    let (host, port, base_path) = parse_http_endpoint(&cfg.endpoint)?;
    let auth = authorization_header(cfg)?;
    let mut stream =
        connect_with_deadline(&host, port, deadline).context("failed to connect to sidecar")?;

    let payload = build_completion_payload(cfg, system_prompt, user_prompt, max_tokens);
    let body_bytes = serde_json::to_vec(&payload)?;
    let path = format!("{}/v1/chat/completions", base_path.trim_end_matches('/'));
    let authority = http_authority(&host, port);
    let header = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {auth}\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    let mut full_req = Vec::with_capacity(header.len() + body_bytes.len());
    full_req.extend_from_slice(header.as_bytes());
    full_req.extend_from_slice(&body_bytes);
    write_with_deadline(&mut stream, &full_req, deadline)?;

    let (status_code, resp_body) =
        read_http_response_bounded(&mut stream, MAX_HTTP_RESPONSE_BYTES, deadline)?;
    if !(200..300).contains(&status_code) {
        let mut snippet = String::from_utf8_lossy(&resp_body).into_owned();
        if let Some(key) = cfg.api_key.as_deref().filter(|k| !k.is_empty()) {
            snippet = snippet.replace(key, "[redacted]");
        }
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
    let deadline = compute_request_deadline(cfg)?;
    merge_fast_apply_draft_with_deadline(cfg, rel_path, original, draft, deadline)
}

/// Like [`merge_fast_apply_draft`], bounded by an externally shared total `deadline`.
pub fn merge_fast_apply_draft_with_deadline(
    cfg: &SidecarConfig,
    rel_path: &str,
    original: &str,
    draft: &str,
    deadline: Instant,
) -> Result<String> {
    let system_prompt = "You are a deterministic Fast Apply code merger. Apply the draft edit to the original file and output ONLY the complete merged file source with no prose.";
    let user_prompt =
        format!("<file path=\"{rel_path}\">\n{original}\n</file>\n<draft>\n{draft}\n</draft>");
    let raw = post_chat_completion_with_deadline(cfg, system_prompt, &user_prompt, 8_192, deadline)?;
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
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("invalid sidecar endpoint");
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        anyhow::bail!("sidecar endpoint requires plain http:// for local zero-dep client");
    } else {
        trimmed
    };

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains(['@', '?', '#']) {
        anyhow::bail!("invalid host in sidecar endpoint");
    }

    if let Some(after_lb) = authority.strip_prefix('[') {
        let rb = after_lb
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("malformed IPv6 host in sidecar endpoint"))?;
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

fn authorization_header(cfg: &SidecarConfig) -> Result<String> {
    match cfg.api_key.as_deref() {
        Some(key) if key.bytes().any(|b| b.is_ascii_control()) => {
            anyhow::bail!("invalid sidecar authorization value")
        }
        Some(key) => Ok(format!("Authorization: Bearer {key}\r\n")),
        None => Ok(String::new()),
    }
}

fn http_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn request_deadline(ms: u64) -> Result<Instant> {
    Instant::now()
        .checked_add(Duration::from_millis(ms))
        .ok_or_else(|| anyhow::anyhow!("invalid sidecar timeout"))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "sidecar total deadline exceeded"))
}

fn connect_with_deadline(host: &str, port: u16, deadline: Instant) -> Result<TcpStream> {
    static RESOLVERS: AtomicUsize = AtomicUsize::new(0);
    let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        remaining(deadline)?;
        RESOLVERS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 8).then_some(n + 1)
            })
            .map_err(|_| anyhow::anyhow!("sidecar DNS resolver busy"))?;
        let host = host.to_owned();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if let Err(err) = std::thread::Builder::new()
            .name("olem-sidecar-dns".into())
            .spawn(move || {
                let result = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|a| a.collect::<Vec<_>>());
                RESOLVERS.fetch_sub(1, Ordering::AcqRel);
                let _ = tx.send(result);
            })
        {
            RESOLVERS.fetch_sub(1, Ordering::AcqRel);
            return Err(err.into());
        }
        rx.recv_timeout(remaining(deadline)?)
            .map_err(|_| anyhow::anyhow!("sidecar DNS deadline exceeded"))??
    };
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, remaining(deadline)?) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow::anyhow!(
        "could not connect to sidecar: {last_err:?}"
    ))
}

fn write_with_deadline(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(bytes) {
            Ok(0) => anyhow::bail!("sidecar connection closed during request"),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    remaining(deadline)?;
    Ok(())
}

struct DeadlineReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
    budget: usize,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        let limit = buf.len().min(self.budget.saturating_add(1));
        let n = match self.stream.read(&mut buf[..limit]) {
            Ok(n) => n,
            Err(e)
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                    && Instant::now() >= self.deadline =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "sidecar total deadline exceeded",
                ));
            }
            Err(e) => return Err(e),
        };
        if n > self.budget {
            return Err(io::Error::other(
                "sidecar HTTP response exceeded byte safety cap",
            ));
        }
        self.budget -= n;
        remaining(self.deadline)?;
        Ok(n)
    }
}

fn http_line(reader: &mut impl BufRead, budget: &mut usize) -> Result<String> {
    let mut line = Vec::new();
    reader
        .take(budget.saturating_add(1) as u64)
        .read_until(b'\n', &mut line)?;
    if line.len() > *budget {
        anyhow::bail!("sidecar HTTP headers exceeded byte safety cap");
    }
    *budget -= line.len();
    if !line.ends_with(b"\r\n") {
        anyhow::bail!("truncated or malformed sidecar HTTP line");
    }
    line.truncate(line.len() - 2);
    String::from_utf8(line).map_err(|_| anyhow::anyhow!("invalid sidecar HTTP header"))
}

fn http_status(line: &str) -> Result<u16> {
    let mut parts = line.split_whitespace();
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        anyhow::bail!("malformed sidecar HTTP status line");
    }
    parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or_else(|| anyhow::anyhow!("malformed sidecar HTTP status code"))
}

fn read_http_response_bounded(
    stream: &mut TcpStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<(u16, Vec<u8>)> {
    let mut reader = BufReader::new(DeadlineReader {
        stream,
        deadline,
        budget: max_bytes,
    });
    let mut header_budget = 64 * 1024;
    let (status, length, chunked) = loop {
        let status = http_status(&http_line(&mut reader, &mut header_budget)?)?;
        let mut length = None;
        let mut chunked = false;
        loop {
            let line = http_line(&mut reader, &mut header_budget)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("malformed sidecar HTTP header"))?;
            if name.eq_ignore_ascii_case("content-length") {
                let value = value.trim();
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    anyhow::bail!("invalid sidecar HTTP content length");
                }
                let n = value
                    .parse::<usize>()
                    .map_err(|_| anyhow::anyhow!("invalid sidecar HTTP content length"))?;
                if length.is_some_and(|old| old != n) || n > max_bytes {
                    anyhow::bail!("conflicting or oversized sidecar HTTP content length");
                }
                length = Some(n);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                    anyhow::bail!("unsupported sidecar HTTP transfer encoding");
                }
                chunked = true;
            }
        }
        if chunked && length.is_some() {
            anyhow::bail!("ambiguous sidecar HTTP framing");
        }
        if status == 101 {
            anyhow::bail!("sidecar HTTP protocol upgrade unsupported");
        }
        if status >= 200 {
            break (status, length, chunked);
        }
    };
    let mut body = Vec::new();
    if status == 204 || status == 304 {
        return Ok((status, body));
    }
    if chunked {
        loop {
            // Per-line cap: the chunk count is bounded by the reader's total byte budget, not the header budget.
            let line = http_line(&mut reader, &mut 1024)?;
            let size = line.split(';').next().unwrap_or("");
            if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                anyhow::bail!("invalid sidecar HTTP chunk size");
            }
            let size = usize::from_str_radix(size, 16)
                .map_err(|_| anyhow::anyhow!("invalid sidecar HTTP chunk size"))?;
            if size == 0 {
                loop {
                    let trailer = http_line(&mut reader, &mut header_budget)?;
                    if trailer.is_empty() {
                        break;
                    }
                    if !trailer.contains(':') {
                        anyhow::bail!("malformed sidecar HTTP trailer");
                    }
                }
                break;
            }
            if size > max_bytes.saturating_sub(body.len()) {
                anyhow::bail!("sidecar HTTP body exceeded byte safety cap");
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader.read_exact(&mut body[start..])?;
            let mut crlf = [0; 2];
            reader.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                anyhow::bail!("malformed sidecar HTTP chunk delimiter");
            }
        }
    } else if let Some(length) = length {
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader.read_to_end(&mut body)?;
    }
    remaining(deadline)?;
    Ok((status, body))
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

    fn read_fixture(raw: Vec<u8>, cap: usize) -> Result<(u16, Vec<u8>)> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(&raw);
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let result = read_http_response_bounded(&mut stream, cap, request_deadline(300).unwrap());
        let _ = release_tx.send(());
        drop(stream);
        server.join().unwrap();
        result
    }

    #[test]
    fn framed_http_finishes_without_eof_including_chunks_trailers_and_interim_responses() {
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=yes\r\no\r\n1\r\nk\r\n0\r\nX-End: done\r\n\r\n",
        ] {
            let (status, body) = read_fixture(raw.as_bytes().to_vec(), 4096).unwrap();
            assert_eq!(status, 200);
            assert_eq!(body, b"ok");
        }
    }

    #[test]
    fn http_rejects_incomplete_ambiguous_and_oversized_responses() {
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokXX0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999999999\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
        ] {
            assert!(
                read_fixture(raw.as_bytes().to_vec(), 4096).is_err(),
                "{raw}"
            );
        }
        assert!(
            read_fixture(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody".to_vec(),
                32
            )
            .is_err()
        );
        assert!(
            read_fixture(
                format!("HTTP/1.1 200 OK\r\nX-Huge: {}\r\n\r\n", "x".repeat(70_000)).into_bytes(),
                100_000
            )
            .is_err()
        );
    }

    #[test]
    fn continuously_arriving_body_cannot_extend_total_deadline() {
        for chunked in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let header = if chunked {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
                };
                stream.write_all(header.as_bytes()).unwrap();
                for _ in 0..100 {
                    if stream
                        .write_all(if chunked { b"1\r\nx\r\n" } else { b"x" })
                        .is_err()
                    {
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            });
            let mut stream = TcpStream::connect(addr).unwrap();
            let start = Instant::now();
            let result =
                read_http_response_bounded(&mut stream, 4096, request_deadline(200).unwrap());
            drop(stream);
            server.join().unwrap();
            assert!(result.is_err());
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn authorization_and_endpoint_errors_do_not_expose_secrets() {
        let cfg = SidecarConfig {
            endpoint: "http://127.0.0.1".into(),
            backend: SidecarBackend::OpenAiCompatible,
            model: "test".into(),
            api_key: Some("private-key\r\nInjected: yes".into()),
            timeout_ms: 200,
        };
        assert!(!format!("{cfg:?}").contains("private-key"));
        let error = post_chat_completion(&cfg, "", "", 1)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private-key"));
        for endpoint in [
            "http://user:private-key@localhost",
            "https://localhost/private-key",
            "http://localhost/\r\nprivate-key",
        ] {
            assert!(
                !parse_http_endpoint(endpoint)
                    .unwrap_err()
                    .to_string()
                    .contains("private-key")
            );
        }
    }

    fn reply_then_drain(reply: Vec<u8>) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(&reply);
            let mut sink = [0u8; 4096];
            while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
        });
        (endpoint, server)
    }

    fn fixture_cfg(endpoint: String, api_key: Option<&str>) -> SidecarConfig {
        SidecarConfig {
            endpoint,
            backend: SidecarBackend::OpenAiCompatible,
            model: "test".into(),
            api_key: api_key.map(str::to_owned),
            timeout_ms: 2_000,
        }
    }

    #[test]
    fn probe_judges_the_status_line_without_waiting_for_the_body() {
        for (status, expected) in [("200 OK", true), ("503 Service Unavailable", false)] {
            let (endpoint, server) = reply_then_drain(
                format!("HTTP/1.1 {status}\r\nContent-Length: 1000\r\n\r\n").into_bytes(),
            );
            assert_eq!(
                probe_sidecar_available(&fixture_cfg(endpoint, None)),
                expected,
                "{status}"
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn error_status_keeps_a_body_snippet_with_the_api_key_redacted() {
        let body = format!(
            r#"{{"error":"model missing for key sk-private {}"}}"#,
            "x".repeat(400)
        );
        let (endpoint, server) = reply_then_drain(
            format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        );
        let error = post_chat_completion(&fixture_cfg(endpoint, Some("sk-private")), "", "", 1)
            .unwrap_err()
            .to_string();
        server.join().unwrap();
        assert!(
            error.contains("HTTP 401: ") && error.contains("model missing"),
            "{error}"
        );
        assert!(!error.contains("sk-private"), "{error}");
        assert!(error.chars().count() < 300, "{error}");
    }

    #[test]
    fn many_chunks_are_bounded_by_the_response_cap_not_the_header_budget() {
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..2_000 {
            raw.extend_from_slice(format!("1;ext={}\r\nx\r\n", "e".repeat(40)).as_bytes());
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        assert!(raw.len() > 96 * 1024);
        let (status, body) = read_fixture(raw.clone(), 1024 * 1024).unwrap();
        assert_eq!((status, body), (200, vec![b'x'; 2_000]));
        assert!(read_fixture(raw, 64 * 1024).is_err());
    }

    #[test]
    fn draft_observes_prior_edits_and_following_symbols_use_merged_tree() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::write(root.join("file.rs"), "pub fn original() -> i32 { 1 }\n").unwrap();
        let (endpoint, captured, server) =
            spawn_mock_sidecar("pub fn merged() -> i32 { 3 }\n".into(), false);
        fs::write(
            root.join(".olem/config.toml"),
            format!("[sidecar]\nendpoint = \"{endpoint}\"\n"),
        )
        .unwrap();
        let response = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![
                    FileEdit::ReplaceSymbolBody {
                        path: "file.rs".into(),
                        symbol: "original".into(),
                        replacement: "pub fn preceding() -> i32 { 2 }".into(),
                    },
                    FileEdit::FastApplyDraft {
                        path: "file.rs".into(),
                        draft: "rename to merged and return 3".into(),
                    },
                    FileEdit::ReplaceSymbolBody {
                        path: "file.rs".into(),
                        symbol: "merged".into(),
                        replacement: "pub fn final_result() -> i32 { 4 }".into(),
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(response.edit_status, EditStatus::Committed, "{response:?}");
        let payloads = captured.lock();
        let prompt = payloads[0]["messages"][1]["content"].as_str().unwrap();
        assert!(prompt.contains("pub fn preceding() -> i32 { 2 }"));
        assert!(!prompt.contains("pub fn original()"));
        assert_eq!(
            fs::read_to_string(root.join("file.rs")).unwrap(),
            "pub fn final_result() -> i32 { 4 }\n"
        );
    }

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

    #[test]
    fn multiple_fast_apply_drafts_share_a_single_total_deadline() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join(".olem")).unwrap();
        for name in ["a.rs", "b.rs", "c.rs"] {
            fs::write(root.join("src").join(name), "pub fn f() -> i32 { 1 }\n").unwrap();
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                thread::sleep(Duration::from_millis(160));
                let body = serde_json::to_vec(&json!({
                    "choices": [{ "message": { "content": "pub fn f() -> i32 { 2 }\n" } }]
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
            }
        });

        fs::write(
            root.join(".olem/config.toml"),
            format!(
                "[sidecar]\nendpoint = \"http://{addr}\"\nbackend = \"vllm\"\nmodel = \"fast\"\ntimeout_ms = 260\n"
            ),
        )
        .unwrap();

        let started = Instant::now();
        let resp = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![
                    FileEdit::FastApplyDraft {
                        path: "src/a.rs".into(),
                        draft: "// 1".into(),
                    },
                    FileEdit::FastApplyDraft {
                        path: "src/b.rs".into(),
                        draft: "// 2".into(),
                    },
                    FileEdit::FastApplyDraft {
                        path: "src/c.rs".into(),
                        draft: "// 3".into(),
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let elapsed = started.elapsed();
        drop(server);

        assert_eq!(resp.edit_status, EditStatus::AbortedConflict);
        assert!(
            resp.error
                .as_deref()
                .unwrap_or("")
                .contains("deadline exceeded"),
            "expected shared deadline timeout error, got: {:?}",
            resp.error
        );
        assert!(
            elapsed < Duration::from_millis(700),
            "3 FastApplyDraft calls should share one 260ms deadline, not multiply it: elapsed={elapsed:?}"
        );
    }
}
