use anyhow::{Context, Result};
use olem_proto::SidecarBackend;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

const PROBE_TIMEOUT_MS: u64 = 150;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;
const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct SidecarConfig {
    pub endpoint: String,
    pub backend: SidecarBackend,
    pub model: String,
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
    /// Resolves optional local loopback sidecar config from env (`OLEM_SIDECAR_*`) or `.olem/config.toml`.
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
            return Some(Self {
                endpoint: trimmed.to_string(),
                backend: std::env::var("OLEM_SIDECAR_BACKEND")
                    .ok()
                    .map(|s| SidecarBackend::from_str_lossy(&s))
                    .unwrap_or(SidecarBackend::OpenAiCompatible),
                model: std::env::var("OLEM_SIDECAR_MODEL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "olem-fast-apply".to_string()),
                api_key: std::env::var("OLEM_SIDECAR_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
                timeout_ms: std::env::var("OLEM_SIDECAR_TIMEOUT_MS")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&v| v >= 200)
                    .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
            });
        }
        load_sidecar_from_olem_config(root)
    }
}

fn strip_toml_comment_quoted(line: &str) -> &str {
    let (mut in_s, mut in_d, mut esc) = (false, false, false);
    for (idx, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match ch {
            '\\' if in_d => esc = true,
            '"' if !in_s => in_d = !in_d,
            '\'' if !in_d => in_s = !in_s,
            '#' if !in_s && !in_d => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn load_sidecar_from_olem_config(root: &Path) -> Option<SidecarConfig> {
    let raw = fs::read_to_string(root.join(".olem/config.toml")).ok()?;
    let (mut in_sec, mut endpoint, mut backend, mut model, mut api_key, mut timeout_ms) = (
        false,
        None,
        SidecarBackend::OpenAiCompatible,
        "olem-fast-apply".to_string(),
        None,
        DEFAULT_REQUEST_TIMEOUT_MS,
    );
    for line in raw.lines() {
        let t = strip_toml_comment_quoted(line).trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            in_sec = t[1..t.len() - 1].trim() == "sidecar";
            continue;
        }
        if !in_sec {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            match k.trim() {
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

fn parse_loopback_endpoint(endpoint: &str) -> Result<(Vec<SocketAddr>, String, String)> {
    let trimmed = endpoint.trim();
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("invalid sidecar endpoint");
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("sidecar endpoint must use local http:// loopback URL"))?;
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') || rest.contains(['?', '#']) {
        anyhow::bail!("use a loopback sidecar base URL without credentials, query or fragment");
    }
    let parse_port = |raw: &str| {
        raw.parse::<u16>()
            .ok()
            .filter(|&port| port != 0 && raw.bytes().all(|b| b.is_ascii_digit()))
            .context("sidecar port must be a number from 1 to 65535")
    };
    let (host, port): (&str, u16) = if let Some(after_lbrack) = authority.strip_prefix('[') {
        let end = after_lbrack
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed IPv6 host in sidecar endpoint"))?;
        let h = &after_lbrack[..end];
        let p = match &after_lbrack[end + 1..] {
            "" => 80,
            suffix => parse_port(
                suffix
                    .strip_prefix(':')
                    .context("expected :port after IPv6 host")?,
            )?,
        };
        anyhow::ensure!(
            h.parse::<std::net::Ipv6Addr>().is_ok(),
            "expected an IPv6 address inside brackets"
        );
        (h, p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        anyhow::ensure!(
            !h.contains(':'),
            "use brackets for IPv6, for example http://[::1]:8000"
        );
        (h, parse_port(ps)?)
    } else {
        (authority, 80)
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !is_loopback {
        anyhow::bail!("sidecar endpoint must bind to loopback (127.0.0.1 / [::1] / localhost)");
    }
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()?
        .filter(|a| a.ip().is_loopback())
        .collect();
    // On Windows, `localhost` typically resolves `[::1]` before `127.0.0.1` and Winsock takes ~2s
    // to refuse a closed loopback port; prefer IPv4 first so local IPv4 sidecars connect immediately.
    if cfg!(windows) {
        addrs.sort_by_key(|a| !a.is_ipv4());
    }
    if addrs.is_empty() {
        anyhow::bail!("failed to resolve loopback address for sidecar");
    }
    Ok((addrs, authority.to_string(), base_path))
}

fn auth_header(cfg: &SidecarConfig) -> Result<String> {
    match cfg.api_key.as_deref().filter(|k| !k.is_empty()) {
        None => Ok(String::new()),
        Some(k) if k.bytes().any(|b| b.is_ascii_control()) => {
            anyhow::bail!("invalid sidecar api_key containing control bytes")
        }
        Some(k) => Ok(format!("Authorization: Bearer {k}\r\n")),
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "sidecar total deadline exceeded"))
}

fn connect_loopback(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream> {
    let mut last_err = None;
    for (idx, &addr) in addrs.iter().enumerate() {
        let rem = remaining(deadline)?;
        // When multiple loopback candidates exist (e.g. `127.0.0.1` and `[::1]`), cap non-final
        // attempts so a slow Windows SYN-retransmit refusal never starves the fallback address.
        let attempt_timeout = if idx + 1 < addrs.len() {
            rem.min(Duration::from_millis(75))
        } else {
            rem
        };
        match TcpStream::connect_timeout(&addr, attempt_timeout) {
            Ok(stream) => {
                let rem = remaining(deadline)?;
                stream.set_read_timeout(Some(rem))?;
                stream.set_write_timeout(Some(rem))?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow::anyhow!(
        "failed to connect to loopback sidecar: {last_err:?}"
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
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() >= self.deadline =>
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
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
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
            anyhow::ensure!(
                !name.is_empty()
                    && !name
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()),
                "malformed sidecar HTTP header name"
            );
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
            let line = http_line(&mut reader, &mut 1024)?;
            let size = line.split(';').next().unwrap_or("").trim();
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

pub fn probe_sidecar_available(cfg: &SidecarConfig) -> bool {
    (|| -> Result<bool> {
        let deadline = Instant::now() + Duration::from_millis(PROBE_TIMEOUT_MS);
        let (addrs, authority, base_path) = parse_loopback_endpoint(&cfg.endpoint)?;
        let mut stream = connect_loopback(&addrs, deadline)?;
        let auth = auth_header(cfg)?;
        let req = format!(
            "GET {base_path}/v1/models HTTP/1.1\r\nHost: {authority}\r\n{auth}Connection: close\r\n\r\n"
        );
        write_with_deadline(&mut stream, req.as_bytes(), deadline)?;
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

pub fn is_sidecar_active(root: &Path) -> bool {
    SidecarConfig::from_env_or_repo(root).is_some_and(|cfg| probe_sidecar_available(&cfg))
}

/// Builds an OpenAI-compatible `/v1/chat/completions` JSON payload with deterministic backend
/// parameters for `vllm`, `sglang`, `mlx`, `mindie`, or generic `openai_compatible`.
///
/// Note on vLLM compatibility: deprecated `use_beam_search` and unused `guided_decoding_backend`
/// are intentionally omitted so modern vLLM (>=0.6.3 / V1) does not reject requests with HTTP 400.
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
                obj.insert("repetition_penalty".into(), json!(1.0));
                obj.insert("top_k".into(), json!(-1));
            }
            SidecarBackend::Sglang => {
                obj.insert("top_k".into(), json!(-1));
                obj.insert("min_p".into(), json!(0.0));
            }
            SidecarBackend::Mlx => {
                obj.insert("repetition_penalty".into(), json!(1.0));
                obj.insert("repetition_context_size".into(), json!(20));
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

pub fn compute_request_deadline(cfg: &SidecarConfig) -> Result<Instant> {
    Instant::now()
        .checked_add(Duration::from_millis(cfg.timeout_ms.max(200)))
        .ok_or_else(|| anyhow::anyhow!("invalid sidecar timeout"))
}

pub fn post_chat_completion(
    cfg: &SidecarConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
) -> Result<String> {
    let deadline = compute_request_deadline(cfg)?;
    post_chat_completion_with_deadline(cfg, system_prompt, user_prompt, max_tokens, deadline)
}

pub fn post_chat_completion_with_deadline(
    cfg: &SidecarConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
    deadline: Instant,
) -> Result<String> {
    remaining(deadline)?;
    let (addrs, authority, base_path) = parse_loopback_endpoint(&cfg.endpoint)?;
    let auth = auth_header(cfg)?;
    let backend = cfg.backend.as_str();
    let mut stream = connect_loopback(&addrs, deadline).with_context(|| {
        format!("sidecar stage=connect backend={backend}; check the local service and port")
    })?;
    let body_bytes = serde_json::to_vec(&build_completion_payload(
        cfg,
        system_prompt,
        user_prompt,
        max_tokens,
    ))?;
    let header = format!(
        "POST {base_path}/v1/chat/completions HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth}Connection: close\r\n\r\n",
        body_bytes.len()
    );
    for bytes in [header.as_bytes(), body_bytes.as_slice()] {
        write_with_deadline(&mut stream, bytes, deadline)
            .with_context(|| format!("sidecar stage=write backend={backend}"))?;
    }

    let (status, body) = read_http_response_bounded(&mut stream, MAX_HTTP_RESPONSE_BYTES, deadline)
        .with_context(|| format!("sidecar stage=read backend={backend}"))?;
    anyhow::ensure!(status != 206, "sidecar returned HTTP 206 Partial Content");
    if !(200..300).contains(&status) {
        // A backend error can echo the entire prompt, including private source code.
        let hint = match status {
            401 | 403 => "check sidecar API credentials",
            404 => "check the base URL and model name",
            413 => "reduce the input size",
            429 => "retry later or check local capacity",
            _ => "check the sidecar service logs",
        };
        anyhow::bail!("sidecar stage=response backend={backend} HTTP {status}: {hint}");
    }
    let val: Value = serde_json::from_slice(&body).context("invalid JSON response from sidecar")?;
    if let Some(reason) = val.pointer("/choices/0/finish_reason")
        && reason.as_str() != Some("stop")
    {
        let label = match reason.as_str() {
            Some("length") => "length",
            Some("content_filter") => "content_filter",
            Some("tool_calls") => "tool_calls",
            _ => "unknown",
        };
        anyhow::bail!(
            "incomplete sidecar completion (finish_reason={label}), request a complete response"
        );
    }
    val.pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("sidecar response missing choices[0].message.content"))
}

pub fn merge_fast_apply_draft(
    cfg: &SidecarConfig,
    rel_path: &str,
    original: &str,
    draft: &str,
) -> Result<String> {
    let deadline = compute_request_deadline(cfg)?;
    merge_fast_apply_draft_with_deadline(cfg, rel_path, original, draft, deadline)
}

pub fn merge_fast_apply_draft_with_deadline(
    cfg: &SidecarConfig,
    rel_path: &str,
    original: &str,
    draft: &str,
    deadline: Instant,
) -> Result<String> {
    let sys = "You are a deterministic Fast Apply code merger. Apply the draft edit to the original file and output ONLY the complete merged file source with no prose.";
    let usr =
        format!("<file path=\"{rel_path}\">\n{original}\n</file>\n<draft>\n{draft}\n</draft>");
    let raw = post_chat_completion_with_deadline(cfg, sys, &usr, 8_192, deadline)?;
    let merged = if let Some(fenced) = raw.trim().strip_prefix("```") {
        let (_, body) = fenced
            .split_once('\n')
            .context("missing sidecar code block body")?;
        body.strip_suffix("```")
            .context("incomplete sidecar code block")?
            .to_owned()
    } else {
        raw
    };
    anyhow::ensure!(
        !merged.trim().is_empty(),
        "empty sidecar merge for '{rel_path}', use an explicit edit to clear a file"
    );
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use tempfile::tempdir;

    fn read_http_request(sock: &mut TcpStream) -> Vec<u8> {
        let mut reader = BufReader::new(sock);
        let mut raw = Vec::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
            raw.extend_from_slice(line.as_bytes());
            if line == "\r\n" {
                break;
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        body
    }

    fn read_fixture(raw: Vec<u8>, cap: usize) -> Result<(u16, Vec<u8>)> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(&raw);
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let result = read_http_response_bounded(
            &mut stream,
            cap,
            Instant::now() + Duration::from_millis(500),
        );
        let _ = release_tx.send(());
        drop(stream);
        server.join().unwrap();
        result
    }

    #[test]
    fn loopback_only_and_post_completion_supports_content_length_and_chunked() {
        assert!(parse_loopback_endpoint("http://example.com:8080").is_err());

        let json_body = r#"{"choices":[{"message":{"content":"```rust\nfn ok() {}\n```"}}]}"#;
        let part1 = &json_body[..25];
        let part2 = &json_body[25..];
        let chunked_resp = format!(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{part1}\r\n{:x}\r\n{part2}\r\n0\r\nX-End: ok\r\n\r\n",
            part1.len(),
            part2.len()
        );
        let length_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{json_body}",
            json_body.len()
        );

        for raw_resp in [length_resp, chunked_resp] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            let handle = std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let req_body = read_http_request(&mut sock);
                let parsed: Value = serde_json::from_slice(&req_body).unwrap();
                assert_eq!(parsed["do_sample"], json!(false));
                let _ = sock.write_all(raw_resp.as_bytes());
                let _ = sock.flush();
                // Keep socket open briefly to prove client completes without waiting for EOF.
                let _ = done_rx.recv_timeout(Duration::from_secs(2));
            });
            let cfg = SidecarConfig {
                endpoint: format!("http://{addr}"),
                backend: SidecarBackend::MindIe,
                model: "local".into(),
                api_key: None,
                timeout_ms: 2_000,
            };
            let merged = merge_fast_apply_draft(&cfg, "a.rs", "fn a() {}", "fn ok() {}").unwrap();
            let _ = done_tx.send(());
            assert_eq!(merged.trim(), "fn ok() {}");
            handle.join().unwrap();
        }
    }

    #[test]
    fn fragmented_http_success_must_not_publish_truncated_or_empty_merges() {
        for (content, reason, expected) in [
            ("fn partial() {}", "length", "finish_reason=length"),
            (
                "```rust\nfn partial() {}",
                "stop",
                "incomplete sidecar code block",
            ),
            ("```rust\n```", "stop", "empty sidecar merge"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let cfg = SidecarConfig {
                endpoint: format!("http://{}", listener.local_addr().unwrap()),
                backend: SidecarBackend::OpenAiCompatible,
                model: "local".into(),
                api_key: None,
                timeout_ms: 2_000,
            };
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                read_http_request(&mut socket);
                let body =
                    json!({"choices":[{"message":{"content":content},"finish_reason":reason}]})
                        .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                for (index, chunk) in response.as_bytes().chunks(7).enumerate() {
                    std::thread::sleep(Duration::from_millis((index % 3) as u64));
                    socket.write_all(chunk).unwrap();
                }
            });
            let error =
                merge_fast_apply_draft(&cfg, "a.rs", "fn original() {}", "update").unwrap_err();
            server.join().unwrap();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn reject_invalid_loopback_urls_before_sending_source() {
        for endpoint in [
            "http://[::1]typo",
            "http://[localhost]:8000",
            "http://127.0.0.1:0",
            "http://localhost:8000/base?token=private",
            "http://localhost:8000/base#fragment",
        ] {
            assert!(parse_loopback_endpoint(endpoint).is_err());
        }
        assert_eq!(
            parse_loopback_endpoint("http://[::1]:8000/base/")
                .unwrap()
                .2,
            "/base"
        );
    }

    #[test]
    fn error_responses_cannot_echo_prompts_or_credentials_into_diagnostics() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = SidecarConfig {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            backend: SidecarBackend::Mlx,
            model: "local".into(),
            api_key: Some("private-key".into()),
            timeout_ms: 2_000,
        };
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            read_http_request(&mut socket);
            let body = "private-key private-source another-user-secret";
            write!(
                socket,
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let err = post_chat_completion(&cfg, "sys", "private-source", 32).unwrap_err();
        server.join().unwrap();
        let message = format!("{err:#}");
        assert!(message.contains("HTTP 401") && message.contains("backend=mlx"));
        assert!(!message.contains("private") && !message.contains("another-user-secret"));
    }

    #[test]
    fn slow_fragments_share_one_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n")
            .unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..16 {
                std::thread::sleep(Duration::from_millis(25));
                if socket.write_all(b"x").is_err() {
                    break;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_millis(150);
        let err = read_http_response_bounded(&mut client, 4096, deadline).unwrap_err();
        drop(client);
        server.join().unwrap();
        let kind = err.downcast_ref::<io::Error>().unwrap().kind();
        assert!(
            matches!(kind, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock),
            "{err}"
        );
    }

    #[test]
    fn http_rejects_incomplete_ambiguous_and_oversized_responses() {
        for raw in [
            "HTTP/1.1 0200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length : 99\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokXX0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
        ] {
            assert!(
                read_fixture(raw.as_bytes().to_vec(), 4096).is_err(),
                "expected error for malformed HTTP fixture: {raw:?}"
            );
        }
    }

    #[test]
    fn backend_specific_completion_payloads_match_expected_fields() {
        let mk = |backend| {
            let cfg = SidecarConfig {
                endpoint: "http://127.0.0.1:8000".into(),
                backend,
                model: "m".into(),
                api_key: None,
                timeout_ms: 2_000,
            };
            build_completion_payload(&cfg, "sys", "usr", 512)
        };

        let vllm = mk(SidecarBackend::Vllm);
        assert_eq!(vllm["top_k"], json!(-1));
        assert_eq!(vllm["repetition_penalty"], json!(1.0));
        assert!(vllm.get("use_beam_search").is_none());
        assert!(vllm.get("guided_decoding_backend").is_none());

        let sglang = mk(SidecarBackend::Sglang);
        assert_eq!(sglang["top_k"], json!(-1));
        assert_eq!(sglang["min_p"], json!(0.0));

        let mlx = mk(SidecarBackend::Mlx);
        assert_eq!(mlx["repetition_penalty"], json!(1.0));
        assert_eq!(mlx["repetition_context_size"], json!(20));

        let mindie = mk(SidecarBackend::MindIe);
        assert_eq!(mindie["do_sample"], json!(false));
        assert_eq!(mindie["typical_p"], json!(1.0));
        assert_eq!(mindie["watermark"], json!(false));

        let generic = mk(SidecarBackend::OpenAiCompatible);
        assert!(generic.get("do_sample").is_none());
        assert!(generic.get("top_k").is_none());
        assert!(generic.get("repetition_penalty").is_none());
    }

    #[test]
    fn olem_config_toml_preserves_hash_inside_quoted_api_key() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".olem")).unwrap();
        fs::write(
            dir.path().join(".olem/config.toml"),
            "[sidecar]\nendpoint = \"http://127.0.0.1:8000\" # local server\nbackend = \"mindie\"\napi_key = \"sk-abc#123\"\n",
        )
        .unwrap();
        let cfg = load_sidecar_from_olem_config(dir.path()).unwrap();
        assert_eq!(cfg.endpoint, "http://127.0.0.1:8000");
        assert_eq!(cfg.backend, SidecarBackend::MindIe);
        assert_eq!(cfg.api_key.as_deref(), Some("sk-abc#123"));
    }
}
