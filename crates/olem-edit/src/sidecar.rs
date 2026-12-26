use anyhow::{Context, Result};
use olem_proto::SidecarBackend;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const PROBE_TIMEOUT_MS: u64 = 150;
const REMOTE_PROBE_TIMEOUT_MS: u64 = 1_500;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;
const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct SidecarConfig {
    pub endpoint: String,
    pub backend: SidecarBackend,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout_ms: u64,
    pub allow_remote: bool,
}

impl std::fmt::Debug for SidecarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarConfig")
            .field("backend", &self.backend)
            .field("timeout_ms", &self.timeout_ms)
            .field("allow_remote", &self.allow_remote)
            .finish_non_exhaustive()
    }
}

impl SidecarConfig {
    /// Resolves optional sidecar config from env (`OLEM_SIDECAR_*`), then `<repo>/.olem/config.toml`
    /// (loopback only), then the user-level `olem/config.toml` (may use remote `https://`).
    pub fn from_env_or_repo(root: &Path) -> Option<Self> {
        resolve_sidecar(
            root,
            &|key| std::env::var(key).ok(),
            &olem_proto::user_config_candidates(),
        )
    }
}

fn resolve_sidecar(
    root: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    user_candidates: &[PathBuf],
) -> Option<SidecarConfig> {
    if env("OLEM_SIDECAR_DISABLE")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return None;
    }
    if let Some(url) = env("OLEM_SIDECAR_URL") {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(SidecarConfig {
            endpoint: trimmed.to_string(),
            backend: env("OLEM_SIDECAR_BACKEND")
                .map(|s| SidecarBackend::from_str_lossy(&s))
                .unwrap_or(SidecarBackend::OpenAiCompatible),
            model: env("OLEM_SIDECAR_MODEL")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "olem-fast-apply".to_string()),
            api_key: env("OLEM_SIDECAR_API_KEY").filter(|s| !s.trim().is_empty()),
            timeout_ms: env("OLEM_SIDECAR_TIMEOUT_MS")
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&v| v >= 200)
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
            allow_remote: true,
        });
    }
    load_sidecar_from_config(&root.join(".olem/config.toml"), false).or_else(|| {
        user_candidates
            .iter()
            .find_map(|path| load_sidecar_from_config(path, true))
    })
}

fn load_sidecar_from_config(path: &Path, allow_remote: bool) -> Option<SidecarConfig> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            olem_proto::log_daemon_event(
                "warn",
                "sidecar_config_read_failed",
                &format!("path={} error={err}", path.display()),
            );
            return None;
        }
    };
    let mut endpoint = None;
    let mut backend = SidecarBackend::OpenAiCompatible;
    let mut model = "olem-fast-apply".to_string();
    let mut api_key = None;
    let mut timeout_ms = DEFAULT_REQUEST_TIMEOUT_MS;
    for (section, key, value) in olem_proto::toml_fields::settings(&raw) {
        if section != "sidecar" {
            continue;
        }
        let val = value.trim_matches('"').trim_matches('\'').trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "endpoint" | "url" => endpoint = Some(val.to_string()),
            "backend" => {
                if !matches!(
                    val.to_ascii_lowercase().as_str(),
                    "openai" | "openai_compatible" | "openai-compatible" | "ollama" | "lmstudio" | "vllm" | "sglang" | "mlx" | "mlx-lm" | "mlx_lm" | "mindie" | "mind_ie" | "morph" | "relace"
                ) {
                    olem_proto::log_daemon_event(
                        "warn",
                        "sidecar_config_unknown_backend",
                        &format!("path={} backend={val:?}; defaulting to OpenAiCompatible", path.display()),
                    );
                }
                backend = SidecarBackend::from_str_lossy(val);
            }
            "model" => model = val.to_string(),
            "api_key" => api_key = Some(val.to_string()),
            "timeout_ms" => match val.parse::<u64>() {
                Ok(ms) if ms >= 200 => timeout_ms = ms,
                _ => olem_proto::log_daemon_event(
                    "warn",
                    "sidecar_config_invalid_timeout",
                    &format!("path={} timeout_ms={val:?} (expected integer >= 200); using {DEFAULT_REQUEST_TIMEOUT_MS}ms", path.display()),
                ),
            },
            other => olem_proto::log_daemon_event(
                "warn",
                "sidecar_config_unknown_key",
                &format!("path={} key={other:?}", path.display()),
            ),
        }
    }
    endpoint.map(|ep| SidecarConfig {
        endpoint: ep,
        backend,
        model,
        api_key,
        timeout_ms,
        allow_remote,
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

enum SidecarTarget {
    Loopback {
        addrs: Vec<SocketAddr>,
        authority: String,
        base_path: String,
    },
    RemoteHttps {
        base_url: String,
    },
}

fn resolve_target(cfg: &SidecarConfig) -> Result<SidecarTarget> {
    let trimmed = cfg.endpoint.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        let (addrs, authority, base_path) = parse_loopback_endpoint(&cfg.endpoint)?;
        return Ok(SidecarTarget::Loopback {
            addrs,
            authority,
            base_path,
        });
    };
    anyhow::ensure!(
        cfg.allow_remote,
        "remote sidecar endpoints must be configured in ~/.config/olem/config.toml or OLEM_SIDECAR_URL, not in the repository"
    );
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("invalid sidecar endpoint");
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || rest.contains(['?', '#']) {
        anyhow::bail!("use a remote sidecar base URL without credentials, query or fragment");
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (h, suffix) = after
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed IPv6 host in sidecar endpoint"))?;
        let port = match suffix {
            "" => None,
            _ => Some(
                suffix
                    .strip_prefix(':')
                    .context("expected :port after IPv6 host")?,
            ),
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    anyhow::ensure!(
        !host.is_empty() && (authority.starts_with('[') || !host.contains(':')),
        "invalid sidecar endpoint host"
    );
    if let Some(port) = port {
        anyhow::ensure!(
            port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p != 0),
            "sidecar port must be a number from 1 to 65535"
        );
    }
    Ok(SidecarTarget::RemoteHttps {
        base_url: trimmed.trim_end_matches('/').to_string(),
    })
}

fn checked_api_key(cfg: &SidecarConfig) -> Result<Option<&str>> {
    match cfg.api_key.as_deref().filter(|k| !k.is_empty()) {
        Some(k) if k.bytes().any(|b| b.is_ascii_control()) => {
            anyhow::bail!("invalid sidecar api_key containing control bytes")
        }
        key => Ok(key),
    }
}

fn auth_header(cfg: &SidecarConfig) -> Result<String> {
    Ok(match checked_api_key(cfg)? {
        None => String::new(),
        Some(k) => format!("Authorization: Bearer {k}\r\n"),
    })
}

fn curl_config_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn curl_config_stdin(cfg: &SidecarConfig) -> Result<String> {
    Ok(match checked_api_key(cfg)? {
        None => String::new(),
        Some(k) => format!(
            "header = \"Authorization: Bearer {}\"\n",
            curl_config_escape(k)
        ),
    })
}

fn parse_curl_output(stdout: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = stdout
        .iter()
        .rposition(|&b| b == b'\n')
        .ok_or_else(|| anyhow::anyhow!("malformed sidecar transport output"))?;
    let (body, tail) = (&stdout[..split], &stdout[split + 1..]);
    let status = std::str::from_utf8(tail)
        .ok()
        .filter(|t| t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|t| t.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or_else(|| anyhow::anyhow!("malformed sidecar transport status"))?;
    Ok((status, body.to_vec()))
}

struct TempBodyFile(PathBuf);

impl TempBodyFile {
    fn create(body: &[u8]) -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "{}.json",
            olem_proto::next_unique_id("olem-sidecar")
        ));
        let mut file =
            olem_proto::git::create_private_file(&path).context("sidecar request temp file")?;
        let guard = Self(path);
        file.write_all(body).context("sidecar request temp file")?;
        Ok(guard)
    }
}

impl Drop for TempBodyFile {
    fn drop(&mut self) {
        if let Err(error) = olem_proto::remove_file_with_windows_retry(&self.0) {
            olem_proto::log_daemon_event(
                "warn",
                "sidecar_temp_cleanup",
                &format!("path={} error={error}", self.0.display()),
            );
        }
    }
}

fn curl_https(
    post: bool,
    url: &str,
    body: Option<&[u8]>,
    cfg: &SidecarConfig,
    deadline: Instant,
) -> Result<(u16, Vec<u8>)> {
    let rem = remaining(deadline)?;
    let backend = cfg.backend.as_str();
    let stdin = curl_config_stdin(cfg)?;
    let body_file = body.map(TempBodyFile::create).transpose()?;
    let mut args: Vec<String> = [
        "-q",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--max-time",
    ]
    .map(String::from)
    .into();
    args.push(format!("{:.3}", rem.as_secs_f64()));
    args.extend(["--write-out", "\n%{http_code}", "-K", "-"].map(String::from));
    if post {
        args.extend(["-X", "POST", "-H", "Content-Type: application/json"].map(String::from));
        if let Some(file) = &body_file {
            args.push("--data-binary".into());
            args.push(format!("@{}", file.0.display()));
        }
    }
    args.push(url.to_string());
    let out = olem_proto::run_command_bounded_sync_with_stdin(
        "curl",
        &args,
        &std::env::temp_dir(),
        &[],
        rem,
        MAX_HTTP_RESPONSE_BYTES,
        stdin.as_bytes(),
    )
    .map_err(|e| {
        e.context("sidecar stage=transport: `curl` is required for https sidecar endpoints")
    })?;
    drop(body_file);
    anyhow::ensure!(!out.timed_out, "sidecar total deadline exceeded");
    anyhow::ensure!(
        out.truncated_bytes == 0,
        "sidecar HTTP body exceeded byte safety cap"
    );
    anyhow::ensure!(
        out.success,
        "sidecar stage=transport backend={backend} curl exit {}",
        out.exit_code
    );
    parse_curl_output(&out.stdout)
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
        let (addrs, authority, base_path) = match resolve_target(cfg)? {
            SidecarTarget::RemoteHttps { base_url } => {
                let deadline = Instant::now() + Duration::from_millis(REMOTE_PROBE_TIMEOUT_MS);
                let (status, _) =
                    curl_https(false, &format!("{base_url}/v1/models"), None, cfg, deadline)?;
                return Ok((200..300).contains(&status));
            }
            SidecarTarget::Loopback {
                addrs,
                authority,
                base_path,
            } => (addrs, authority, base_path),
        };
        let deadline = Instant::now() + Duration::from_millis(PROBE_TIMEOUT_MS);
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
    let target = resolve_target(cfg)?;
    let backend = cfg.backend.as_str();
    let body_bytes = serde_json::to_vec(&build_completion_payload(
        cfg,
        system_prompt,
        user_prompt,
        max_tokens,
    ))?;
    let (status, body) = match target {
        SidecarTarget::Loopback {
            addrs,
            authority,
            base_path,
        } => {
            let auth = auth_header(cfg)?;
            let mut stream = connect_loopback(&addrs, deadline).with_context(|| {
                format!("sidecar stage=connect backend={backend}; check the local service and port")
            })?;
            let header = format!(
                "POST {base_path}/v1/chat/completions HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth}Connection: close\r\n\r\n",
                body_bytes.len()
            );
            for bytes in [header.as_bytes(), body_bytes.as_slice()] {
                write_with_deadline(&mut stream, bytes, deadline)
                    .with_context(|| format!("sidecar stage=write backend={backend}"))?;
            }
            read_http_response_bounded(&mut stream, MAX_HTTP_RESPONSE_BYTES, deadline)
                .with_context(|| format!("sidecar stage=read backend={backend}"))?
        }
        SidecarTarget::RemoteHttps { base_url } => curl_https(
            true,
            &format!("{base_url}/v1/chat/completions"),
            Some(&body_bytes),
            cfg,
            deadline,
        )?,
    };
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
                allow_remote: false,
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
                allow_remote: false,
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
            allow_remote: false,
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
                allow_remote: false,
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
        let cfg = load_sidecar_from_config(&dir.path().join(".olem/config.toml"), false).unwrap();
        assert_eq!(cfg.endpoint, "http://127.0.0.1:8000");
        assert_eq!(cfg.backend, SidecarBackend::MindIe);
        assert_eq!(cfg.api_key.as_deref(), Some("sk-abc#123"));
    }

    fn remote_cfg(endpoint: &str, allow_remote: bool) -> SidecarConfig {
        SidecarConfig {
            endpoint: endpoint.into(),
            backend: SidecarBackend::OpenAiCompatible,
            model: "m".into(),
            api_key: None,
            timeout_ms: 2_000,
            allow_remote,
        }
    }

    #[test]
    fn repo_level_https_endpoint_is_rejected_before_any_transport() {
        let cfg = remote_cfg("https://api.example.com", false);
        for err in [
            merge_fast_apply_draft(&cfg, "a.rs", "fn a() {}", "fn b() {}").unwrap_err(),
            post_chat_completion(&cfg, "sys", "usr", 8).unwrap_err(),
        ] {
            assert!(
                err.to_string()
                    .contains("must be configured in ~/.config/olem/config.toml"),
                "{err}"
            );
        }
        assert!(!probe_sidecar_available(&cfg));
        assert!(resolve_target(&remote_cfg("http://example.com", true)).is_err());
    }

    #[test]
    fn resolve_target_validates_remote_https_endpoints() {
        let Ok(SidecarTarget::RemoteHttps { base_url }) =
            resolve_target(&remote_cfg("https://api.example.com/base/", true))
        else {
            panic!("expected remote target");
        };
        assert_eq!(base_url, "https://api.example.com/base");
        assert!(resolve_target(&remote_cfg("https://[::1]:8443", true)).is_ok());
        for bad in [
            "https://user@host",
            "https://host/p?x=1",
            "https://host/p#f",
            "https://host:0",
            "https://host:99999",
            "https://host:",
            "https://",
            "https://:443",
            "https://ho st",
        ] {
            assert!(
                resolve_target(&remote_cfg(bad, true)).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    fn write_user_cfg(dir: &Path, endpoint: &str) -> PathBuf {
        let path = dir.join("olem/config.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("[sidecar]\nendpoint = \"{endpoint}\"\n")).unwrap();
        path
    }

    #[test]
    fn sidecar_resolution_order_is_env_then_repo_then_user() {
        let repo = tempdir().unwrap();
        let user = tempdir().unwrap();
        let user_cfg = write_user_cfg(user.path(), "https://user.example.com");
        let no_env = |_: &str| None;

        let cfg = resolve_sidecar(repo.path(), &no_env, std::slice::from_ref(&user_cfg)).unwrap();
        assert_eq!(cfg.endpoint, "https://user.example.com");
        assert!(cfg.allow_remote);

        fs::create_dir_all(repo.path().join(".olem")).unwrap();
        fs::write(
            repo.path().join(".olem/config.toml"),
            "[sidecar]\nendpoint = \"https://repo.example.com\"\n",
        )
        .unwrap();
        let cfg = resolve_sidecar(repo.path(), &no_env, std::slice::from_ref(&user_cfg)).unwrap();
        assert_eq!(cfg.endpoint, "https://repo.example.com");
        assert!(!cfg.allow_remote);

        let env =
            |k: &str| (k == "OLEM_SIDECAR_URL").then(|| "https://env.example.com".to_string());
        let cfg = resolve_sidecar(repo.path(), &env, std::slice::from_ref(&user_cfg)).unwrap();
        assert_eq!(cfg.endpoint, "https://env.example.com");
        assert!(cfg.allow_remote);

        let disabled = |k: &str| (k == "OLEM_SIDECAR_DISABLE").then(|| "1".to_string());
        assert!(resolve_sidecar(repo.path(), &disabled, &[user_cfg]).is_none());
    }

    #[test]
    fn curl_output_parser_splits_body_and_status() {
        assert_eq!(
            parse_curl_output(b"{\"a\":1}\n200").unwrap(),
            (200, b"{\"a\":1}".to_vec())
        );
        assert_eq!(
            parse_curl_output(b"line1\nline2\n\n404").unwrap(),
            (404, b"line1\nline2\n".to_vec())
        );
        assert_eq!(parse_curl_output(b"\n500").unwrap(), (500, Vec::new()));
        for bad in [
            &b"body"[..],
            b"body\n",
            b"body\nabc",
            b"body\n20",
            b"body\n000",
            b"body\n2000",
        ] {
            assert!(parse_curl_output(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn curl_config_escapes_and_rejects_unsafe_api_keys() {
        assert_eq!(curl_config_escape(r#"a\b"c"#), r#"a\\b\"c"#);
        let mut cfg = remote_cfg("https://h", true);
        assert_eq!(curl_config_stdin(&cfg).unwrap(), "");
        cfg.api_key = Some(r#"k"1\"#.into());
        assert_eq!(
            curl_config_stdin(&cfg).unwrap(),
            "header = \"Authorization: Bearer k\\\"1\\\\\"\n"
        );
        cfg.api_key = Some("bad\nkey".into());
        assert!(curl_config_stdin(&cfg).is_err());
    }
}
