use anyhow::{Context, Result, bail};
use olem_host::installer::{install_checked_binary, managed::Inventory, migration};
use olem_host::{GlobalHostPaths, detect_host_statuses, find_executable_in_path};
use olem_proto::{OlemMode, TempDirGuard};
use serde::Serialize;
use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const DEFAULT_REPO: &str = "SuperGness/olem";

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub repo: String,
    pub version: String,
    pub binary: Option<PathBuf>,
    pub from_archive: Option<PathBuf>,
    pub sha256_file: Option<PathBuf>,
    pub check_only: bool,
    pub force: bool,
    pub no_refresh: bool,
    pub mode_override: Option<OlemMode>,
    pub dry_run: bool,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostRefreshOutcome {
    pub host: String,
    pub mode: String,
    pub refreshed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateReport {
    pub status: String,
    pub current_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    pub install_origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refreshed_hosts: Vec<HostRefreshOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_command: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOrigin {
    Standalone,
    Homebrew,
    Npm,
    Npx,
    CargoDevBuild,
}

impl InstallOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Homebrew => "homebrew",
            Self::Npm => "npm",
            Self::Npx => "npx",
            Self::CargoDevBuild => "cargo_dev_build",
        }
    }

    pub fn upgrade_hint(self) -> Option<&'static str> {
        match self {
            Self::Standalone => None,
            Self::Homebrew => Some("brew upgrade olem"),
            Self::Npm => Some("npm install -g @olemer/cli@latest"),
            Self::Npx => Some("npx -y @olemer/cli@latest setup"),
            Self::CargoDevBuild => Some("cargo build --release -p olem-cli"),
        }
    }
}

/// Classifies how the target `olem` binary was installed by checking both raw and canonical paths.
pub fn classify_install_origin(raw_path: &Path, canonical_path: &Path) -> InstallOrigin {
    let check_one = |p: &Path| -> Option<InstallOrigin> {
        let norm = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if norm.contains("/cellar/") || norm.contains("/homebrew/") || norm.contains("/linuxbrew/")
        {
            return Some(InstallOrigin::Homebrew);
        }
        if norm.contains("/_npx/") || norm.contains("/npx-") || norm.contains("/npm-cache/") {
            return Some(InstallOrigin::Npx);
        }
        if norm.contains("/node_modules/") || norm.contains("/@olemer/") {
            return Some(InstallOrigin::Npm);
        }
        if norm.contains("/target/debug/") || norm.contains("/target/release/") {
            return Some(InstallOrigin::CargoDevBuild);
        }
        None
    };

    check_one(canonical_path)
        .or_else(|| check_one(raw_path))
        .unwrap_or(InstallOrigin::Standalone)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let without_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
        if without_v.is_empty()
            || without_v.contains('/')
            || without_v.contains('\\')
            || without_v.contains("..")
            || without_v.contains('?')
            || without_v.contains('#')
            || without_v.chars().any(char::is_whitespace)
        {
            bail!("invalid semantic version '{raw}'");
        }
        let without_build = without_v.split('+').next().unwrap_or(without_v);
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => {
                if p.is_empty()
                    || !p
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')
                {
                    bail!("invalid pre-release identifier in version '{raw}'");
                }
                (c, Some(p.to_string()))
            }
            None => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            bail!("invalid semantic version '{raw}' (expected X.Y.Z or vX.Y.Z)");
        }
        let major = parts[0]
            .parse::<u64>()
            .with_context(|| format!("invalid major version in '{raw}'"))?;
        let minor = parts[1]
            .parse::<u64>()
            .with_context(|| format!("invalid minor version in '{raw}'"))?;
        let patch = parts[2]
            .parse::<u64>()
            .with_context(|| format!("invalid patch version in '{raw}'"))?;
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    pub fn tag(&self) -> String {
        format!("v{self}")
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

pub fn validate_repo_slug(repo: &str) -> Result<&str> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        bail!("invalid GitHub repository '{repo}' (expected owner/repo)");
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        bail!("invalid GitHub repository '{repo}' (expected owner/repo)");
    }
    Ok(trimmed)
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (avoids external crate & OS hash-tool variance).
pub struct Sha256 {
    state: [u32; 8],
    total_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    const INIT: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    pub fn new() -> Self {
        Self {
            state: Self::INIT,
            total_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        let (blocks, tail) = data.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }
        self.buf[..tail.len()].copy_from_slice(tail);
        self.buf_len = tail.len();
    }

    pub fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (slot, delta) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut reader =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

pub fn parse_sha256_checksum(raw: &str) -> Result<String> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    let token = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches('*')
        .to_ascii_lowercase();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid SHA-256 checksum file content (expected 64 hex characters)");
    }
    Ok(token)
}

pub fn release_triple() -> Result<&'static str> {
    let os = std::env::consts::OS;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut arch = std::env::consts::ARCH;

    // On Apple Silicon running inside x86_64 Rosetta, prefer native arm64 binary
    #[cfg(target_os = "macos")]
    if arch == "x86_64"
        && let Ok(out) = Command::new("sysctl")
            .args(["-n", "hw.optional.arm64"])
            .output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() == "1"
    {
        arch = "aarch64";
    }

    Ok(match (os, arch) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("windows", "aarch64") => "aarch64-pc-windows-msvc",
        _ => bail!(
            "unsupported platform {os}-{arch} for prebuilt updates; build from source with `cargo build --release -p olem-cli`"
        ),
    })
}

fn extract_tag_from_redirect_url(url: &str) -> Option<String> {
    let clean = url.trim().split(['?', '#']).next()?.trim_end_matches('/');
    let (_, after) = clean.rsplit_once("/releases/tag/")?;
    if after.is_empty() || after.contains('/') {
        return None;
    }
    Some(after.to_string())
}

fn find_tool_executable_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&path)
        .map(|dir| dir.join(&file))
        .find(|p| olem_proto::proc_exec::is_executable_file(p))
}

/// Curl cannot rewind a pipe between attempts. Start each GET with fresh
/// pipes so a 503 body or a partial response never prefixes the next one.
/// The command appends a newline and the three-digit HTTP status with -w.
pub fn run_release_curl(
    cmd: &mut Command,
    wall_secs: u64,
    limit: usize,
    stdin: Option<Vec<u8>>,
    mut retries: u8,
) -> Result<(u16, olem_proto::proc_exec::BoundedOutput)> {
    use std::time::{Duration, Instant};
    let budget = Duration::from_secs(wall_secs);
    let start = Instant::now();
    cmd.env_remove("GH_TOKEN").env_remove("GITHUB_TOKEN");
    loop {
        let mut out = olem_proto::proc_exec::run_bounded(
            cmd,
            budget.saturating_sub(start.elapsed()),
            limit.saturating_add(4),
            stdin.clone(),
        )?;
        let mut status = 0;
        if !out.timed_out
            && out.truncated_bytes == 0
            && let Some((body, trailer)) = out.stdout.split_last_chunk::<4>()
            && trailer[0] == b'\n'
            && trailer[1..].iter().all(u8::is_ascii_digit)
        {
            status = trailer[1..]
                .iter()
                .fold(0, |n, b| n * 10 + u16::from(b - b'0'));
            out.stdout.truncate(body.len());
        }
        let transient = out.exit_code == 28
            || ((out.success || out.exit_code == 22)
                && matches!(status, 408 | 429 | 500 | 502 | 503 | 504 | 522 | 524));
        let delay = Duration::from_secs(1);
        if !transient
            || out.timed_out
            || out.truncated_bytes != 0
            || retries == 0
            || budget.saturating_sub(start.elapsed()) <= delay
        {
            return Ok((status, out));
        }
        retries -= 1;
        std::thread::sleep(delay);
    }
}

fn github_auth_token() -> Option<String> {
    std::env::var("GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GH_TOKEN").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_latest_release_tag(repo: &str) -> Result<SemVer> {
    let latest_url = format!("https://github.com/{repo}/releases/latest");
    let mut redirect_err: Option<String> = None;

    // 1. Prefer redirect URL resolution — avoids GitHub REST API 60 req/hr unauthenticated rate limit.
    if let Some(curl) = find_tool_executable_in_path("curl") {
        let mut cmd = Command::new(&curl);
        cmd.args([
            "-q",
            "-fsSLI",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "12",
            "-o",
            dev_null_path(),
            "-w",
            r"%{url_effective}\n%{http_code}",
            &latest_url,
        ]);
        match run_release_curl(&mut cmd, 40, 64 * 1024, None, 2) {
            Ok((200, o)) if !o.timed_out && o.success && o.truncated_bytes == 0 => {
                let effective = String::from_utf8_lossy(&o.stdout);
                if let Some(tag) = extract_tag_from_redirect_url(&effective) {
                    return SemVer::parse(&tag).with_context(|| {
                        format!("unexpected latest release tag '{tag}' from {effective}")
                    });
                }
                redirect_err = Some(format!(
                    "redirect landed on '{}' without a release tag",
                    effective.trim()
                ));
            }
            Ok((code, o)) => {
                redirect_err = Some(format!(
                    "HTTP {code}, exit {}: {}",
                    o.exit_code,
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
            }
            Err(e) => {
                redirect_err = Some(e.to_string());
            }
        }
    } else if let Some(wget) = find_tool_executable_in_path("wget") {
        let mut cmd = Command::new(&wget);
        cmd.args([
            "--server-response",
            "--https-only",
            "--max-redirect=5",
            "--timeout=15",
            "--tries=2",
            "-O",
            dev_null_path(),
            &latest_url,
        ]);
        olem_proto::configure_no_window_std(&mut cmd, false);
        if let Ok(o) = olem_proto::proc_exec::run_bounded(
            &mut cmd,
            std::time::Duration::from_secs(40),
            64 * 1024,
            None,
        ) && !o.timed_out
            && o.success
        {
            let stderr = String::from_utf8_lossy(&o.stderr);
            if let Some(loc) = stderr
                .lines()
                .filter_map(|l| l.trim().strip_prefix("Location:"))
                .next_back()
                && let Some(tag) = extract_tag_from_redirect_url(loc)
            {
                return SemVer::parse(&tag);
            }
        }
    }

    // 2. Fallback: GitHub REST API (supports GITHUB_TOKEN / GH_TOKEN securely via curl stdin config).
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let body = fetch_release(&api_url, Fetch::Latest).with_context(|| match redirect_err {
        Some(ref re) if !re.is_empty() => {
            format!("failed to resolve latest release for {repo} (redirect check: {re})")
        }
        _ => format!("failed to resolve latest release for {repo}"),
    })?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&body).context("GitHub releases API returned invalid JSON")?;
    if let Some(tag) = parsed.get("tag_name").and_then(|v| v.as_str()) {
        return SemVer::parse(tag)
            .with_context(|| format!("invalid tag_name '{tag}' returned by GitHub API"));
    }
    if let Some(msg) = parsed.get("message").and_then(|v| v.as_str()) {
        bail!("GitHub releases API error for {repo}: {msg}");
    }
    bail!("no published release found for {repo}")
}

fn dev_null_path() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

enum Fetch<'a> {
    Latest,
    Asset(&'a Path),
}

/// API responses go to stdout. Release assets stream directly to a temporary file.
fn fetch_release(url: &str, request: Fetch<'_>) -> Result<Vec<u8>> {
    let dest = match request {
        Fetch::Asset(path) => Some(path),
        Fetch::Latest => None,
    };
    let accept = "application/vnd.github+json";
    let is_asset = dest.is_some();
    let wall_secs: u64 = if is_asset { 210 } else { 45 };
    let max_bytes = if is_asset {
        64 * 1024
    } else {
        4 * 1024 * 1024
    };
    let timeout = if is_asset { "180" } else { "12" };
    let connect_timeout = if is_asset { "15" } else { "10" };
    // 3 attempts + two 1s sleeps must finish before the outer wall timeout.
    #[cfg(windows)]
    let ps_timeout = (wall_secs - 12) / 3;
    let token = github_auth_token();
    let stdin_token = match token {
        Some(secret) => {
            anyhow::ensure!(
                !secret.contains(['\r', '\n']),
                "GitHub auth token must not contain CR/LF characters"
            );
            let escaped = secret.replace('\\', "\\\\").replace('"', "\\\"");
            Some(format!("header = \"Authorization: Bearer {escaped}\"\n").into_bytes())
        }
        None => None,
    };

    let curl_error = if let Some(curl) = find_tool_executable_in_path("curl") {
        let mut cmd = Command::new(curl);
        cmd.args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            connect_timeout,
            "--max-time",
            timeout,
            "--write-out",
            r"\n%{http_code}",
            "-H",
            concat!("User-Agent: olem/", env!("CARGO_PKG_VERSION")),
        ]);
        if let Some(path) = dest {
            cmd.arg("-o").arg(path);
        } else {
            cmd.args(["-H", &format!("Accept: {accept}")]);
        }
        if stdin_token.is_some() {
            cmd.args(["-K", "-"]);
        }
        cmd.arg(url);
        match run_release_curl(
            &mut cmd,
            wall_secs,
            max_bytes,
            stdin_token,
            if is_asset { 3 } else { 2 },
        ) {
            Ok((status, out)) => {
                let body = checked_download(out, "curl", url, wall_secs, max_bytes)?;
                anyhow::ensure!(
                    status == 200,
                    "stage=release_http HTTP {status} fetching {url}"
                );
                return Ok(body);
            }
            Err(err) => Some(err),
        }
    } else {
        None
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let Some(wget) = find_tool_executable_in_path("wget") else {
            return Err(curl_error.unwrap_or_else(|| {
                anyhow::anyhow!("neither 'curl' nor 'wget' was found in PATH")
            }))
            .with_context(|| format!("failed to run a downloader for {url}"));
        };
        let mut cmd = Command::new(wget);
        cmd.args([
            "-q",
            "--https-only",
            if is_asset { "--timeout=30" } else { "--timeout=15" },
        ]);
        cmd.arg(format!("--header=User-Agent: olem/{}", env!("CARGO_PKG_VERSION")));
        if let Some(path) = dest {
            cmd.args(["--tries=3", "-O"]).arg(path);
        } else {
            cmd.args([
                "--tries=2",
                "-O",
                "-",
                &format!("--header=Accept: {accept}"),
            ]);
        }
        cmd.arg(url);
        cmd
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut script = format!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
             $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; \
             $h = @{{ 'User-Agent' = 'olem/{}' }}; ",
            env!("CARGO_PKG_VERSION")
        );
        // Never send GitHub credentials on asset downloads (dest.is_some()), because
        // PowerShell 5.1 forwards Authorization headers across cross-origin redirects
        // to signed storage URLs.
        if dest.is_none() {
            script.push_str(
                "if ($env:GITHUB_TOKEN) { $h['Authorization'] = 'Bearer ' + $env:GITHUB_TOKEN } \
                 elseif ($env:GH_TOKEN) { $h['Authorization'] = 'Bearer ' + $env:GH_TOKEN }; ",
            );
        }
        let request = format!(
            "Invoke-WebRequest -Uri '{}' -Headers $h -UseBasicParsing -TimeoutSec {ps_timeout}",
            url.replace('\'', "''")
        );
        let inner = if let Some(path) = dest {
            format!(
                "$r = {request} -OutFile '{}' -PassThru; \
                 if ($r.BaseResponse.ResponseUri.Scheme -ne 'https') {{ throw 'non-HTTPS redirect blocked' }}",
                path.to_string_lossy().replace('\'', "''")
            )
        } else {
            format!(
                "$h['Accept'] = '{accept}'; \
                 $r = {request}; \
                 if ($r.BaseResponse.ResponseUri.Scheme -ne 'https') {{ throw 'non-HTTPS redirect blocked' }}; \
                 $r.Content"
            )
        };
        script.push_str(&format!(
            "for ($try = 1; $try -le 3; $try++) {{ try {{ {inner}; exit 0 }} catch {{ if ($try -eq 3) {{ throw }}; Start-Sleep -Seconds 1 }} }}"
        ));
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &script]);
        cmd
    };
    let output = olem_proto::proc_exec::run_bounded(
        &mut cmd,
        std::time::Duration::from_secs(wall_secs),
        max_bytes,
        None,
    )
    .with_context(|| match curl_error {
        Some(error) => format!("failed to run a downloader for {url} after curl failed: {error}"),
        None => format!("failed to run a downloader for {url}"),
    })?;
    checked_download(
        output,
        &cmd.get_program().to_string_lossy(),
        url,
        wall_secs,
        max_bytes,
    )
}

fn checked_download(
    output: olem_proto::proc_exec::BoundedOutput,
    agent: &str,
    url: &str,
    wall_secs: u64,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if output.timed_out {
        bail!("{agent} timed out after {wall_secs}s fetching {url}");
    }
    if output.truncated_bytes > 0 {
        bail!(
            "{agent} response for {url} exceeded {max_bytes} bytes (truncated {} bytes)",
            output.truncated_bytes
        );
    }
    if !output.success {
        bail!(
            "{agent} failed to fetch {url} (exit {}): {}",
            output.exit_code,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn find_tar_bin() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        // Prefer Windows built-in bsdtar (`%SystemRoot%\System32\tar.exe`) over GNU tar from
        // Git/MSYS2, which misinterprets `C:\...` drive letters as remote host specs.
        for key in ["SystemRoot", "WINDIR"] {
            if let Some(root) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                let sys_tar = PathBuf::from(root).join("System32").join("tar.exe");
                if sys_tar.is_file() {
                    return Some(sys_tar);
                }
            }
        }
        let default_sys_tar = PathBuf::from(r"C:\Windows\System32\tar.exe");
        if default_sys_tar.is_file() {
            return Some(default_sys_tar);
        }
    }
    find_executable_in_path("tar")
}

fn extract_archive(archive: &Path, extract_dir: &Path) -> Result<()> {
    fs::create_dir_all(extract_dir)?;
    let zip = archive
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));
    if let Some(tar) = find_tar_bin() {
        let mut cmd = Command::new(tar);
        cmd.arg(if zip { "-xf" } else { "-xzf" })
            .arg(archive)
            .arg("-C")
            .arg(extract_dir);
        olem_proto::configure_no_window_std(&mut cmd, false);
        match olem_proto::proc_exec::run_bounded(
            &mut cmd,
            std::time::Duration::from_secs(60),
            1024 * 1024,
            None,
        ) {
            Ok(out) if !out.timed_out && out.success => return Ok(()),
            Ok(out) if !zip && out.timed_out => bail!("tar extraction timed out after 60s"),
            Ok(out) if !zip => bail!(
                "tar extraction failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(err) if !zip => return Err(err).context("failed to spawn tar"),
            _ => {}
        }
    } else if !zip {
        bail!("required command 'tar' was not found in PATH");
    }
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &format!(
            "$ErrorActionPreference = 'Stop'; Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            archive.to_string_lossy().replace('\'', "''"),
            extract_dir.to_string_lossy().replace('\'', "''")
        )]);
        cmd
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut cmd = Command::new(find_executable_in_path("unzip").context(
            "unable to extract .zip archive (install 'unzip' or provide a .tar.gz archive)",
        )?);
        cmd.args(["-qq", "-o"])
            .arg(archive)
            .arg("-d")
            .arg(extract_dir);
        cmd
    };
    olem_proto::configure_no_window_std(&mut cmd, false);
    let out = olem_proto::proc_exec::run_bounded(
        &mut cmd,
        std::time::Duration::from_secs(60),
        1024 * 1024,
        None,
    )
    .context("failed to run zip extractor")?;
    anyhow::ensure!(!out.timed_out, "zip extraction timed out after 60s");
    anyhow::ensure!(
        out.success,
        "zip extraction failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

fn find_extracted_binary(extract_dir: &Path, bin_name: &str) -> Result<PathBuf> {
    let mut stack = vec![(extract_dir.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let binary = dir.join(bin_name);
        if fs::symlink_metadata(&binary).is_ok_and(|m| m.is_file() && m.len() > 0) {
            return Ok(binary);
        }
        if depth < 4 {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    stack.push((entry.path(), depth + 1));
                }
            }
        }
    }
    bail!("extracted archive did not contain a valid '{bin_name}' executable")
}

/// Probes that `dest_dir` is writable BEFORE downloading a remote release archive.
fn probe_dir_writable(dest_dir: &Path) -> Result<()> {
    match TempDirGuard::new_in(dest_dir, ".olem-write-probe") {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(windows)]
            let hint = "Run your terminal as Administrator";
            #[cfg(not(windows))]
            let hint = "Re-run with elevated permissions (e.g. sudo)";
            bail!(
                "permission denied writing to '{}'. {hint} or specify a writable path via `--binary`.",
                dest_dir.display()
            );
        }
        Err(err) => Err(err)
            .with_context(|| format!("cannot write to target directory '{}'", dest_dir.display())),
    }
}

/// Executes `<bin> --version` to verify architecture, dynamic linking, and integrity before swapping.
fn verify_staged_binary(staged_bin: &Path, expected: Option<&SemVer>) -> Result<Option<SemVer>> {
    #[cfg(target_os = "macos")]
    if let Some(xattr) = find_executable_in_path("xattr") {
        let _ = Command::new(xattr)
            .args(["-d", "com.apple.quarantine"])
            .arg(staged_bin)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let mut cmd = Command::new(staged_bin);
    cmd.arg("--version");
    olem_proto::configure_no_window_std(&mut cmd, false);
    let out = olem_proto::proc_exec::run_bounded(
        &mut cmd,
        std::time::Duration::from_secs(15),
        256 * 1024,
        None,
    )
    .with_context(|| {
        format!(
            "downloaded binary '{}' failed to execute (wrong architecture or incompatible OS libraries)",
            staged_bin.display()
        )
    })?;
    anyhow::ensure!(
        !out.timed_out,
        "downloaded binary '{}' timed out during `--version` check",
        staged_bin.display()
    );
    if !out.success {
        bail!(
            "downloaded binary failed `--version` check (exit {}): {}",
            out.exit_code,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = stdout
        .split_whitespace()
        .last()
        .and_then(|tok| SemVer::parse(tok).ok());
    if let Some(expected) = expected {
        let found = parsed.as_ref().with_context(|| {
            format!("downloaded binary did not report a valid version, expected {expected}")
        })?;
        anyhow::ensure!(
            found == expected,
            "release version mismatch: expected {expected}, downloaded binary reports {found}"
        );
    }
    Ok(parsed)
}

fn refresh_error(binary: &Path, args: &[&str], dry_run: bool) -> Option<String> {
    if dry_run {
        return None;
    }
    let mut cmd = Command::new(binary);
    olem_proto::configure_no_window_std(&mut cmd, false);
    if let Some(dir) = binary.parent() {
        cmd.env("OLEM_INSTALL_DIR", dir);
    }
    match olem_proto::proc_exec::run_bounded(
        cmd.arg("setup").args(args).arg("--binary").arg(binary),
        std::time::Duration::from_secs(60),
        1024 * 1024,
        None,
    ) {
        Ok(out) if out.timed_out => Some("timed out after 60s".into()),
        Ok(out) if out.success => None,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Some(if stderr.trim().is_empty() {
                format!("exit status {}", out.exit_code)
            } else {
                stderr.trim().to_owned()
            })
        }
        Err(err) => Some(err.to_string()),
    }
}

fn refresh_configured_hosts(report: &mut UpdateReport, binary: &Path, opts: &UpdateOptions) {
    if opts.no_refresh {
        return;
    }
    let paths = match GlobalHostPaths::from_env() {
        Ok(paths) => paths,
        Err(err) => {
            report
                .notes
                .push(format!("Could not check host configuration: {err:#}"));
            return;
        }
    };
    // The replacement binary supplies the templates. Limit setup to the same
    // managed installations and DSH profiles as a package-manager migration.
    for host in migration::HOSTS {
        let item = match migration::Candidate::detect(&paths, None, host, binary, None) {
            Ok(Some(item)) => item,
            Ok(None) => continue,
            Err(err) => {
                report.notes.push(format!("{}: {err:#}", host.as_str()));
                continue;
            }
        };
        let mode = opts.mode_override.unwrap_or(item.mode).as_str().to_owned();
        let args = ["--host", host.as_str(), "--mode", &mode];
        let error = if item.dsh_profiles.is_empty() {
            refresh_error(binary, &args, opts.dry_run)
        } else {
            item.dsh_profiles.iter().find_map(|name| {
                let mut args = args.to_vec();
                args.extend(["--dsh-profile", name]);
                refresh_error(binary, &args, opts.dry_run)
            })
        };
        report.refreshed_hosts.push(HostRefreshOutcome {
            host: host.as_str().to_owned(),
            mode,
            refreshed: !opts.dry_run && error.is_none(),
            error,
        });
    }
    let inventory = match Inventory::load(&paths) {
        Ok(inventory) => inventory,
        Err(err) => {
            report.notes.push(format!(
                "Could not check global host registrations: {err:#}"
            ));
            return;
        }
    };
    if inventory.targets().is_empty() {
        return;
    }
    // The new binary owns the updated templates. Refresh all registered owners together.
    let mut args = vec!["--refresh-managed", "--json"];
    if let Some(mode) = opts.mode_override {
        args.extend(["--mode", mode.as_str()]);
    }
    let error = refresh_error(binary, &args, opts.dry_run);
    for (id, target) in inventory.targets() {
        report.refreshed_hosts.push(HostRefreshOutcome {
            host: id.clone(),
            mode: opts.mode_override.unwrap_or(target.mode).as_str().into(),
            refreshed: !opts.dry_run && error.is_none(),
            error: error.clone(),
        });
    }
}

fn outdated_host_notes(gpaths: &GlobalHostPaths, cur_ver: &str) -> Vec<String> {
    let mut notes = Vec::new();
    for h in detect_host_statuses(gpaths) {
        if h.configured && h.configured_version.as_deref() != Some(cur_ver) {
            notes.push(format!(
                "Host '{}' managed rules are at v{} (binary is v{}); run `olem setup --host {}` to refresh.",
                h.id,
                h.configured_version.as_deref().unwrap_or("legacy"),
                cur_ver,
                h.id
            ));
        }
    }
    match Inventory::load(gpaths) {
        Ok(inventory) => {
            for (id, target) in inventory.targets() {
                if target.version != cur_ver {
                    notes.push(format!("Host {id} was configured with Olem v{} (binary is v{cur_ver}). Run `olem setup` to refresh it.", target.version));
                }
            }
        }
        Err(err) => notes.push(format!(
            "Could not check global host registrations: {err:#}"
        )),
    }
    notes
}

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    run_update_with_download(opts, |url, file, sha_url, sha| {
        fetch_release(url, Fetch::Asset(file))?;
        fetch_release(sha_url, Fetch::Asset(sha))?;
        Ok(())
    })
}

/// Desktop 自行下载发布文件，校验、解压和安装仍与 CLI 共用。
pub fn run_update_with_download(
    opts: &UpdateOptions,
    download: impl FnOnce(&str, &Path, &str, &Path) -> Result<()>,
) -> Result<UpdateReport> {
    let current = SemVer::parse(env!("CARGO_PKG_VERSION"))?;
    let raw = match &opts.binary {
        Some(path) => path.clone(),
        None => std::env::current_exe().context("cannot determine current olem binary path")?,
    };
    let binary = olem_proto::normalize_canon_path(&raw);
    let origin = classify_install_origin(&raw, &binary);
    let managed = origin != InstallOrigin::Standalone && opts.binary.is_none();
    let mut report = UpdateReport {
        status: String::new(),
        current_version: current.to_string(),
        target_version: None,
        install_origin: origin.as_str().into(),
        binary_path: Some(binary.clone()),
        target_triple: None,
        sha256: None,
        refreshed_hosts: Vec::new(),
        upgrade_command: None,
        notes: Vec::new(),
    };
    let destination = || {
        let parent = binary.parent().with_context(|| {
            format!(
                "target binary '{}' has no parent directory",
                binary.display()
            )
        })?;
        probe_dir_writable(parent)
    };

    let tmp;
    let (archive, checksum, release) = if let Some(local) = &opts.from_archive {
        anyhow::ensure!(local.is_file(), "archive not found: {}", local.display());
        if managed && !opts.check_only {
            report.status = "managed_externally".into();
            report.upgrade_command = origin.upgrade_hint().map(str::to_string);
            report.notes.push(format!(
                "Olem appears to be managed by {} — pass `--binary <path>` to target a standalone binary.",
                origin.as_str()
            ));
            return Ok(report);
        }
        let sha = opts.sha256_file.clone().or_else(|| {
            let mut name = local.as_os_str().to_owned();
            name.push(".sha256");
            let path = PathBuf::from(name);
            path.is_file().then_some(path)
        });
        tmp = TempDirGuard::new("olem-update-extract")?;
        (local.clone(), sha, None)
    } else {
        let repo = validate_repo_slug(&opts.repo)?;
        let triple = release_triple()?;
        let explicit = !opts.version.eq_ignore_ascii_case("latest");
        let target = if explicit {
            SemVer::parse(&opts.version)?
        } else {
            resolve_latest_release_tag(repo)?
        };
        report.target_version = Some(target.to_string());
        report.target_triple = Some(triple.into());
        let comparison = target.cmp(&current);
        if managed || opts.check_only || (!opts.force && comparison == Ordering::Equal) {
            report.status = match comparison {
                _ if managed && !opts.check_only => "managed_externally",
                Ordering::Greater => "update_available",
                Ordering::Less if explicit && !managed => "downgrade_available",
                Ordering::Less => "newer_than_release",
                Ordering::Equal => "up_to_date",
            }
            .into();
            if managed {
                report.upgrade_command = origin.upgrade_hint().map(str::to_string);
                if let Some(hint) = &report.upgrade_command {
                    report.notes.push(format!(
                        "Olem is managed by {} ({}). Upgrade via: {hint}",
                        origin.as_str(),
                        binary.display()
                    ));
                }
            }
            if !opts.check_only && !opts.no_refresh && !opts.dry_run {
                let migration = crate::migration::run(&binary, None, opts.mode_override, false)?;
                report.refreshed_hosts = migration.refreshed;
                report.notes.extend(migration.issues);
            } else if !managed {
                report.notes = match GlobalHostPaths::from_env() {
                    Ok(paths) => outdated_host_notes(&paths, &report.current_version),
                    Err(err) => vec![format!("Could not check host configuration: {err:#}")],
                };
            }
            return Ok(report);
        }
        if comparison == Ordering::Less && !explicit && !opts.force {
            report.status = "newer_than_release".into();
            report.notes.push(format!(
                "Current binary (v{current}) is newer than latest release (v{target}). Pass `--version v{target} --force` to downgrade."
            ));
            return Ok(report);
        }
        let tag = target.tag();
        let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
        let name = format!("olem-{tag}-{triple}.{ext}");
        let url = format!("https://github.com/{repo}/releases/download/{tag}/{name}");
        let sha_url = format!("{url}.sha256");
        if opts.dry_run {
            report.status = "dry_run".into();
            report
                .notes
                .push(format!("Would download {url} and verify {sha_url}"));
            refresh_configured_hosts(&mut report, &binary, opts);
            return Ok(report);
        }
        destination()?;
        tmp = TempDirGuard::new("olem-update-dl")?;
        let file = tmp.path().join(&name);
        let sha = tmp.path().join(format!("{name}.sha256"));
        if !opts.json {
            eprintln!("[olem-update] Downloading {name} ({repo})...");
        }
        download(&url, &file, &sha_url, &sha)?;
        (file, Some(sha), Some(target))
    };

    let digest = sha256_file(&archive)?;
    if let Some(path) = checksum {
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read checksum file {}", path.display()))?;
        let expected = parse_sha256_checksum(&text)?;
        anyhow::ensure!(
            expected == digest,
            "SHA-256 verification failed for {}! Expected {expected}, got {digest}",
            if release.is_some() {
                Path::new(archive.file_name().expect("download has a release name")).display()
            } else {
                archive.display()
            }
        );
    }
    report.sha256 = Some(digest);
    let extract = tmp.path().join("extract");
    extract_archive(&archive, &extract)?;
    let bin_name = if cfg!(windows) { "olem.exe" } else { "olem" };
    let source = find_extracted_binary(&extract, bin_name)?;
    // Local --check/--dry-run probes a private copy without touching the installation.
    let preview = opts.check_only || opts.dry_run;
    let target = if preview {
        tmp.path().join(bin_name)
    } else {
        if release.is_none() {
            destination()?;
        }
        binary.clone()
    };
    let detected = install_checked_binary(&source, &target, |copy| {
        verify_staged_binary(copy, release.as_ref())
    })?;
    report.target_version = detected.as_ref().map(ToString::to_string);
    let cmp = detected.as_ref().map(|version| version.cmp(&current));
    report.status = match cmp {
        _ if opts.dry_run => "dry_run",
        Some(Ordering::Greater) if opts.check_only => "update_available",
        _ if opts.check_only => "up_to_date",
        Some(Ordering::Greater) => "updated",
        Some(Ordering::Less) => "downgraded",
        _ => "reinstalled",
    }
    .into();
    if preview {
        report
            .notes
            .push(format!("Verified local archive {}", archive.display()));
        if opts.dry_run && !opts.check_only {
            refresh_configured_hosts(&mut report, &binary, opts);
        }
    } else {
        refresh_configured_hosts(&mut report, &binary, opts);
        report.notes.push("Running MCP sessions and daemons will auto-retire and pick up the new binary on next use.".into());
    }
    Ok(report)
}

pub fn render_update_terminal(r: &UpdateReport) -> String {
    let mut out = String::new();
    match r.status.as_str() {
        "up_to_date" => {
            out.push_str(&format!(
                "Olem is already up to date (v{}).\n",
                r.current_version
            ));
        }
        "update_available" => {
            out.push_str(&format!(
                "Update available: v{} -> v{}\n",
                r.current_version,
                r.target_version.as_deref().unwrap_or("?")
            ));
            if let Some(ref cmd) = r.upgrade_command {
                out.push_str(&format!("  Run: {cmd}\n"));
            } else {
                out.push_str("  Run: olem update\n");
            }
        }
        "downgrade_available" => {
            out.push_str(&format!(
                "Target version is older than current: v{} -> v{}\n",
                r.current_version,
                r.target_version.as_deref().unwrap_or("?")
            ));
        }
        "newer_than_release" => {
            out.push_str(&format!(
                "Current binary (v{}) is newer than latest release (v{}).\n",
                r.current_version,
                r.target_version.as_deref().unwrap_or("?")
            ));
        }
        "managed_externally" => {
            out.push_str(&format!(
                "Olem is managed by {} (cannot self-replace in place).\n",
                r.install_origin
            ));
            if let Some(ref cmd) = r.upgrade_command {
                out.push_str(&format!("  Upgrade via: {cmd}\n"));
            }
        }
        "dry_run" => {
            out.push_str(&format!(
                "[dry-run] Would update Olem v{} -> v{}",
                r.current_version,
                r.target_version.as_deref().unwrap_or("?")
            ));
            if let Some(ref bin) = r.binary_path {
                out.push_str(&format!(" ({})", bin.display()));
            }
            out.push('\n');
            if !r.refreshed_hosts.is_empty() {
                let hosts: Vec<String> = r
                    .refreshed_hosts
                    .iter()
                    .map(|h| format!("{} ({})", h.host, h.mode))
                    .collect();
                out.push_str(&format!(
                    "[dry-run] Would refresh configured host(s): {}\n",
                    hosts.join(", ")
                ));
            }
        }
        "updated" | "downgraded" | "reinstalled" => {
            let verb = match r.status.as_str() {
                "updated" => "Updated",
                "downgraded" => "Downgraded",
                _ => "Reinstalled",
            };
            out.push_str(&format!(
                "{verb} Olem: v{} -> v{}",
                r.current_version,
                r.target_version.as_deref().unwrap_or(&r.current_version)
            ));
            if let Some(ref bin) = r.binary_path {
                out.push_str(&format!(" ({})", bin.display()));
            }
            out.push('\n');
            if let Some(ref sha) = r.sha256 {
                out.push_str(&format!("  SHA-256: {sha}\n"));
            }
        }
        other => {
            out.push_str(&format!("Olem update status: {other}\n"));
        }
    }
    if r.status != "dry_run" && !r.refreshed_hosts.is_empty() {
        out.push_str("  Refreshed configured host(s):\n");
        for h in &r.refreshed_hosts {
            if h.refreshed {
                out.push_str(&format!("    [OK] {} (mode={})\n", h.host, h.mode));
            } else {
                out.push_str(&format!(
                    "    [WARN] {} (mode={}): {}\n",
                    h.host,
                    h.mode,
                    h.error.as_deref().unwrap_or("failed")
                ));
            }
        }
    }
    for note in &r.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    out
}

#[cfg(test)]
#[path = "../../test-support/release_https.rs"]
mod release_https;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "run via scripts/test-release-https.py"]
    fn release_https_recovers() {
        super::release_https::exercise(|origin, offset| {
            fetch_release(&format!("{origin}/cli?offset={offset}"), Fetch::Latest)
        });
    }

    #[test]
    fn semver_ordering_and_validation_cover_edge_cases() {
        let v0_2 = SemVer::parse("v0.2.0").unwrap();
        let v0_10 = SemVer::parse("0.10.0").unwrap();
        assert!(
            v0_10 > v0_2,
            "numeric minor comparison must beat lexicographic"
        );

        let rc1 = SemVer::parse("v1.0.0-rc.1").unwrap();
        let rc2 = SemVer::parse("v1.0.0-rc.2").unwrap();
        let rc10 = SemVer::parse("v1.0.0-rc.10").unwrap();
        let rel = SemVer::parse("v1.0.0").unwrap();
        assert!(rc1 < rc2);
        assert!(rc2 < rc10);
        assert!(rc10 < rel);
        assert_eq!(rel.tag(), "v1.0.0");

        for bad in [
            "",
            "latest",
            "v1.2",
            "../v1.0.0",
            "v1.0.0?x=1",
            "v1.0.0/foo",
            "v1.0.0-",
        ] {
            assert!(SemVer::parse(bad).is_err(), "expected error for '{bad}'");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mismatched_or_unreadable_release_versions_never_replace_the_installed_file() {
        let dir = TempDirGuard::new("olem-version-check").unwrap();
        let target = dir.path().join("olem");
        let download = dir.path().join("download");
        let expected = SemVer::parse("0.7.1").unwrap();
        fs::write(&target, b"previous").unwrap();
        for version in ["0.5.5", "unknown"] {
            fs::write(&download, format!("#!/bin/sh\necho olem {version}\n")).unwrap();
            let err = install_checked_binary(&download, &target, |copy| {
                verify_staged_binary(copy, Some(&expected))
            })
            .unwrap_err();
            assert!(err.to_string().contains("expected 0.7.1"), "{err:#}");
            assert_eq!(fs::read(&target).unwrap(), b"previous");
        }
    }

    #[test]
    fn sha256_matches_nist_standard_vectors() {
        let hash_str = |s: &str| {
            let mut h = Sha256::new();
            h.update(s.as_bytes());
            h.finalize_hex()
        };
        assert_eq!(
            hash_str(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash_str("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_str("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn parse_sha256_checksum_accepts_gnu_bsd_and_rejects_malformed() {
        let valid = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(
            parse_sha256_checksum(&format!("{valid}  olem-v0.1.5.tar.gz\n")).unwrap(),
            valid
        );
        assert_eq!(
            parse_sha256_checksum(&format!("\u{feff}{} *olem.zip", valid.to_uppercase())).unwrap(),
            valid
        );
        assert!(parse_sha256_checksum("not-a-hash").is_err());
        assert!(parse_sha256_checksum("").is_err());
    }

    #[test]
    fn install_origin_detects_homebrew_npm_npx_dev_and_standalone() {
        assert_eq!(
            classify_install_origin(
                Path::new("/opt/homebrew/bin/olem"),
                Path::new("/opt/homebrew/Cellar/olem/0.1.5/bin/olem")
            ),
            InstallOrigin::Homebrew
        );
        assert_eq!(
            classify_install_origin(
                Path::new("/usr/local/bin/olem"),
                Path::new("/usr/local/lib/node_modules/@olemer/cli-darwin-arm64/bin/olem")
            ),
            InstallOrigin::Npm
        );
        assert_eq!(
            classify_install_origin(
                Path::new("/Users/u/.npm/_npx/abc/node_modules/@olemer/cli/bin/olem"),
                Path::new("/Users/u/.npm/_npx/abc/node_modules/@olemer/cli/bin/olem")
            ),
            InstallOrigin::Npx
        );
        assert_eq!(
            classify_install_origin(
                Path::new("/repo/target/debug/olem"),
                Path::new("/repo/target/debug/olem")
            ),
            InstallOrigin::CargoDevBuild
        );
        assert_eq!(
            classify_install_origin(
                Path::new("/Users/u/.local/bin/olem"),
                Path::new("/Users/u/.local/bin/olem")
            ),
            InstallOrigin::Standalone
        );
    }

    #[test]
    fn validate_repo_slug_and_redirect_tag_parser() {
        assert_eq!(
            validate_repo_slug("SuperGness/olem").unwrap(),
            "SuperGness/olem"
        );
        assert!(validate_repo_slug("SuperGness/olem/extra").is_err());
        assert!(validate_repo_slug("../evil/repo").is_err());
        assert!(validate_repo_slug("onlyone").is_err());

        assert_eq!(
            extract_tag_from_redirect_url("https://github.com/SuperGness/olem/releases/tag/v0.1.6"),
            Some("v0.1.6".to_string())
        );
        assert_eq!(
            extract_tag_from_redirect_url("https://github.com/SuperGness/olem/releases"),
            None
        );
    }

    #[test]
    fn find_extracted_binary_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/bin/sh", dir.path().join("olem")).unwrap();
            assert!(find_extracted_binary(dir.path(), "olem").is_err());
        }
        let sub = dir.path().join("nested");
        fs::create_dir_all(&sub).unwrap();
        let real = sub.join("olem");
        fs::write(&real, b"#!/bin/sh\necho olem 0.1.6\n").unwrap();
        assert_eq!(find_extracted_binary(dir.path(), "olem").unwrap(), real);
    }
}
