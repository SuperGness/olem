use anyhow::{Context, Result, bail};
use olem_host::{GlobalHostPaths, detect_host_statuses, find_executable_in_path};
use serde::Serialize;
use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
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
    pub mode_override: Option<String>,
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
            Self::Homebrew => Some("brew upgrade olem && olem setup --yes"),
            Self::Npm => Some("npm install -g @olemer/cli@latest && olem setup --yes"),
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
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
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
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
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

#[derive(Debug, Clone, Copy)]
struct TargetPlatform {
    triple: &'static str,
    archive_ext: &'static str,
    bin_name: &'static str,
}

fn detect_target_platform() -> Result<TargetPlatform> {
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

    match (os, arch) {
        ("macos", "aarch64") => Ok(TargetPlatform {
            triple: "aarch64-apple-darwin",
            archive_ext: "tar.gz",
            bin_name: "olem",
        }),
        ("macos", "x86_64") => Ok(TargetPlatform {
            triple: "x86_64-apple-darwin",
            archive_ext: "tar.gz",
            bin_name: "olem",
        }),
        ("linux", "x86_64") => Ok(TargetPlatform {
            triple: "x86_64-unknown-linux-gnu",
            archive_ext: "tar.gz",
            bin_name: "olem",
        }),
        ("linux", "aarch64") => Ok(TargetPlatform {
            triple: "aarch64-unknown-linux-gnu",
            archive_ext: "tar.gz",
            bin_name: "olem",
        }),
        ("windows", "x86_64") => Ok(TargetPlatform {
            triple: "x86_64-pc-windows-msvc",
            archive_ext: "zip",
            bin_name: "olem.exe",
        }),
        ("windows", "aarch64") => Ok(TargetPlatform {
            triple: "aarch64-pc-windows-msvc",
            archive_ext: "zip",
            bin_name: "olem.exe",
        }),
        _ => bail!(
            "unsupported platform {os}-{arch} for prebuilt updates; build from source with `cargo build --release -p olem-cli`"
        ),
    }
}

fn extract_tag_from_redirect_url(url: &str) -> Option<String> {
    let clean = url.trim().split(['?', '#']).next()?.trim_end_matches('/');
    let (_, after) = clean.rsplit_once("/releases/tag/")?;
    if after.is_empty() || after.contains('/') {
        return None;
    }
    Some(after.to_string())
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
    if let Some(curl) = find_curl_bin() {
        let mut cmd = Command::new(&curl);
        cmd.args([
            "-fsSLI",
            "--connect-timeout",
            "15",
            "--max-time",
            "30",
            "--retry",
            "2",
            "-o",
            dev_null_path(),
            "-w",
            "%{url_effective}",
            &latest_url,
        ]);
        olem_proto::configure_no_window_std(&mut cmd, false);
        let out = cmd.output();
        match out {
            Ok(o) if o.status.success() => {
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
            Ok(o) => {
                redirect_err = Some(String::from_utf8_lossy(&o.stderr).trim().to_string());
            }
            Err(e) => {
                redirect_err = Some(e.to_string());
            }
        }
    } else if let Some(wget) = find_executable_in_path("wget") {
        let mut cmd = Command::new(&wget);
        cmd.args([
            "--server-response",
            "--max-redirect=5",
            "--timeout=15",
            "-O",
            dev_null_path(),
            &latest_url,
        ]);
        olem_proto::configure_no_window_std(&mut cmd, false);
        let out = cmd.output();
        if let Ok(o) = out {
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
    let body = fetch_text_api(&api_url).with_context(|| match redirect_err {
        Some(ref re) if !re.is_empty() => {
            format!("failed to resolve latest release for {repo} (redirect check: {re})")
        }
        _ => format!("failed to resolve latest release for {repo}"),
    })?;
    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("GitHub releases API returned invalid JSON")?;
    if let Some(tag) = parsed.get("tag_name").and_then(|v| v.as_str()) {
        return SemVer::parse(tag)
            .with_context(|| format!("invalid tag_name '{tag}' returned by GitHub API"));
    }
    if let Some(msg) = parsed.get("message").and_then(|v| v.as_str()) {
        bail!("GitHub releases API error for {repo}: {msg}");
    }
    bail!("no published release found for {repo}")
}

fn find_curl_bin() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        find_executable_in_path("curl.exe").or_else(|| find_executable_in_path("curl"))
    }
    #[cfg(not(windows))]
    {
        find_executable_in_path("curl")
    }
}

fn dev_null_path() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

fn fetch_text_api(url: &str) -> Result<String> {
    if let Some(curl) = find_curl_bin() {
        let mut cmd = Command::new(&curl);
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "30",
            "--retry",
            "2",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            concat!("User-Agent: olem/", env!("CARGO_PKG_VERSION")),
        ]);
        // Pass auth header via stdin config (`-K -`) so token never appears in process args (`ps`).
        let token = github_auth_token();
        if token.is_some() {
            cmd.args(["-K", "-"]).stdin(Stdio::piped());
        }
        cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());
        olem_proto::configure_no_window_std(&mut cmd, false);
        let mut child = cmd.spawn().context("failed to spawn curl")?;
        if let Some(tok) = token
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin, "header = \"Authorization: Bearer {tok}\"");
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("HTTP request failed ({}): {}", url, err.trim());
        }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }

    #[cfg(windows)]
    {
        let script = format!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
             $ProgressPreference = 'SilentlyContinue'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; \
             $h = @{{ 'User-Agent' = 'olem/{}'; 'Accept' = 'application/vnd.github+json' }}; \
             if ($env:GITHUB_TOKEN) {{ $h['Authorization'] = 'Bearer ' + $env:GITHUB_TOKEN }} \
             elseif ($env:GH_TOKEN) {{ $h['Authorization'] = 'Bearer ' + $env:GH_TOKEN }}; \
             (Invoke-WebRequest -Uri '{}' -Headers $h -UseBasicParsing -TimeoutSec 30).Content",
            env!("CARGO_PKG_VERSION"),
            url.replace('\'', "''")
        );
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &script]);
        olem_proto::configure_no_window_std(&mut cmd, false);
        let out = cmd
            .output()
            .context("failed to run powershell for HTTP request")?;
        if !out.status.success() {
            bail!(
                "PowerShell HTTP request failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }

    #[cfg(not(windows))]
    {
        if let Some(wget) = find_executable_in_path("wget") {
            let out = Command::new(&wget)
                .args([
                    "-qO-",
                    "--timeout=30",
                    "--header=Accept: application/vnd.github+json",
                    url,
                ])
                .output()
                .context("failed to run wget")?;
            if !out.status.success() {
                bail!("wget request failed for {url}");
            }
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        bail!("neither 'curl' nor 'wget' was found in PATH")
    }
}

fn download_file(url: &str, dest: &Path) -> Result<()> {
    if let Some(curl) = find_curl_bin() {
        let mut cmd = Command::new(&curl);
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "180",
            "--retry",
            "3",
            "--retry-delay",
            "1",
            "-H",
            concat!("User-Agent: olem/", env!("CARGO_PKG_VERSION")),
            "-o",
        ])
        .arg(dest);
        let token = github_auth_token();
        if token.is_some() {
            cmd.args(["-K", "-"]).stdin(Stdio::piped());
        }
        cmd.arg(url).stdout(Stdio::null()).stderr(Stdio::piped());
        olem_proto::configure_no_window_std(&mut cmd, false);
        let mut child = cmd.spawn().context("failed to spawn curl")?;
        if let Some(tok) = token
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin, "header = \"Authorization: Bearer {tok}\"");
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("failed to download {} ({})", url, err.trim());
        }
        return Ok(());
    }

    #[cfg(windows)]
    {
        let script = format!(
            "$ProgressPreference = 'SilentlyContinue'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; \
             $h = @{{ 'User-Agent' = 'olem/{}' }}; \
             if ($env:GITHUB_TOKEN) {{ $h['Authorization'] = 'Bearer ' + $env:GITHUB_TOKEN }} \
             elseif ($env:GH_TOKEN) {{ $h['Authorization'] = 'Bearer ' + $env:GH_TOKEN }}; \
             Invoke-WebRequest -Uri '{}' -OutFile '{}' -Headers $h -UseBasicParsing -TimeoutSec 180",
            env!("CARGO_PKG_VERSION"),
            url.replace('\'', "''"),
            dest.to_string_lossy().replace('\'', "''")
        );
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &script]);
        olem_proto::configure_no_window_std(&mut cmd, false);
        let out = cmd
            .output()
            .context("failed to spawn powershell to download release")?;
        if !out.status.success() {
            bail!(
                "failed to download {}: {}",
                url,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        return Ok(());
    }

    #[cfg(not(windows))]
    {
        if let Some(wget) = find_executable_in_path("wget") {
            let out = Command::new(&wget)
                .args(["-q", "--timeout=30", "--tries=3", "-O"])
                .arg(dest)
                .arg(url)
                .output()
                .context("failed to spawn wget")?;
            if !out.status.success() {
                bail!("wget failed to download {url}");
            }
            return Ok(());
        }
        bail!("neither 'curl' nor 'wget' was found in PATH")
    }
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

fn extract_archive(archive: &Path, extract_dir: &Path, is_zip: bool) -> Result<()> {
    fs::create_dir_all(extract_dir)?;
    if is_zip {
        // Windows 10/11 includes bsdtar (`tar.exe`) which extracts .zip reliably and fast.
        if let Some(tar_bin) = find_tar_bin() {
            let mut cmd = Command::new(&tar_bin);
            cmd.arg("-xf").arg(archive).arg("-C").arg(extract_dir);
            olem_proto::configure_no_window_std(&mut cmd, false);
            let out = cmd.output();
            if let Ok(o) = out
                && o.status.success()
            {
                return Ok(());
            }
        }
        #[cfg(windows)]
        {
            let script = format!(
                "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                archive.to_string_lossy().replace('\'', "''"),
                extract_dir.to_string_lossy().replace('\'', "''")
            );
            let mut cmd = Command::new("powershell");
            cmd.args(["-NoProfile", "-Command", &script]);
            olem_proto::configure_no_window_std(&mut cmd, false);
            let out = cmd.output().context("failed to run Expand-Archive")?;
            if !out.status.success() {
                bail!(
                    "Expand-Archive failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            if let Some(unzip) = find_executable_in_path("unzip") {
                let out = Command::new(&unzip)
                    .args(["-qq", "-o"])
                    .arg(archive)
                    .arg("-d")
                    .arg(extract_dir)
                    .output()
                    .context("failed to spawn unzip")?;
                if out.status.success() {
                    return Ok(());
                }
            }
            bail!("unable to extract .zip archive (install 'unzip' or provide a .tar.gz archive)");
        }
    } else {
        let tar_bin = find_tar_bin()
            .ok_or_else(|| anyhow::anyhow!("required command 'tar' was not found in PATH"))?;
        let mut cmd = Command::new(&tar_bin);
        cmd.arg("-xzf").arg(archive).arg("-C").arg(extract_dir);
        olem_proto::configure_no_window_std(&mut cmd, false);
        let out = cmd.output().context("failed to spawn tar")?;
        if !out.status.success() {
            bail!(
                "tar extraction failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

/// Safely locates the extracted regular binary file (rejects symlinks and paths outside `extract_dir`).
fn find_extracted_binary(extract_dir: &Path, bin_name: &str) -> Result<PathBuf> {
    let direct = extract_dir.join(bin_name);
    if let Ok(meta) = fs::symlink_metadata(&direct)
        && meta.is_file()
        && !meta.file_type().is_symlink()
        && meta.len() > 0
    {
        return Ok(direct);
    }

    let mut stack = vec![(extract_dir.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push((p, depth + 1));
            } else if meta.is_file()
                && meta.len() > 0
                && p.file_name().and_then(|n| n.to_str()) == Some(bin_name)
            {
                return Ok(p);
            }
        }
    }
    bail!("extracted archive did not contain a valid '{bin_name}' executable")
}

/// Probes that `dest_dir` is writable BEFORE downloading a remote release archive.
fn probe_dir_writable(dest_dir: &Path) -> Result<()> {
    let probe = dest_dir.join(format!(".olem-write-probe-{}", std::process::id()));
    match File::create(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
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

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..16u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let candidate = base.join(format!("{prefix}-{pid}-{nanos:x}-{attempt}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                    }
                    return Ok(Self { path: candidate });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to create temporary directory {}",
                            candidate.display()
                        )
                    });
                }
            }
        }
        bail!(
            "failed to allocate a unique temporary directory under {}",
            base.display()
        )
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Executes `<bin> --version` to verify architecture, dynamic linking, and integrity before swapping.
fn verify_staged_binary(staged_bin: &Path) -> Result<Option<SemVer>> {
    let mut cmd = Command::new(staged_bin);
    cmd.arg("--version");
    olem_proto::configure_no_window_std(&mut cmd, false);
    let out = cmd
        .output()
        .with_context(|| {
            format!(
                "downloaded binary '{}' failed to execute (wrong architecture or incompatible OS libraries)",
                staged_bin.display()
            )
        })?;
    if !out.status.success() {
        bail!(
            "downloaded binary failed `--version` check (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = stdout
        .split_whitespace()
        .last()
        .and_then(|tok| SemVer::parse(tok).ok());
    Ok(parsed)
}

fn prepare_staged_binary(src: &Path, dest_bin: &Path) -> Result<(PathBuf, TempFileGuard)> {
    let dest_dir = dest_bin.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target binary '{}' has no parent directory",
            dest_bin.display()
        )
    })?;
    #[cfg(windows)]
    let stage_name = format!(".olem-update-tmp-{}.exe", std::process::id());
    #[cfg(not(windows))]
    let stage_name = format!(".olem-update-tmp-{}", std::process::id());

    let staged_path = dest_dir.join(stage_name);
    let guard = TempFileGuard::new(staged_path.clone());

    let mut src_file = File::open(src)
        .with_context(|| format!("failed to read extracted binary {}", src.display()))?;
    let mut dst_file = File::create(&staged_path)
        .with_context(|| format!("failed to create staging file {}", staged_path.display()))?;
    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.sync_all().with_context(|| {
        format!(
            "failed to flush staged binary {} to disk",
            staged_path.display()
        )
    })?;
    drop(dst_file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))?;
    }

    #[cfg(target_os = "macos")]
    {
        if find_executable_in_path("xattr").is_some() {
            let _ = Command::new("xattr")
                .args(["-d", "com.apple.quarantine"])
                .arg(&staged_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    Ok((staged_path, guard))
}

fn swap_binary_atomic(staged_path: &Path, dest_bin: &Path, mut guard: TempFileGuard) -> Result<()> {
    #[cfg(windows)]
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let backup = PathBuf::from(format!(
            "{}.old.{}.{nanos}",
            dest_bin.display(),
            std::process::id()
        ));
        let had_existing = dest_bin.exists();
        if had_existing {
            olem_proto::rename_with_windows_retry(dest_bin, &backup).with_context(|| {
                format!(
                    "failed to move current binary '{}' aside to '{}' before replacement",
                    dest_bin.display(),
                    backup.display()
                )
            })?;
        }
        if let Err(err) = olem_proto::rename_with_windows_retry(staged_path, dest_bin) {
            if had_existing {
                let _ = olem_proto::rename_with_windows_retry(&backup, dest_bin);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to install new binary to '{}' (restored previous binary)",
                    dest_bin.display()
                )
            });
        }
        guard.disarm();
        // Best-effort cleanup; if currently running on Windows, `.old*` is swept on next update/uninstall.
        let _ = olem_proto::remove_file_with_windows_retry(&backup);
        cleanup_stale_windows_backup(dest_bin);
        Ok(())
    }

    #[cfg(not(windows))]
    {
        fs::rename(staged_path, dest_bin)
            .with_context(|| format!("failed to atomically replace '{}'", dest_bin.display()))?;
        guard.disarm();
        Ok(())
    }
}

fn cleanup_stale_windows_backup(dest_bin: &Path) {
    #[cfg(windows)]
    {
        if let (Some(parent), Some(base_name)) = (
            dest_bin.parent(),
            dest_bin.file_name().and_then(|n| n.to_str()),
        ) {
            let old_prefix = format!("{base_name}.old");
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && name.starts_with(&old_prefix)
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    let _ = dest_bin;
}

fn refresh_configured_hosts(
    new_binary: &Path,
    gpaths: &GlobalHostPaths,
    mode_override: Option<&str>,
) -> Vec<HostRefreshOutcome> {
    let statuses = detect_host_statuses(gpaths);
    let mut results = Vec::new();
    let bin_dir = new_binary.parent();
    for h in statuses.into_iter().filter(|h| h.configured) {
        let mode = mode_override
            .or(h.configured_mode.as_deref())
            .unwrap_or("full")
            .to_string();
        let mut cmd = Command::new(new_binary);
        olem_proto::configure_no_window_std(&mut cmd, false);
        if let Some(dir) = bin_dir {
            cmd.env("OLEM_INSTALL_DIR", dir);
        }
        let out = cmd
            .args(["setup", "--host", h.id, "--mode", &mode, "--binary"])
            .arg(new_binary)
            .output();
        match out {
            Ok(o) if o.status.success() => {
                results.push(HostRefreshOutcome {
                    host: h.id.to_string(),
                    mode,
                    refreshed: true,
                    error: None,
                });
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let msg = if stderr.is_empty() {
                    format!("exit status {:?}", o.status.code())
                } else {
                    stderr
                };
                results.push(HostRefreshOutcome {
                    host: h.id.to_string(),
                    mode,
                    refreshed: false,
                    error: Some(msg),
                });
            }
            Err(e) => {
                results.push(HostRefreshOutcome {
                    host: h.id.to_string(),
                    mode,
                    refreshed: false,
                    error: Some(e.to_string()),
                });
            }
        }
    }
    results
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
    notes
}

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    let current_ver_str = env!("CARGO_PKG_VERSION").to_string();
    let current_ver = SemVer::parse(&current_ver_str)?;

    let raw_target_bin = match &opts.binary {
        Some(b) => b.clone(),
        None => std::env::current_exe().context("cannot determine current olem binary path")?,
    };
    let resolved_target_bin = olem_proto::normalize_canon_path(&raw_target_bin);
    let origin = classify_install_origin(&raw_target_bin, &resolved_target_bin);

    // Offline local archive path (`--from-archive`)
    if let Some(ref archive_path) = opts.from_archive {
        if !archive_path.is_file() {
            bail!("archive not found: {}", archive_path.display());
        }
        if origin != InstallOrigin::Standalone && opts.binary.is_none() && !opts.check_only {
            return Ok(UpdateReport {
                status: "managed_externally".to_string(),
                current_version: current_ver_str,
                target_version: None,
                install_origin: origin.as_str().to_string(),
                binary_path: Some(resolved_target_bin),
                target_triple: None,
                sha256: None,
                refreshed_hosts: Vec::new(),
                upgrade_command: origin.upgrade_hint().map(str::to_string),
                notes: vec![format!(
                    "Olem appears to be managed by {} — pass `--binary <path>` to target a standalone binary.",
                    origin.as_str()
                )],
            });
        }

        let sha_candidate = opts.sha256_file.clone().or_else(|| {
            let sidecar = PathBuf::from(format!("{}.sha256", archive_path.display()));
            if sidecar.is_file() {
                Some(sidecar)
            } else {
                None
            }
        });
        let verified_sha = if let Some(ref sha_path) = sha_candidate {
            let expected =
                parse_sha256_checksum(&fs::read_to_string(sha_path).with_context(|| {
                    format!("failed to read checksum file {}", sha_path.display())
                })?)?;
            let actual = sha256_file(archive_path)?;
            if expected != actual {
                bail!(
                    "SHA-256 verification failed for {}! Expected {expected}, got {actual}",
                    archive_path.display()
                );
            }
            Some(actual)
        } else {
            Some(sha256_file(archive_path)?)
        };

        let is_zip = archive_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
        #[cfg(windows)]
        let bin_name = "olem.exe";
        #[cfg(not(windows))]
        let bin_name = "olem";

        let tmp = TempDirGuard::create("olem-update-extract")?;
        let extract_dir = tmp.path().join("extract");
        extract_archive(archive_path, &extract_dir, is_zip)?;
        let extracted_bin = find_extracted_binary(&extract_dir, bin_name)?;

        let dest_dir = resolved_target_bin.parent().ok_or_else(|| {
            anyhow::anyhow!(
                "target binary '{}' has no parent directory",
                resolved_target_bin.display()
            )
        })?;
        if opts.binary.is_some() && !opts.dry_run && !opts.check_only {
            fs::create_dir_all(dest_dir)?;
        }
        if !opts.dry_run && !opts.check_only {
            probe_dir_writable(dest_dir)?;
        }

        let (staged_path, guard) = if !opts.dry_run && !opts.check_only {
            prepare_staged_binary(&extracted_bin, &resolved_target_bin)?
        } else {
            // For dry-run/check, verify inside temp dir without touching dest_dir
            let probe_stage = tmp.path().join(bin_name);
            fs::copy(&extracted_bin, &probe_stage)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&probe_stage, fs::Permissions::from_mode(0o755));
            }
            (probe_stage, TempFileGuard::new(tmp.path().join(bin_name)))
        };
        let detected_ver = verify_staged_binary(&staged_path)?;
        let target_ver_str = detected_ver.as_ref().map(ToString::to_string);

        if opts.check_only || opts.dry_run {
            let status = if opts.dry_run {
                "dry_run"
            } else if detected_ver.as_ref().is_some_and(|v| v > &current_ver) {
                "update_available"
            } else {
                "up_to_date"
            };
            return Ok(UpdateReport {
                status: status.to_string(),
                current_version: current_ver_str,
                target_version: target_ver_str,
                install_origin: origin.as_str().to_string(),
                binary_path: Some(resolved_target_bin),
                target_triple: None,
                sha256: verified_sha,
                refreshed_hosts: Vec::new(),
                upgrade_command: None,
                notes: vec![format!("Verified local archive {}", archive_path.display())],
            });
        }

        cleanup_stale_windows_backup(&resolved_target_bin);
        swap_binary_atomic(&staged_path, &resolved_target_bin, guard)?;

        let refreshed_hosts = if opts.no_refresh {
            Vec::new()
        } else if let Ok(gpaths) = GlobalHostPaths::from_env() {
            refresh_configured_hosts(&resolved_target_bin, &gpaths, opts.mode_override.as_deref())
        } else {
            Vec::new()
        };

        let status = match detected_ver {
            Some(ref v) if v > &current_ver => "updated",
            Some(ref v) if v < &current_ver => "downgraded",
            _ => "reinstalled",
        };
        return Ok(UpdateReport {
            status: status.to_string(),
            current_version: current_ver_str,
            target_version: target_ver_str,
            install_origin: origin.as_str().to_string(),
            binary_path: Some(resolved_target_bin),
            target_triple: None,
            sha256: verified_sha,
            refreshed_hosts,
            upgrade_command: None,
            notes: vec![
                "Running MCP sessions and daemons will auto-retire and pick up the new binary on next use."
                    .to_string(),
            ],
        });
    }

    // Remote GitHub Releases path
    let repo = validate_repo_slug(&opts.repo)?;
    let platform = detect_target_platform()?;

    let explicit_version = !opts.version.eq_ignore_ascii_case("latest");
    let target_ver = if explicit_version {
        SemVer::parse(&opts.version)?
    } else {
        resolve_latest_release_tag(repo)?
    };

    let target_ver_str = target_ver.to_string();
    let cmp = target_ver.cmp(&current_ver);

    // Handle externally managed installations (Homebrew / npm / npx / cargo dev build)
    if origin != InstallOrigin::Standalone && opts.binary.is_none() {
        let status = if opts.check_only {
            match cmp {
                Ordering::Greater => "update_available",
                Ordering::Equal => "up_to_date",
                Ordering::Less => "newer_than_release",
            }
        } else {
            "managed_externally"
        };
        let mut notes = Vec::new();
        if let Some(hint) = origin.upgrade_hint() {
            notes.push(format!(
                "Olem is managed by {} ({}). Upgrade via: {}",
                origin.as_str(),
                resolved_target_bin.display(),
                hint
            ));
        }
        return Ok(UpdateReport {
            status: status.to_string(),
            current_version: current_ver_str,
            target_version: Some(target_ver_str),
            install_origin: origin.as_str().to_string(),
            binary_path: Some(resolved_target_bin),
            target_triple: Some(platform.triple.to_string()),
            sha256: None,
            refreshed_hosts: Vec::new(),
            upgrade_command: origin.upgrade_hint().map(str::to_string),
            notes,
        });
    }

    // Version comparison short-circuits (up-to-date, newer local build, or --check)
    if opts.check_only {
        let status = match cmp {
            Ordering::Greater => "update_available",
            Ordering::Equal => "up_to_date",
            Ordering::Less if explicit_version => "downgrade_available",
            Ordering::Less => "newer_than_release",
        };
        let notes = GlobalHostPaths::from_env()
            .map(|gp| outdated_host_notes(&gp, &current_ver_str))
            .unwrap_or_default();
        return Ok(UpdateReport {
            status: status.to_string(),
            current_version: current_ver_str,
            target_version: Some(target_ver_str),
            install_origin: origin.as_str().to_string(),
            binary_path: Some(resolved_target_bin),
            target_triple: Some(platform.triple.to_string()),
            sha256: None,
            refreshed_hosts: Vec::new(),
            upgrade_command: None,
            notes,
        });
    }

    if cmp == Ordering::Equal && !opts.force {
        let notes = GlobalHostPaths::from_env()
            .map(|gp| outdated_host_notes(&gp, &current_ver_str))
            .unwrap_or_default();
        return Ok(UpdateReport {
            status: "up_to_date".to_string(),
            current_version: current_ver_str,
            target_version: Some(target_ver_str),
            install_origin: origin.as_str().to_string(),
            binary_path: Some(resolved_target_bin),
            target_triple: Some(platform.triple.to_string()),
            sha256: None,
            refreshed_hosts: Vec::new(),
            upgrade_command: None,
            notes,
        });
    }

    if cmp == Ordering::Less && !explicit_version && !opts.force {
        return Ok(UpdateReport {
            status: "newer_than_release".to_string(),
            current_version: current_ver_str.clone(),
            target_version: Some(target_ver_str.clone()),
            install_origin: origin.as_str().to_string(),
            binary_path: Some(resolved_target_bin),
            target_triple: Some(platform.triple.to_string()),
            sha256: None,
            refreshed_hosts: Vec::new(),
            upgrade_command: None,
            notes: vec![format!(
                "Current binary (v{current_ver_str}) is newer than latest release (v{target_ver_str}). Pass `--version v{target_ver_str} --force` to downgrade."
            )],
        });
    }

    let tag = target_ver.tag();
    let archive_name = format!("olem-{tag}-{}.{}", platform.triple, platform.archive_ext);
    let base_url = format!("https://github.com/{repo}/releases/download/{tag}");
    let archive_url = format!("{base_url}/{archive_name}");
    let sha_url = format!("{archive_url}.sha256");

    if opts.dry_run {
        let configured_hosts: Vec<HostRefreshOutcome> = if opts.no_refresh {
            Vec::new()
        } else {
            GlobalHostPaths::from_env()
                .map(|gp| {
                    detect_host_statuses(&gp)
                        .into_iter()
                        .filter(|h| h.configured)
                        .map(|h| HostRefreshOutcome {
                            host: h.id.to_string(),
                            mode: opts
                                .mode_override
                                .clone()
                                .or(h.configured_mode)
                                .unwrap_or_else(|| "full".to_string()),
                            refreshed: false,
                            error: None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        return Ok(UpdateReport {
            status: "dry_run".to_string(),
            current_version: current_ver_str,
            target_version: Some(target_ver_str),
            install_origin: origin.as_str().to_string(),
            binary_path: Some(resolved_target_bin),
            target_triple: Some(platform.triple.to_string()),
            sha256: None,
            refreshed_hosts: configured_hosts,
            upgrade_command: None,
            notes: vec![format!("Would download {archive_url} and verify {sha_url}")],
        });
    }

    // Probe target directory write permissions BEFORE downloading the archive!
    let dest_dir = resolved_target_bin.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target binary '{}' has no parent directory",
            resolved_target_bin.display()
        )
    })?;
    if opts.binary.is_some() {
        fs::create_dir_all(dest_dir)?;
    }
    probe_dir_writable(dest_dir)?;

    let tmp = TempDirGuard::create("olem-update-dl")?;
    let archive_path = tmp.path().join(&archive_name);
    let sha_path = tmp.path().join(format!("{archive_name}.sha256"));

    if !opts.json {
        eprintln!("[olem-update] Downloading {} ({})...", archive_name, repo);
    }
    download_file(&archive_url, &archive_path)?;
    download_file(&sha_url, &sha_path)?;

    let expected_sha = parse_sha256_checksum(
        &fs::read_to_string(&sha_path).context("failed to read downloaded checksum file")?,
    )?;
    let actual_sha = sha256_file(&archive_path)?;
    if expected_sha != actual_sha {
        bail!(
            "SHA-256 verification failed for {archive_name}! Expected {expected_sha}, got {actual_sha}"
        );
    }

    let extract_dir = tmp.path().join("extract");
    extract_archive(&archive_path, &extract_dir, platform.archive_ext == "zip")?;
    let extracted_bin = find_extracted_binary(&extract_dir, platform.bin_name)?;

    cleanup_stale_windows_backup(&resolved_target_bin);
    let (staged_path, guard) = prepare_staged_binary(&extracted_bin, &resolved_target_bin)?;
    let _ = verify_staged_binary(&staged_path)?;
    swap_binary_atomic(&staged_path, &resolved_target_bin, guard)?;

    let refreshed_hosts = if opts.no_refresh {
        Vec::new()
    } else if let Ok(gpaths) = GlobalHostPaths::from_env() {
        refresh_configured_hosts(&resolved_target_bin, &gpaths, opts.mode_override.as_deref())
    } else {
        Vec::new()
    };

    let status = match cmp {
        Ordering::Greater => "updated",
        Ordering::Less => "downgraded",
        Ordering::Equal => "reinstalled",
    };
    Ok(UpdateReport {
        status: status.to_string(),
        current_version: current_ver_str,
        target_version: Some(target_ver_str),
        install_origin: origin.as_str().to_string(),
        binary_path: Some(resolved_target_bin),
        target_triple: Some(platform.triple.to_string()),
        sha256: Some(actual_sha),
        refreshed_hosts,
        upgrade_command: None,
        notes: vec![
            "Running MCP sessions and daemons will auto-retire and pick up the new binary on next use."
                .to_string(),
        ],
    })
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
            if !r.refreshed_hosts.is_empty() {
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
        }
        other => {
            out.push_str(&format!("Olem update status: {other}\n"));
        }
    }
    for note in &r.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
