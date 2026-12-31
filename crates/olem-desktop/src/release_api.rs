//! Desktop 和 CLI 共用发布服务的公开查询接口。安装包下载由各自的安装流程处理。
use anyhow::{Context, Result, bail, ensure};
use olem_cli::update::{SemVer, run_release_curl};
#[cfg(not(windows))]
use olem_proto::proc_exec::is_executable_file;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_ORIGIN: &str = "https://release.olemer.com";
pub const RELEASES_PER_PAGE: usize = 5;

pub fn https_origin(origin: &str) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = match host.split_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok_and(|n| n > 0) => host,
        Some(_) => return false,
        None => host,
    };
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn curl_candidates() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        return vec![PathBuf::from("curl.exe")];
    }
    #[cfg(not(windows))]
    {
        let mut out = Vec::new();
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let cand = dir.join("curl");
                if is_executable_file(&cand) && !out.contains(&cand) {
                    out.push(cand);
                }
            }
        }
        let fallback = PathBuf::from("/usr/bin/curl");
        if is_executable_file(&fallback) && !out.contains(&fallback) {
            out.push(fallback.clone());
        }
        if out.is_empty() {
            out.push(fallback);
        }
        out
    }
}

pub enum Request<'a> {
    DesktopUpdate(&'a str),
    CliVersions { target: &'a str, offset: usize },
    CliVersion(&'a SemVer),
}

impl Request<'_> {
    fn body_limit(&self) -> usize {
        // 一页包含五份 CLI 更新日志，每份最长 125000 个字符。
        match self {
            Self::DesktopUpdate(_) => 262_144,
            _ => 4_194_304,
        }
    }

    fn command_with(&self, bin: &Path, origin: Option<&str>) -> Result<Command> {
        let origin = match origin {
            None | Some("") => DEFAULT_ORIGIN,
            Some(url) => url.trim_end_matches('/'),
        };
        ensure!(https_origin(origin), "更新服务需要有效的 HTTPS 地址");
        let path = match self {
            Self::DesktopUpdate(target) => format!(
                "olem-desktop/updates/check?currentVersion={}&target={target}",
                env!("CARGO_PKG_VERSION")
            ),
            Self::CliVersions { target, offset } => {
                format!("olem/versions?target={target}&limit={RELEASES_PER_PAGE}&offset={offset}")
            }
            Self::CliVersion(version) => {
                ensure!(version.pre.is_none(), "发布服务仅提供正式版，请输入 X.Y.Z");
                format!("olem/versions/{version}")
            }
        };
        let url = format!("{origin}/api/public/projects/{path}");
        let max_size = self.body_limit().to_string();
        let mut cmd = Command::new(bin);
        cmd.env_remove("GH_TOKEN").env_remove("GITHUB_TOKEN").args([
            "--disable",
            "--proto",
            "=https",
            "--globoff",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "5",
            "--max-time",
            "7",
            "--max-filesize",
            &max_size,
            "--write-out",
            r"\n%{http_code}",
            "--url",
            &url,
        ]);
        Ok(cmd)
    }

    pub fn get(&self) -> Result<Vec<u8>> {
        self.get_from(option_env!("OLEM_RELEASE_ADMIN_URL"))
    }

    fn get_from(&self, origin: Option<&str>) -> Result<Vec<u8>> {
        let mut last_err = None;
        for bin in curl_candidates() {
            let mut cmd = self.command_with(&bin, origin)?;
            let (code, output) = match run_release_curl(&mut cmd, 25, self.body_limit(), None, 2) {
                Ok(result) => result,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            ensure!(!output.timed_out, "无法连接发布服务。请求超时");
            ensure!(output.truncated_bytes == 0, "发布服务响应超过大小限制");
            ensure!(
                output.success,
                "无法连接发布服务。{}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            match code {
                200 => return Ok(output.stdout),
                404 if matches!(self, Self::CliVersion(_)) => bail!("发布服务中未找到该版本"),
                0 => bail!("缺少 HTTP 状态码"),
                _ => bail!("发布服务请求失败（HTTP {code}）"),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no curl candidate available")))
            .context("无法运行系统 curl")
    }
}

#[cfg(test)]
#[path = "../../test-support/release_https.rs"]
mod release_https;

#[cfg(test)]
mod tests;
