//! Desktop 和 CLI 共用发布服务的公开查询接口。安装包下载由各自的安装流程处理。
use anyhow::{Context, Result, bail, ensure};
use olem_cli::update::SemVer;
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

pub enum Request<'a> {
    DesktopUpdate(&'a str),
    CliVersions { target: &'a str, offset: usize },
    CliVersion(&'a SemVer),
}

impl Request<'_> {
    fn command(&self, origin: Option<&str>) -> Result<Command> {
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
        // 一页包含五份完整的 CLI 更新日志，每份最长 125000 个字符。
        let max_bytes: usize = match self {
            Self::DesktopUpdate(_) => 262_144,
            _ => 4_194_304,
        };
        let max_size = max_bytes.to_string();
        #[cfg(windows)]
        let mut cmd = Command::new("curl.exe");
        #[cfg(not(windows))]
        let mut cmd = {
            let bin = std::env::var_os("PATH")
                .and_then(|paths| {
                    std::env::split_paths(&paths)
                        .map(|dir| dir.join("curl"))
                        .find(|cand| cand.is_file())
                })
                .unwrap_or_else(|| std::path::PathBuf::from("/usr/bin/curl"));
            Command::new(bin)
        };
        // 不读取用户的 curl 配置，也不向发布服务传递 GitHub 凭据。
        cmd.env_remove("GH_TOKEN").env_remove("GITHUB_TOKEN").args([
            "--disable",
            "--proto",
            "=https",
            "--globoff",
            "--silent",
            "--show-error",
            "--retry",
            "2",
            "--retry-delay",
            "1",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "--max-filesize",
            &max_size,
            "--write-out",
            r"\n%{http_code}",
            "--url",
            &url,
        ]);
        olem_proto::configure_no_window_std(&mut cmd, false);
        Ok(cmd)
    }

    pub fn get(&self) -> Result<Vec<u8>> {
        let max_bytes: usize = match self {
            Self::DesktopUpdate(_) => 262_144,
            _ => 4_194_304,
        };
        let mut cmd = self.command(option_env!("OLEM_RELEASE_ADMIN_URL"))?;
        let output = olem_proto::proc_exec::run_bounded(
            &mut cmd,
            std::time::Duration::from_secs(25),
            max_bytes.saturating_add(64),
            None,
        )
        .context("无法运行系统 curl")?;
        ensure!(!output.timed_out, "无法连接发布服务。请求超时");
        ensure!(output.truncated_bytes == 0, "发布服务响应超过大小限制");
        ensure!(
            output.success,
            "无法连接发布服务。{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let mut body = output.stdout;
        let pos = body
            .iter()
            .rposition(|&b| b == b'\n')
            .context("缺少 HTTP 状态码")?;
        match &body[pos + 1..] {
            b"200" => body.truncate(pos),
            b"404" if matches!(self, Self::CliVersion(_)) => bail!("发布服务中未找到该版本"),
            code => bail!("发布服务请求失败（HTTP {}）", String::from_utf8_lossy(code)),
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests;
