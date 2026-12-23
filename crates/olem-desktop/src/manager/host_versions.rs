use super::*;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct HostInstallation {
    pub path: PathBuf,
    pub version: Result<String, String>,
}

fn version(command: &mut Command) -> Result<String> {
    let output = discovery::run(command, 3)?;
    ensure!(output.status.success(), "版本查询失败，{}", output.status);
    let text = if output.stdout.is_empty() {
        &output.stderr
    } else {
        &output.stdout
    };
    std::str::from_utf8(text)?
        .split_whitespace()
        .find_map(|s| SemVer::parse(s).ok())
        .map(|v| v.to_string())
        .context("无法识别宿主返回的版本号")
}

#[cfg(target_os = "macos")]
fn application(home: &Path, name: &str) -> Option<(PathBuf, Command)> {
    let system = (olem_proto::user_home_dir().as_deref() == Some(home))
        .then(|| PathBuf::from("/Applications"));
    for dir in std::iter::once(home.join("Applications")).chain(system) {
        let bundle = dir.join(format!("{name}.app"));
        let plist = bundle.join("Contents/Info.plist");
        if plist.is_file() {
            let mut cmd = Command::new("/usr/bin/plutil");
            cmd.args(["-extract", "CFBundleShortVersionString", "raw", "-o", "-"])
                .arg(plist);
            return Some((bundle, cmd));
        }
    }
    None
}

#[cfg(windows)]
fn application(home: &Path, name: &str) -> Option<(PathBuf, Command)> {
    let local = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData/Local"));
    let system = ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from);
    for dir in std::iter::once(local.join("Programs")).chain(system) {
        let exe = dir.join(name).join(format!("{name}.exe"));
        if exe.is_file() {
            let mut cmd = Command::new("powershell.exe");
            cmd.env("OLEM_HOST_EXE", &exe).args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Diagnostics.FileVersionInfo]::GetVersionInfo($env:OLEM_HOST_EXE).ProductVersion",
            ]);
            return Some((exe, cmd));
        }
    }
    None
}

#[cfg(not(any(windows, target_os = "macos")))]
fn application(_home: &Path, _name: &str) -> Option<(PathBuf, Command)> {
    None
}

fn cli(search: &[PathBuf], id: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let suffixes = [".exe", ".cmd", ".bat", ".com"];
    #[cfg(not(windows))]
    let suffixes = [""];
    let mut bundled = None;
    for dir in search.iter().filter(|dir| dir.is_absolute()) {
        for suffix in suffixes {
            let path = dir.join(format!("{id}{suffix}"));
            if !path.is_file() {
                continue;
            }
            // ChatGPT 会将内置的 codex 加入 PATH，独立安装的 Codex CLI 优先。
            if id == "codex" && dir.ends_with("codex-cli/bin") {
                bundled = Some(path);
            } else {
                return Some(path);
            }
        }
    }
    bundled
}

impl Manager {
    fn host_installation(&self, id: &str) -> Option<HostInstallation> {
        let home = &self.paths.home_dir;
        let app = match id {
            "agy" => application(home, "Antigravity"),
            "dsh" => application(home, "DeepSeek Harness"),
            _ => None,
        };
        let (path, result) = match app {
            Some((path, mut command)) => (path, version(command.current_dir(home))),
            None => {
                let path = cli(&self.search, id)?;
                let result = self.cli_version(&path);
                (path, result)
            }
        };
        Some(HostInstallation {
            path,
            version: result.map_err(|e| format!("{e:#}")),
        })
    }

    fn cli_version(&self, path: &Path) -> Result<String> {
        // 从访达启动时，npm 启动脚本所需的 node 可能不在系统 PATH 中。
        let search = std::env::join_paths(self.search.iter().filter(|dir| dir.is_absolute()))
            .context("宿主命令的搜索路径无效")?;
        version(
            Command::new(path)
                .arg("--version")
                .env("PATH", search)
                .current_dir(&self.paths.home_dir),
        )
    }

    pub(super) fn detect_host_versions(&self, hosts: &mut [Host]) {
        std::thread::scope(|scope| {
            for host in hosts {
                scope.spawn(move || {
                    host.installation = self.host_installation(host.id);
                    host.detected |= host.installation.is_some();
                });
            }
        });
    }
}
