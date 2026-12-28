use super::*;
use installer::clients::{Installations, find_cli};
use std::io::{BufReader, Read};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct HostInstallation {
    pub path: PathBuf,
    pub version: Result<String, String>,
}

impl HostInstallation {
    fn new(path: PathBuf, result: Result<String>) -> Self {
        Self {
            path,
            version: result.map_err(|e| format!("{e:#}")),
        }
    }
}

// Windows 的产品版本和部分 JetBrains 插件版本会带第四段修订号。
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Version(SemVer, u64);

impl Version {
    fn parse(token: &str) -> Option<Self> {
        if let Ok(v) = SemVer::parse(token) {
            return Some(Self(v, 0));
        }
        let (base, revision) = token.rsplit_once('.')?;
        Some(Self(SemVer::parse(base).ok()?, revision.parse().ok()?))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)?;
        if self.1 != 0 {
            write!(f, ".{}", self.1)?;
        }
        Ok(())
    }
}

fn version(command: &mut Command, timeout_seconds: u64) -> Result<String> {
    let output = discovery::run(command, timeout_seconds)?;
    ensure!(
        output.success,
        "版本查询失败，exit {}",
        output.exit_code
    );
    let text = if output.stdout.is_empty() {
        &output.stderr
    } else {
        &output.stdout
    };
    std::str::from_utf8(text)?
        .split_whitespace()
        .find_map(Version::parse)
        .map(|v| v.to_string())
        .context("无法识别宿主返回的版本号")
}

#[cfg(target_os = "macos")]
fn application(home: &Path, id: &str) -> Option<PathBuf> {
    let name = match id {
        "agy" => "Antigravity",
        "dsh" => "DeepSeek Harness",
        _ => return None,
    };
    let system = (olem_proto::user_home_dir().as_deref() == Some(home))
        .then(|| PathBuf::from("/Applications"));
    std::iter::once(home.join("Applications"))
        .chain(system)
        .map(|dir| dir.join(format!("{name}.app")))
        .find(|bundle| bundle.join("Contents/Info.plist").is_file())
}

#[cfg(windows)]
use installer::windows::application;

#[cfg(not(any(windows, target_os = "macos")))]
fn application(_home: &Path, _name: &str) -> Option<PathBuf> {
    None
}

#[cfg(target_os = "macos")]
fn application_version(bundle: &Path) -> Result<String> {
    version(
        Command::new("/usr/bin/plutil")
            .args(["-extract", "CFBundleShortVersionString", "raw", "-o", "-"])
            .arg(bundle.join("Contents/Info.plist")),
        3,
    )
}

#[cfg(windows)]
fn application_version(exe: &Path) -> Result<String> {
    version(
        Command::new("powershell.exe").env("OLEM_HOST_EXE", exe).args([
            "-NoProfile", "-NonInteractive", "-Command",
            "$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($env:OLEM_HOST_EXE)\nif ($info.ProductVersion) { $info.ProductVersion } else { $info.FileVersion }",
        ]),
        // Windows PowerShell can take several seconds to start on a busy machine.
        10,
    )
}

#[cfg(not(any(windows, target_os = "macos")))]
fn application_version(_path: &Path) -> Result<String> {
    unreachable!()
}

#[derive(Deserialize)]
struct PluginManifest {
    version: String,
}

fn plugin_version(path: &Path) -> Result<Option<Version>> {
    let file = BufReader::new(File::open(path)?);
    let version = if path.extension().is_some_and(|ext| ext == "jar") {
        let mut jar = zip::ZipArchive::new(file)?;
        let descriptor = match jar.by_name("META-INF/plugin.xml") {
            Ok(entry) => entry,
            Err(zip::result::ZipError::FileNotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut xml = String::new();
        descriptor.take(4 * 1024 * 1024).read_to_string(&mut xml)?;
        let doc = olem_proto::xml::parse_xml(&xml).context("无法解析 META-INF/plugin.xml")?;
        doc.child_text("version")
            .context("META-INF/plugin.xml 缺少 <version>")?
            .to_owned()
    } else {
        let manifest: PluginManifest = serde_json::from_reader(file)?;
        manifest.version
    };
    Ok(Some(
        Version::parse(version.trim()).context("无法识别插件版本号")?,
    ))
}

fn plugin_installation(installed: &Installations) -> Option<HostInstallation> {
    let mut failure = None;
    for paths in [&installed.vscode_manifests, &installed.jetbrains_jars] {
        let latest = paths
            .iter()
            .filter_map(|path| match plugin_version(path) {
                Ok(Some(version)) => Some((version, path)),
                Ok(None) => None,
                Err(e) => {
                    failure.get_or_insert_with(|| HostInstallation::new(path.clone(), Err(e)));
                    None
                }
            })
            .max();
        if let Some((v, path)) = latest {
            return Some(HostInstallation::new(path.clone(), Ok(v.to_string())));
        }
    }
    failure.or_else(|| {
        installed.jetbrains_jars.first().map(|path| {
            HostInstallation::new(
                path.clone(),
                Err(anyhow::anyhow!("未找到 JetBrains 插件描述文件")),
            )
        })
    })
}

fn cli<'a>(search: impl Iterator<Item = &'a PathBuf>, id: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let suffixes = [".exe", ".cmd", ".bat", ".com"];
    #[cfg(not(windows))]
    let suffixes = [""];
    let mut bundled = None;
    for dir in search.filter(|dir| dir.is_absolute()) {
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
        if let Some(path) = application(home, id) {
            let version = application_version(&path);
            return Some(HostInstallation::new(path, version));
        }
        let search = self.search.iter();
        #[cfg(windows)]
        let extra = installer::windows::command_dirs(home, id);
        #[cfg(windows)]
        let search = search.chain(&extra);
        let path = cli(search, id)?;
        let version = self.cli_version(id, &path);
        Some(HostInstallation::new(path, version))
    }

    fn client_installation(&self, id: &str, installed: &Installations) -> Option<HostInstallation> {
        if let Some(path) = &installed.application {
            Some(HostInstallation::new(
                path.clone(),
                application_version(path),
            ))
        } else if let Some(path) = &installed.cli {
            Some(HostInstallation::new(
                path.clone(),
                self.cli_version(id, path),
            ))
        } else {
            plugin_installation(installed)
        }
    }

    fn cli_version(&self, id: &str, path: &Path) -> Result<String> {
        // 从访达启动时，npm 启动脚本所需的 node 可能不在系统 PATH 中。
        let mut dirs: Vec<PathBuf> = self
            .search
            .iter()
            .filter(|dir| dir.is_absolute())
            .cloned()
            .collect();
        #[cfg(not(windows))]
        let _ = id;
        #[cfg(windows)]
        dirs.extend(installer::windows::command_dirs(&self.paths.home_dir, id));
        if let Some(parent) = path.parent().filter(|dir| dir.is_absolute()) {
            dirs.push(parent.to_owned());
        }
        let search = std::env::join_paths(dirs.iter())
            .context("宿主命令的搜索路径无效")?;
        version(
            Command::new(path)
                .arg("--version")
                .env("PATH", search)
                .current_dir(&self.paths.home_dir),
            3,
        )
    }

    pub(super) fn detect_host_versions(&self, state: &mut State) {
        // 从图形界面启动时，补查 npm、nvm 等桌面端已知的命令目录。
        match std::env::join_paths(self.search.iter().filter(|dir| dir.is_absolute())) {
            Ok(search) => {
                for spec in &mut state.specs {
                    let installed = &mut spec.installations;
                    if installed.application.is_none() && installed.cli.is_none() {
                        installed.cli = find_cli(spec.product, &search);
                    }
                }
            }
            Err(e) => state
                .warnings
                .push(format!("无法组合宿主命令的搜索路径。{e}")),
        }
        std::thread::scope(|scope| {
            for host in &mut state.hosts {
                scope.spawn(move || {
                    host.installation = self.host_installation(host.id);
                    host.detected |= host.installation.is_some();
                });
            }
            let clients = state
                .specs
                .iter()
                .filter(|spec| spec.detected())
                .map(|spec| {
                    (
                        spec.product,
                        scope.spawn(move || self.client_installation(spec.product, &spec.installations)),
                    )
                })
                .collect::<Vec<_>>();
            for (id, task) in clients {
                match task.join() {
                    Ok(Some(installation)) => {
                        state.client_installations.insert(id, installation);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        olem_proto::log_daemon_event(
                            "warn",
                            "desktop_client_probe_panic",
                            &format!("client={id}"),
                        );
                    }
                }
            }
        });
        for status in &mut state.clients {
            status.detected |= state.client_installations.contains_key(status.id.as_str());
        }
    }
}
