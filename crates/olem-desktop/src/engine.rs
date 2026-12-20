//! The desktop launches a selected, installed CLI. Arguments are always passed
//! directly and the current directory is private, never the active project.
use anyhow::{Context, Result, bail, ensure};
use olem_proto::installation::{InstallOrigin, classify_install_origin, is_ephemeral_exec_path};
use olem_proto::{HostKind, RepoIdentity, normalize_canon_path, paths_eq_platform, user_home_dir};
use serde::Deserialize;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

mod reports;
pub use reports::*;

pub const HOSTS: [HostKind; 5] = [
    HostKind::Claude,
    HostKind::Codex,
    HostKind::Agy,
    HostKind::Dsh,
    HostKind::Pi,
];
pub const BINARY: &str = if cfg!(windows) { "olem.exe" } else { "olem" };

pub fn host_name(host: &str) -> &str {
    match host {
        "claude" => "Claude Code",
        "codex" => "Codex CLI",
        "agy" => "Antigravity",
        "dsh" => "DeepSeek Harness",
        "pi" => "Pi",
        other => other,
    }
}

pub fn install_dir() -> Result<PathBuf> {
    if let Some(dir) = env_path("OLEM_INSTALL_DIR") {
        return Ok(dir);
    }
    let home = user_home_dir()
        .filter(|p| p.is_absolute())
        .context("找不到用户目录")?;
    #[cfg(windows)]
    return Ok(env_path("LOCALAPPDATA")
        .unwrap_or_else(|| home.join("AppData/Local"))
        .join("olem/bin"));
    #[cfg(not(windows))]
    Ok(home.join(".local/bin"))
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Engine {
    pub path: PathBuf,
    pub version: String,
    pub origin: InstallOrigin,
    canonical: PathBuf,
}

#[derive(Default, Debug)]
pub struct Installations {
    pub engines: Vec<Engine>,
    pub issues: Vec<String>,
}

impl Installations {
    pub fn discover(dir: &Path, preferred: Option<&Path>) -> Self {
        let mut paths: Vec<_> = preferred.map(Path::to_owned).into_iter().collect();
        paths.extend(env_path("OLEM_BINARY_PATH"));
        let mut bins = Vec::new();
        if let Ok(install) = install_dir() {
            bins.push(install);
        }
        if let Some(home) = user_home_dir() {
            bins.push(home.join(".cargo/bin"));
            #[cfg(not(windows))]
            bins.extend([home.join(".local/bin"), home.join(".npm-global/bin")]);
            #[cfg(windows)]
            bins.push(home.join("AppData/Local/olem/bin"));
        }
        #[cfg(not(windows))]
        bins.extend([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        #[cfg(windows)]
        if let Some(app_data) = env_path("APPDATA") {
            bins.push(app_data.join("npm"));
        }
        bins.extend(
            env::split_paths(&env::var_os("PATH").unwrap_or_default()).filter(|p| {
                // A GUI launched from an npm task can inherit a project's local shim directory.
                p.is_absolute() && !p.ends_with("node_modules/.bin")
            }),
        );
        for bin in bins {
            paths.push(bin.join(BINARY));
            #[cfg(windows)]
            let modules = bin.join("node_modules");
            #[cfg(not(windows))]
            let modules = bin.parent().unwrap_or(&bin).join("lib/node_modules");
            paths.extend(npm_binaries(&modules.join("@olemer/cli")));
        }
        Self::inspect(dir, paths)
    }

    fn inspect(dir: &Path, paths: Vec<PathBuf>) -> Self {
        let mut found = Self::default();
        let mut seen: Vec<PathBuf> = Vec::new();
        for path in paths {
            if !path.is_absolute() || !path.is_file() || is_ephemeral_exec_path(&path) {
                continue;
            }
            let mut canonical = normalize_canon_path(&path);
            if is_ephemeral_exec_path(&canonical) {
                continue;
            }
            // Resolve the npm launcher without executing JavaScript or Windows .cmd shims.
            let mut executable = path;
            if canonical.ends_with("@olemer/cli/bin/olem.cjs") {
                let package = canonical.parent().unwrap().parent().unwrap();
                let Some(native) = npm_binaries(package).into_iter().find(|p| p.is_file()) else {
                    found
                        .issues
                        .push(format!("npm 安装缺少本机引擎 · {}", package.display()));
                    continue;
                };
                canonical = normalize_canon_path(&native);
                executable = native;
            }
            if seen
                .iter()
                .any(|other| paths_eq_platform(other, &canonical))
            {
                continue;
            }
            seen.push(canonical);
            match Engine::probe(dir, &executable) {
                Ok(engine) => found.engines.push(engine),
                Err(err) => found
                    .issues
                    .push(format!("{} · {err:#}", executable.display())),
            }
        }
        found
    }

    /// Never silently switch a saved selection or choose between distinct installations.
    pub fn selected(&self, preferred: Option<&Path>) -> Option<Engine> {
        match preferred {
            Some(path) => self
                .engines
                .iter()
                .find(|e| paths_eq_platform(path, &e.path))
                .cloned(),
            None if self.engines.len() == 1 => self.engines.first().cloned(),
            None => None,
        }
    }
}

fn npm_binaries(package: &Path) -> Vec<PathBuf> {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let platform = if cfg!(windows) {
        format!("cli-win32-{arch}-msvc")
    } else {
        format!("cli-darwin-{arch}")
    };
    let file = PathBuf::from(platform).join("bin").join(BINARY);
    vec![
        package.join("node_modules/@olemer").join(&file),
        package.parent().unwrap_or(package).join(&file),
        package.join("vendor").join(BINARY),
    ]
}

pub(crate) fn checked_output(command: &mut Command, seconds: u64) -> Result<Vec<u8>> {
    let out = olem_proto::proc_exec::run_bounded(
        command,
        Duration::from_secs(seconds),
        8 * 1024 * 1024,
        None,
    )?;
    ensure!(!out.timed_out, "操作超时，请检查当前状态后再试");
    if !out.success {
        let message = String::from_utf8_lossy(&out.stderr);
        bail!(
            "进程退出码 {} · {}",
            out.exit_code,
            message.trim().chars().take(1200).collect::<String>()
        );
    }
    ensure!(out.truncated_bytes == 0, "报告过大，未能完整读取");
    Ok(out.stdout)
}

fn parse_version(input: &str) -> Result<&str> {
    let version = input.trim().strip_prefix('v').unwrap_or(input.trim());
    semver::Version::parse(version).context("请输入完整的版本号，例如 0.1.12")?;
    Ok(version)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Setup,
    Remove,
}

impl Engine {
    pub fn probe(dir: &Path, path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute() && path.is_file(),
            "请选择已安装的 Olem 可执行文件"
        );
        let canonical = olem_proto::try_normalize_canon_path(path)?;
        ensure!(
            !is_ephemeral_exec_path(path) && !is_ephemeral_exec_path(&canonical),
            "不能使用临时目录或 npx 缓存中的引擎"
        );
        ensure!(
            path.file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(BINARY)),
            "请选择 {BINARY}"
        );
        let bytes = checked_output(Command::new(path).current_dir(dir).arg("--version"), 5)?;
        let output = std::str::from_utf8(&bytes)?.trim();
        let version = parse_version(
            output
                .strip_prefix("olem ")
                .context("程序没有返回 Olem 版本")?,
        )?;
        Ok(Self {
            path: path.to_owned(),
            origin: classify_install_origin(path, &canonical),
            canonical,
            version: version.to_string(),
        })
    }

    fn command(&self, dir: &Path, action: &str) -> Result<Command> {
        let mut command = Command::new(&self.path);
        let parent = self.path.parent().context("找不到引擎目录")?;
        // GlobalSetup uses PATH to preserve stable Homebrew symlinks. Scope the
        // change to this child, even for applications launched from Finder.
        let path = env::join_paths(std::iter::once(parent.to_owned()).chain(
            env::split_paths(&env::var_os("PATH").unwrap_or_default()).filter(|p| p.is_absolute()),
        ))?;
        command.current_dir(dir).env("PATH", path).arg(action);
        Ok(command)
    }

    fn json<T: for<'de> Deserialize<'de>>(cmd: &mut Command, timeout: u64) -> Result<T> {
        let bytes = checked_output(cmd, timeout)?;
        serde_json::from_slice(&bytes).context("无法识别这版引擎的报告，请检查引擎版本")
    }

    pub fn doctor(&self, dir: &Path, root: &Path) -> Result<Doctor> {
        let mut cmd = self.command(dir, "doctor")?;
        cmd.env("OLEM_SKIP_WORKSPACE_GC", "1");
        Self::json(cmd.arg("--root").arg(root).arg("--json"), 15)
    }

    pub fn status(&self, dir: &Path, repo: &RepoIdentity) -> Result<Status> {
        let mut cmd = self.command(dir, "status")?;
        let report: Status = Self::json(cmd.arg("--root").arg(&repo.worktree_root), 5)?;
        ensure!(
            report.repo_id == repo.repo_id && report.status == "status",
            "进程返回的仓库标识不符"
        );
        Ok(report)
    }

    pub fn host_usage(&self, dir: &Path) -> Result<UsageReport> {
        let mut cmd = self.command(dir, "gain")?;
        Self::json(cmd.arg("--root").arg(dir).arg("--json"), 120)
    }

    fn change(
        &self,
        dir: &Path,
        host: HostKind,
        change: Change,
        preview: bool,
    ) -> Result<HostReport> {
        ensure!(HOSTS.contains(&host), "请选择一个宿主");
        let mut cmd = match change {
            Change::Setup => self.command(dir, "setup")?,
            Change::Remove => {
                let mut cmd = self.command(dir, "uninstall")?;
                cmd.arg("--global");
                cmd
            }
        };
        cmd.args(["--host", host.as_str(), "--json"]);
        if preview {
            cmd.arg("--dry-run");
        }
        let report: HostReport = Self::json(&mut cmd, 30)?;
        report.validate(host, preview)?;
        Ok(report)
    }

    pub fn preview(&self, dir: &Path, host: HostKind, change: Change) -> Result<Preview> {
        let report = self.change(dir, host, change, true)?;
        Ok(Preview {
            engine: self.clone(),
            host,
            change,
            report,
        })
    }

    pub fn apply(&self, dir: &Path, preview: &Preview) -> Result<HostReport> {
        ensure!(
            *self == preview.engine && Self::probe(dir, &self.path)? == *self,
            "引擎已变化，请重新预览"
        );
        let latest = self.change(dir, preview.host, preview.change, true)?;
        ensure!(latest == preview.report, "计划内容有变化，请重新预览");
        self.change(dir, preview.host, preview.change, false)
    }

    pub fn check_update(&self, dir: &Path, requested: &str) -> Result<Update> {
        let mut cmd = self.command(dir, "update")?;
        cmd.args(["--check", "--json"]);
        if !requested.trim().is_empty() {
            cmd.args(["--version", parse_version(requested)?]);
        }
        let report: Update =
            Self::json(&mut cmd, 45).context("无法检查引擎版本，请检查网络和版本号")?;
        ensure!(
            report.current_version == self.version,
            "本机引擎已变化，请刷新后再试"
        );
        if !requested.trim().is_empty() {
            ensure!(
                report.target_version.as_deref() == Some(parse_version(requested)?),
                "返回的目标版本不同，请核对输入并重新检查"
            );
        }
        Ok(report)
    }

    pub fn update(&self, dir: &Path, checked: &Update) -> Result<Update> {
        ensure!(
            checked.can_replace(self),
            "当前安装需要通过原渠道更新，或版本已经变化"
        );
        ensure!(
            Self::probe(dir, &self.path)? == *self,
            "引擎已变化，请重新检查版本"
        );
        let target = parse_version(checked.target_version.as_deref().context("缺少目标版本")?)?;
        let mut cmd = self.command(dir, "update")?;
        let result: Update = Self::json(cmd.args(["--version", target, "--json"]), 360)?;
        ensure!(
            result.target_version == checked.target_version
                && result.binary_path == checked.binary_path,
            "更新结果与已确认的版本或路径不同，请重新检查"
        );
        Ok(result)
    }
}
