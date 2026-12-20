//! First run uses only resources from the application bundle. The CLI stays
//! outside the bundle, so existing host registrations survive app replacement.
use crate::engine::{BINARY, Engine, Installations, checked_output, install_dir};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use std::process::Command;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub destination: PathBuf,
    script: PathBuf,
    archive: PathBuf,
    checksum: PathBuf,
}

impl Bundle {
    pub fn locate() -> Result<Self> {
        let exe = std::env::current_exe()?;
        let base = exe.parent().context("无法定位应用目录")?;
        #[cfg(target_os = "macos")]
        let base = if base.ends_with("Contents/MacOS") {
            base.parent().unwrap().join("Resources")
        } else {
            base.to_owned()
        };
        Self::at(&base.join("engine"), install_dir()?)
    }

    fn at(resources: &Path, install_dir: PathBuf) -> Result<Self> {
        let arch = std::env::consts::ARCH;
        let (script, suffix) = if cfg!(all(windows, target_env = "gnu")) {
            ("install.ps1", "pc-windows-gnu.zip")
        } else if cfg!(windows) {
            ("install.ps1", "pc-windows-msvc.zip")
        } else {
            ("install.sh", "apple-darwin.tar.gz")
        };
        let name = format!("olem-v{VERSION}-{arch}-{suffix}");
        let bundle = Self {
            destination: install_dir.join(BINARY),
            script: resources.join(script),
            archive: resources.join(&name),
            checksum: resources.join(format!("{name}.sha256")),
        };
        ensure!(
            bundle.script.is_file() && bundle.archive.is_file() && bundle.checksum.is_file(),
            "缺少匹配的安装资源，请使用完整的 Olem 安装包，或选择已安装的引擎"
        );
        Ok(bundle)
    }

    pub fn install(&self, dir: &Path) -> Result<Engine> {
        ensure!(
            *self == Self::locate()?,
            "安装资源或目标目录已变化，请重新检查"
        );
        ensure!(
            Installations::discover(dir, None).engines.is_empty(),
            "已发现可用引擎，请刷新并选择已有安装"
        );
        self.install_new(dir)
    }

    fn install_new(&self, dir: &Path) -> Result<Engine> {
        ensure!(
            !self.destination.try_exists()?,
            "目标文件已存在，未覆盖原有安装"
        );
        ensure!(
            !olem_proto::installation::is_ephemeral_exec_path(&self.destination),
            "请使用稳定的用户安装目录"
        );
        let parent = self.destination.parent().context("无效的安装目录")?;
        #[cfg(not(windows))]
        let mut cmd = {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg(&self.script)
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .args([
                    "--no-setup",
                    "--new-only",
                    "--version",
                    VERSION,
                    "--install-dir",
                ])
                .arg(parent)
                .arg("--from-archive")
                .arg(&self.archive)
                .arg("--sha256-file")
                .arg(&self.checksum);
            cmd
        };
        #[cfg(windows)]
        let mut cmd = {
            let system = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .context("找不到 Windows 系统目录")?;
            let mut cmd =
                Command::new(system.join("System32/WindowsPowerShell/v1.0/powershell.exe"));
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-File",
            ])
            .arg(&self.script)
            .args(["-NoSetup", "-NewOnly", "-Version", VERSION, "-InstallDir"])
            .arg(parent)
            .arg("-FromArchive")
            .arg(&self.archive);
            cmd
        };
        cmd.current_dir(dir)
            .env("OLEM_NON_INTERACTIVE", "1")
            .env_remove("OLEM_MODE");
        checked_output(&mut cmd, 120).context("引擎安装失败，请检查校验文件和目录写入权限")?;
        let engine = Engine::probe(dir, &self.destination)?;
        ensure!(engine.version == VERSION, "安装后的版本与应用包不匹配");
        Ok(engine)
    }
}
