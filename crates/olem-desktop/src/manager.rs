//! Local versions and global integrations. All methods are blocking and run off the UI thread.

mod clients;
mod conflicts;
mod diagnostics;
mod discovery;
mod host_versions;
mod hosts;
mod plan;
#[cfg(test)]
mod tests;
mod versions;
pub use versions::ReleaseCatalog;

use anyhow::{Context, Result, bail, ensure};
pub use clients::ClientPlan;
pub use conflicts::ConflictPreview;
pub use diagnostics::Diagnostic;
pub use host_versions::HostInstallation;
use olem_cli::update::{self, SemVer};
use olem_host::DetectedConflict;
pub use olem_host::RulePolicy;
use olem_host::installer::{
    self, ConfigTransaction, GlobalHostPaths,
    clients::ClientSpec,
    managed::{Inventory, Operation, Options as ClientOptions, Status},
};
pub use olem_proto::OlemMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const EXE: &str = if cfg!(windows) { "olem.exe" } else { "olem" };

#[derive(Debug, Clone)]
pub struct Program {
    pub version: String,
    pub path: PathBuf,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    pub prerelease: bool,
    pub published_at: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub mode: OlemMode,
    pub rules: RulePolicy,
    pub rewrite: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: OlemMode::Full,
            rules: RulePolicy::Prefer,
            rewrite: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Host {
    pub id: &'static str,
    pub name: &'static str,
    pub detected: bool,
    pub configured: bool,
    pub magpie: bool,
    pub magpie_project: bool,
    pub read_only: bool,
    pub settings: Settings,
    pub installation: Option<HostInstallation>,
    pub olem_version: Option<String>,
    pub command: Option<PathBuf>,
    pub issues: Vec<String>,
    /// 同一插件可能同时注册服务、规则和钩子。冲突不影响接入事务的配置校验。
    pub conflicts: BTreeMap<&'static str, Vec<DetectedConflict>>,
}

impl Host {
    pub fn connected(&self) -> bool {
        self.configured && (!self.read_only || self.magpie)
    }
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub active: Option<String>,
    pub previous: Option<String>,
    pub binary: PathBuf,
    pub source: String,
    pub update_hint: Option<&'static str>,
    pub installed: Vec<Program>,
    pub local: Vec<Program>,
    pub hosts: Vec<Host>,
    pub clients: Vec<Status>,
    pub specs: Vec<ClientSpec>,
    pub client_installations: BTreeMap<&'static str, HostInstallation>,
    pub supported: Vec<String>,
    pub read_only_clients: std::collections::BTreeSet<String>,
    pub warnings: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub missing_projects: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub id: &'static str,
    pub name: &'static str,
    /// None means disconnect. The reason is set for an incompatible version.
    pub settings: Option<Settings>,
    pub reason: Option<String>,
    pub files: Vec<PathBuf>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Preview {
    pub entry: PathBuf,
    pub original_entry: PathBuf,
    pub update_path: bool,
    pub from: Option<String>,
    pub target: Option<String>,
    pub changes: Vec<Change>,
    pub clients: Option<ClientPlan>,
    pub files: Vec<PathBuf>,
    request: plan::Request,
    inputs: plan::Inputs,
}

// 输入快照可能含有宿主凭据，只输出可在界面展示的内容。
impl std::fmt::Debug for Preview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Preview")
            .field("from", &self.from)
            .field("target", &self.target)
            .field("changes", &self.changes)
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

impl Preview {
    pub fn changes_program(&self) -> bool {
        self.request.switching()
    }
    pub fn needs_confirmation(&self) -> bool {
        self.clients.is_some() || self.disconnects()
    }
    pub fn disconnects(&self) -> bool {
        self.changes.iter().any(|change| change.settings.is_none())
    }
    pub fn client_options(&self) -> Option<&ClientOptions> {
        match &self.request {
            plan::Request::Client(Operation::Configure { options, .. })
            | plan::Request::AddCustom(options) => Some(options),
            _ => None,
        }
    }
    pub fn client_removal(&self) -> Option<bool> {
        match &self.request {
            plan::Request::Client(Operation::Remove { forget, .. }) => Some(*forget),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Manager {
    paths: GlobalHostPaths,
    root: PathBuf,
    search: Vec<PathBuf>,
    libraries: Vec<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Selection {
    active: Option<String>,
    previous: Option<String>,
    entry: Option<PathBuf>,
    previous_entry: Option<PathBuf>,
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("无法读取 {}", path.display())),
    }
}

fn version_id(raw: &str) -> Result<String> {
    let normalized = SemVer::parse(raw)?.to_string();
    ensure!(
        raw == normalized || raw == format!("v{normalized}"),
        "无效的版本号 {raw}"
    );
    Ok(normalized)
}

impl Manager {
    pub fn from_env() -> Result<Self> {
        let paths = GlobalHostPaths::from_env()?;
        let home = &paths.home_dir;
        ensure!(home.is_absolute(), "请将用户目录设为绝对路径");
        let mut libraries = vec![
            home.join(".magpie/library.json"),
            home.join(".config/magpie/library.json"),
        ];
        #[cfg(target_os = "macos")]
        libraries.push(home.join("Library/Application Support/magpie/library.json"));
        for name in ["MAGPIE_HOME", "MAGPIE_CONFIG_DIR", "MAGPIE_DATA_DIR"] {
            if let Some(dir) = std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                libraries.push(dir.join("library.json"));
            }
        }
        #[cfg(windows)]
        for name in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(dir) = std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                libraries.push(dir.join("magpie/library.json"));
            }
        }
        Ok(Self {
            root: home.join(".olem/desktop"),
            search: discovery::search_dirs(&paths),
            paths,
            libraries,
        })
    }

    fn binary(&self) -> PathBuf {
        self.root.join("bin").join(EXE)
    }

    fn stored(&self, version: &str) -> Result<PathBuf> {
        Ok(self
            .root
            .join("versions")
            .join(version_id(version)?)
            .join(EXE))
    }

    fn lock(&self) -> Result<File> {
        fs::create_dir_all(&self.root)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join("manager.lock"))?;
        lock.try_lock()
            .context("另一个窗口正在管理 Olem，请稍后重试")?;
        Ok(lock)
    }

    fn selection(&self) -> Result<Selection> {
        let Some(data) = read(&self.root.join("selection.json"))? else {
            return Ok(Selection::default());
        };
        let selected: Selection =
            serde_json::from_slice(&data).context("无法读取桌面端的 selection.json")?;
        for version in selected.active.iter().chain(&selected.previous) {
            version_id(version)?;
        }
        Ok(selected)
    }
    /// 自动识别只读本机环境，不在扫描时复制程序、写入宿主或修改 PATH。
    pub fn state(&self) -> Result<State> {
        let mut state = self.configuration()?;
        self.detect_host_versions(&mut state);
        self.check_clients(&mut state);
        Ok(state)
    }

    // 接入预览和事务校验只读取配置，不需要启动各宿主查询版本。
    fn configuration(&self) -> Result<State> {
        let saved = self.selection()?;
        let mut state = State {
            binary: self.binary(),
            previous: saved.previous,
            ..State::default()
        };
        match self.health_hosts() {
            Ok(hosts) => state.hosts = hosts,
            Err(e) => state.warnings.push(format!("暂时无法检查宿主配置。{e:#}")),
        }
        self.load_clients(&mut state);
        state.local = self.discover(&state.hosts, &state.clients, &mut state.warnings);
        let entry = saved.entry.unwrap_or_else(|| self.binary());
        if saved.active.is_some() && !state.local.iter().any(|p| p.path == entry) {
            match discovery::probe(&entry) {
                Ok(version) => {
                    let source = update::classify_install_origin(
                        &entry,
                        &olem_proto::normalize_canon_path(&entry),
                    )
                    .as_str();
                    state.local.insert(
                        0,
                        Program {
                            path: entry.clone(),
                            version,
                            source: source.into(),
                        },
                    );
                }
                Err(e) => state.warnings.push(format!("上次使用的程序不可用。{e:#}")),
            }
        }
        if let Some(program) = state
            .local
            .iter()
            .find(|p| p.path == entry)
            .or_else(|| state.local.first())
        {
            state.binary = program.path.clone();
            state.active = Some(program.version.clone());
            state.source = program.source.clone();
            let origin = update::classify_install_origin(
                &state.binary,
                &olem_proto::normalize_canon_path(&state.binary),
            );
            state.update_hint = origin.upgrade_hint();
            if saved.active.is_some() && saved.active != state.active && entry == state.binary {
                state.previous = saved.active;
            }
            if state.local.len() > 1 {
                state.warnings.push(
                    "检测到多个安装位置。请确认当前使用的路径，其他安装不会被自动移除。".into(),
                );
            }
            for host in &mut state.hosts {
                if host.configured
                    && !host.read_only
                    && let Some(path) = &host.command
                    && path.is_absolute()
                    && olem_proto::normalize_canon_path(path)
                        != olem_proto::normalize_canon_path(&state.binary)
                {
                    host.issues
                        .push("宿主使用了其他程序，可重新接入以统一路径。".into());
                }
            }
        } else if state.binary.try_exists()? {
            state.warnings.push(format!(
                "{} 已有其他程序，请先检查。",
                state.binary.display()
            ));
        }
        state.installed = self.installed(&mut state.warnings)?;
        Ok(state)
    }
}
