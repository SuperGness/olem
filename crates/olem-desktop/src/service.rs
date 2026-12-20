//! Single worker owns the registry and serializes changes. The UI only sees snapshots.
use crate::dashboard::{Dashboard, Processes};
use crate::engine::{
    Change, Doctor, Engine, HostReport, Installations, Preview, Status, Update, UsageReport,
    host_name,
};
use crate::install::Bundle;
use anyhow::{Context, Result, ensure};
use olem_proto::HostKind;
use olem_store::projects::Registry;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

#[derive(Debug)]
pub enum Action {
    Refresh,
    Projects,
    Choose(PathBuf),
    Install,
    Preview(HostKind, Change),
    Apply(Arc<Preview>, Option<String>),
    Add(PathBuf),
    Relocate(String, PathBuf),
    Remove(String),
    Exclude(String, bool),
    Inspect(String),
    Usage,
    Check(String),
    Update(Arc<Update>),
}

impl Action {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Refresh => "检查引擎和全局配置",
            Self::Projects => "刷新项目",
            Self::Choose(_) => "选择引擎",
            Self::Install => "安装引擎",
            Self::Preview(..) => "预览配置",
            Self::Apply(..) => "更新全局配置",
            Self::Add(_) => "添加项目",
            Self::Remove(_) => "移除项目",
            Self::Relocate(..) => "重新定位",
            Self::Exclude(_, true) => "排除项目",
            Self::Exclude(_, false) => "解除排除",
            Self::Inspect(_) => "查询运行状态",
            Self::Usage => "读取本机宿主用量",
            Self::Check(_) => "检查引擎版本",
            Self::Update(_) => "更新引擎",
        }
    }

    pub fn modifies_engine(&self) -> bool {
        matches!(self, Self::Install | Self::Update(_) | Self::Apply(..))
    }
}

#[derive(Debug)]
pub struct Inspection {
    pub id: String,
    pub doctor: Doctor,
    pub status: Option<Status>,
    pub issue: Option<String>,
    pub checked_at: SystemTime,
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub installations: Arc<Installations>,
    pub preferred: Option<PathBuf>,
    pub preference_issue: Option<String>,
    pub engine: Option<Engine>,
    pub bundle: Option<Bundle>,
    pub bundle_issue: Option<String>,
    pub doctor: Option<Arc<Doctor>>,
    pub dashboard: Option<Arc<Dashboard>>,
    pub processes: Option<Arc<Processes>>,
    pub inspection: Option<Arc<Inspection>>,
    pub usage: Option<Arc<UsageReport>>,
    pub update: Option<Arc<Update>>,
    pub checked_input: Option<String>,
    pub result: Option<Arc<HostReport>>,
}

impl State {
    pub fn configured(&self) -> usize {
        self.doctor.as_ref().map_or(0, |d| {
            d.hosts.iter().filter(|h| h.global_configured).count()
        })
    }

    pub fn host_issues(&self) -> Vec<String> {
        self.doctor
            .iter()
            .flat_map(|d| d.hosts.iter())
            .filter(|h| h.global_configured && (!h.rules_up_to_date || !h.advisories.is_empty()))
            .map(|h| host_name(&h.host).to_owned())
            .collect()
    }
}

#[derive(Debug)]
pub enum Outcome {
    Ready,
    Installed,
    Selected(String),
    Preview(Arc<Preview>),
    Success(String),
    Warning(String),
}

pub struct Service {
    dir: PathBuf,
    registry: Registry,
    pub state: State,
}

impl Service {
    pub fn open(dir: &Path) -> Result<Self> {
        let registry = Registry::open(dir).context("无法打开本机项目清单")?;
        let settings = dir.join("engine.json");
        let (preferred, preference_issue) = match std::fs::read(&settings) {
            Ok(raw) => match serde_json::from_slice::<PathBuf>(&raw) {
                Ok(path) if path.is_absolute() => (Some(path), None),
                _ => (None, Some("已保存的引擎路径无效，请重新选择。".into())),
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(err) => (
                None,
                Some(format!("无法读取 {} · {err}", settings.display())),
            ),
        };
        Ok(Self {
            dir: dir.to_owned(),
            registry,
            state: State {
                preferred,
                preference_issue,
                ..Default::default()
            },
        })
    }

    fn engine(&self) -> Result<&Engine> {
        self.state.engine.as_ref().context("请先选择或安装引擎")
    }

    fn refresh_engine(&mut self) -> Result<()> {
        let found = Installations::discover(&self.dir, self.state.preferred.as_deref());
        let next = if self.state.preference_issue.is_some() {
            None
        } else {
            found.selected(self.state.preferred.as_deref())
        };
        if self.state.engine != next {
            self.state.inspection = None;
            self.state.result = None;
            self.state.update = None;
            self.state.checked_input = None;
            self.state.usage = None;
        }
        self.state.engine = next;
        self.state.installations = Arc::new(found);
        self.state.bundle = None;
        self.state.bundle_issue = None;
        if self.state.installations.engines.is_empty() {
            match Bundle::locate() {
                Ok(bundle) => self.state.bundle = Some(bundle),
                Err(err) => self.state.bundle_issue = Some(format!("{err:#}")),
            }
        }
        self.check_hosts()
    }

    fn check_hosts(&mut self) -> Result<()> {
        self.state.doctor = None;
        if let Some(engine) = &self.state.engine {
            self.state.doctor = Some(Arc::new(engine.doctor(&self.dir, &self.dir)?));
        }
        Ok(())
    }

    fn select(&mut self, engine: Engine) -> Result<()> {
        olem_proto::write_json_atomic(&self.dir.join("engine.json"), &engine.path)?;
        self.state.preferred = Some(engine.path);
        self.state.preference_issue = None;
        self.refresh_engine()?;
        self.engine()?;
        Ok(())
    }

    fn refresh_projects(&mut self) -> Result<()> {
        let dashboard = Dashboard::read(self.registry.list()?);
        if self
            .state
            .inspection
            .as_ref()
            .is_some_and(|s| dashboard.row(&s.id).is_none_or(|r| r.repo.is_none()))
        {
            self.state.inspection = None;
        }
        self.state.dashboard = Some(Arc::new(dashboard));
        self.probe();
        Ok(())
    }

    /// The only operation performed by the tray timer. Never run doctor/status here.
    pub fn probe(&mut self) {
        if let Some(dashboard) = &self.state.dashboard {
            self.state.processes = Some(Arc::new(dashboard.probe()));
        }
    }

    fn inspect(&mut self, id: &str) -> Result<()> {
        self.state.inspection = None;
        let row = self
            .state
            .dashboard
            .as_ref()
            .and_then(|d| d.row(id))
            .context("请重新选择项目")?;
        let repo = row.project.resolve()?;
        let engine = self.engine()?;
        let doctor = engine.doctor(&self.dir, &repo.worktree_root)?;
        let mut status = None;
        let mut issue = None;
        if doctor.repository.daemon_running {
            match engine.status(&self.dir, &repo) {
                Ok(current) => status = Some(current),
                Err(error) => issue = Some(format!("暂时无法确认进程响应 · {error:#}")),
            }
        } else if repo.read_any_live_daemon_discovery().is_some() {
            issue = Some("检测到进程，暂时无法确认服务是否响应".into());
        }
        self.state.inspection = Some(Arc::new(Inspection {
            id: id.into(),
            doctor,
            status,
            issue,
            checked_at: SystemTime::now(),
        }));
        self.probe();
        Ok(())
    }

    pub fn run(&mut self, action: Action) -> Result<Outcome> {
        match action {
            Action::Refresh => {
                self.refresh_projects()?;
                self.refresh_engine()?;
            }
            Action::Projects => self.refresh_projects()?,
            Action::Choose(path) => {
                self.select(Engine::probe(&self.dir, &path)?)?;
                return Ok(Outcome::Success(
                    "已选择引擎。已接入的宿主可通过修复切换路径。".into(),
                ));
            }
            Action::Install => {
                let result = self
                    .state
                    .bundle
                    .as_ref()
                    .context("未找到安装资源")?
                    .install(&self.dir);
                if result.is_err() {
                    let _ = self.refresh_engine();
                }
                self.select(result?)?;
                return Ok(Outcome::Installed);
            }
            Action::Preview(host, change) => {
                let p = self.engine()?.preview(&self.dir, host, change)?;
                return Ok(Outcome::Preview(Arc::new(p)));
            }
            Action::Apply(p, selected) => {
                let applied = self.engine()?.apply(&self.dir, &p);
                self.state.result = applied.as_ref().ok().cloned().map(Arc::new);
                let verify = self.check_hosts();
                // Only revisit a project the user explicitly inspected and still has selected.
                if let Some(previous) = self.state.inspection.take()
                    && selected.as_ref() == Some(&previous.id)
                {
                    let _ = self.inspect(&previous.id);
                }
                applied?;
                verify.context("已执行操作，未能复查全局配置")?;
                let h = self
                    .state
                    .doctor
                    .as_ref()
                    .and_then(|d| d.host(p.host))
                    .context("引擎未报告该宿主的状态")?;
                let name = host_name(p.host.as_str());
                ensure!(
                    h.global_configured == (p.change == Change::Setup),
                    "{name} 的全局配置未达到预期，请检查操作结果"
                );
                let local = self
                    .state
                    .inspection
                    .as_ref()
                    .and_then(|i| i.doctor.host(p.host))
                    .is_some_and(|h| h.workspace_configured);
                let message = match p.change {
                    Change::Remove if local => {
                        format!("{name} 全局接入已移除，当前项目仍有单独配置。")
                    }
                    Change::Remove => format!("{name} 全局接入已移除，项目配置未更改。"),
                    Change::Setup if p.host == HostKind::Codex => {
                        "已接入 Codex CLI，请在 Codex 的 /hooks 中审核新增命令。".into()
                    }
                    Change::Setup => format!("{name} 全局接入已更新，请重启宿主。"),
                };
                return Ok(Outcome::Success(message));
            }
            Action::Add(path) => {
                let id = self.registry.add(&path)?;
                self.refresh_projects()?;
                return Ok(Outcome::Selected(id));
            }
            Action::Relocate(id, path) => {
                let next = self.registry.relocate(&id, &path)?;
                self.refresh_projects()?;
                return Ok(Outcome::Selected(next));
            }
            Action::Remove(id) => {
                self.registry.remove(&id)?;
                self.refresh_projects()?;
            }
            Action::Exclude(id, excluded) => {
                self.registry.exclude(&id, excluded)?;
                self.refresh_projects()?;
            }
            Action::Inspect(id) => self.inspect(&id)?,
            Action::Usage => {
                self.state.usage = None;
                self.state.usage = Some(Arc::new(self.engine()?.host_usage(&self.dir)?));
            }
            Action::Check(version) => {
                self.state.update = None;
                self.state.checked_input = None;
                self.state.update =
                    Some(Arc::new(self.engine()?.check_update(&self.dir, &version)?));
                self.state.checked_input = Some(version);
            }
            Action::Update(checked) => {
                ensure!(
                    self.state
                        .update
                        .as_ref()
                        .is_some_and(|known| Arc::ptr_eq(known, &checked)),
                    "版本检查结果已变化，请重新检查"
                );
                let result = self.engine()?.update(&self.dir, &checked);
                self.state.update = None;
                self.state.checked_input = None;
                let recheck = self.refresh_engine();
                let report = result?;
                let replaced = report.replaced();
                let partial = report.partial_failure();
                let message = report.message().to_owned();
                self.state.update = Some(Arc::new(report));
                recheck.context("更新操作已执行，请重新检查本机引擎")?;
                if replaced {
                    ensure!(
                        Some(&self.engine()?.version) == checked.target_version.as_ref(),
                        "替换后引擎版本与目标不符，请检查安装路径"
                    );
                }
                return Ok(if replaced && !partial {
                    Outcome::Success(message)
                } else {
                    Outcome::Warning(message)
                });
            }
        }
        Ok(Outcome::Ready)
    }
}
