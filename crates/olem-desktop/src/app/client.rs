use super::*;
use olem_desktop::manager::OlemMode;
use olem_host::installer::{
    RulePolicy,
    managed::{self, Status},
    mcp_config::{self, ConfigFormat},
};

pub struct Editor {
    pub id: Option<String>,
    pub name: String,
    pub path: String,
    pub format: Option<ConfigFormat>,
    pub pointer: Option<String>,
    pub candidates: Vec<String>,
    pub problem: Option<String>,
    pub mode: OlemMode,
    pub rules: RulePolicy,
    pub hooks: bool,
    pub skills: bool,
    pub copy_only: bool,
    inspection: Option<Receiver<Result<Vec<String>>>>,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            path: String::new(),
            format: Some(ConfigFormat::Json),
            pointer: None,
            candidates: vec![],
            problem: None,
            mode: OlemMode::Full,
            rules: RulePolicy::Prefer,
            hooks: false,
            skills: false,
            copy_only: false,
            inspection: None,
        }
    }
}

impl Editor {
    pub fn from_status(state: &State, status: &Status) -> Self {
        let spec = state.spec(&status.id);
        let default_path = spec.and_then(|c| c.mcp.as_ref());
        let target = status.target.as_ref();
        let path = target.map(|t| &t.location.file).or(default_path);
        Self {
            id: Some(status.id.clone()),
            name: status.name.clone(),
            path: path.map(|p| p.display().to_string()).unwrap_or_default(),
            format: target
                .map(|t| t.location.format)
                .or_else(|| spec.map(|c| c.format)),
            pointer: target.map(|t| mcp_config::pointer(&t.location.segments)),
            mode: target.map_or(OlemMode::Full, |t| t.mode),
            rules: target.map_or(RulePolicy::Prefer, |t| t.rules),
            hooks: target.map_or_else(|| spec.is_some_and(|c| c.hooks.is_some()), |t| t.hooks),
            skills: target.map_or_else(|| spec.is_some_and(|c| c.skill.is_some()), |t| t.skills),
            ..Default::default()
        }
    }

    pub fn custom(&self) -> bool {
        self.id
            .as_deref()
            .is_none_or(|id| id.starts_with("custom:"))
    }

    pub fn reset_location(&mut self) {
        self.inspection = None;
        self.pointer = None;
        self.candidates.clear();
        self.problem = None;
    }

    pub fn change_path(&mut self) {
        self.reset_location();
        self.format = managed::infer_format(Path::new(&self.path)).ok();
    }

    pub fn inspecting(&self) -> bool {
        self.inspection.is_some()
    }

    pub(super) fn receive(&mut self) -> bool {
        let Some(rx) = &self.inspection else {
            return false;
        };
        let result = match rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => Err(anyhow::anyhow!("配置检查意外中断")),
            Ok(result) => result,
        };
        self.inspection = None;
        match result {
            Ok(paths) => {
                self.pointer = (paths.len() == 1).then(|| paths[0].clone());
                self.candidates = paths;
            }
            Err(e) => self.problem = Some(format!("{e:#}")),
        }
        true
    }

    pub fn action(&self, state: &State) -> Result<Action> {
        ensure!(!self.copy_only, "复制配置不会修改文件");
        let mut options = ClientOptions {
            mode: Some(self.mode),
            adopt: true,
            ..Default::default()
        };
        if self.custom() {
            let path = PathBuf::from(&self.path);
            ensure!(!self.name.trim().is_empty(), "请输入宿主名称");
            ensure!(path.is_absolute(), "请指定全局配置文件的绝对路径");
            options.name = Some(self.name.trim().into());
            options.config = Some(path);
            options.format = Some(self.format.context("请选择配置格式")?);
            options.segments = Some(
                mcp_config::parse_pointer(
                    self.pointer.as_deref().context("请先识别或指定服务位置")?,
                )
                .context("请输入有效的服务位置，例如 /tools/mcpServers")?,
            );
        } else {
            let spec = state
                .spec(self.id.as_deref().unwrap())
                .context("客户端信息已变化，请刷新")?;
            ensure!(
                spec.mcp.is_some(),
                "{}",
                spec.note.as_deref().unwrap_or("缺少全局 MCP 配置路径")
            );
            options.rules = Some(self.rules);
            options.hooks = Some(self.hooks);
            options.skills = Some(self.skills);
        }
        Ok(match &self.id {
            Some(id) => Action::Client(Operation::Configure {
                id: id.clone(),
                options,
            }),
            None => Action::AddCustom(options),
        })
    }
}

fn inspect(path: &Path, format: ConfigFormat) -> Result<Vec<String>> {
    ensure!(path.is_absolute(), "请指定全局配置文件的绝对路径");
    let raw = match fs::metadata(path) {
        Ok(meta) => {
            ensure!(meta.is_file(), "请选择普通配置文件");
            fs::read_to_string(path).context("无法读取配置文件，请检查路径、权限与编码")?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).context("无法检查配置文件"),
    };
    if matches!(raw.trim(), "" | "{}") {
        return Ok(vec![mcp_config::pointer(&managed::default_segments(
            format,
        ))]);
    }
    let locations = mcp_config::candidates(format, &raw)
        .context("无法识别服务列表，请检查文件格式，或复制 MCP 配置手动接入")?;
    ensure!(
        !locations.is_empty(),
        "没有识别到 MCP 服务列表。请指定服务位置，或复制配置手动接入。"
    );
    Ok(locations
        .iter()
        .map(|keys| mcp_config::pointer(keys))
        .collect())
}

impl Desktop {
    pub fn client_draft_mut(&mut self) -> Option<&mut Editor> {
        match &mut self.editing {
            Some(HostDraft::Client(draft)) => Some(draft),
            _ if self.page == Page::Manual => Some(&mut self.editor),
            _ => None,
        }
    }

    pub fn inspect_client(&mut self) {
        let draft = self.client_draft_mut().unwrap();
        draft.reset_location();
        let Some(format) = draft.format else {
            draft.problem = Some("请选择 JSON、JSONC 或 TOML。".into());
            return;
        };
        let path = PathBuf::from(&draft.path);
        let (tx, rx) = mpsc::channel();
        draft.inspection = Some(rx);
        let waker = self.waker.clone();
        thread::spawn(move || {
            if tx.send(inspect(&path, format)).is_ok()
                && let Some(waker) = waker
            {
                waker.wake();
            }
        });
    }
}
