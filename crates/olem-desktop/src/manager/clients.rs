use super::*;
use installer::managed::{ChangePlan, custom_id};
use plan::Request;
use std::process::Command;

#[derive(Clone, PartialEq, Eq)]
pub struct ClientPlan {
    pub plan: ChangePlan,
    pub names: BTreeMap<String, String>,
    pub adopts: bool,
}

impl State {
    pub fn managed(&self) -> impl Iterator<Item = &Status> {
        self.clients.iter().filter(|s| s.target.is_some())
    }

    pub fn spec(&self, id: &str) -> Option<&ClientSpec> {
        self.specs.iter().find(|c| c.product == id)
    }

    pub fn client_name<'a>(&'a self, id: &'a str) -> &'a str {
        self.clients
            .iter()
            .find(|s| s.id == id)
            .map_or(id, |s| &s.name)
    }
}

// 只解析 --host 的可选值，避免把帮助正文中的产品名当作支持声明。
fn supported_clients(binary: &Path) -> Result<Vec<String>> {
    let home = olem_proto::TempDirGuard::new("olem-clients")?;
    let output = discovery::run(
        Command::new(binary)
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .args(["mcp", "--help"]),
        8,
    )?;
    ensure!(output.status.success(), "无法读取 Olem CLI 的 MCP 帮助");
    let help = std::str::from_utf8(&output.stdout)?;
    let Some((_, host)) = help.split_once("--host ") else {
        return Ok(vec![]);
    };
    let section = host
        .lines()
        .take_while(|line| !line.trim_start().starts_with('-'))
        .collect::<Vec<_>>()
        .join(" ");
    let Some((_, choices)) = section.split_once("possible values:") else {
        return Ok(vec![]);
    };
    Ok(choices
        .split(']')
        .next()
        .unwrap()
        .split(',')
        .map(|s| s.trim().to_owned())
        .collect())
}

pub(super) fn product(id: &str) -> &str {
    if id.starts_with("custom:") {
        "custom"
    } else {
        id
    }
}

fn new_custom_id(inventory: &Inventory, options: &ClientOptions) -> Result<String> {
    let name = options
        .name
        .as_deref()
        .context("请输入自定义宿主名称")?
        .trim();
    ensure!(!name.is_empty(), "请输入自定义宿主名称");
    let slug = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    let base = if slug.is_empty() { "editor" } else { &slug };
    let mut id = custom_id(base)?;
    let mut i = 2;
    while inventory.targets().contains_key(&id) {
        id = custom_id(&format!("{base}-{i}"))?;
        i += 1;
    }
    Ok(id)
}

// 自定义宿主共用同一个 MCP 服务时，一起预览工具模式的变更。
// 名称、位置和接管授权只属于当前宿主。
fn shared_changes(inventory: &Inventory, change: &Operation) -> Vec<Operation> {
    let mut changes = vec![change.clone()];
    let Operation::Configure { id, options } = change else {
        return changes;
    };
    let Some(old) = inventory.targets().get(id) else {
        return changes;
    };
    if !id.starts_with("custom:")
        || options
            .config
            .as_ref()
            .is_some_and(|p| *p != old.location.file)
        || options
            .segments
            .as_ref()
            .is_some_and(|s| *s != old.location.segments)
    {
        return changes;
    }
    for (other, target) in inventory.targets() {
        if other != id && other.starts_with("custom:") && target.location == old.location {
            changes.push(Operation::Configure {
                id: other.clone(),
                options: ClientOptions {
                    mode: options.mode,
                    ..Default::default()
                },
            });
        }
    }
    changes
}

impl Manager {
    pub(super) fn load_clients(&self, state: &mut State) {
        let inventory = match Inventory::load(&self.paths) {
            Ok(v) => v,
            Err(e) => {
                state
                    .warnings
                    .push(format!("无法读取全局客户端配置。{e:#}"));
                return;
            }
        };
        state.clients = inventory.statuses();
        state.specs = inventory.clients;
    }

    pub(super) fn check_clients(&self, state: &mut State) {
        if state.active.is_some() {
            match supported_clients(&state.binary) {
                Ok(names) => state.supported = names,
                Err(e) => state
                    .warnings
                    .push(format!("无法核对 CLI 支持的宿主。{e:#}")),
            }
        }
        let assignments = hosts::magpie_hosts(&self.libraries);
        for status in &mut state.clients {
            if assignments.as_ref().is_ok_and(|a| a.manages(&status.id)) {
                state.read_only_clients.insert(status.id.clone());
                status.issues.push("已由 Magpie 分配，保留原配置。".into());
            }
            let Some(target) = &status.target else {
                continue;
            };
            if !target.binary.is_file() {
                status
                    .issues
                    .push(format!("找不到程序 {}", target.binary.display()));
            } else if olem_proto::normalize_canon_path(&target.binary)
                != olem_proto::normalize_canon_path(&state.binary)
            {
                status
                    .issues
                    .push("宿主使用了其他程序，可重新接入以统一路径。".into());
            } else if state.active.as_ref() != Some(&target.version) {
                status
                    .issues
                    .push("记录的 CLI 版本与当前程序不同，请更新接入。".into());
            }
            if state.active.is_some() && !state.supported.iter().any(|v| v == product(&status.id)) {
                status
                    .issues
                    .push("当前 CLI 未声明支持该宿主，请升级后再接入。".into());
            }
        }
    }

    pub(super) fn plan_clients(
        &self,
        request: &Request,
        binary: &Path,
        entry: &Path,
        version: Option<&str>,
    ) -> Result<Option<ClientPlan>> {
        if matches!(request, Request::Host(..)) {
            return Ok(None);
        }
        let inventory = Inventory::load(&self.paths)?;
        let changes = match request {
            Request::Host(..) => unreachable!(),
            Request::Client(change) => shared_changes(&inventory, change),
            Request::AddCustom(options) => vec![Operation::Configure {
                id: new_custom_id(&inventory, options)?,
                options: options.clone(),
            }],
            Request::Switch(_) | Request::Use(_) => inventory
                .targets()
                .keys()
                .map(|id| Operation::Configure {
                    id: id.clone(),
                    options: ClientOptions::default(),
                })
                .collect(),
        };
        if changes.is_empty() {
            return Ok(None);
        }
        let assignments = hosts::magpie_hosts(&self.libraries)?;
        let mut names = BTreeMap::new();
        for change in &changes {
            let id = change.id();
            let name = match change {
                Operation::Configure { options, .. } => options.name.clone(),
                Operation::Remove { .. } => None,
            }
            .or_else(|| inventory.targets().get(id).map(|t| t.name.clone()))
            .or_else(|| inventory.client(id).map(|c| c.name.into()))
            .with_context(|| format!("找不到客户端 {id}"))?;
            ensure!(
                !assignments.manages(id)
                    || matches!(change, Operation::Remove { forget: true, .. }),
                "{name} 已由 Magpie 分配，只能解除管理"
            );
            names.insert(id.to_owned(), name);
        }
        if changes
            .iter()
            .any(|c| matches!(c, Operation::Configure { .. }))
        {
            let supported = supported_clients(binary).with_context(|| {
                format!(
                    "无法核对 {} 的兼容性",
                    names.values().cloned().collect::<Vec<_>>().join("、")
                )
            })?;
            let missing = names
                .iter()
                .filter(|(id, _)| !supported.iter().any(|v| v == product(id)))
                .map(|(_, name)| name.as_str())
                .collect::<Vec<_>>();
            ensure!(
                missing.is_empty(),
                "目标 CLI 不支持 {}。请更换版本或先解除相应接入，原配置已保留。",
                missing.join("、")
            );
        }
        // 仅移除时无需可用的可执行文件，后端也不会更新任何版本记录。
        let plan = inventory
            .plan(entry, version.unwrap_or_default(), &changes)
            .context("无法生成全局配置预览")?;
        let adopts = plan
            .reports(true)
            .iter()
            .flat_map(|r| &r.actions)
            .any(|a| a.action.starts_with("adopt "));
        Ok(Some(ClientPlan {
            plan,
            names,
            adopts,
        }))
    }
}
