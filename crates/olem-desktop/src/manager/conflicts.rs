use super::*;
use olem_host::ConflictSeverity;
use olem_host::conflicts::{ConflictPlan, prepare_hard_conflicts, scan_global_host_conflicts};
use olem_host::installer::pi::{McpIssue, mcp_issue};

// 预览持有配置快照，界面只读取插件、配置位置和备份路径。
pub struct ConflictPreview {
    pub name: &'static str,
    pub plugin: &'static str,
    host: &'static str,
    locations: Vec<DetectedConflict>,
    plugin_files: plan::Inputs,
    plan: ConflictPlan,
}

impl ConflictPreview {
    pub fn changes(&self) -> impl Iterator<Item = (&DetectedConflict, &Path)> {
        self.locations
            .iter()
            .zip(self.plan.actions())
            .map(|(c, a)| {
                (
                    c,
                    a.backup_path.as_deref().expect("已排除需要手动处理的配置"),
                )
            })
    }
}

impl Host {
    pub fn manual_resolution(&self, locations: &[DetectedConflict]) -> Option<&'static str> {
        if self.magpie {
            Some("此接入由 Magpie 管理。请在 Magpie 或宿主中停用冲突插件，然后刷新。")
        } else if self.id == "dsh" && locations.iter().any(|c| c.kind == "mcp_server") {
            Some("请在下列 DSH 配置中核对并停用对应服务。自动修改 YAML 可能影响其他服务。")
        } else if locations.iter().any(|c| !c.config_path.is_absolute()) {
            Some("请先将宿主的配置目录设为绝对路径，再刷新检查结果。")
        } else {
            None
        }
    }
}

impl Manager {
    pub(super) fn health_hosts(&self) -> Result<Vec<Host>> {
        let mut hosts = self.hosts()?;
        // 仅提示用户检查 Pi 的路由。适配器可能还管理其他服务，不参与自动停用或安装事务校验。
        if let Some(pi) = hosts
            .iter_mut()
            .find(|h| h.id == "pi" && h.connected() && !h.magpie)
        {
            let dir = &self.paths.pi_agent_dir;
            let session_server = installer::json_olem_server(&dir.join("mcp.json")).is_none();
            match mcp_issue(dir, None, session_server) {
                Ok(Some(McpIssue::Adapter)) => pi.issues.push(
                    "pi-mcp-adapter 可能只提供代理入口。如需直接展示 Olem 工具，请在 pi config 中停用适配器并启用内置 MCP，然后新建会话。".into(),
                ),
                Ok(Some(McpIssue::BuiltinDisabled)) => pi.issues.push(
                    "Pi 已关闭内置 MCP。如未使用其他 MCP 扩展，请在 pi config 中重新启用并新建会话。".into(),
                ),
                Ok(None) => {}
                Err(error) => pi.issues.push(format!("无法检查 Pi 的 MCP 设置。{error:#}")),
            }
        }
        if hosts.iter().any(Host::connected) {
            for conflict in scan_global_host_conflicts(&self.paths) {
                if conflict.severity == ConflictSeverity::HardConflict
                    && let Some(host) = hosts
                        .iter_mut()
                        .find(|h| h.connected() && h.id == conflict.host)
                {
                    host.conflicts
                        .entry(conflict.plugin_id)
                        .or_default()
                        .push(conflict);
                }
            }
        }
        Ok(hosts)
    }

    fn selected_conflict(
        &self,
        id: &str,
        plugin: &str,
    ) -> Result<(&'static str, Vec<DetectedConflict>)> {
        let mut host = self
            .health_hosts()?
            .into_iter()
            .find(|h| h.id == id)
            .context("找不到所选宿主，请刷新后重试")?;
        let locations = host
            .conflicts
            .remove(plugin)
            .context("冲突已变化，请刷新后重试")?;
        if let Some(reason) = host.manual_resolution(&locations) {
            bail!(reason);
        }
        Ok((host.name, locations))
    }

    pub fn preview_conflict(&self, id: &str, plugin: &str) -> Result<ConflictPreview> {
        let (name, locations) = self.selected_conflict(id, plugin)?;
        let plan =
            prepare_hard_conflicts(&locations).context("无法生成停用预览，请检查冲突配置")?;
        ensure!(
            plan.actions().len() == locations.len()
                && plan.actions().iter().all(|a| a.backup_path.is_some()),
            "无法自动处理 {name} 的全部 {plugin} 配置，请核对列出的文件"
        );
        // 文件修改由配置事务校验。对即将移出的插件目录，另核对清单和服务配置。
        let mut plugin_files = plan::Inputs::new();
        for c in locations.iter().filter(|c| c.kind == "agy_plugin") {
            for file in ["plugin.json", "mcp_config.json"] {
                let path = c.config_path.join(file);
                let contents = read(&path)?;
                plugin_files.insert(path, contents);
            }
        }
        Ok(ConflictPreview {
            plugin_files,
            name,
            host: locations[0].host,
            plugin: locations[0].plugin_id,
            locations,
            plan,
        })
    }

    pub fn resolve_conflict(&self, preview: ConflictPreview) -> Result<()> {
        let _lock = self.lock()?;
        let (_, current) = self.selected_conflict(preview.host, preview.plugin)?;
        ensure!(current == preview.locations, "冲突配置已变化，请重新预览");
        for (path, expected) in preview.plugin_files {
            ensure!(
                read(&path)? == expected,
                "{} 已变化，请重新预览",
                path.display()
            );
        }
        preview.plan.apply().with_context(|| {
            format!(
                "无法停用 {} 的 {}，请核对配置后重新预览",
                preview.name, preview.plugin
            )
        })?;
        Ok(())
    }
}
