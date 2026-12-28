use super::*;
use olem_desktop::manager::{ConflictPreview, Host};
use olem_host::DetectedConflict;

fn conflict_reason(plugin: &str) -> &'static str {
    match plugin {
        "agy-fast" => "会重复加载代码检索、编辑和检查工具。",
        "fastctx" => "与 Olem 重复提供文件检索、替换和命令执行工具。",
        "codegraph" => "也会分析代码调用关系，可能要求宿主优先使用它。",
        "serena" => "符号检索和编辑工具与 Olem 重叠。",
        "rtk" => "可能与 Olem 同时改写终端命令。",
        _ => "不建议与 Olem 同时启用。",
    }
}

pub(super) fn preview(ui: &mut Ui<'_>, t: Palette, plan: &ConflictPreview) {
    ui.text(format!("在 {} 中停用 {}", plan.name, plan.plugin))
        .font_semibold()
        .w_fill();
    note(ui, "仅修改此宿主的全局配置。请在当前任务结束后重连宿主。");
    let height = if plan.changes().count() == 1 {
        144
    } else {
        252
    };
    ui.scroll().w_fill().h(height).gap(10).children(|ui| {
        for (c, backup) in plan.changes() {
            let description = match c.kind {
                "agy_plugin" => "将整个插件移出加载目录，保留全部文件".into(),
                "mcp_server" => format!("移除 MCP 服务 {}", c.server_key.as_deref().unwrap()),
                "managed_rule" => format!("移除 {} 的工作流规则", c.plugin_id),
                "hook" => "移除 RTK 的命令改写钩子".into(),
                _ => unreachable!(),
            };
            ui.column()
                .w_fill()
                .p(10)
                .gap(5)
                .bg(t.nav.alpha(0.55))
                .rounded(8)
                .children(|ui| {
                    ui.text(description).font_medium().text_size(13.).w_fill();
                    for (title, path) in [("原位置", c.config_path.as_path()), ("备份位置", backup)]
                    {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.text(title).w(52).text_size(12.).muted();
                            ui.text(path.display())
                                .w_fill()
                                .mono()
                                .text_size(12.)
                                .selectable();
                            if icon_button(ui, Icon::Copy, "复制路径") {
                                ui.copy_text(path.display().to_string());
                                ui.toast("已复制路径").success();
                            }
                        });
                    }
                });
        }
    });
}

fn plugin_row(
    ui: &mut Ui<'_>,
    t: Palette,
    host: &Host,
    plugin: &'static str,
    locations: &[DetectedConflict],
    fb: &Feedback,
) -> Option<Action> {
    let mut action = None;
    let manual = host.manual_resolution(locations);
    ui.column()
        .w_fill()
        .px(14)
        .py(10)
        .gap(2)
        .rounded(9)
        .bg(t.nav.alpha(0.55))
        .children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                ui.text(plugin).font_semibold().selectable();
                ui.text(conflict_reason(plugin))
                    .w_fill()
                    .text_size(12.5)
                    .text_color(t.body);
                if manual.is_some() {
                    tag(ui, "手动处理", t.warning);
                } else {
                    let review = Action::Conflict(host.id, plugin);
                    if ui
                        .button("解决冲突")
                        .outline()
                        .small()
                        .act(fb, &review)
                        .clicked()
                    {
                        action = Some(review);
                    }
                }
            });
            if let Some(reason) = manual {
                note(ui, reason);
            }
            for location in locations {
                let kind = match location.kind {
                    "agy_plugin" => "插件目录",
                    "mcp_server" => "MCP 服务",
                    "managed_rule" => "工作流规则",
                    "hook" => "钩子",
                    other => other,
                };
                ui.row().w_fill().items_center().gap(10).children(|ui| {
                    ui.text(kind).text_size(12.).muted().w(64);
                    if let Some(key) = &location.server_key
                        && key != plugin
                        && location.kind == "mcp_server"
                    {
                        ui.text(key)
                            .mono()
                            .text_size(12.)
                            .w(90)
                            .truncate()
                            .tooltip(key);
                    }
                    path_line(ui, t, location.config_path.display());
                });
            }
        });
    action
}

fn host_row(ui: &mut Ui<'_>, t: Palette, host: &Host) {
    ui.row().w_fill().items_center().gap(12).children(|ui| {
        host_logo(ui, host.id, 36.);
        ui.column().w_fill().gap(3).children(|ui| {
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                ui.text(host.name).font_semibold().text_size(14.5);
                management::host_version(ui, host.name, host.detected, host.installation.as_ref());
            });
            if let Some(path) = &host.command {
                ui.text(path.display())
                    .mono()
                    .text_size(12.)
                    .muted()
                    .w_fill()
                    .truncate()
                    .tooltip(path.display());
            }
        });
        ui.row().items_center().gap(6).children(|ui| {
            tag(ui, management::status(host), t.dim);
            if !host.conflicts.is_empty() {
                tag(
                    ui,
                    &format!("{} 项插件冲突", host.conflicts.len()),
                    t.danger,
                );
            } else if host.issues.is_empty() {
                tag(ui, "未发现冲突", t.accent);
            } else {
                tag(ui, "配置需检查", t.warning);
            }
        });
    });
    for issue in &host.issues {
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            ui.icon(Icon::Warning).size(13.).text_color(t.danger);
            ui.text(issue)
                .text_color(t.danger)
                .text_size(12.5)
                .w_fill()
                .selectable();
        });
    }
}

impl Desktop {
    pub(super) fn health_status(&self, t: Palette) -> (Icon, Color, String, String) {
        let state = &self.state;
        let conflicts: usize = state.hosts.iter().map(|h| h.conflicts.len()).sum();
        let config = state.warnings.len()
            + state.hosts.iter().map(|h| h.issues.len()).sum::<usize>()
            + state.managed().map(|s| s.issues.len()).sum::<usize>();
        let mut categories = std::collections::BTreeMap::new();
        if config > 0 {
            categories.insert("配置提醒", config);
        }
        for check in &state.diagnostics {
            if check.result.is_err() {
                *categories.entry(check.label).or_default() += 1;
            }
        }
        if !categories.is_empty() {
            let count = conflicts + categories.values().sum::<usize>();
            let mut parts = Vec::new();
            if conflicts > 0 {
                parts.push(format!("插件冲突 {conflicts} 项"));
            }
            for (label, n) in categories {
                parts.push(format!("{label} {n} 项"));
            }
            return (
                Icon::Warning,
                t.warning,
                format!("{count} 项需关注"),
                parts.join(" · "),
            );
        }
        if conflicts > 0 {
            return (
                Icon::Warning,
                t.warning,
                format!("{conflicts} 项插件冲突"),
                "建议停用冲突插件，重连宿主后再检查。".into(),
            );
        }
        if state.active.is_none() {
            let title = if self.busy.is_some() {
                "正在检测…"
            } else {
                "待启用"
            };
            return (
                Icon::Shield,
                t.dim,
                title.into(),
                "启用 CLI 后可检查守护进程".into(),
            );
        }
        let (title, detail) = if state.diagnostics.is_empty() {
            ("配置正常", "终端和守护进程尚未检查")
        } else {
            ("检查通过", "未发现配置或运行问题")
        };
        (Icon::ShieldCheck, t.accent, title.into(), detail.into())
    }

    pub(super) fn health(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let (icon, color, title, detail) = self.health_status(t);
        let state = &self.state;
        card(ui, t, |ui| {
            ui.row().w_fill().gap(16).items_center().children(|ui| {
                icon_box(ui, icon, color, 44.);
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(title).text_size(17.).font_semibold();
                    note(ui, detail);
                });
            });
        });
        let fb = self.feedback();
        let mut action = None;
        let mut go_hosts = false;
        card_flush(ui, t, |ui| {
            let connected: Vec<_> = state.hosts.iter().filter(|h| h.connected()).collect();
            let managed: Vec<_> = state.managed().collect();
            let total_connected = connected.len() + managed.len();
            ui.row()
                .w_fill()
                .pl(20)
                .pr(14)
                .py(16)
                .gap(8)
                .items_center()
                .children(|ui| {
                    heading(ui, "宿主与插件");
                    if total_connected > 0 {
                        tag(ui, &format!("已接入 {total_connected} 个"), t.dim);
                    }
                    ui.spacer();
                    go_hosts = more(ui, "管理接入");
                });
            if connected.is_empty() && managed.is_empty() {
                ui.row().w_fill().px(20).pb(18).children(|ui| {
                    note(
                        ui,
                        if state.hosts.is_empty() {
                            "暂未获取到宿主配置。"
                        } else {
                            "尚未全局接入宿主。接入后会自动检查插件冲突。"
                        },
                    );
                });
            }
            for host in &connected {
                ui.separator();
                ui.column().w_fill().px(20).py(14).gap(10).children(|ui| {
                    host_row(ui, t, host);
                    for (&plugin, locations) in &host.conflicts {
                        if let Some(review) = plugin_row(ui, t, host, plugin, locations, &fb) {
                            action = Some(review);
                        }
                    }
                });
            }
            for status in &managed {
                ui.separator();
                ui.column().w_fill().px(20).py(14).gap(8).children(|ui| {
                    clients::health_row(ui, t, state, status);
                });
            }
            let extra_issues: Vec<_> = state
                .hosts
                .iter()
                .filter(|h| !h.connected())
                .flat_map(|h| h.issues.iter().map(move |issue| (h.name, issue)))
                .collect();
            let codex_hint = connected.iter().any(|h| h.id == "codex");
            if !extra_issues.is_empty() || codex_hint {
                ui.separator();
                ui.column().w_fill().px(20).py(12).gap(6).children(|ui| {
                    for (name, issue) in extra_issues {
                        ui.text(format!("{name} · {issue}"))
                            .w_fill()
                            .text_size(13.)
                            .text_color(t.danger)
                            .selectable();
                    }
                    if codex_hint {
                        note(ui, "请在 Codex 的 /hooks 中确认钩子信任状态。");
                    }
                });
            }
        });
        card(ui, t, |ui| {
            card_header(ui, "终端与守护进程", None, |ui| {
                if let Some(v) = &state.active {
                    tag(ui, &format!("CLI v{v}"), t.dim);
                }
            });
            if state.active.is_some() {
                path_line(ui, t, state.binary.display());
            } else {
                note(ui, "尚未启用 CLI，无法检查守护进程。");
            }
            if state.diagnostics.is_empty() && state.active.is_some() {
                note(
                    ui,
                    "运行诊断可核对新终端中的命令路径，并检查已知项目的守护进程。",
                );
            }
            for warning in &state.warnings {
                ui.text(warning)
                    .text_color(t.danger)
                    .w_fill()
                    .text_size(13.)
                    .selectable();
            }
            for check in &state.diagnostics {
                let (icon, color, detail) = match &check.result {
                    Ok(text) => (Icon::Check, t.accent, text),
                    Err(text) => (Icon::Warning, t.danger, text),
                };
                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    ui.icon(icon).size(15.).text_color(color);
                    ui.text(check.label).w(66).font_medium().text_size(13.);
                    ui.text(detail)
                        .w_fill()
                        .text_size(13.)
                        .selectable()
                        .text_color(if check.result.is_err() {
                            t.danger
                        } else {
                            t.body
                        });
                });
            }
            if !state.missing_projects.is_empty() {
                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    ui.icon(Icon::Info).size(15.).text_color(t.dim);
                    note(
                        ui,
                        format!(
                            "已跳过 {} 个不存在的历史项目目录。",
                            state.missing_projects.len()
                        ),
                    );
                    if ui.button("复制目录列表").ghost().small().clicked() {
                        let paths = state
                            .missing_projects
                            .iter()
                            .map(|path| path.display().to_string())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.copy_text(&paths);
                        ui.toast("已复制目录列表").success();
                    }
                });
            }
        });
        if go_hosts {
            self.navigate(Page::Hosts);
        }
        if let Some(action) = action {
            self.run(action);
        }
    }
}
