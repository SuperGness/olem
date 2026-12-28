use super::*;
use crate::app::Editor;
use management::{active_tip, choice, mode_row, option_row, rules_row, settings_panel};
use olem_desktop::manager::{Preview, RulePolicy, State};
use olem_host::installer::{
    self,
    managed::{self, Status},
    mcp_config::{self, ConfigFormat},
};

fn details(s: &Status) -> String {
    let Some(target) = &s.target else {
        return if s.detected {
            "已检测到，尚未接入"
        } else {
            "安装后刷新即可接入"
        }
        .into();
    };
    let mut features = vec![target.mode.as_str(), "MCP"];
    if target.rules != RulePolicy::Off {
        features.push("工作流规则");
    }
    if target.hooks {
        features.push("Hooks");
    }
    if target.skills {
        features.push("Skills");
    }
    features.join(" · ")
}

fn identity(ui: &mut Ui<'_>, state: &State, s: &Status) {
    host_logo(ui, &s.id, 36.);
    ui.column().w_fill().gap(3).children(|ui| {
        if s.id.starts_with("custom:") {
            ui.text(&s.name)
                .w_fill()
                .font_semibold()
                .truncate()
                .tooltip(&s.name);
        } else {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(&s.name).font_semibold().text_size(14.5);
                management::host_version(
                    ui,
                    &s.name,
                    s.detected,
                    state.client_installations.get(s.id.as_str()),
                );
            });
        }
        ui.text(details(s))
            .w_fill()
            .text_size(12.5)
            .muted()
            .truncate();
    });
}

fn issues(ui: &mut Ui<'_>, t: Palette, s: &Status) {
    for issue in &s.issues {
        ui.text(issue)
            .text_color(t.danger)
            .text_size(13.)
            .w_fill()
            .selectable();
    }
}

pub(super) fn health_row(ui: &mut Ui<'_>, t: Palette, state: &State, status: &Status) {
    ui.row().w_fill().gap(12).items_center().children(|ui| {
        identity(ui, state, status);
        let mode = if state.read_only_clients.contains(&status.id) {
            "Magpie 只读"
        } else {
            "已配置"
        };
        ui.row().items_center().gap(6).children(|ui| {
            tag(ui, mode, t.dim);
            if status.issues.is_empty() {
                tag(ui, "配置已核对", t.accent);
            } else {
                tag(ui, "配置需检查", t.warning);
            }
        });
    });
    if let Some(target) = &status.target {
        path_line(ui, t, target.location.file.display());
        note(
            ui,
            format!("CLI v{} · {}", target.version, target.binary.display()),
        );
    }
    issues(ui, t, status);
}

pub(super) enum ClientClick {
    Toggle,
    Connect,
    Inspect,
    Preview,
    Remove { forget: bool },
}

pub(super) fn host_row(
    ui: &mut Ui<'_>,
    t: Palette,
    state: &State,
    s: &Status,
    editing: &mut Option<HostDraft>,
    busy: bool,
) -> Option<ClientClick> {
    let mut click = None;
    let readonly = state.read_only_clients.contains(&s.id);
    let configured = s.target.is_some();
    ui.column().w_fill().px(20).py(14).gap(12).children(|ui| {
        ui.row().w_fill().items_center().gap(10).children(|ui| {
            identity(ui, state, s);
            if readonly {
                tag(ui, "Magpie 只读", t.dim);
                if configured
                    && ui
                        .button("只解除管理")
                        .small()
                        .outline()
                        .disabled(busy)
                        .clicked()
                {
                    click = Some(ClientClick::Remove { forget: true });
                }
                return;
            }
            if !s.detected {
                tag(ui, "未检测到", t.dim);
                return;
            }
            if !s.issues.is_empty() {
                tag(ui, "待检查", t.warning);
            } else if configured {
                tag(ui, "已配置", t.accent);
            } else {
                tag(ui, "未接入", t.blue);
            }
            if ui
                .button("接入设置")
                .icon(Icon::Settings)
                .icon_only()
                .ghost()
                .tooltip("接入设置")
                .disabled(busy)
                .clicked()
            {
                click = Some(ClientClick::Toggle);
            }
            if configured
                && ui
                    .button("解除接入")
                    .icon(Icon::Unlink)
                    .icon_only()
                    .ghost()
                    .tooltip("解除接入")
                    .disabled(busy)
                    .clicked()
            {
                click = Some(ClientClick::Remove { forget: false });
            }
            let missing = state.spec(&s.id).is_some_and(|c| c.mcp.is_none());
            let connect = if configured {
                ui.button("重新接入").icon(Icon::Repeat).outline()
            } else {
                ui.button("接入").icon(Icon::Plus).primary()
            };
            if connect
                .small()
                .disabled(busy || missing || state.active.is_none())
                .clicked()
            {
                click = Some(ClientClick::Connect);
            }
        });
        if let Some(message) = &s.note {
            note(ui, message);
        }
        issues(ui, t, s);
        if let Some(HostDraft::Client(draft)) = editing
            && draft.id.as_ref() == Some(&s.id)
        {
            if let Some(event) = inline_settings(ui, t, state, s, draft, busy) {
                click = Some(event);
            }
        } else if let Some(target) = &s.target
            && s.id.starts_with("custom:")
        {
            path_line(ui, t, target.location.file.display());
        }
    });
    click
}

fn inline_settings(
    ui: &mut Ui<'_>,
    t: Palette,
    state: &State,
    status: &Status,
    draft: &mut Editor,
    busy: bool,
) -> Option<ClientClick> {
    let mut click = None;
    let spec = state.spec(&status.id);
    let custom = draft.custom();
    let product = spec.map_or("custom", |c| c.product);
    let supported = state.supported.iter().any(|name| name == product);
    let registered = status.target.is_some();
    settings_panel(ui, t, |ui| {
        if custom
            || !draft.path.is_empty()
            || !status.siblings.is_empty()
            || (state.active.is_some() && !supported)
        {
            ui.column().w_fill().px(16).py(10).gap(8).children(|ui| {
                if custom {
                    if custom_fields(ui, t, draft) {
                        click = Some(ClientClick::Inspect);
                    }
                } else if !draft.path.is_empty() {
                    path_line(ui, t, &draft.path);
                }
                if !status.siblings.is_empty() {
                    let names = status
                        .siblings
                        .iter()
                        .map(|id| state.client_name(id))
                        .collect::<Vec<_>>()
                        .join("、");
                    note(
                        ui,
                        format!("与 {names} 共用配置。请在预览中核对所有受影响的客户端。"),
                    );
                }
                if state.active.is_some() && !supported {
                    ui.text("当前 CLI 未声明支持该宿主，请在版本管理中升级。")
                        .w_fill()
                        .text_size(13.)
                        .text_color(t.warning);
                }
            });
            ui.separator();
        }
        mode_row(ui, &mut draft.mode);
        if custom {
            ui.separator();
            ui.column().w_fill().px(16).py(8).children(|ui| {
                ui.collapsible("手动配置和复制").children(|ui| {
                    copy_panel(ui, t, state, draft, supported);
                });
            });
        } else {
            ui.separator();
            rules_row(ui, &mut draft.rules);
            if spec.is_some_and(|s| s.hooks.is_some()) || draft.hooks {
                ui.separator();
                let detail = if draft.hooks {
                    "通过 SessionStart 在会话开始时加载 Olem 指引"
                } else {
                    "在 MCP 初始化时提供 Olem 指引"
                };
                option_row(ui, "Hooks", detail, |ui| {
                    ui.row().w(36).children(|ui| {
                        ui.switch(&mut draft.hooks, "").aria_label("Hooks");
                    });
                });
            }
            if spec.is_some_and(|s| s.skill.is_some()) || draft.skills {
                ui.separator();
                option_row(ui, "Skills", "安装全局 Olem Skill", |ui| {
                    ui.row().w(36).children(|ui| {
                        ui.switch(&mut draft.skills, "").aria_label("Skills");
                    });
                });
            }
        }
        ui.separator();
        ui.row()
            .w_fill()
            .px(16)
            .py(10)
            .gap(8)
            .items_center()
            .children(|ui| {
                if registered {
                    for (label, forget) in [("只解除管理", true), ("移除接入", false)] {
                        if ui.button(label).outline().small().disabled(busy).clicked() {
                            click = Some(ClientClick::Remove { forget });
                        }
                    }
                    ui.spacer();
                } else {
                    ui.icon(Icon::Info).size(13.).text_color(t.dim);
                    ui.text("确认预览后才会写入全局配置")
                        .w_fill()
                        .text_size(12.)
                        .muted();
                }
                if ui.button("取消").outline().small().clicked() {
                    click = Some(ClientClick::Toggle);
                }
                let waiting = if custom {
                    draft.pointer.is_none() || draft.inspecting()
                } else {
                    spec.is_none_or(|s| s.mcp.is_none())
                };
                if ui
                    .button(if registered {
                        "预览更新"
                    } else {
                        "预览接入"
                    })
                    .small()
                    .primary()
                    .disabled(busy || state.active.is_none() || !supported || waiting)
                    .clicked()
                {
                    click = Some(ClientClick::Preview);
                }
            });
    });
    click
}

impl Desktop {
    pub(super) fn start_client(&mut self, id: &str, quick: bool) {
        let Some(status) = self.state.clients.iter().find(|s| s.id == id) else {
            self.error("客户端列表有变化，请刷新后重试");
            return;
        };
        if !status.detected || self.state.read_only_clients.contains(id) {
            return;
        }
        if !quick
            && matches!(&self.editing, Some(HostDraft::Client(draft)) if draft.id.as_deref() == Some(id))
        {
            self.editing = None;
            return;
        }
        let editor = Editor::from_status(&self.state, status);
        if quick && !editor.path.is_empty() {
            match editor.action(&self.state) {
                Ok(action) => self.run(action),
                Err(e) => self.error(format!("{e:#}")),
            }
        } else {
            if self.page != Page::Hosts {
                self.navigate(Page::Hosts);
            }
            self.editing = Some(HostDraft::Client(Box::new(editor)));
        }
    }

    pub(super) fn manual_setup(&mut self, ui: &mut Ui<'_>, t: Palette) {
        active_tip(self, ui, t);
        let state = &self.state;
        let draft = &mut self.editor;
        let supported = state.supported.iter().any(|name| name == "custom");
        let mut inspect = false;
        card(ui, t, |ui| {
            ui.row().w_fill().items_center().gap(12).children(|ui| {
                host_logo(ui, "custom", 38.);
                ui.column().w_fill().gap(3).children(|ui| {
                    heading(
                        ui,
                        if draft.copy_only {
                            "手动接入"
                        } else {
                            "自定义宿主"
                        },
                    );
                    note(
                        ui,
                        "仅支持使用 command 和 args 的全局 MCP 服务。规则和 Skill 可单独复制。",
                    );
                });
            });
            if state.active.is_some() && !supported {
                ui.text("当前 CLI 未声明支持该宿主，请在版本管理中升级。仍可复制规则和 Skill。")
                    .w_fill()
                    .text_size(13.)
                    .text_color(t.warning);
            }
            inspect = custom_fields(ui, t, draft);
        });
        card_flush(ui, t, |ui| mode_row(ui, &mut draft.mode));
        copy_panel(ui, t, state, draft, supported);
        if !draft.copy_only {
            let mut preview = false;
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.spacer();
                preview = ui
                    .button("预览接入")
                    .primary()
                    .icon(Icon::Check)
                    .disabled(
                        self.busy.is_some()
                            || state.active.is_none()
                            || !supported
                            || draft.pointer.is_none()
                            || draft.inspecting(),
                    )
                    .clicked();
            });
            note(
                ui,
                "请确认选择的是用户全局配置。确认预览后才会写入，重启宿主后请按提示授权。",
            );
            if preview {
                match draft.action(state) {
                    Ok(action) => self.run(action),
                    Err(e) => self.error(format!("{e:#}")),
                }
            }
        }
        if inspect {
            self.inspect_client();
        }
    }
}

fn custom_fields(ui: &mut Ui<'_>, t: Palette, draft: &mut Editor) -> bool {
    let mut inspect = false;
    if !draft.copy_only {
        field(ui, "宿主名称", |ui| {
            ui.text_input(&mut draft.name)
                .w_fill()
                .placeholder("例如 My Editor")
                .aria_label("宿主名称");
        });
        field(ui, "全局配置", |ui| {
            let response = ui
                .text_input(&mut draft.path)
                .w_fill()
                .placeholder("输入绝对路径或选择已有文件")
                .aria_label("全局配置文件")
                .response();
            if response.changed() {
                draft.change_path();
            }
            inspect = response.submitted();
            if ui
                .button("选择文件")
                .icon(Icon::Folder)
                .outline()
                .small()
                .clicked()
            {
                ui.show_file_dialog(
                    "client-config",
                    FileDialog::open_file().title("选择宿主的全局 MCP 配置文件"),
                );
            }
        });
    }
    inspect |= location(ui, t, draft);
    inspect
}

fn field(ui: &mut Ui<'_>, label: &str, controls: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().items_center().gap(10).children(|ui| {
        ui.text(label).w(76).text_size(13.).muted();
        controls(ui);
    });
}

fn location(ui: &mut Ui<'_>, t: Palette, draft: &mut Editor) -> bool {
    let mut inspect = false;
    field(ui, "文件格式", |ui| {
        let old = draft.format;
        choice(
            ui,
            &mut draft.format,
            "文件格式",
            &[
                (Some(ConfigFormat::Json), "JSON"),
                (Some(ConfigFormat::Jsonc), "JSONC"),
                (Some(ConfigFormat::Toml), "TOML"),
            ],
        );
        if old != draft.format {
            draft.reset_location();
            inspect = !draft.copy_only && !draft.path.is_empty();
        }
        if !draft.copy_only
            && ui
                .button("识别位置")
                .outline()
                .small()
                .disabled(draft.path.is_empty() || draft.format.is_none())
                .loading(draft.inspecting())
                .clicked()
        {
            inspect = true;
        }
    });
    if let Some(problem) = &draft.problem {
        ui.text(problem)
            .w_fill()
            .text_size(13.)
            .text_color(t.warning)
            .selectable();
    }
    if draft.candidates.len() > 1 {
        note(ui, "检测到多个 MCP 服务列表，请选择写入位置。");
        for path in &draft.candidates {
            ui.radio(&mut draft.pointer, Some(path.clone()), path)
                .aria_label(path);
        }
    }
    if draft.candidates.len() == 1 {
        tag(ui, "已自动识别服务位置", t.accent);
    }
    if draft.copy_only && draft.pointer.is_none() {
        draft.pointer = draft
            .format
            .map(|f| mcp_config::pointer(&managed::default_segments(f)));
    }
    field(ui, "服务位置", |ui| {
        if let Some(pointer) = &mut draft.pointer {
            if ui
                .text_input(pointer)
                .w_fill()
                .aria_label("服务位置")
                .placeholder("空值表示配置根节点")
                .changed()
            {
                draft.candidates.clear();
            }
        } else if ui
            .button("手动指定")
            .outline()
            .small()
            .disabled(draft.inspecting() || draft.format.is_none())
            .clicked()
        {
            draft.pointer = draft
                .format
                .map(|f| mcp_config::pointer(&managed::default_segments(f)));
            draft.candidates.clear();
            draft.problem = None;
        }
    });
    if draft.pointer.is_some() {
        note(
            ui,
            "用 / 分隔嵌套字段，例如 /tools/mcpServers。字段中的 ~ 和 / 分别写作 ~0 和 ~1，留空表示根节点。",
        );
    }
    inspect
}

fn copy_panel(ui: &mut Ui<'_>, t: Palette, state: &State, draft: &Editor, supported: bool) {
    card(ui, t, |ui| {
        if supported && let (Some(format), Some(pointer)) = (draft.format, draft.pointer.as_deref())
        {
            match mcp_config::parse_pointer(pointer)
                .and_then(|keys| managed::snippet(&state.binary, format, &keys, draft.mode))
            {
                Ok(snippet) => {
                    card_header(
                        ui,
                        "MCP 配置预览",
                        Some("仅显示 Olem 服务，保留文件中的其他设置。"),
                        |ui| {
                            copy(ui, "复制 MCP 配置", || snippet.clone());
                        },
                    );
                    ui.column()
                        .w_fill()
                        .p(12)
                        .bg(t.nav)
                        .rounded(8)
                        .children(|ui| {
                            ui.text(snippet.trim_end())
                                .w_fill()
                                .mono()
                                .text_size(12.5)
                                .selectable();
                        });
                }
                Err(e) => {
                    ui.text(format!("请检查服务位置。{e:#}"))
                        .w_fill()
                        .text_color(t.warning);
                }
            }
        }
        ui.row().w_fill().items_center().gap(8).children(|ui| {
            ui.text("手动配置").font_medium().w_fill();
            if supported {
                copy(ui, "复制命令和参数", || {
                    format!(
                        "{}\n[\"mcp\", \"--global\", \"--host\", \"custom\", \"--mode\", \"{}\"]",
                        state.binary.display(),
                        draft.mode.as_str()
                    )
                });
            }
            copy(ui, "复制通用规则", || {
                installer::workflow("custom", draft.mode, RulePolicy::Prefer, true)
            });
            copy(ui, "复制 Skill", || managed::skill(draft.mode));
        });
        note(
            ui,
            "将规则粘贴到宿主的全局指令中，或将 Skill 保存为宿主技能目录中的 olem/SKILL.md。",
        );
    });
}

fn copy(ui: &mut Ui<'_>, label: &str, content: impl FnOnce() -> String) {
    if ui
        .button(label)
        .small()
        .outline()
        .icon(Icon::Copy)
        .clicked()
    {
        ui.copy_text(content());
        ui.toast("已复制到剪贴板").success();
    }
}

pub(super) fn preview(ui: &mut Ui<'_>, t: Palette, plan: &Preview) {
    let Some(clients) = &plan.clients else { return };
    if clients.adopts {
        ui.text("指定位置已有同名服务。确认后将备份原文件并接管该服务，移除接入时恢复原服务。")
            .text_color(t.warning)
            .font_medium()
            .w_fill();
    }
    match plan.client_removal() {
        Some(true) => note(
            ui,
            "仅删除 Olem 的管理记录。保留宿主中的全部内容，后续更新不会再同步此客户端。",
        ),
        Some(false) => note(ui, "仅移除 Olem 管理的内容。其他客户端仍使用的配置会保留。"),
        None if plan.changes_program() => (),
        None => note(ui, format!("启动程序 · {}", plan.entry.display())),
    }
    if let Some(options) = plan.client_options() {
        let mut summary = vec!["全局 MCP"];
        if let Some(policy) = options.rules {
            summary.push(match policy {
                RulePolicy::Prefer => "优先使用 Olem",
                RulePolicy::Strict => "严格执行规则",
                RulePolicy::Off => "关闭规则",
            });
        }
        if let Some(hooks) = options.hooks {
            summary.push(if hooks {
                "开启 Hooks"
            } else {
                "关闭 Hooks"
            });
        }
        if let Some(skills) = options.skills {
            summary.push(if skills {
                "开启 Skills"
            } else {
                "关闭 Skills"
            });
        }
        note(ui, summary.join(" · "));
    }
    if !clients.plan.shared.is_empty() {
        for shared in &clients.plan.shared {
            ui.text(shared.replace(" shared by ", " · 共用客户端 "))
                .w_fill()
                .text_size(12.5)
                .text_color(t.warning)
                .selectable();
        }
    }
    for report in clients.plan.reports(true) {
        let name = &clients.names[&report.host];
        ui.text(format!("{name} · {}", report.mode.as_str()))
            .w_fill()
            .font_semibold();
        for action in report.actions {
            let (kind, item) = action
                .action
                .split_once(' ')
                .unwrap_or(("", &action.action));
            let verb = match kind {
                "keep" => "保留",
                "configure" => "配置",
                "adopt" => "备份并接管",
                "remove" => "移除",
                "restore" => "恢复",
                "forget" => "停止管理",
                _ => kind,
            };
            ui.text(format!("{verb} {item} · {}", action.path.display()))
                .w_fill()
                .text_size(12.5)
                .selectable();
        }
    }
}
