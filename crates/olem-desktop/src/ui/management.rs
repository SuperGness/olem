use super::*;
use olem_desktop::manager::{Host, HostInstallation, OlemMode, RulePolicy};
use olem_host::installer::managed::{Operation, Status};

pub(super) fn host_version(
    ui: &mut Ui<'_>,
    name: &str,
    detected: bool,
    installation: Option<&HostInstallation>,
) {
    let (label, detail) = match installation {
        Some(app) => match &app.version {
            Ok(v) => (
                format!("v{v}"),
                format!("{name} v{v}\n{}", app.path.display()),
            ),
            Err(e) => ("版本未知".into(), format!("{e}\n{}", app.path.display())),
        },
        None if detected => ("版本未知".into(), "已检测到配置，未找到宿主程序".into()),
        None => return,
    };
    ui.text(label)
        .text_size(12.)
        .muted()
        .tabular_nums(true)
        .w_fill()
        .truncate()
        .tooltip(detail);
}

pub(super) fn status(h: &Host) -> &'static str {
    if h.magpie_project {
        "Magpie 项目分配"
    } else if h.magpie {
        "Magpie 管理"
    } else if h.read_only {
        "只读"
    } else if !h.issues.is_empty() {
        "待检查"
    } else if h.configured {
        "已直连"
    } else if h.detected {
        "未接入"
    } else {
        "未检测到"
    }
}
pub(super) fn option_row(
    ui: &mut Ui<'_>,
    title: &str,
    detail: &str,
    control: impl FnOnce(&mut Ui<'_>),
) {
    ui.row()
        .w_fill()
        .px(16)
        .py(12)
        .gap(16)
        .items_center()
        .children(|ui| {
            ui.column().w_fill().gap(2).children(|ui| {
                ui.text(title).font_medium().text_size(13.);
                ui.text(detail).w_fill().text_size(12.).muted();
            });
            control(ui);
        });
}
pub(super) fn choice<V: PartialEq + Copy>(
    ui: &mut Ui<'_>,
    value: &mut V,
    label: &str,
    options: &[(V, &str)],
) {
    ui.row().w(240).children(|ui| {
        ui.segmented(value)
            .small()
            .w_fill()
            .aria_label(label)
            .children(|g| {
                for &(v, text) in options {
                    g.item(v, text);
                }
            });
    });
}
pub(super) fn settings_panel(ui: &mut Ui<'_>, t: Palette, body: impl FnOnce(&mut Ui<'_>)) {
    let (_, panel) = ui
        .column()
        .w_fill()
        .rounded(10)
        .border(1, t.line)
        .children_with_response(body);
    if panel.rect().h == 0. {
        ui.scroll_into_view(&panel);
    }
}

pub(super) fn mode_row(ui: &mut Ui<'_>, mode: &mut OlemMode) {
    let detail = match mode {
        OlemMode::Full => "提供全部 6 个工具，包括 impact、code_mode 和 exec",
        OlemMode::Lite => "只提供 explore、apply 和 verify",
    };
    option_row(ui, "工具模式", detail, |ui| {
        choice(
            ui,
            mode,
            "工具模式",
            &[(OlemMode::Full, "完整工具"), (OlemMode::Lite, "精简工具")],
        );
    });
}

pub(super) fn rules_row(ui: &mut Ui<'_>, rules: &mut RulePolicy) {
    let detail = match rules {
        RulePolicy::Prefer => "提示模型优先用 Olem 查找、读取、编辑和验证代码",
        RulePolicy::Strict => "要求模型在 Olem 支持的操作中使用 Olem",
        RulePolicy::Off => "不提供工作流指引，保留工具说明和项目地图",
    };
    option_row(ui, "工作流规则", detail, |ui| {
        choice(
            ui,
            rules,
            "工作流规则",
            &[
                (RulePolicy::Prefer, "优先使用"),
                (RulePolicy::Strict, "严格执行"),
                (RulePolicy::Off, "关闭规则"),
            ],
        );
    });
}

pub(super) fn active_tip(d: &mut Desktop, ui: &mut Ui<'_>, t: Palette) {
    if d.state.active.is_some() {
        return;
    }
    let mut go_versions = false;
    ui.row()
        .w_fill()
        .p(14)
        .gap(12)
        .items_center()
        .bg(t.warning.alpha(0.08))
        .border(1, t.warning.alpha(0.25))
        .rounded(12)
        .children(|ui| {
            ui.icon(Icon::Warning).text_color(t.warning);
            ui.column().w_fill().gap(2).children(|ui| {
                ui.text("尚未启用 Olem CLI").font_semibold();
                note(ui, "请先安装官方版本或选择本机程序，然后再接入宿主。");
            });
            if ui.button("前往版本管理").primary().small().clicked() {
                go_versions = true;
            }
        });
    if go_versions {
        d.navigate(Page::Versions);
    }
}
fn section_label(ui: &mut Ui<'_>, label: &str, t: Palette) {
    ui.row().w_fill().pl(4).pt(4).children(|ui| {
        ui.text(label)
            .text_size(13.)
            .font_semibold()
            .text_color(t.dim);
    });
}
impl Desktop {
    pub(super) fn versions(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let fb = self.feedback();
        let mut action = None;
        let mut remove = None;
        let state = &self.state;
        let active = state.active.as_deref();
        let managed = state.update_hint.is_some();
        card(ui, t, |ui| {
            if let Some(v) = active {
                ui.row().w_fill().items_center().gap(14).children(|ui| {
                    icon_box(ui, Icon::Terminal, t.green, 44.);
                    ui.column().w_fill().gap(6).children(|ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.text(format!("v{v}"))
                                .text_size(22.)
                                .font_weight(FontWeight(680))
                                .tabular_nums(true);
                            tag(ui, source_label(&state.source), t.dim);
                            tag(ui, "当前使用", t.accent);
                        });
                        path_line(ui, t, state.binary.display());
                    });
                });
                ui.separator();
                if let Some(hint) = state.update_hint {
                    note(ui, "直接使用原安装。请用原来的工具更新，再刷新检测结果。");
                    ui.text(hint).mono().text_size(12.5).selectable().w_fill();
                } else {
                    note(
                        ui,
                        "直接使用此文件。更新和回退会在原位置替换程序，不保留额外的 CLI 副本。回退时可能需要重新下载。",
                    );
                }
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    let sync = Action::Use(state.binary.clone());
                    if ui
                        .button("同步直连宿主")
                        .icon(Icon::Plug)
                        .outline()
                        .small()
                        .tooltip("让已直连的宿主使用当前程序路径")
                        .act(&fb, &sync)
                        .clicked()
                    {
                        action = Some(sync);
                    }
                    if let Some(prev) = &state.previous
                        && ui
                            .button(format!("回退至 v{prev}"))
                            .icon(Icon::Rollback)
                            .outline()
                            .small()
                            .act(&fb, &Action::Rollback)
                            .clicked()
                    {
                        action = Some(Action::Rollback);
                    }
                });
            } else {
                ui.column().w_fill().h(240).children(|ui| {
                    ui.empty("未检测到本机 Olem")
                        .icon(Icon::Terminal)
                        .description("可以检查更新并安装官方版本，或选择已有的可执行文件。")
                        .children(|ui| {
                            ui.row().gap(10).children(|ui| {
                                versions::check_button(ui, &mut self.updates);
                                if ui
                                    .button("选择本机程序")
                                    .icon(Icon::Folder)
                                    .outline()
                                    .act(&fb, &Action::Import(PathBuf::new()))
                                    .clicked()
                                {
                                    ui.show_file_dialog(
                                        "import",
                                        FileDialog::open_file().title("选择可信的 Olem 可执行文件"),
                                    );
                                }
                            });
                        });
                });
            }
            for msg in &state.warnings {
                ui.text(msg).text_color(t.danger).w_fill().selectable();
            }
        });
        if state.local.len() > 1 {
            card(ui, t, |ui| {
                heading(ui, "其他安装位置");
                for (i, p) in state
                    .local
                    .iter()
                    .filter(|p| p.path != state.binary)
                    .enumerate()
                {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.row()
                        .w_fill()
                        .h(48)
                        .gap(10)
                        .items_center()
                        .children(|ui| {
                            tag(ui, &format!("v{}", p.version), t.dim);
                            ui.text(p.path.display())
                                .mono()
                                .text_size(12.5)
                                .text_color(t.body)
                                .w_fill()
                                .truncate()
                                .tooltip(p.path.display());
                            let adopt = Action::Use(p.path.clone());
                            if ui
                                .button("使用此程序")
                                .icon(Icon::Repeat)
                                .small()
                                .outline()
                                .act(&fb, &adopt)
                                .clicked()
                            {
                                action = Some(adopt);
                            }
                        });
                }
            });
        }
        if let Some(download) = versions::official(ui, t, &mut self.updates, state, &fb) {
            action = Some(download);
        }
        if !state.installed.is_empty() {
            card(ui, t, |ui| {
                card_header(
                    ui,
                    "旧客户端保存的副本",
                    Some("清理只会移除这些历史副本。当前运行的程序不受影响。"),
                    |_| {},
                );
                for (i, p) in state.installed.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.row()
                        .w_fill()
                        .h(48)
                        .gap(10)
                        .items_center()
                        .children(|ui| {
                            tag(ui, &format!("v{}", p.version), t.dim);
                            ui.text(p.path.display())
                                .mono()
                                .text_size(12.5)
                                .text_color(t.body)
                                .w_fill()
                                .truncate()
                                .tooltip(p.path.display());
                            let switch = Action::Switch(p.version.clone());
                            if active != Some(&p.version)
                                && ui
                                    .button("切换")
                                    .icon(Icon::Repeat)
                                    .small()
                                    .outline()
                                    .disabled(managed)
                                    .act(&fb, &switch)
                                    .clicked()
                            {
                                action = Some(switch);
                            }
                            if ui
                                .button("删除副本")
                                .icon(Icon::Trash)
                                .small()
                                .ghost()
                                .disabled(p.path == state.binary)
                                .act(&fb, &Action::Remove(p.version.clone()))
                                .clicked()
                            {
                                remove = Some(p.version.clone());
                            }
                        });
                }
            });
        }
        if let Some(v) = remove {
            self.confirm(Confirmation::Remove(v));
        }
        if let Some(a) = action {
            self.run(a);
        }
    }
    pub(super) fn hosts(&mut self, ui: &mut Ui<'_>, t: Palette) {
        active_tip(self, ui, t);
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.icon(Icon::Info).size(14.).text_color(t.dim);
            note(
                ui,
                "仅管理全局直连。已接入的宿主保留原有偏好，项目配置与 Magpie 分配保持不变。",
            );
        });
        enum Row<'a> {
            Host(&'a Host),
            Client(&'a Status),
        }
        let fb = self.feedback();
        if let Some(HostDraft::Client(draft)) = &self.editing
            && !self.state.clients.iter().any(|s| {
                draft.id.as_ref() == Some(&s.id)
                    && s.detected
                    && !self.state.read_only_clients.contains(&s.id)
            })
        {
            self.editing = None;
        }
        let mut client_click = None;
        let mut action = None;
        let inactive = self.state.active.is_none();
        for (connected, title) in [(true, "已接入"), (false, "未接入")] {
            let hosts = self
                .state
                .hosts
                .iter()
                .filter(|h| h.connected() == connected)
                .map(|h| (h.detected, Row::Host(h)));
            let clients = self
                .state
                .clients
                .iter()
                .filter(|s| s.target.is_some() == connected)
                .map(|s| (s.detected, Row::Client(s)));
            let mut rows: Vec<_> = hosts.chain(clients).collect();
            if rows.is_empty() {
                continue;
            }
            rows.sort_by_key(|(detected, _)| !detected);
            section_label(ui, title, t);
            card_flush(ui, t, |ui| {
                for (i, (_, row)) in rows.into_iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    match row {
                        Row::Host(h) => {
                            ui.key(h.id, |ui| {
                                if let Some(a) =
                                    Self::host_row(ui, t, h, &mut self.editing, inactive, &fb)
                                {
                                    action = Some(a);
                                }
                            });
                        }
                        Row::Client(s) => {
                            ui.key(&s.id, |ui| {
                                if let Some(click) = clients::host_row(
                                    ui,
                                    t,
                                    &self.state,
                                    s,
                                    &mut self.editing,
                                    self.busy.is_some(),
                                ) {
                                    client_click = Some((s.id.clone(), click));
                                }
                            });
                        }
                    }
                }
            });
        }
        for msg in &self.state.warnings {
            ui.text(msg).text_color(t.danger).w_fill().selectable();
        }
        if let Some((id, click)) = client_click {
            use clients::ClientClick;
            match click {
                ClientClick::Toggle => self.start_client(&id, false),
                ClientClick::Connect => self.start_client(&id, true),
                ClientClick::Inspect => self.inspect_client(),
                ClientClick::Preview => {
                    if let Some(HostDraft::Client(draft)) = &self.editing {
                        match draft.action(&self.state) {
                            Ok(action) => self.run(action),
                            Err(e) => self.error(format!("{e:#}")),
                        }
                    }
                }
                ClientClick::Remove { forget } => {
                    self.run(Action::Client(Operation::Remove { id, forget }))
                }
            }
        } else if let Some(a) = action {
            self.editing = None;
            self.run(a);
        }
    }

    fn host_row(
        ui: &mut Ui<'_>,
        t: Palette,
        h: &Host,
        editing: &mut Option<HostDraft>,
        inactive: bool,
        fb: &Feedback,
    ) -> Option<Action> {
        let mut action = None;
        let mut cancel_edit = false;
        let editable = h.detected && !h.read_only;
        ui.column().w_fill().px(20).py(14).gap(12).children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                host_logo(ui, h.id, 36.);
                ui.column().w_fill().gap(3).children(|ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(h.name).font_semibold().text_size(14.5);
                        host_version(ui, h.name, h.detected, h.installation.as_ref());
                    });
                    let summary = if h.configured && !h.read_only {
                        let rules = match h.settings.rules {
                            RulePolicy::Prefer => "优先使用",
                            RulePolicy::Strict => "严格执行",
                            RulePolicy::Off => "关闭规则",
                        };
                        format!(
                            "{} · {rules}{}",
                            h.settings.mode.as_str(),
                            if h.settings.rewrite {
                                " · 开启命令改写"
                            } else {
                                ""
                            }
                        )
                    } else if h.read_only {
                        "由 Magpie 管理，只读".to_owned()
                    } else if h.detected {
                        "已检测到，尚未接入".to_owned()
                    } else {
                        "安装后刷新即可接入".to_owned()
                    };
                    note(ui, summary);
                });
                let tag_color = if !h.issues.is_empty() {
                    t.danger
                } else if h.configured && !h.read_only {
                    t.accent
                } else if h.detected && !h.read_only {
                    t.blue
                } else {
                    t.dim
                };
                tag(ui, status(h), tag_color);
                if editable {
                    if icon_button(ui, Icon::Settings, "接入设置") {
                        if matches!(editing, Some(HostDraft::Direct(id, _)) if *id == h.id) {
                            cancel_edit = true;
                        } else {
                            *editing = Some(HostDraft::Direct(h.id, h.settings));
                        }
                    }
                    if h.configured
                        && ui
                            .button("解除接入")
                            .icon(Icon::Unlink)
                            .icon_only()
                            .ghost()
                            .tooltip("解除接入")
                            .act(fb, &Action::Host(h.id, None))
                            .clicked()
                    {
                        action = Some(Action::Host(h.id, None));
                    }
                    let connect = Action::Host(h.id, Some(h.settings));
                    let btn = if h.configured {
                        ui.button("重新接入").icon(Icon::Repeat).outline()
                    } else {
                        ui.button("接入").icon(Icon::Plus).primary()
                    };
                    if btn.small().disabled(inactive).act(fb, &connect).clicked() {
                        action = Some(connect);
                    }
                }
            });
            for msg in &h.issues {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.icon(Icon::Warning).size(13.).text_color(t.danger);
                    ui.text(msg).text_color(t.danger).text_size(12.5).w_fill();
                });
            }
            if h.configured && !h.read_only && h.id == "codex" {
                note(ui, "请在 Codex 的 /hooks 中确认钩子信任状态");
            }
            if let Some(HostDraft::Direct(id, s)) = editing
                && *id == h.id
            {
                if !editable {
                    *editing = None;
                    return;
                }
                settings_panel(ui, t, |ui| {
                    mode_row(ui, &mut s.mode);
                    ui.separator();
                    rules_row(ui, &mut s.rules);
                    if matches!(h.id, "claude" | "pi") {
                        ui.separator();
                        option_row(
                            ui,
                            "命令改写",
                            "独立的测试和检查命令改由 olem exec 执行，管道和组合命令保持原样",
                            |ui| {
                                // 无标签的开关右侧留有标签间距，按滑轨宽度收紧才能与上方控件右对齐。
                                ui.row().w(36).children(|ui| {
                                    ui.switch(&mut s.rewrite, "").aria_label("命令改写");
                                });
                            },
                        );
                    }
                    ui.separator();
                    ui.row()
                        .w_fill()
                        .px(16)
                        .py(10)
                        .gap(8)
                        .items_center()
                        .children(|ui| {
                            ui.icon(Icon::Info).size(13.).text_color(t.dim);
                            ui.text("保存后请在任务结束时重连宿主")
                                .w_fill()
                                .text_size(12.)
                                .muted();
                            if ui.button("取消").outline().small().clicked() {
                                cancel_edit = true;
                            }
                            if ui
                                .button("保存并接入")
                                .small()
                                .primary()
                                .disabled(inactive)
                                .act(fb, &Action::Host(h.id, Some(*s)))
                                .clicked()
                            {
                                action = Some(Action::Host(h.id, Some(*s)));
                            }
                        });
                });
            }
        });
        if cancel_edit {
            *editing = None;
        }
        action
    }

    pub(super) fn preferences(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let stay_label = if cfg!(target_os = "macos") {
            "关闭窗口后保留菜单栏图标"
        } else {
            "关闭窗口后保留系统托盘图标"
        };
        section_label(ui, "通用", t);
        card_flush(ui, t, |ui| {
            setting_row(
                ui,
                |ui| {
                    ui.text(stay_label).font_medium();
                    note(
                        ui,
                        "常驻期间每 5 分钟更新本机用量，每小时检查客户端和 CLI 更新。完全退出后停止检查。",
                    );
                },
                |ui| {
                    ui.switch(&mut self.prefs.stay, "").aria_label(stay_label);
                },
            );
        });
        section_label(ui, "数据与隐私", t);
        let db_path = self.root.join("history.sqlite3").display().to_string();
        card_flush(ui, t, |ui| {
            setting_row(
                ui,
                |ui| {
                    ui.text("历史数据库").font_medium();
                    ui.text(&db_path)
                        .mono()
                        .text_size(12.)
                        .muted()
                        .selectable()
                        .w_fill();
                },
                |ui| {
                    if icon_button(ui, Icon::Copy, "复制路径") {
                        ui.copy_text(&db_path);
                        ui.toast("已复制路径").success();
                    }
                },
            );
            ui.separator();
            setting_row(
                ui,
                |ui| {
                    ui.text("补充扫描目录").font_medium();
                    note(ui, "统计会额外扫描这些工作目录中的 Olem 数据。");
                },
                |ui| {
                    if ui
                        .button("添加目录")
                        .icon(Icon::FolderPlus)
                        .outline()
                        .small()
                        .clicked()
                    {
                        ui.show_file_dialog(
                            "project",
                            FileDialog::open_folder().title("选择有 Olem 数据的工作目录"),
                        );
                    }
                },
            );
            if !self.prefs.projects.is_empty() {
                let mut remove = None;
                ui.column().w_fill().px(20).pb(14).gap(6).children(|ui| {
                    for (i, path) in self.prefs.projects.iter().enumerate() {
                        ui.row()
                            .w_fill()
                            .h(40)
                            .px(12)
                            .gap(10)
                            .rounded(8)
                            .bg(t.nav.alpha(0.5))
                            .items_center()
                            .children(|ui| {
                                ui.icon(Icon::Folder).text_color(t.dim);
                                ui.text(path.display())
                                    .mono()
                                    .text_size(12.5)
                                    .w_fill()
                                    .truncate()
                                    .tooltip(path.display());
                                if icon_button(ui, Icon::Trash, "停止额外扫描") {
                                    remove = Some(i);
                                }
                            });
                    }
                });
                if let Some(i) = remove {
                    self.prefs.projects.remove(i);
                    self.query(true, None);
                }
            }
            ui.separator();
            let clear = setting_row(
                ui,
                |ui| {
                    ui.row().gap(8).items_center().children(|ui| {
                        ui.text("清理历史").font_medium();
                        match &self.history_bytes {
                            Some(Ok(bytes)) => tag(ui, &file_size(*bytes), t.dim),
                            Some(Err(e)) => {
                                ui.text("无法读取数据库大小")
                                    .text_size(12.)
                                    .text_color(t.danger)
                                    .tooltip(e);
                            }
                            None => {}
                        }
                    });
                    note(ui, "清除截至今天的本机用量统计，保留仓库数据和会话日志。");
                },
                |ui| {
                    ui.button("清理全部历史")
                        .danger()
                        .small()
                        .disabled(self.loading || self.report.is_none())
                        .clicked()
                },
            );
            if clear {
                self.confirm(Confirmation::ClearAll(chrono::Local::now().date_naive()));
            }
        });
        section_label(ui, "关于", t);
        card_flush(ui, t, |ui| self.about(ui, t));
    }

    fn about(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let checking = self.desktop_update.is_checking();
        let checked_suffix = self.desktop_update.checked_at.map(|when| {
            format!(
                " · 上次检查 {}",
                when.with_timezone(&chrono::Local).format("%m-%d %H:%M")
            )
        });
        ui.row()
            .w_fill()
            .px(20)
            .py(16)
            .gap(8)
            .items_center()
            .children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().gap(8).items_center().children(|ui| {
                        charts::logo(ui, 24.);
                        ui.text("Olem Desktop").font_semibold().text_size(15.);
                        tag(ui, concat!("v", env!("CARGO_PKG_VERSION")), t.accent);
                    });
                    if checking {
                        note(ui, "正在检查客户端更新…");
                    } else if let Some(release) = self.desktop_update.available() {
                        ui.text(format!(
                            "可更新至 v{}{}",
                            release.version,
                            checked_suffix.as_deref().unwrap_or("")
                        ))
                        .text_size(13.)
                        .text_color(t.accent);
                    } else if self.desktop_update.error.is_some() {
                        note(ui, "检查失败，请重试。");
                    } else if let Some(suffix) = &checked_suffix {
                        note(ui, format!("当前已是最新版本{suffix}"));
                    } else {
                        note(ui, "本机 Olem 用量统计、宿主接入与版本管理 · 每小时自动检查更新");
                    }
                });
                let check = ui.button("检查客户端更新").outline().small();
                let check = if matches!(self.desktop_update.progress, Progress::Done(_)) {
                    check.icon(Icon::Check)
                } else {
                    check
                };
                if check.loading(checking).disabled(checking).clicked() {
                    self.desktop_update.request();
                }
                if ui
                    .button("使用文档")
                    .icon(Icon::ExternalLink)
                    .ghost()
                    .small()
                    .clicked()
                    && let Err(e) = open_browser("https://github.com/SuperGness/olem#readme")
                {
                    self.error(format!("打开文档失败。{e}"));
                }
                if ui.button("退出客户端").outline().small().clicked() {
                    self.quit = true;
                    ui.waker().wake();
                }
            });
        if let Some(message) = &self.desktop_update.error {
            let bottom = if self.desktop_update.available().is_some() {
                0
            } else {
                16
            };
            ui.column().w_fill().px(20).pb(bottom).children(|ui| {
                ui.text(message)
                    .w_fill()
                    .text_color(t.danger)
                    .text_size(13.)
                    .selectable();
            });
        }
        let Some(release) = self.desktop_update.available() else {
            return;
        };
        let asset = &release.asset;
        let date = release.published_at.with_timezone(&chrono::Local);
        let mut download = false;
        ui.separator();
        ui.column().w_fill().px(20).py(16).gap(10).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("更新说明").font_medium();
                note(
                    ui,
                    format!("{} · {}", date.format("%Y-%m-%d"), file_size(asset.size)),
                );
                if ui.button("复制 SHA-256").small().ghost().clicked() {
                    ui.copy_text(&asset.sha256);
                    ui.toast("已复制 SHA-256").success();
                }
                download = ui
                    .button("下载安装包")
                    .icon(Icon::Download)
                    .small()
                    .primary()
                    .tooltip(format!("在浏览器中下载 {}", asset.file_name))
                    .clicked();
            });
            let notes = release.release_notes.trim();
            if notes.is_empty() {
                note(ui, "此版本未提供更新说明。");
            } else {
                ui.text(notes)
                    .w_fill()
                    .text_color(t.body)
                    .text_size(13.5)
                    .line_height(22)
                    .selectable();
            }
        });
        if download && let Err(e) = open_browser(&asset.url) {
            self.error(format!("无法在浏览器中打开下载链接。{e}"));
        }
    }
    pub(super) fn dialogs(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let Some(c) = self.dialog.as_ref() else {
            return;
        };
        if !self.opened {
            ui.open_dialog("confirm");
            self.opened = true;
        }
        let (title, button) = match c {
            Confirmation::Plan(p, _) if p.disconnects() && p.changes_program() => {
                ("有宿主与目标版本不兼容", "确认解除并切换")
            }
            Confirmation::Plan(p, _) if p.disconnects() => ("解除全局接入", "解除接入"),
            Confirmation::Plan(p, _) if p.client_removal() == Some(true) => {
                ("只解除管理", "保留配置并解除管理")
            }
            Confirmation::Plan(p, _) if p.client_removal() == Some(false) => {
                ("移除全局接入", "确认移除")
            }
            Confirmation::Plan(p, _) if p.clients.as_ref().is_some_and(|c| c.adopts) => {
                ("接管已有的 MCP 服务", "备份并接管")
            }
            Confirmation::Plan(p, _) if !p.changes_program() && p.clients.is_some() => {
                ("全局配置预览", "确认写入")
            }
            Confirmation::Plan(..) => ("启用统一的 Olem 入口", "确认启用"),
            Confirmation::Conflict(_) => ("解决插件冲突", "备份并停用"),
            Confirmation::Remove(_) => ("删除托管版本", "删除副本"),
            Confirmation::ClearAll(_) => ("清理全部历史", "确认清理"),
        };
        let mut apply = false;
        let mut cancel = false;
        ui.dialog("confirm").title(title).children(|ui| {
            ui.column().w_fill().gap(14).children(|ui| {
                match c {
                    Confirmation::Plan(p, revised) => {
                        if *revised {
                            ui.text("配置或版本已有变化，本次尚未写入。请核对更新后的预览。").w_fill().text_size(13.).text_color(t.warning);
                        }
                        if let Some(target) = &p.target
                            && p.changes_program()
                        {
                            ui.text(format!("将使用 v{target} 并同步兼容的直连宿主。"))
                                .w_fill();
                            ui.text(p.entry.display())
                                .mono()
                                .text_size(12.5)
                                .selectable()
                                .w_fill();
                            if p.files.contains(&p.entry) && p.from.is_some() {
                                note(
                                    ui,
                                    "原位置的程序将被替换。升级成功后不保留旧程序副本。",
                                );
                            }
                        }
                        ui.scroll().w_fill().h(if p.changes_program() { 210 } else { 295 }).gap(8).children(|ui| {
                            clients::preview(ui, t, p);
                            for change in &p.changes {
                                if change.settings.is_none() {
                                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                                        ui.icon(Icon::Unlink).size(14.).text_color(t.danger);
                                        ui.text(format!("{} 将解除全局直连", change.name))
                                            .text_color(t.danger);
                                    });
                                    if let Some(reason) = &change.reason {
                                        note(ui, reason);
                                    }
                                } else {
                                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                                        ui.icon(Icon::Check).size(14.).text_color(t.accent);
                                        ui.text(format!("{} 将使用默认入口", change.name));
                                    });
                                }
                            }
                            if !p.files.is_empty() {
                                note(ui, "将修改以下文件");
                                ui.column()
                                    .w_fill()
                                    .p(10)
                                    .gap(4)
                                    .rounded(8)
                                    .bg(t.nav.alpha(0.6))
                                    .children(|ui| {
                                        for path in &p.files {
                                            ui.text(path.display())
                                                .mono()
                                                .w_fill()
                                                .selectable()
                                                .text_size(12.);
                                        }
                                    });
                            }
                            if cfg!(windows) && p.update_path {
                                note(ui, "同时更新当前用户的 PATH。");
                            }
                        });
                    }
                    Confirmation::Conflict(p) => health::preview(ui, t, p),
                    Confirmation::Remove(v) => note(
                        ui,
                        format!("仅删除客户端保存的 v{v} 副本，保留原安装和统计。"),
                    ),
                    Confirmation::ClearAll(end) => note(
                        ui,
                        format!(
                            "将永久清理截至 {end} 的全部本机用量统计。这些日期的记录将不再导入，包括当天后续的记录。仓库数据和会话日志会保留。此操作无法撤销。"
                        ),
                    ),
                }
                ui.row().w_fill().justify_end().gap(10).children(|ui| {
                    cancel = ui.button("取消").outline().clicked();
                    let b = ui.button(button);
                    apply = if matches!(c, Confirmation::Plan(p, _) if !p.disconnects() && p.client_removal().is_none() && !p.clients.as_ref().is_some_and(|c| c.adopts)) {
                        b.primary()
                    } else {
                        b.danger()
                    }
                    .clicked();
                });
            });
        });
        if apply || cancel || ui.dialog_dismissed("confirm") {
            ui.close_dialog("confirm");
            let c = self.dialog.take().unwrap();
            if apply {
                match c {
                    Confirmation::Plan(p, _) => self.run(Action::Confirm(p)),
                    Confirmation::Conflict(p) => self.resolve_conflict(*p),
                    Confirmation::Remove(v) => self.run(Action::Remove(v)),
                    Confirmation::ClearAll(end) => self.query(false, Some(end)),
                }
            }
        }
    }
}
