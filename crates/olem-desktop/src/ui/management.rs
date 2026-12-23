use super::*;
use olem_cli::update::SemVer;
use olem_desktop::manager::{Host, OlemMode, RulePolicy};

fn file_size(bytes: u64) -> String {
    let (scale, unit) = match bytes {
        ..1_000 => return format!("{bytes} B"),
        1_000..1_000_000 => (1e3, "KB"),
        1_000_000..1_000_000_000 => (1e6, "MB"),
        _ => (1e9, "GB"),
    };
    format!("{:.1} {unit}", bytes as f64 / scale)
}

pub(super) fn host_version(ui: &mut Ui<'_>, host: &Host) {
    let (label, detail) = match &host.installation {
        Some(app) => match &app.version {
            Ok(v) => (
                format!("v{v}"),
                format!("{} v{v}\n{}", host.name, app.path.display()),
            ),
            Err(e) => ("版本未知".into(), format!("{e}\n{}", app.path.display())),
        },
        None if host.detected => ("版本未知".into(), "已检测到配置，未找到宿主程序".into()),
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
fn option_row(ui: &mut Ui<'_>, title: &str, detail: &str, control: impl FnOnce(&mut Ui<'_>)) {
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
fn choice<V: PartialEq + Copy>(ui: &mut Ui<'_>, value: &mut V, label: &str, options: &[(V, &str)]) {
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
fn active_tip(d: &mut Desktop, ui: &mut Ui<'_>, t: Palette) {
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
                                if ui
                                    .button("检查更新")
                                    .icon(Icon::Download)
                                    .primary()
                                    .act(&fb, &Action::Releases)
                                    .clicked()
                                {
                                    action = Some(Action::Releases);
                                }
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
        card(ui, t, |ui| {
            card_header(
                ui,
                "官方版本",
                Some("GitHub Releases · 下载后核对 SHA-256 与版本号"),
                |_| {},
            );
            let Some(releases) = &self.releases else {
                ui.column().w_fill().h(180).children(|ui| {
                    ui.empty("尚未获取版本列表")
                        .icon(Icon::Download)
                        .description("获取适用于本机的稳定版和预发布版。")
                        .children(|ui| {
                            if ui
                                .button("检查更新")
                                .icon(Icon::Download)
                                .primary()
                                .small()
                                .act(&fb, &Action::Releases)
                                .clicked()
                            {
                                action = Some(Action::Releases);
                            }
                        });
                });
                return;
            };
            if releases.is_empty() {
                note(ui, "未找到适用于本机且包含校验文件的官方版本。");
                return;
            }
            let current = active.and_then(|v| SemVer::parse(v).ok());
            let latest = releases.iter().find(|r| !r.prerelease);
            ui.column().w_fill().gap(0).children(|ui| {
                ui.row()
                    .w_fill()
                    .h(34)
                    .px(12)
                    .gap(12)
                    .items_center()
                    .rounded(8)
                    .bg(t.nav.alpha(0.6))
                    .children(|ui| {
                        ui.text("版本").w(120).text_size(12.).muted();
                        ui.text("类型").w(110).text_size(12.).muted();
                        ui.text("发布日期").w_fill().text_size(12.).muted();
                        ui.text("操作")
                            .w(140)
                            .text_align(Align::End)
                            .text_size(12.)
                            .muted();
                    });
                for (i, r) in releases.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.row()
                        .w_fill()
                        .h(48)
                        .px(12)
                        .gap(12)
                        .items_center()
                        .children(|ui| {
                            ui.text(format!("v{}", r.version))
                                .font_semibold()
                                .tabular_nums(true)
                                .w(120);
                            ui.row().w(110).items_center().children(|ui| {
                                tag(
                                    ui,
                                    if r.prerelease {
                                        "预发布"
                                    } else if Some(r) == latest {
                                        "最新稳定版"
                                    } else {
                                        "稳定版"
                                    },
                                    if r.prerelease { t.purple } else { t.accent },
                                );
                            });
                            ui.text(
                                r.published_at
                                    .as_ref()
                                    .and_then(|s| s.get(..10))
                                    .unwrap_or("—"),
                            )
                            .w_fill()
                            .tabular_nums(true)
                            .muted();
                            ui.row().w(140).justify_end().items_center().children(|ui| {
                                if active == Some(&r.version) {
                                    tag(ui, "当前使用", t.accent);
                                } else if !managed {
                                    let is_upgrade = current.as_ref().is_some_and(|v| {
                                        SemVer::parse(&r.version).is_ok_and(|new| new > *v)
                                    });
                                    let label = if current.is_none() {
                                        "安装"
                                    } else if is_upgrade {
                                        "升级"
                                    } else {
                                        "切换到此版本"
                                    };
                                    let download = Action::Download(r.version.clone());
                                    let btn = ui
                                        .button(label)
                                        .icon(Icon::Download)
                                        .small()
                                        .act(&fb, &download);
                                    let clicked = if current.is_none() || is_upgrade {
                                        btn.primary().clicked()
                                    } else {
                                        btn.outline().clicked()
                                    };
                                    if clicked {
                                        action = Some(download);
                                    }
                                }
                            });
                        });
                }
            });
        });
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
        let fb = self.feedback();
        let mut action = None;
        let mut cancel_edit = false;
        let inactive = self.state.active.is_none();
        card_flush(ui, t, |ui| {
            for (i, h) in self.state.hosts.iter().enumerate() {
                ui.key(h.id, |ui| {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.column().w_fill().px(20).py(16).gap(12).children(|ui| {
                        ui.row().w_fill().items_center().gap(10).children(|ui| {
                            host_logo(ui, h.id, 36.);
                            ui.column().w_fill().gap(3).children(|ui| {
                                ui.row().w_fill().gap(8).items_center().children(|ui| {
                                    ui.text(h.name).font_semibold().text_size(14.5);
                                    host_version(ui, h);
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
                                    "未在本机检测到".to_owned()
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
                            if !h.read_only {
                                if icon_button(ui, Icon::Settings, "接入设置") {
                                    if self.editing.as_ref().is_some_and(|(id, _)| *id == h.id) {
                                        cancel_edit = true;
                                    } else {
                                        self.editing = Some((h.id, h.settings));
                                    }
                                }
                                if h.configured
                                    && ui
                                        .button("解除接入")
                                        .icon(Icon::Unlink)
                                        .icon_only()
                                        .ghost()
                                        .tooltip("解除接入")
                                        .act(&fb, &Action::Host(h.id, None))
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
                                if btn.small().disabled(inactive).act(&fb, &connect).clicked() {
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
                        if let Some((id, s)) = &mut self.editing
                            && *id == h.id
                            && !h.read_only
                        {
                            ui.column()
                                .w_fill()
                                .rounded(10)
                                .border(1, t.line)
                                .children(|ui| {
                                    let mode = match s.mode {
                                        OlemMode::Full => {
                                            "提供全部 5 个工具，包括 impact 和 code_mode"
                                        }
                                        OlemMode::Lite => "只提供 explore、apply 和 verify",
                                    };
                                    option_row(ui, "工具模式", mode, |ui| {
                                        choice(
                                            ui,
                                            &mut s.mode,
                                            "工具模式",
                                            &[
                                                (OlemMode::Full, "完整工具"),
                                                (OlemMode::Lite, "精简工具"),
                                            ],
                                        );
                                    });
                                    ui.separator();
                                    let rules = match s.rules {
                                        RulePolicy::Prefer => {
                                            "提示模型优先用 Olem 查找、读取、编辑和验证代码"
                                        }
                                        RulePolicy::Strict => {
                                            "要求模型在 Olem 支持的操作中使用 Olem"
                                        }
                                        RulePolicy::Off => "不提供工作流指引，保留工具说明和项目地图",
                                    };
                                    option_row(ui, "工作流规则", rules, |ui| {
                                        choice(
                                            ui,
                                            &mut s.rules,
                                            "工作流规则",
                                            &[
                                                (RulePolicy::Prefer, "优先使用"),
                                                (RulePolicy::Strict, "严格执行"),
                                                (RulePolicy::Off, "关闭规则"),
                                            ],
                                        );
                                    });
                                    if matches!(h.id, "claude" | "pi") {
                                        ui.separator();
                                        option_row(
                                            ui,
                                            "命令改写",
                                            "独立的测试和检查命令改由 olem exec 执行，管道和组合命令保持原样",
                                            |ui| {
                                                // 无标签的开关右侧留有标签间距，按滑轨宽度收紧才能与上方控件右对齐。
                                                ui.row().w(36).children(|ui| {
                                                    ui.switch(&mut s.rewrite, "")
                                                        .aria_label("命令改写");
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
                                                .act(&fb, &Action::Host(h.id, Some(*s)))
                                                .clicked()
                                            {
                                                action = Some(Action::Host(h.id, Some(*s)));
                                            }
                                        });
                                });
                        }
                    });
                });
            }
        });
        for msg in &self.state.warnings {
            ui.text(msg).text_color(t.danger).w_fill().selectable();
        }
        if cancel_edit {
            self.editing = None;
        }
        if let Some(a) = action {
            self.editing = None;
            self.run(a);
        }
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
                        "常驻期间每 5 分钟更新一次本机用量。完全退出后停止扫描，不影响默认版本和宿主接入。",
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
        let mut open_docs = false;
        card_flush(ui, t, |ui| {
            ui.row()
                .w_fill()
                .px(20)
                .py(16)
                .gap(16)
                .items_center()
                .children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.row().gap(8).items_center().children(|ui| {
                            charts::logo(ui, 24.);
                            ui.text("Olem Desktop").font_semibold().text_size(15.);
                            tag(ui, concat!("v", env!("CARGO_PKG_VERSION")), t.accent);
                        });
                        note(ui, "本机 Olem 用量统计、宿主接入与版本管理");
                    });
                    if ui
                        .button("使用文档")
                        .icon(Icon::ExternalLink)
                        .ghost()
                        .small()
                        .clicked()
                    {
                        open_docs = true;
                    }
                    if ui.button("退出客户端").outline().small().clicked() {
                        self.quit = true;
                        ui.waker().wake();
                    }
                });
        });
        if open_docs && let Err(e) = docs() {
            self.error(format!("打开文档失败。{e}"));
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
            Confirmation::Plan(p) if p.needs_confirmation() && p.changes_program() => {
                ("有宿主与目标版本不兼容", "确认解除并切换")
            }
            Confirmation::Plan(p) if p.needs_confirmation() => ("解除全局接入", "解除接入"),
            Confirmation::Plan(_) => ("启用统一的 Olem 入口", "确认启用"),
            Confirmation::Conflict(_) => ("解决插件冲突", "备份并停用"),
            Confirmation::Remove(_) => ("删除托管版本", "删除副本"),
            Confirmation::ClearAll(_) => ("清理全部历史", "确认清理"),
        };
        let mut apply = false;
        let mut cancel = false;
        ui.dialog("confirm").title(title).children(|ui| {
            ui.column().w_fill().gap(14).children(|ui| {
                match c {
                    Confirmation::Plan(p) => {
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
                        ui.scroll().w_fill().h(210).gap(8).children(|ui| {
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
                    apply = if matches!(c, Confirmation::Plan(p) if !p.needs_confirmation()) {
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
                    Confirmation::Plan(p) => self.run(Action::Confirm(p)),
                    Confirmation::Conflict(p) => self.resolve_conflict(*p),
                    Confirmation::Remove(v) => self.run(Action::Remove(v)),
                    Confirmation::ClearAll(end) => self.query(false, Some(end)),
                }
            }
        }
    }
}
