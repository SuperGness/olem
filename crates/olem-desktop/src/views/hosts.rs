use super::*;
use olem_desktop::engine::{HostReport, Preview};

fn report(ui: &mut Ui, rep: &HostReport) {
    for h in &rep.reports {
        note(
            ui,
            format!("{}  ·  全局  ·  {} 模式", host_name(&h.host), h.mode),
        );
        for file in &h.actions {
            ui.label(text(file.path.display().to_string(), 13.5, INK).strong());
            note(ui, &file.action);
        }
        if h.actions.is_empty() {
            note(ui, "没有需要更改的文件。");
        }
        for warning in &h.warnings {
            ui.label(text(warning, 13.0, AMBER));
        }
    }
    for conflict in &rep.detected_hard_conflicts {
        ui.label(text(
            format!(
                "检测到冲突 · {} · {}",
                conflict.plugin_id,
                conflict.config_path.display()
            ),
            13.5,
            AMBER,
        ));
        note(ui, &conflict.summary);
    }
}

pub fn show(ui: &mut Ui, app: &mut Desktop, state: &State) {
    let Some(doctor) = state.doctor.as_ref() else {
        if state.engine.is_some() && app.busy.is_none() {
            card(ui, |ui| {
                title(ui, "无法读取宿主配置");
                note(ui, "请刷新后重试，或在版本管理中选择兼容的引擎。");
                if secondary(ui, "打开版本管理") {
                    app.navigate(Page::Versions);
                }
            });
        }
        return;
    };
    ui.horizontal_wrapped(|ui| {
        pill(ui, format!("已接入 {} / 5", state.configured()), BLUE);
        note(
            ui,
            "只管理全局配置。确认前可预览文件变化，项目内的接入与插件保持原样。",
        );
    });
    if let Some(d) = state.dashboard.as_ref()
        && let Some(row) = app.selected.as_ref().and_then(|id| d.row(id))
    {
        ui.horizontal_wrapped(|ui| {
            note(ui, "当前项目");
            egui::ComboBox::from_id_salt("host-project")
                .selected_text(row.name())
                .width(190.0)
                .truncate()
                .show_ui(ui, |ui| {
                    for entry in &d.rows {
                        ui.selectable_value(
                            &mut app.selected,
                            Some(entry.project.worktree_id.clone()),
                            entry.name(),
                        )
                        .on_hover_text(entry.project.root.display().to_string());
                    }
                });
            if secondary(ui, "检查项目配置")
                && let Some(id) = app.selected.clone()
            {
                app.send(Action::Inspect(id));
            }
        });
    }
    let local = state
        .inspection
        .as_ref()
        .filter(|i| Some(&i.id) == app.selected.as_ref());
    if let Some(rep) = state.result.as_ref() {
        ui.collapsing("最近一次操作明细", |ui| report(ui, rep));
    }
    for host in HOSTS {
        let name = host_name(host.as_str());
        let Some(h) = doctor.host(host) else {
            note(ui, format!("{name} · 当前引擎没有提供此宿主的状态"));
            continue;
        };
        let configured = h.global_configured;
        let local_host = local.and_then(|i| i.doctor.host(host));
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(text(name, 16.0, INK).strong());
                if configured {
                    if !h.rules_up_to_date || !h.advisories.is_empty() {
                        pill(ui, "待检查", AMBER);
                    } else {
                        pill(ui, "全局已接入", TEAL);
                    }
                } else {
                    pill(
                        ui,
                        if h.detected {
                            "未接入"
                        } else {
                            "未检测到宿主"
                        },
                        MUTED,
                    );
                }
                right(ui, |ui| {
                    if configured && ui.button("移除").clicked() {
                        app.send(Action::Preview(host, Change::Remove));
                    }
                    let connect = if configured {
                        secondary(ui, "修复")
                    } else {
                        primary(ui, "接入")
                    };
                    if connect {
                        app.send(Action::Preview(host, Change::Setup));
                    }
                });
            });
            if let Some(v) = &h.rules_version {
                note(ui, format!("全局配置版本  v{v}"));
            }
            if local_host.is_some_and(|item| item.workspace_configured) {
                note(ui, "当前项目另有接入配置，移除全局配置后仍可能生效。");
            }
            for advisory in &h.advisories {
                ui.label(text(advisory, 13.0, AMBER));
            }
            for conflict in h.conflicts.iter().chain(
                local_host
                    .into_iter()
                    .flat_map(|item| &item.conflicts)
                    .filter(|c| c.scope != "global"),
            ) {
                ui.label(text(
                    format!(
                        "{}  ·  {}  ·  {}",
                        conflict.scope,
                        conflict.plugin_id,
                        conflict.config_path.display()
                    ),
                    13.0,
                    AMBER,
                ));
            }
        });
    }
}

fn host_dialog(ui: &mut Ui, p: &Preview, state: &State) {
    let verb = if p.change == Change::Setup {
        "接入或修复"
    } else {
        "移除"
    };
    title(
        ui,
        format!("{verb} {} 的全局配置", host_name(p.host.as_str())),
    );
    if let Some(e) = &state.engine {
        note(ui, format!("引擎 v{}  ·  {}", e.version, e.path.display()));
    }
    note(ui, "仅修改下列全局文件，保留其他配置和项目插件。");
    ui.separator();
    egui::ScrollArea::vertical()
        .max_height(280.0)
        .show(ui, |ui| report(ui, &p.report));
}

fn confirmation(ui: &mut Ui, dialog: &Dialog, state: &State) -> &'static str {
    match dialog {
        Dialog::Host(p) => {
            host_dialog(ui, p, state);
            if p.change == Change::Remove {
                "确认移除"
            } else {
                "应用配置"
            }
        }
        Dialog::Install => {
            title(ui, "安装独立的 Olem 引擎");
            if let Some(b) = &state.bundle {
                note(
                    ui,
                    format!(
                        "版本 v{}  ·  {}",
                        env!("CARGO_PKG_VERSION"),
                        b.destination.display()
                    ),
                );
            }
            ui.label(
                "将校验应用包内的引擎并安装到用户目录。不会覆盖已有程序，宿主接入需单独确认。",
            );
            #[cfg(windows)]
            note(ui, "安装器会将安装目录加入用户 PATH。");
            "确认安装"
        }
        Dialog::Update(update) => {
            let target = update.target_version.as_deref().unwrap_or_default();
            title(
                ui,
                format!("切换引擎版本  v{}  →  v{target}", update.current_version),
            );
            if let Some(e) = &state.engine {
                note(ui, e.path.display().to_string());
            }
            if update.status == "downgrade_available" {
                ui.label(text("目标版本较旧，请确认与现有项目兼容。", 14.0, AMBER));
            }
            ui.label("引擎将下载并校验目标版本，替换程序后刷新已接入宿主的全局配置。现有会话可能继续使用旧版本。");
            "确认切换"
        }
        Dialog::Remove(id, exclude) => {
            let action = if *exclude { "排除" } else { "移除" };
            title(ui, format!("从项目清单{action}"));
            if let Some(row) = state.dashboard.as_ref().and_then(|d| d.row(id)) {
                note(ui, row.project.root.display().to_string());
            }
            let effect = if *exclude {
                "以后使用该项目时不会自动加入，直到你解除排除。"
            } else {
                "下次使用该项目时，支持自动登记的引擎可以重新加入。"
            };
            ui.label(effect);
            note(ui, "不会删除项目文件、使用记录或宿主配置。");
            if *exclude {
                "确认排除"
            } else {
                "确认移除"
            }
        }
    }
}

pub fn dialog(ctx: &egui::Context, app: &mut Desktop, state: &State) {
    let Some(dialog) = &app.dialog else { return };
    let mut confirmed = false;
    let mut cancel = false;
    let response = egui::Modal::new(egui::Id::unique("confirm"))
        .frame(Frame::new().fill(WHITE).inner_margin(23).corner_radius(15))
        .show(ctx, |ui| {
            ui.set_width(515.0);
            let label = confirmation(ui, dialog, state);
            ui.separator();
            ui.horizontal(|ui| {
                right(ui, |ui| {
                    confirmed = primary(ui, label);
                    cancel = ui.button("取消").clicked();
                })
            });
        });
    if confirmed {
        let action = match app.dialog.take().unwrap() {
            Dialog::Host(p) => Action::Apply(p, app.selected.clone()),
            Dialog::Install => Action::Install,
            Dialog::Update(report) => Action::Update(report),
            Dialog::Remove(id, true) => Action::Exclude(id, true),
            Dialog::Remove(id, false) => Action::Remove(id),
        };
        app.send(action);
    } else if cancel || response.should_close() {
        app.dialog = None;
    }
}
