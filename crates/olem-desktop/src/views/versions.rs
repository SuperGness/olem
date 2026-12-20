use super::*;
use olem_proto::installation::InstallOrigin;

fn source(origin: InstallOrigin) -> &'static str {
    match origin {
        InstallOrigin::Standalone => "独立安装",
        InstallOrigin::Homebrew => "Homebrew",
        InstallOrigin::Npm => "npm",
        InstallOrigin::Npx => "npx",
        InstallOrigin::CargoDevBuild => "开发构建",
    }
}

pub fn choose(ui: &mut Ui, app: &mut Desktop, state: &State) {
    card(ui, |ui| {
        if let Some(message) = &state.preference_issue {
            ui.label(text(message, 13.0, AMBER));
        }
        let list = &state.installations.engines;
        if list.is_empty() {
            title(ui, "需要安装 Olem 引擎");
            note(
                ui,
                "可使用安装包内的引擎，或手动选择已有安装。退出桌面应用后，引擎仍可独立工作。",
            );
            if let Some(err) = &state.bundle_issue {
                ui.label(text(err, 13.0, AMBER));
            }
            if let Some(bundle) = &state.bundle {
                note(ui, bundle.destination.display().to_string());
                if primary(ui, "安装引擎") {
                    app.dialog = Some(Dialog::Install);
                }
            }
        } else {
            title(
                ui,
                if state.engine.is_none() {
                    "选择要管理的引擎"
                } else {
                    "本机引擎"
                },
            );
            if state.engine.is_none() && state.preferred.is_some() {
                note(ui, "上次选择的引擎不可用，请重新选择。");
            }
            for engine in list {
                let active = Some(engine) == state.engine.as_ref();
                ui.horizontal(|ui| {
                    ui.label(text(format!("v{}", engine.version), 16.0, INK).strong());
                    pill(ui, source(engine.origin), if active { TEAL } else { MUTED });
                    right(ui, |ui| {
                        if active {
                            pill(ui, "正在使用", TEAL);
                        } else if secondary(ui, "选择此版本") {
                            app.send(Action::Choose(engine.path.clone()));
                        }
                    });
                });
                note(ui, engine.path.display().to_string());
            }
        }
        for issue in &state.installations.issues {
            ui.label(text(issue, 13.0, AMBER));
        }
        if secondary(ui, "选择已有程序")
            && let Some(path) = rfd::FileDialog::new()
                .set_title(format!("选择已安装的 {BINARY}"))
                .pick_file()
        {
            app.send(Action::Choose(path));
        }
    });
}

pub fn show(ui: &mut Ui, app: &mut Desktop, state: &State) {
    card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            title(ui, format!("Olem 桌面应用  v{}", env!("CARGO_PKG_VERSION")));
            if app.updater.can_check() && secondary(ui, "检查应用更新") {
                app.updater.check();
            }
        });
        note(ui, app.updater.description());
        note(ui, "桌面应用和引擎分别更新。更新应用不会替换已有引擎。");
    });
    choose(ui, app, state);
    let Some(engine) = &state.engine else { return };
    card(ui, |ui| {
        title(ui, "引擎更新");
        if let Some(hint) = engine.origin.upgrade_hint() {
            note(
                ui,
                format!(
                    "该安装由 {} 管理，请通过原渠道更新。",
                    source(engine.origin)
                ),
            );
            ui.monospace(hint);
        }
        ui.horizontal_wrapped(|ui| {
            if engine.origin == InstallOrigin::Standalone {
                ui.add(
                    egui::TextEdit::singleline(&mut app.target_version)
                        .desired_width(218.0)
                        .hint_text("目标版本，留空检查最新版"),
                );
            }
            if primary(ui, "检查引擎更新") {
                app.send(Action::Check(app.target_version.clone()));
            }
        });
        if let Some(update) = state.update.as_ref()
            && state
                .checked_input
                .as_ref()
                .is_none_or(|s| *s == app.target_version)
        {
            ui.horizontal_wrapped(|ui| {
                pill(
                    ui,
                    if update.status == "up_to_date" && app.target_version.trim().is_empty() {
                        "已是最新版本"
                    } else {
                        update.message()
                    },
                    if update.partial_failure() {
                        AMBER
                    } else {
                        BLUE
                    },
                );
                if let Some(v) = &update.target_version {
                    ui.label(format!("目标版本  v{v}"));
                }
                if update.can_replace(engine) && secondary(ui, "切换到此版本") {
                    app.dialog = Some(Dialog::Update(update.clone()));
                }
            });
            if engine.origin.upgrade_hint().is_none()
                && let Some(cmd) = &update.upgrade_command
            {
                ui.monospace(cmd);
            }
            for host in &update.refreshed_hosts {
                if host.refreshed && host.error.is_none() {
                    note(ui, format!("{}  ·  已刷新", host_name(&host.host)));
                } else {
                    ui.label(text(
                        format!(
                            "{}  ·  {}",
                            host_name(&host.host),
                            host.error.as_deref().unwrap_or("未刷新")
                        ),
                        13.0,
                        AMBER,
                    ));
                }
            }
            if update.partial_failure() && secondary(ui, "前往宿主接入修复") {
                app.navigate(Page::Hosts);
            }
            if !update.notes.is_empty() {
                ui.collapsing("更新说明", |ui| {
                    for note_text in &update.notes {
                        note(ui, note_text);
                    }
                });
            }
        }
        if state
            .doctor
            .as_ref()
            .is_some_and(|d| !d.supports_project_registry)
        {
            note(ui, "当前引擎暂不支持自动登记。历史项目仍可手动添加。");
        }
    });
    if let Some(processes) = &state.processes
        && !processes.running.is_empty()
    {
        card(ui, |ui| {
            title(ui, "运行中的引擎");
            for process in processes.running.values() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("PID {}  ·  v{}", process.pid, process.version));
                    if process.version != engine.version {
                        pill(ui, "进程版本不同", AMBER);
                        note(ui, "建议完成当前任务后重启宿主。");
                    }
                });
            }
        });
    }
}
