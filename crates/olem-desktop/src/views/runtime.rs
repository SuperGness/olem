use super::*;

pub fn show(ui: &mut Ui, app: &mut Desktop, state: &State) {
    let Some(d) = state.dashboard.as_ref() else {
        return;
    };
    let Some(processes) = state.processes.as_ref() else {
        return;
    };
    card(ui, |ui| {
        ui.horizontal(|ui| {
            title(ui, format!("检测到 {} 个仓库进程", processes.running.len()));
            right(ui, |ui| {
                note(ui, format!("上次检查 · {}", age(processes.checked_at)))
            });
        });
        note(
            ui,
            "每 30 秒检查进程记录。打开详情或手动刷新时才查询会话。默认空闲约 10 分钟后退出。",
        );
        if let Some(doctor) = &state.doctor {
            ui.horizontal_wrapped(|ui| {
                if doctor.healthy {
                    pill(ui, "全局自检通过", TEAL);
                } else {
                    pill(ui, "全局自检有提示", AMBER);
                }
                note(
                    ui,
                    format!(
                        "引擎 v{}  ·  {} 个宿主已全局接入",
                        doctor.version,
                        state.configured()
                    ),
                );
            });
        }
    });
    if d.rows.is_empty() {
        projects::empty(ui, app, state);
        return;
    }
    card(ui, |ui| {
        ui.horizontal(|ui| {
            title(ui, "工作树");
            right(ui, |ui| {
                if secondary(ui, "刷新清单") {
                    app.send(Action::Projects);
                }
            });
        });
        for row in &d.rows {
            let id = &row.project.worktree_id;
            let record = processes.running.get(&row.project.repo_id);
            ui.separator();
            ui.horizontal(|ui| {
                project_name(ui, row, 0.43);
                right(ui, |ui| {
                    if row.repo.is_none() {
                        pill(ui, "目录不可用", AMBER);
                    } else {
                        if state.engine.is_some() && secondary(ui, "查看详情") {
                            app.selected = Some(id.clone());
                            app.send(Action::Inspect(id.clone()));
                        }
                        if let Some(rec) = record {
                            let old = state
                                .engine
                                .as_ref()
                                .is_some_and(|e| rec.version != e.version);
                            pill(
                                ui,
                                format!("PID {}  ·  v{}", rec.pid, rec.version),
                                if old { AMBER } else { TEAL },
                            );
                        } else {
                            pill(ui, "未检测到进程", MUTED);
                        }
                    }
                });
            });
        }
    });
    if state.engine.is_none() {
        note(ui, "选择引擎后可以查看服务响应、运行时间和会话数。");
        return;
    }
    if let Some(info) = state
        .inspection
        .as_ref()
        .filter(|i| Some(&i.id) == app.selected.as_ref())
        && let Some(row) = d.row(&info.id)
    {
        let daemon = &info.doctor.repository;
        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                title(ui, format!("{}  ·  最近一次查询", row.name()));
                note(ui, age(info.checked_at));
            });
            note(ui, row.project.root.display().to_string());
            if let Some(err) = &info.issue {
                ui.label(text(err, 14.0, AMBER));
            } else if let Some(status) = &info.status {
                let live = processes.running.get(&row.project.repo_id);
                if live.is_some_and(|record| record.pid == status.pid) {
                    let seconds = status.uptime_ms / 1000;
                    ui.horizontal_wrapped(|ui| {
                        pill(ui, "服务已响应", TEAL);
                        ui.label(format!("{} 个活跃会话", status.active_sessions));
                        ui.label(format!(
                            "已运行 {} 小时 {} 分 {} 秒",
                            seconds / 3600,
                            seconds / 60 % 60,
                            seconds % 60
                        ));
                    });
                    if let Some(diagnostics) = &status.diagnostics {
                        note(
                            ui,
                            format!(
                                "进行中的搜索  {}  ·  事务锁  {}",
                                diagnostics.active_explore_scans,
                                if diagnostics.tx_lock_held {
                                    "占用中"
                                } else {
                                    "空闲"
                                }
                            ),
                        );
                    }
                } else {
                    note(ui, "进程记录已变化，刷新后可查看最新的会话信息。");
                }
            } else {
                note(ui, "查询时没有运行中的服务。下次需要时，引擎会按需启动。");
            }
            if daemon.daemon_running && !daemon.daemon_up_to_date {
                ui.label(text(
                    format!(
                        "当前进程 v{} 与引擎版本或协议不同，建议在现有任务完成后重启宿主。",
                        daemon.daemon_version.as_deref().unwrap_or("未知")
                    ),
                    13.0,
                    AMBER,
                ));
            }
            if d.rows
                .iter()
                .filter(|r| r.project.repo_id == row.project.repo_id)
                .count()
                > 1
            {
                note(ui, "同一仓库的多个工作树共享进程和会话数。");
            }
            let local: Vec<_> = info
                .doctor
                .hosts
                .iter()
                .filter(|h| h.workspace_configured)
                .map(|h| host_name(&h.host))
                .collect();
            if !local.is_empty() {
                note(ui, format!("项目级配置  ·  {}", local.join("、")));
            }
            if !info.doctor.recommendations.is_empty() {
                ui.collapsing("诊断建议", |ui| {
                    for advice in &info.doctor.recommendations {
                        note(ui, advice);
                    }
                });
            }
        });
    }
}
