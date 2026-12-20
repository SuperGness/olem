use super::*;

fn bar(ui: &mut Ui, numerator: u128, total: u128, rest: Color32, height: f32) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    ui.painter()
        .rect_filled(r, 4, if total == 0 { EDGE } else { rest });
    if numerator != 0 && total != 0 {
        let w = r.width() * (numerator as f64 / total as f64) as f32;
        ui.painter().rect_filled(
            egui::Rect::from_min_size(r.min, vec2(w.max(1.0), height)),
            4,
            BLUE,
        );
    }
}

fn sources(ui: &mut Ui, duplicate: u128, folded: u128) {
    bar(ui, duplicate, duplicate + folded, TEAL, 9.0);
    ui.horizontal_wrapped(|ui| {
        for (label, amount, color) in [
            ("避免重复读取", duplicate, BLUE),
            ("折叠日志", folded, TEAL),
        ] {
            let (r, _) = ui.allocate_exact_size(vec2(9.0, 12.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 4.0, color);
            ui.label(text(format!("{label}  {}  ", bytes(amount)), 13.0, MUTED));
        }
    });
}

pub fn summary(ui: &mut Ui, d: &Dashboard) {
    let t = &d.totals;
    let missing = d.rows.len() - t.covered - t.empty;
    card(ui, |ui| {
        ui.horizontal(|ui| {
            title(ui, "项目合计");
            pill(
                ui,
                format!("已汇总 {} / {} 个项目", t.covered, d.rows.len()),
                if missing > 0 { AMBER } else { BLUE },
            );
            right(ui, |ui| note(ui, format!("刷新 · {}", age(d.checked_at))));
        });
        if t.covered > 0 {
            ui.add_space(2.0);
            ui.columns(3, |cols| {
                for (col, (label, value)) in cols.iter_mut().zip([
                    ("减少的文本量", bytes(t.bytes)),
                    ("预估节省输入 Token", number(t.tokens)),
                    ("预估节省费用", usd(t.cost())),
                ]) {
                    note(col, label);
                    col.label(text(value, 24.0, INK).strong());
                }
            });
            ui.add_space(3.0);
            sources(ui, t.duplicate, t.folded);
        }
        if t.empty > 0 || missing > 0 {
            let mut messages = Vec::new();
            if t.empty > 0 {
                messages.push(format!("{} 个项目暂无记录", t.empty));
            }
            if missing > 0 {
                messages.push(format!("{missing} 个项目不可用"));
            }
            note(ui, format!("{}，未纳入合计。", messages.join("，")));
        }
    });
}

fn add(ui: &mut Ui, app: &mut Desktop) {
    if primary(ui, "添加项目")
        && let Some(path) = rfd::FileDialog::new()
            .set_title("选择项目目录")
            .pick_folder()
    {
        app.page = Page::Savings;
        app.send(Action::Add(path));
    }
}

fn registry_hint(ui: &mut Ui, state: &State) {
    if state.engine.is_none() {
        note(
            ui,
            "可以先手动添加项目。接入支持自动登记的引擎后，使用过的项目会出现在这里。",
        );
    } else if state
        .doctor
        .as_ref()
        .is_some_and(|d| d.supports_project_registry)
    {
        note(
            ui,
            "使用 Olem 工具后会自动登记项目。清单仅存于本机，不扫描磁盘。",
        );
    } else {
        note(
            ui,
            "可手动添加使用过的项目。自动登记需要支持此功能的引擎，请按原安装渠道升级。",
        );
    }
}

pub fn empty(ui: &mut Ui, app: &mut Desktop, state: &State) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            title(ui, "还没有纳入项目");
            right(ui, |ui| add(ui, app));
        });
        registry_hint(ui, state);
    });
}

pub fn value(ui: &mut Ui, row: &Row) {
    match &row.reading {
        Reading::Measured(g) => {
            ui.label(text(bytes(g.total_saved_bytes.into()), 14.0, BLUE).strong());
        }
        Reading::Empty => pill(ui, "暂无记录", MUTED),
        Reading::Unavailable(err) => {
            ui.label(text("不可用", 13.0, AMBER)).on_hover_text(err);
        }
    }
}

fn short_path(row: &Row) -> String {
    let root = &row.project.root;
    let path = root.display().to_string();
    if path.chars().count() > 35
        && let Some(parent) = root.parent().and_then(|p| p.file_name())
    {
        let tail = std::path::Path::new(parent).join(row.name());
        return format!("…{}{}", std::path::MAIN_SEPARATOR, tail.display());
    }
    path
}

fn list(ui: &mut Ui, app: &mut Desktop, d: &Dashboard) {
    egui::ScrollArea::vertical()
        .id_salt("worktrees")
        .max_height(347.0)
        .min_scrolled_height(295.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for row in &d.rows {
                let id = &row.project.worktree_id;
                let selected = app.selected.as_ref() == Some(id);
                let fill = if selected { SOFT_BLUE } else { WHITE };
                let stroke = if selected { BLUE } else { EDGE };
                let response = Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0, stroke))
                    .inner_margin(12)
                    .corner_radius(10)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.horizontal(|ui| {
                            project_name(ui, row, 0.55);
                            right(ui, |ui| value(ui, row));
                        });
                        if let Some(g) = row.gain() {
                            bar(ui, g.total_saved_bytes.into(), d.totals.bytes, EDGE, 5.0);
                        }
                        ui.add(egui::Label::new(text(short_path(row), 12.0, MUTED)).truncate());
                    })
                    .response
                    .interact(Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::Role::Button, true, selected, row.name())
                });
                if response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(row.project.root.display().to_string())
                    .clicked()
                {
                    app.selected = Some(id.clone());
                }
            }
        });
}

fn detail(ui: &mut Ui, app: &mut Desktop, row: &Row, d: &Dashboard) {
    let id = &row.project.worktree_id;
    card(ui, |ui| {
        title(ui, row.name());
        note(ui, row.project.root.display().to_string());
        if let Some(ms) = row.project.last_used_ms
            && let Some(time) =
                SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(ms.max(0) as u64))
        {
            note(ui, format!("最近使用 · {}", age(time)));
        }
        ui.separator();
        match &row.reading {
            Reading::Unavailable(err) => {
                ui.label(text(err, 14.0, AMBER));
                note(
                    ui,
                    format!("上次检查 · {}，未计入合计。", age(d.checked_at)),
                );
                if secondary(ui, "重新定位")
                    && let Some(path) = rfd::FileDialog::new().pick_folder()
                {
                    app.send(Action::Relocate(id.clone(), path));
                }
            }
            Reading::Empty => {
                title(ui, "暂无使用记录");
                note(ui, "使用工具产生记录后，可在此查看节省来源。");
            }
            Reading::Measured(g) => {
                let estimate = g.estimate();
                ui.horizontal_wrapped(|ui| {
                    ui.label(text(bytes(g.total_saved_bytes.into()), 22.0, INK).strong());
                    if d.totals.bytes != 0 {
                        pill(
                            ui,
                            format!(
                                "占 {:.1}%",
                                g.total_saved_bytes as f64 * 100.0 / d.totals.bytes as f64
                            ),
                            BLUE,
                        );
                    }
                    note(ui, format!("{} 条记录", g.event_count));
                });
                sources(
                    ui,
                    g.duplicate_read_saved_bytes.into(),
                    g.log_saved_bytes.into(),
                );
                note(
                    ui,
                    format!(
                        "预估节省 {} 输入 Token，约 {}",
                        number(estimate.total_saved_tokens.into()),
                        usd(estimate.estimated_cost_saved_usd)
                    ),
                );
                if !g.by_tool.is_empty() {
                    ui.collapsing("按工具查看", |ui| {
                        for (tool, t) in &g.by_tool {
                            note(
                                ui,
                                format!(
                                    "{tool}  ·  {} 次  ·  {}",
                                    t.events,
                                    bytes(t.saved_read_bytes as u128 + t.saved_log_bytes as u128)
                                ),
                            );
                        }
                    });
                }
            }
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if secondary(ui, "运行状态") {
                app.navigate(Page::Runtime);
            }
            if ui.button("移除").clicked() {
                app.dialog = Some(Dialog::Remove(id.clone(), false));
            }
            if ui.button("排除").clicked() {
                app.dialog = Some(Dialog::Remove(id.clone(), true));
            }
        });
    });
}

pub fn show(ui: &mut Ui, app: &mut Desktop, state: &State) {
    let Some(d) = state.dashboard.as_ref() else {
        return;
    };
    if d.rows.is_empty() {
        empty(ui, app, state);
    } else {
        summary(ui, d);
        ui.horizontal(|ui| {
            title(ui, "项目明细");
            right(ui, |ui| add(ui, app));
        });
        ui.horizontal_top(|ui| {
            let w = ui.available_width() * 0.39;
            ui.allocate_ui_with_layout(vec2(w, 347.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(w);
                list(ui, app, d);
            });
            ui.vertical(|ui| {
                if let Some(row) = app.selected.as_ref().and_then(|id| d.row(id)) {
                    detail(ui, app, row, d);
                }
            });
        });
        registry_hint(ui, state);
        note(
            ui,
            "默认每个仓库保留近 30 天内最新 1 万条记录。两类节省分别按每 4 字节约 1 个 Token 估算，每百万输入 Token 按 3 美元计算。",
        );
    }
    if !d.excluded.is_empty() {
        ui.collapsing(
            format!("已排除的项目  ·  {}", d.excluded.len()),
            |ui| {
                for project in &d.excluded {
                    ui.horizontal(|ui| {
                        if secondary(ui, "解除排除") {
                            app.send(Action::Exclude(project.worktree_id.clone(), false));
                        }
                        note(ui, project.root.display().to_string());
                    });
                }
            },
        );
    }
    if state.engine.is_some() {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "本机宿主用量");
                right(ui, |ui| {
                    if secondary(ui, "读取本机日志") {
                        app.send(Action::Usage);
                    }
                });
            });
            note(
                ui,
                "仅在点击后从本机读取一次，可能包含多个项目，不计入项目节省量。",
            );
            if let Some(usage) = &state.usage {
                if usage.measured.is_empty() {
                    note(ui, "未找到可统计的宿主用量。");
                }
                for u in &usage.measured {
                    ui.separator();
                    ui.label(
                        text(
                            format!("{}  ·  {} 条记录", host_name(&u.host), u.entries_measured),
                            14.0,
                            INK,
                        )
                        .strong(),
                    );
                    note(
                        ui,
                        format!(
                            "Token   输入 {}    输出 {}    缓存读取 {}    缓存写入 {}",
                            u.input_tokens,
                            u.output_tokens,
                            u.cache_read_tokens,
                            u.cache_creation_tokens
                        ),
                    );
                }
                for m in &usage.missing {
                    note(
                        ui,
                        format!(
                            "{} 有 {} 个文件缺少用量，{} 条记录缺少缓存字段。",
                            host_name(&m.host),
                            m.files_without_usage,
                            m.entries_missing_cache_fields
                        ),
                    );
                }
            }
        });
    }
}
