use super::*;

fn icon(ui: &Ui, page: Page, center: egui::Pos2, color: Color32) {
    let p = ui.painter();
    let stroke = Stroke::new(1.65, color);
    let point = |x, y| center + vec2(x, y);
    let line = |a, b| {
        p.line_segment([a, b], stroke);
    };
    match page {
        Page::Overview => {
            for dx in [-4.7, 4.7] {
                for dy in [-4.7, 4.7] {
                    p.rect_stroke(
                        egui::Rect::from_center_size(point(dx, dy), vec2(6.0, 6.0)),
                        1.5,
                        stroke,
                        egui::StrokeKind::Middle,
                    );
                }
            }
        }
        Page::Hosts => {
            p.line(
                vec![
                    point(-6.0, -3.0),
                    point(-6.0, 1.0),
                    point(-3.0, 4.0),
                    point(3.0, 4.0),
                    point(6.0, 1.0),
                    point(6.0, -3.0),
                    point(-6.0, -3.0),
                ],
                stroke,
            );
            for x in [-3.0, 3.0] {
                line(point(x, -8.0), point(x, -3.0));
            }
            line(point(0.0, 4.0), point(0.0, 8.0));
        }
        Page::Savings => {
            for (x, y) in [(-6.0, 1.0), (0.0, -7.0), (6.0, -3.0)] {
                p.rect_filled(
                    egui::Rect::from_min_max(point(x - 1.6, y), point(x + 1.6, 7.0)),
                    1.4,
                    color,
                );
            }
        }
        Page::Runtime => {
            p.line(
                vec![
                    point(-10.0, 0.0),
                    point(-5.0, 0.0),
                    point(-2.0, -7.0),
                    point(2.0, 7.0),
                    point(5.0, 0.0),
                    point(10.0, 0.0),
                ],
                stroke,
            );
        }
        Page::Versions => {
            p.circle_stroke(center, 8.0, stroke);
            line(point(0.0, 4.0), point(0.0, -4.0));
            p.line(
                vec![point(-3.5, -0.5), point(0.0, -4.0), point(3.5, -0.5)],
                stroke,
            );
        }
    }
}

pub fn sidebar(ui: &mut Ui, app: &mut Desktop) {
    egui::Panel::left("sidebar")
        .exact_size(191.0)
        .resizable(false)
        .frame(
            Frame::new()
                .fill(NAVY)
                .inner_margin(Margin::symmetric(13, 23)),
        )
        .show(ui, |ui| {
            let (brand, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::hover());
            let center = pos2(brand.left() + 26.0, brand.center().y);
            let shape = |r: f32| {
                (0..6)
                    .map(|i| {
                        center
                            + egui::Vec2::angled(std::f32::consts::PI * (i as f32 / 3.0 - 0.5)) * r
                    })
                    .collect()
            };
            let cyan = Color32::from_rgb(115, 193, 255);
            ui.painter().add(egui::Shape::closed_line(
                shape(15.0),
                Stroke::new(2.6, cyan),
            ));
            ui.painter().add(egui::Shape::convex_polygon(
                shape(7.7),
                Color32::from_rgb(147, 167, 255),
                Stroke::NONE,
            ));
            ui.painter().text(
                center + vec2(28.0, 0.0),
                egui::Align2::LEFT_CENTER,
                "Olem",
                FontId::proportional(25.0),
                WHITE,
            );
            ui.add_space(21.0);
            for page in [
                Page::Overview,
                Page::Hosts,
                Page::Savings,
                Page::Runtime,
                Page::Versions,
            ] {
                let active = page == app.page;
                let (rect, res) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 43.0), Sense::click());
                res.widget_info(|| {
                    egui::WidgetInfo::selected(egui::Role::Button, true, active, page.title())
                });
                if active || res.hovered() || res.has_focus() {
                    ui.painter().rect_filled(
                        rect,
                        9,
                        if active {
                            Color32::from_rgb(42, 66, 104)
                        } else {
                            HOVER
                        },
                    );
                }
                let color = if active {
                    WHITE
                } else {
                    Color32::from_rgb(188, 203, 226)
                };
                let mid = pos2(rect.left() + 24.0, rect.center().y);
                icon(ui, page, mid, if active { cyan } else { color });
                ui.painter().text(
                    mid + vec2(24.0, 0.0),
                    egui::Align2::LEFT_CENTER,
                    page.title(),
                    FontId::proportional(15.0),
                    color,
                );
                if res
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    app.navigate(page);
                }
            }
            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                let muted = Color32::from_rgb(178, 195, 220);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            Button::new(text("退出应用", 13.0, muted))
                                .fill(HOVER)
                                .stroke(Stroke::NONE)
                                .corner_radius(6),
                        )
                        .clicked()
                    {
                        app.quit(ui.ctx());
                    }
                    ui.label(text(format!("v{}", env!("CARGO_PKG_VERSION")), 12.0, muted));
                });
                ui.add_space(7.0);
                ui.horizontal(|ui| {
                    let engine = app.state.engine.as_ref();
                    let (r, _) = ui.allocate_exact_size(vec2(13.0, 14.0), Sense::hover());
                    ui.painter().circle_filled(
                        r.center(),
                        4.0,
                        if engine.is_some() {
                            Color32::from_rgb(90, 214, 178)
                        } else {
                            muted
                        },
                    );
                    let label = engine
                        .map(|e| format!("引擎 v{}", e.version))
                        .unwrap_or_else(|| "未选择引擎".into());
                    ui.label(text(label, 13.0, WHITE));
                });
            });
        });
}

pub fn overview(ui: &mut Ui, app: &mut Desktop, state: &State) {
    let Some(d) = state.dashboard.as_ref() else {
        return;
    };
    let issues = state.host_issues();
    let running = state.processes.as_ref().map_or(0, |p| p.running.len());
    ui.columns(3, |cols| {
        for (i, (page, value, caption, sub)) in [
            (
                Page::Hosts,
                state
                    .doctor
                    .as_ref()
                    .map_or("—".into(), |_| format!("{} / 5", state.configured())),
                "已接入宿主",
                if issues.is_empty() {
                    "全局配置"
                } else {
                    "有配置需要检查"
                },
            ),
            (
                Page::Savings,
                d.rows.len().to_string(),
                "已纳入项目",
                "按工作树去重",
            ),
            (
                Page::Runtime,
                running.to_string(),
                "检测到的进程",
                "按仓库去重",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            card(&mut cols[i], |ui| {
                ui.horizontal(|ui| {
                    ui.label(text(caption, 14.0, MUTED));
                    right(ui, |ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(22.0, 20.0), Sense::hover());
                        icon(ui, page, r.center(), BLUE);
                    });
                });
                ui.label(text(value, 28.0, INK).strong());
                note(ui, sub);
            });
        }
    });
    if !issues.is_empty() {
        ui.label(text(
            format!("{} 的配置需要检查", issues.join("、")),
            14.0,
            AMBER,
        ));
    }
    if state.engine.is_some() && state.doctor.is_some() && state.configured() == 0 {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "引擎已就绪，可以接入编程宿主");
                right(ui, |ui| {
                    if primary(ui, "选择宿主") {
                        app.navigate(Page::Hosts);
                    }
                });
            });
            note(ui, "先预览将修改的文件，确认后再写入全局配置。");
        });
    }
    if d.rows.is_empty() {
        projects::empty(ui, app, state);
    } else {
        projects::summary(ui, d);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "近期项目");
                right(ui, |ui| {
                    if secondary(ui, "全部项目") {
                        app.navigate(Page::Savings);
                    }
                });
            });
            for row in d.rows.iter().take(4) {
                ui.separator();
                ui.horizontal(|ui| {
                    project_name(ui, row, 0.5);
                    right(ui, |ui| {
                        if secondary(ui, "查看收益") {
                            app.selected = Some(row.project.worktree_id.clone());
                            app.navigate(Page::Savings);
                        }
                        projects::value(ui, row);
                    });
                });
            }
        });
    }
}
