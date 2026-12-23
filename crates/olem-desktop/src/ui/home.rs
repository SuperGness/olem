use super::*;
use olem_cli::update::SemVer;

const CHART_H: f32 = 150.;

fn status_text(ui: &mut Ui<'_>, label: &str, color: Color) {
    ui.row().gap(6).items_center().children(|ui| {
        ui.row().w(7).h(7).rounded(4).bg(color).children(|_| {});
        ui.text(label)
            .text_size(12.5)
            .font_medium()
            .text_color(color);
    });
}
fn tile_body(ui: &mut Ui<'_>, label: &str, detail: &str, value: impl FnOnce(&mut Ui<'_>)) {
    ui.column().w_fill().gap(3).children(|ui| {
        ui.text(label).text_size(12.).muted();
        ui.row()
            .w_fill()
            .h(26)
            .gap(8)
            .items_center()
            .children(value);
        ui.text(detail).w_fill().text_size(12.).muted().truncate();
    });
}

impl Desktop {
    pub(super) fn home(&mut self, ui: &mut Ui<'_>, t: Palette) {
        self.status(ui, t);
        self.host_board(ui, t);
        self.gains(ui, t);
    }

    fn status(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let state = &self.state;
        let scanning = self.busy.is_some() && state.active.is_none();
        let upgrade = self.releases.as_ref().and_then(|list| {
            let current = SemVer::parse(state.active.as_deref()?).ok()?;
            let latest = list.iter().find(|r| !r.prerelease)?;
            (SemVer::parse(&latest.version).ok()? > current).then(|| latest.version.clone())
        });
        let version = match &state.active {
            Some(v) => format!("v{v}"),
            None if scanning => "正在检测…".to_owned(),
            None => "未安装".to_owned(),
        };
        let location = if state.active.is_some() {
            state.binary.display().to_string()
        } else {
            "安装官方版本或选择本机程序".to_owned()
        };
        let (icon, color, health, detail) = self.health_status(t);
        let mut go = None;
        ui.grid_cols(2).w_fill().gap(14).children(|ui| {
            let cli = tile(ui, t, |ui| {
                let color = if state.active.is_some() {
                    t.green
                } else {
                    t.warning
                };
                icon_box(ui, Icon::Terminal, color, 40.);
                tile_body(ui, "Olem CLI", &location, |ui| {
                    ui.text(&version)
                        .text_size(19.)
                        .font_weight(FontWeight(680))
                        .tabular_nums(true);
                    if let Some(v) = &upgrade {
                        tag(ui, &format!("可升级 v{v}"), t.accent);
                    } else if state.active.is_some() {
                        tag(ui, source_label(&state.source), t.dim);
                    }
                });
            });
            if cli {
                go = Some(Page::Versions);
            }
            let checked = tile(ui, t, |ui| {
                icon_box(ui, icon, color, 40.);
                tile_body(ui, "健康状态", &detail, |ui| {
                    ui.text(&health)
                        .text_size(19.)
                        .font_weight(FontWeight(680))
                        .tabular_nums(true);
                });
            });
            if checked {
                go = Some(Page::Health);
            }
        });
        if let Some(page) = go {
            self.navigate(page);
        }
    }

    fn host_board(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let busy = self.busy.is_some();
        let fb = self.feedback();
        let hosts = &self.state.hosts;
        let active = self.state.active.is_some();
        let connected = hosts.iter().filter(|h| h.connected());
        let direct = connected.clone().filter(|h| !h.read_only).count();
        let managed = connected.clone().filter(|h| h.magpie).count();
        let available = hosts.iter().filter(|h| !h.configured && !h.read_only);
        let mut pending = available.clone().filter(|h| h.detected).peekable();
        let mut action = None;
        let mut go = false;
        card_flush(ui, t, |ui| {
            ui.row()
                .w_fill()
                .h(52)
                .pl(20)
                .pr(12)
                .gap(8)
                .items_center()
                .children(|ui| {
                    heading(ui, "宿主接入");
                    if !hosts.is_empty() {
                        tag(ui, &format!("已直连 {direct} 个"), t.accent);
                    }
                    if managed > 0 {
                        tag(ui, &format!("Magpie {managed} 个"), t.dim);
                    }
                    ui.spacer();
                    go = more(ui, "管理");
                });
            if hosts.is_empty() {
                ui.row().w_fill().px(20).pb(18).children(|ui| {
                    note(
                        ui,
                        if busy {
                            "正在识别本机宿主…"
                        } else {
                            "未识别到宿主，可在健康检查中查看配置。"
                        },
                    );
                });
                return;
            }
            ui.grid_cols(2)
                .w_fill()
                .px(12)
                .pb(12)
                .gap(8)
                .children(|ui| {
                    for h in connected {
                        ui.key(h.id, |ui| {
                            let (_, r) = ui
                                .row()
                                .w_fill()
                                .h(48)
                                .px(10)
                                .gap(10)
                                .items_center()
                                .rounded(10)
                                .bg(t.nav.alpha(0.5))
                                .hover(|s| s.bg(t.nav))
                                .children_with_response(|ui| {
                                    host_logo(ui, h.id, 30.);
                                    ui.text(reports::host(h.id))
                                        .font_medium()
                                        .w_fill()
                                        .truncate();
                                    let color = if h.read_only {
                                        t.dim
                                    } else if h.issues.is_empty() {
                                        t.accent
                                    } else {
                                        t.danger
                                    };
                                    status_text(ui, management::status(h), color);
                                });
                            if r.hovered() {
                                ui.set_cursor(CursorIcon::Pointer);
                            }
                            if r.clicked() {
                                go = true;
                            }
                        });
                    }
                    let theme = Theme {
                        control_height: 48.,
                        radius: 10.,
                        secondary: t.accent.alpha(0.08),
                        secondary_foreground: t.accent,
                        ..ui.theme()
                    };
                    let add = ui.with_theme(theme, |ui| {
                        let button = ui.button("接入宿主").icon(Icon::Plus).w_fill();
                        let button = match &fb.job {
                            Some(job @ Action::Host(_, Some(_))) => button.act(&fb, job),
                            _ => button.disabled(busy),
                        };
                        button
                            .when(available.count() == 0, |b| {
                                b.disabled(true).tooltip("暂无可接入的宿主")
                            })
                            .response()
                    });
                    if active && pending.peek().is_some() {
                        ui.dropdown_menu(&add).align(Align::Center).children(|ui| {
                            ui.menu_label("选择要接入的宿主");
                            for h in pending {
                                let (icon, _) = host_icon(h.id);
                                if ui.menu_item(reports::host(h.id)).icon(icon).clicked() {
                                    action = Some(Action::Host(h.id, Some(h.settings)));
                                }
                            }
                        });
                    } else if add.clicked() {
                        go = true;
                    }
                });
        });
        if let Some(action) = action {
            self.run(action);
        } else if go {
            self.navigate(Page::Hosts);
        }
    }

    fn gains(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let r = self.overview.as_deref();
        let mut go = false;
        card(ui, t, |ui| {
            ui.row()
                .w_fill()
                .h(30)
                .gap(8)
                .items_center()
                .children(|ui| {
                    heading(ui, "收益概览");
                    reports::estimate_tip(ui);
                    ui.spacer();
                    go = more(ui, "明细");
                });
            reports::summary(ui, t, r, self.today);
            match r {
                Some(r) => charts::trend(ui, t, r, &r.daily, t.green, CHART_H),
                None => {
                    ui.row()
                        .w_fill()
                        .h(CHART_H)
                        .gap(8)
                        .items_center()
                        .justify_center()
                        .children(|ui| {
                            if self.loading {
                                ui.spinner().size(14);
                            }
                            ui.text(if self.loading {
                                "正在读取本机用量…"
                            } else {
                                "暂无统计数据"
                            })
                            .text_size(13.)
                            .muted();
                        });
                }
            }
        });
        if go {
            self.navigate(Page::Usage);
        }
    }
}
