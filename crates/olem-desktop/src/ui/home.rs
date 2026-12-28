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
        self.desktop_update_banner(ui, t);
        self.status(ui, t);
        self.host_board(ui, t);
        self.gains(ui, t);
    }

    fn desktop_update_banner(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let Some(release) = self.desktop_update.banner_release().cloned() else {
            return;
        };
        let asset = &release.asset;
        let date = release.published_at.with_timezone(&chrono::Local);
        let summary = release
            .release_notes
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty());
        let detail = match summary {
            Some(line) => format!(
                "{} · {} · {line}",
                date.format("%m-%d"),
                file_size(asset.size)
            ),
            None => format!(
                "{} 发布 · {} · 下载后手动安装更新",
                date.format("%Y-%m-%d"),
                file_size(asset.size)
            ),
        };
        let mut open_notes = false;
        let mut download = false;
        let mut dismiss = false;
        ui.row()
            .w_fill()
            .px(16)
            .py(14)
            .gap(12)
            .items_center()
            .rounded(12)
            .bg(t.accent.alpha(0.07))
            .border(1, t.accent.alpha(0.24))
            .children(|ui| {
                icon_box(ui, Icon::Download, t.accent, 38.);
                ui.column().w_fill().gap(3).children(|ui| {
                    ui.row().w_fill().items_center().gap(8).children(|ui| {
                        ui.text("Olem Desktop 有新版本")
                            .font_semibold()
                            .text_size(14.);
                        tag(ui, &format!("v{}", release.version), t.accent);
                    });
                    ui.text(&detail)
                        .w_fill()
                        .text_size(12.5)
                        .muted()
                        .truncate()
                        .tooltip(&detail);
                });
                ui.row().items_center().gap(6).children(|ui| {
                    open_notes = ui.button("查看详情").ghost().small().clicked();
                    download = ui
                        .button("下载更新")
                        .icon(Icon::Download)
                        .primary()
                        .small()
                        .tooltip(format!("在浏览器中下载 {}", asset.file_name))
                        .clicked();
                    dismiss = icon_button(ui, Icon::Close, "暂不提示");
                });
            });
        if open_notes {
            self.desktop_update.notes_open = true;
            ui.open_dialog("desktop-update");
        } else if download && let Err(e) = open_browser(&asset.url) {
            self.error(format!("无法在浏览器中打开下载链接。{e}"));
        } else if dismiss {
            self.desktop_update.dismiss();
        }
    }

    pub(super) fn desktop_update_dialog(&mut self, ui: &mut Ui<'_>, t: Palette) {
        if !self.desktop_update.notes_open {
            return;
        }
        let Some(release) = self.desktop_update.release.clone() else {
            self.desktop_update.notes_open = false;
            return;
        };
        let asset = &release.asset;
        let date = release.published_at.with_timezone(&chrono::Local);
        let height = (ui.window_size().1 - 240.).min(360.);
        let mut close = false;
        let mut download = false;
        ui.dialog("desktop-update")
            .title(format!("Olem Desktop v{} 更新说明", release.version))
            .children(|ui| {
                ui.row().w_fill().items_center().gap(10).children(|ui| {
                    tag(
                        ui,
                        &format!("v{} → v{}", env!("CARGO_PKG_VERSION"), release.version),
                        t.accent,
                    );
                    note(
                        ui,
                        format!("{} · {}", date.format("%Y-%m-%d"), file_size(asset.size)),
                    );
                });
                let notes = release.release_notes.trim();
                if notes.is_empty() {
                    note(ui, "此版本未提供更新说明。");
                } else {
                    ui.key(&release.version, |ui| {
                        ui.scroll().w_fill().max_h(height).pr(10).children(|ui| {
                            ui.text(notes)
                                .w_fill()
                                .text_color(t.body)
                                .text_size(13.5)
                                .line_height(22)
                                .selectable();
                        });
                    });
                }
                note(ui, "下载后请手动安装更新，客户端不会自动运行安装包。");
                ui.row().w_fill().justify_end().gap(8).children(|ui| {
                    if ui.button("复制 SHA-256").icon(Icon::Copy).outline().clicked() {
                        ui.copy_text(&asset.sha256);
                        ui.toast("已复制 SHA-256").success();
                    }
                    close = ui.button("关闭").outline().clicked();
                    download = ui
                        .button("下载安装包")
                        .icon(Icon::Download)
                        .primary()
                        .tooltip(format!("在浏览器中下载 {}", asset.file_name))
                        .clicked();
                });
            });
        if download && let Err(e) = open_browser(&asset.url) {
            self.error(format!("无法在浏览器中打开下载链接。{e}"));
        }
        if close || ui.dialog_dismissed("desktop-update") {
            ui.close_dialog("desktop-update");
            self.desktop_update.notes_open = false;
        }
    }

    fn status(&mut self, ui: &mut Ui<'_>, t: Palette) {
        let state = &self.state;
        let scanning = self.busy.is_some() && state.active.is_none();
        let upgrade = self.updates.latest().and_then(|latest| {
            let current = SemVer::parse(state.active.as_deref()?).ok()?;
            (SemVer::parse(&latest.version).ok()? > current).then_some(&latest.version)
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
        let direct =
            connected.clone().filter(|h| !h.read_only).count() + self.state.managed().count();
        let managed = connected.clone().filter(|h| h.magpie).count();
        let available = hosts.iter().filter(|h| !h.configured && !h.read_only);
        let pending = available.filter(|h| h.detected);
        let clients = self.state.clients.iter().filter(|s| {
            s.target.is_none() && s.detected && !self.state.read_only_clients.contains(&s.id)
        });
        let count = pending.clone().count() + clients.clone().count();
        let mut action = None;
        let mut edit = None;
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
                    if !hosts.is_empty() || direct > 0 {
                        tag(ui, &format!("已配置 {direct} 个"), t.accent);
                    }
                    if managed > 0 {
                        tag(ui, &format!("Magpie {managed} 个"), t.dim);
                    }
                    ui.spacer();
                    go = more(ui, "管理");
                });
            if hosts.is_empty() && direct == 0 {
                ui.row().w_fill().px(20).pb(18).children(|ui| {
                    note(
                        ui,
                        if busy {
                            "正在识别本机宿主…"
                        } else {
                            "尚未检测到内置宿主，可添加自定义宿主。"
                        },
                    );
                });
            }
            ui.grid_cols(2)
                .w_fill()
                .px(12)
                .pb(12)
                .gap(8)
                .children(|ui| {
                    let original = connected.map(|h| {
                        (
                            h.id,
                            reports::host(h.id),
                            management::status(h),
                            h.read_only,
                            h.issues.is_empty(),
                        )
                    });
                    let registered = self.state.managed().map(|s| {
                        (
                            s.id.as_str(),
                            s.name.as_str(),
                            if s.issues.is_empty() {
                                "已配置"
                            } else {
                                "待检查"
                            },
                            false,
                            s.issues.is_empty(),
                        )
                    });
                    for (id, name, status, read_only, healthy) in original.chain(registered) {
                        ui.key(id, |ui| {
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
                                    host_logo(ui, id, 30.);
                                    ui.text(name).font_medium().w_fill().truncate();
                                    let color = if read_only {
                                        t.dim
                                    } else if healthy {
                                        t.accent
                                    } else {
                                        t.danger
                                    };
                                    status_text(ui, status, color);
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
                            Some(job @ (Action::Host(_, Some(_)) | Action::Client(_))) => {
                                button.act(&fb, job)
                            }
                            _ => button.disabled(busy),
                        };
                        button.response()
                    });
                    // 菜单本身不支持滚动，较长的列表在接入页完整显示。
                    if active && (1..=5).contains(&count) {
                        ui.dropdown_menu(&add).align(Align::Center).children(|ui| {
                            ui.menu_label("选择要接入的宿主");
                            let mut pick = |id: &str, name: &str| {
                                let item = ui.menu_item(name);
                                match host_icon(id) {
                                    Some((icon, _)) => item.icon(icon).clicked(),
                                    None => item.icon(Icon::Plug).clicked(),
                                }
                            };
                            for h in pending {
                                if pick(h.id, reports::host(h.id)) {
                                    action = Some(Action::Host(h.id, Some(h.settings)));
                                }
                            }
                            for status in clients {
                                if pick(&status.id, &status.name) {
                                    edit = Some(status.id.clone());
                                }
                            }
                            go = ui.menu_item("查看全部宿主").icon(Icon::Plus).clicked();
                        });
                    } else if add.clicked() {
                        go = true;
                    }
                });
        });
        if let Some(action) = action {
            self.run(action);
        } else if let Some(id) = edit {
            self.start_client(&id, true);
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
