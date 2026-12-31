use super::*;
use olem_cli::update::SemVer;

fn status_text(ui: &mut Ui<'_>, label: &str, color: Color) {
    ui.row().gap(6).items_center().children(|ui| {
        ui.row().w(6).h(6).rounded(3).bg(color).children(|_| {});
        ui.text(label)
            .text_size(12.)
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
        self.gains(ui, t);
        self.status(ui, t);
        ui.separator();
        self.host_board(ui, t);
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
                    if ui
                        .button("复制 SHA-256")
                        .icon(Icon::Copy)
                        .outline()
                        .clicked()
                    {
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
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            let cli = tile(ui, t, |ui| {
                let color = if state.active.is_some() {
                    t.body
                } else {
                    t.warning
                };
                ui.icon(Icon::Terminal).size(19).text_color(color);
                tile_body(ui, "Olem CLI", &location, |ui| {
                    ui.text(&version)
                        .text_size(16.)
                        .font_weight(FontWeight(520))
                        .tabular_nums(true);
                    if let Some(v) = &upgrade {
                        tag(ui, &format!("可升级 v{v}"), t.accent);
                    } else if state.active.is_some() {
                        ui.text(source_label(&state.source)).text_size(12.).muted();
                    }
                });
            });
            if cli {
                go = Some(Page::Versions);
            }
            ui.column().w(1).h(46).bg(t.line).children(|_| {});
            let checked = tile(ui, t, |ui| {
                ui.icon(icon).size(19).text_color(color);
                tile_body(ui, "健康状态", &detail, |ui| {
                    ui.text(&health)
                        .text_size(16.)
                        .font_weight(FontWeight(520))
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
        ui.column().w_fill().gap(4).children(|ui| {
            ui.row()
                .w_fill()
                .h(36)
                .pl(8)
                .gap(8)
                .items_center()
                .children(|ui| {
                    ui.text("宿主接入").text_size(18.).font_semibold();
                    if !hosts.is_empty() || direct > 0 {
                        ui.text(format!("已配置 {direct} 个"))
                            .text_size(12.)
                            .muted();
                    }
                    if managed > 0 {
                        ui.text(format!("·  Magpie {managed} 个"))
                            .text_size(12.)
                            .muted();
                    }
                    ui.spacer();
                    let add = ui.button("接入宿主").icon(Icon::Plus).outline().small();
                    let add = match &fb.job {
                        Some(job @ (Action::Host(_, Some(_)) | Action::Client(_))) => {
                            add.act(&fb, job)
                        }
                        _ => add.disabled(busy),
                    }
                    .response();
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
                    go |= more(ui, "管理");
                });
            if direct == 0 && connected.clone().next().is_none() {
                ui.row().w_fill().px(20).pb(18).children(|ui| {
                    note(
                        ui,
                        if busy {
                            "正在识别本机宿主…"
                        } else {
                            "还没有已接入的宿主。选择接入宿主或在管理页添加自定义宿主。"
                        },
                    );
                });
                return;
            }
            ui.grid_cols(2).w_fill().gap(6).children(|ui| {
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
                            .rounded(9)
                            .hover(|s| s.bg(t.nav))
                            .active(|s| s.bg(t.line))
                            .children_with_response(|ui| {
                                host_logo(ui, id, 26.);
                                ui.text(name).font_medium().w_fill().truncate();
                                let color = if read_only {
                                    t.dim
                                } else if healthy {
                                    t.green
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
        let mut setup = false;
        ui.column().w_fill().gap(12).children(|ui| {
            if self.state.active.is_none()
                && self.busy.is_none()
                && !self.loading
                && r.is_none_or(|r| r.totals.local.is_none() && r.observed_calls().is_none())
            {
                ui.column().w_fill().p(28).rounded(18).bg(t.card).border(1, t.line).gap(12).children(|ui| {
                    ui.text("先选择 Olem CLI").text_size(24.).font_semibold();
                    note(ui, "安装官方版本或选择本机程序，再接入常用宿主。首次调用后，这里会显示用量趋势。");
                    ui.row().items_center().gap(10).children(|ui| {
                        setup = ui.button("选择版本").icon_end(Icon::ChevronRight).primary().clicked();
                        go = more(ui, "历史明细");
                    });
                });
                return;
            }
            ui.row().w_fill().h(42).gap(10).items_center().children(|ui| {
                ui.text("近 7 天").text_size(22.).font_semibold();
                if let Some(r) = r {
                    ui.text(format!(
                        "{} — {}",
                        r.start.format("%m/%d"),
                        r.end.format("%m/%d")
                    ))
                    .tabular_nums(true)
                    .text_size(12.)
                    .muted();
                }
                reports::estimate_tip(ui);
                ui.spacer();
                if let Some(r) = r {
                    reports::comparison(ui, t, r);
                }
                go = ui.button("明细").icon_end(Icon::ChevronRight).primary().clicked();
            });
            match r {
                Some(r) => reports::summary(ui, t, r, &mut self.trend_metric),
                None => {
                    ui.row()
                        .w_fill()
                        .h(320)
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
        if setup {
            self.navigate(Page::Versions);
        } else if go {
            self.navigate(Page::Usage);
        }
    }
}
