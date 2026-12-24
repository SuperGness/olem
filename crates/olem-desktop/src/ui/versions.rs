use super::*;
use crate::releases::{Request, Updates, notes};
use chrono::Local;
use notes::{Block, Content, Span};
use olem_cli::update::SemVer;
use olem_desktop::manager::{Release, State};
use pulldown_cmark::HeadingLevel;

pub(super) fn check_button(ui: &mut Ui<'_>, updates: &mut Updates) {
    let checking = updates.pending == Some(Request::Check);
    if ui
        .button("检查更新")
        .icon(if matches!(updates.progress, Progress::Done(_)) {
            Icon::Check
        } else {
            Icon::Download
        })
        .primary()
        .loading(checking)
        .disabled(updates.pending.is_some())
        .clicked()
    {
        updates.request(Request::Check);
    }
}

pub(super) fn official(
    ui: &mut Ui<'_>,
    t: Palette,
    updates: &mut Updates,
    state: &State,
    fb: &Feedback,
) -> Option<Action> {
    let mut download = None;
    let mut notes = None;
    let mut request = None;
    card(ui, t, |ui| {
        let mut submit = false;
        let subtitle = match updates.checked_at {
            Some(when) => format!(
                "发布服务 · 上次检查 {}",
                when.with_timezone(&Local).format("%m-%d %H:%M")
            ),
            None => "从 GitHub 下载并核对 SHA-256 与版本号".into(),
        };
        card_header(ui, "官方版本", Some(&subtitle), |ui| {
            submit = ui
                .text_input(&mut updates.query)
                .w(204)
                .icon(Icon::Search)
                .placeholder("搜索版本号")
                .aria_label("搜索版本号")
                .clearable()
                .submitted();
        });
        if let Some(message) = &updates.error {
            ui.text(message)
                .w_fill()
                .text_size(13.)
                .text_color(t.danger)
                .selectable();
        }
        let rows = updates.rows();
        if let Some(version) = updates.lookup(&rows) {
            let searching = matches!(updates.pending, Some(Request::Lookup(_)));
            let clicked = ui
                .button(format!("查询官方版本 v{version}"))
                .icon(Icon::Search)
                .outline()
                .small()
                .loading(searching)
                .disabled(updates.pending.is_some())
                .clicked();
            if !searching && let Some(Err(message)) = updates.lookup_result() {
                ui.text(message)
                    .w_fill()
                    .text_size(13.)
                    .text_color(t.danger)
                    .selectable();
            }
            if (submit || clicked) && updates.pending.is_none() {
                request = Some(Request::Lookup(version));
            }
        }
        if rows.is_empty() {
            let message = if updates.catalog.is_none() {
                if updates.pending.is_some() {
                    "正在获取官方版本…"
                } else {
                    "尚未获取版本列表，请点击检查更新。"
                }
            } else if !updates.filter().is_empty() {
                "已加载的版本中没有匹配项。"
            } else {
                "未找到适用于本机且包含校验文件的官方版本。"
            };
            note(ui, message);
        } else {
            let current = state.active.as_deref().and_then(|v| SemVer::parse(v).ok());
            let latest = updates.latest();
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
                        ui.text("版本").w(140).text_size(12.).muted();
                        ui.text("类型").w(98).text_size(12.).muted();
                        ui.text("发布日期").w_fill().text_size(12.).muted();
                        ui.text("操作")
                            .w(130)
                            .text_align(Align::End)
                            .text_size(12.)
                            .muted();
                    });
                for (i, release) in rows.into_iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.key(&release.version, |ui| {
                        ui.row()
                            .w_fill()
                            .h(48)
                            .px(12)
                            .gap(12)
                            .items_center()
                            .children(|ui| {
                                if version_label(ui, release, fb) {
                                    notes = Some(release.clone());
                                }
                                ui.row().w(98).items_center().children(|ui| {
                                    release_type(ui, t, release, Some(release) == latest);
                                });
                                ui.text(release_date(release))
                                    .w_fill()
                                    .tabular_nums(true)
                                    .muted();
                                ui.row().w(130).justify_end().items_center().children(|ui| {
                                    if state.active.as_ref() == Some(&release.version) {
                                        tag(ui, "当前使用", t.accent);
                                    } else if state.update_hint.is_none()
                                        && download_button(ui, fb, release, current.as_ref())
                                    {
                                        download = Some(Action::Download(release.version.clone()));
                                    }
                                });
                            });
                    });
                }
            });
        }
        if updates.has_more() {
            ui.row().w_fill().justify_center().children(|ui| {
                let more = updates.pending == Some(Request::More);
                if ui
                    .button("加载更多")
                    .icon(Icon::ChevronDown)
                    .small()
                    .ghost()
                    .loading(more)
                    .disabled(updates.pending.is_some())
                    .clicked()
                {
                    request = Some(Request::More);
                }
            });
        }
    });
    if let Some(request) = request {
        updates.request(request);
    }
    if let Some(release) = notes {
        let blocks = notes::parse(release.notes.as_deref().unwrap_or_default());
        updates.notes = Some((release, blocks));
        ui.open_dialog("release-notes");
    }
    download
}

fn version_label(ui: &mut Ui<'_>, release: &Release, fb: &Feedback) -> bool {
    let mut clicked = false;
    ui.row().w(140).gap(4).items_center().children(|ui| {
        let tag = format!("v{}", release.version);
        ui.text(&tag)
            .font_semibold()
            .tabular_nums(true)
            .truncate()
            .tooltip(&tag);
        let label = format!("查看 {tag} 更新内容");
        clicked = ui
            .button(&label)
            .icon(Icon::FileText)
            .icon_only()
            .small()
            .ghost()
            .tooltip(&label)
            .disabled(fb.stage == Stage::Running)
            .clicked();
    });
    clicked
}

fn release_type(ui: &mut Ui<'_>, t: Palette, release: &Release, latest: bool) {
    if release.prerelease {
        tag(ui, "预发布", t.purple);
    } else if latest {
        tag(ui, "最新稳定版", t.accent);
    } else {
        tag(ui, "稳定版", t.accent);
    }
}

fn download_button(
    ui: &mut Ui<'_>,
    fb: &Feedback,
    release: &Release,
    current: Option<&SemVer>,
) -> bool {
    let (label, primary) = match current {
        None => ("安装", true),
        Some(v) if SemVer::parse(&release.version).is_ok_and(|new| new > *v) => ("升级", true),
        Some(_) => ("切换到此版本", false),
    };
    let action = Action::Download(release.version.clone());
    let button = ui
        .button(label)
        .icon(Icon::Download)
        .small()
        .act(fb, &action);
    if primary {
        button.primary().clicked()
    } else {
        button.outline().clicked()
    }
}

fn release_date(release: &Release) -> &str {
    release
        .published_at
        .as_ref()
        .and_then(|s| s.get(..10))
        .unwrap_or("—")
}

fn notes_block(ui: &mut Ui<'_>, t: Palette, block: &Block, first: bool) {
    let top = match block.content {
        _ if first => 0,
        Content::Text(Some(_), _) => 10,
        _ if block.depth > 0 => 0,
        _ => 5,
    };
    let indent = block
        .depth
        .saturating_sub(usize::from(block.marker.is_some()));
    ui.row()
        .w_fill()
        .items_start()
        .pt(top)
        .pl(indent as f32 * 20.)
        .gap(6)
        .children(|ui| {
            if let Some(marker) = &block.marker {
                ui.text(marker)
                    .text_color(t.accent)
                    .text_size(13.5)
                    .line_height(22);
            }
            if block.quoted {
                ui.vertical_separator();
            }
            match &block.content {
                Content::Text(level, spans) => notes_text(ui, t, *level, spans),
                Content::Rule => ui.separator(),
                Content::Code(code) => {
                    ui.column()
                        .w_fill()
                        .bg(t.nav)
                        .rounded(8)
                        .p(10)
                        .children(|ui| {
                            ui.text(code)
                                .w_fill()
                                .mono()
                                .text_size(12.5)
                                .line_height(20)
                                .text_color(t.ink)
                                .selectable();
                        });
                }
            }
        });
}

fn notes_text(ui: &mut Ui<'_>, t: Palette, level: Option<HeadingLevel>, spans: &[Span]) {
    let size: f32 = match level {
        Some(HeadingLevel::H1) => 18.,
        Some(HeadingLevel::H2) => 16.,
        Some(HeadingLevel::H3) => 15.,
        Some(_) => 14.,
        None => 13.5,
    };
    let clicked = ui
        .rich_text(|text| {
            for span in spans {
                let mut run = match (span.link.as_deref(), span.code) {
                    (Some(url), true) => text.link(&span.text, url).mono(),
                    (Some(url), false) => text.link(&span.text, url),
                    (None, true) => text.code(&span.text).text_color(t.ink),
                    (None, false) => text.text(&span.text),
                };
                if level.is_some() || span.strong {
                    run = run.font_bold();
                }
                if span.emphasis {
                    run = run.italic();
                }
                if span.strike {
                    run.line_through();
                }
            }
        })
        .w_fill()
        .text_color(if level.is_some() { t.ink } else { t.body })
        .text_size(size)
        .line_height((size + 8.).round())
        .selectable()
        .clicked_key();
    if let Some(url) = clicked
        && let Err(e) = open_browser(url)
    {
        ui.toast(format!("无法打开链接。{e}")).danger();
    }
}

pub(super) fn notes_dialog(ui: &mut Ui<'_>, t: Palette, updates: &mut Updates) {
    let Some((release, blocks)) = &updates.notes else {
        return;
    };
    let mut close = false;
    let height = (ui.window_size().1 - 220.).min(440.);
    ui.dialog("release-notes")
        .title(format!("v{} 更新内容", release.version))
        .children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                release_type(ui, t, release, false);
                note(ui, release_date(release));
            });
            let body = release.notes.as_deref().filter(|s| !s.trim().is_empty());
            if !blocks.is_empty() {
                ui.key(&release.version, |ui| {
                    ui.scroll()
                        .w_fill()
                        .max_h(height)
                        .pr(10)
                        .gap(5)
                        .children(|ui| {
                            for (i, block) in blocks.iter().enumerate() {
                                notes_block(ui, t, block, i == 0);
                            }
                        });
                });
            } else {
                note(ui, "此版本未提供更新说明。");
            }
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if let Some(body) = body
                    && ui.button("复制内容").icon(Icon::Copy).outline().clicked()
                {
                    ui.copy_text(body);
                    ui.toast("已复制更新内容").success();
                }
                close = ui.button("关闭").primary().clicked();
            });
        });
    if close || ui.dialog_dismissed("release-notes") {
        ui.close_dialog("release-notes");
        updates.notes = None;
    }
}
