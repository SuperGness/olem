use crate::app::{Desktop, Dialog, Page};
use eframe::egui::{
    self, Align, Button, Color32, FontId, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, pos2,
    vec2,
};
use olem_desktop::dashboard::{Dashboard, Reading, Row};
use olem_desktop::engine::{BINARY, Change, HOSTS, host_name};
use olem_desktop::service::{Action, State};
use std::time::{Duration, SystemTime};

mod hosts;
mod navigation;
mod projects;
mod runtime;
mod versions;

const INK: Color32 = Color32::from_rgb(25, 38, 63);
const MUTED: Color32 = Color32::from_rgb(88, 106, 133);
const BLUE: Color32 = Color32::from_rgb(44, 94, 206);
const NAVY: Color32 = Color32::from_rgb(21, 33, 56);
const HOVER: Color32 = Color32::from_rgb(35, 51, 79);
const CANVAS: Color32 = Color32::from_rgb(245, 247, 251);
const EDGE: Color32 = Color32::from_rgb(222, 229, 239);
const SOFT_BLUE: Color32 = Color32::from_rgb(232, 240, 255);
const TEAL: Color32 = Color32::from_rgb(11, 126, 112);
const AMBER: Color32 = Color32::from_rgb(157, 85, 10);
const WHITE: Color32 = Color32::WHITE;

pub fn style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
    let mut fonts = egui::FontDefinitions::empty();
    #[cfg(target_os = "macos")]
    let faces = [
        (
            egui::FontFamily::Proportional,
            "/System/Library/Fonts/SFNS.ttf".into(),
        ),
        (
            egui::FontFamily::Monospace,
            "/System/Library/Fonts/SFNSMono.ttf".into(),
        ),
    ];
    #[cfg(windows)]
    let faces = {
        let dir = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default())
            .join("Fonts");
        [
            (egui::FontFamily::Proportional, dir.join("segoeui.ttf")),
            (egui::FontFamily::Monospace, dir.join("consola.ttf")),
        ]
    };
    for (family, path) in faces {
        let path: std::path::PathBuf = path;
        if let Ok(bytes) = std::fs::read(&path) {
            let name = path.to_string_lossy().into_owned();
            fonts
                .font_data
                .insert(name.clone(), egui::FontData::from_owned(bytes).into());
            fonts.families.entry(family).or_default().push(name);
        }
    }
    ctx.set_fonts(fonts);
    ctx.global_style_mut(|s| {
        s.text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(14.5));
        s.text_styles
            .insert(egui::TextStyle::Button, FontId::proportional(14.0));
        s.text_styles
            .insert(egui::TextStyle::Small, FontId::proportional(12.5));
        s.text_styles
            .insert(egui::TextStyle::Heading, FontId::proportional(21.0));
        s.spacing.item_spacing = vec2(10.0, 9.0);
        s.spacing.button_padding = vec2(12.0, 7.0);
        s.spacing.interact_size.y = 31.0;
        s.visuals.override_text_color = Some(INK);
        s.visuals.panel_fill = CANVAS;
        s.visuals.window_fill = WHITE;
        s.visuals.extreme_bg_color = WHITE;
        s.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, EDGE);
        s.visuals.widgets.inactive.weak_bg_fill = WHITE;
        s.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, EDGE);
        s.visuals.widgets.hovered.weak_bg_fill = SOFT_BLUE;
        s.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BLUE);
    });
}

fn text(label: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(label).size(size).color(color)
}

fn note(ui: &mut Ui, message: impl Into<String>) {
    ui.label(text(message, 13.0, MUTED));
}

fn title(ui: &mut Ui, message: impl Into<String>) {
    ui.label(text(message, 17.0, INK).strong());
}

fn primary(ui: &mut Ui, label: &str) -> bool {
    ui.add(
        Button::new(text(label, 14.0, WHITE))
            .fill(BLUE)
            .stroke(Stroke::NONE)
            .corner_radius(7),
    )
    .clicked()
}

fn secondary(ui: &mut Ui, label: &str) -> bool {
    ui.add(Button::new(text(label, 14.0, BLUE)).corner_radius(7))
        .clicked()
}

fn project_name(ui: &mut Ui, row: &Row, fraction: f32) {
    let width = ui.available_width() * fraction;
    ui.allocate_ui_with_layout(
        vec2(width, 22.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_width(width);
            ui.add(egui::Label::new(text(row.name(), 14.5, INK).strong()).truncate())
                .on_hover_text(row.project.root.display().to_string());
        },
    );
}

fn right(ui: &mut Ui, render: impl FnOnce(&mut Ui)) {
    ui.with_layout(Layout::right_to_left(Align::Center), render);
}

fn block(ui: &mut Ui, fill: Color32, border: Color32, pad: i8, render: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(12)
        .inner_margin(pad)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            render(ui);
        });
}

fn card(ui: &mut Ui, render: impl FnOnce(&mut Ui)) {
    block(ui, WHITE, EDGE, 17, render);
}

fn pill(ui: &mut Ui, label: impl Into<String>, color: Color32) {
    let fill = if color == TEAL {
        Color32::from_rgb(226, 246, 239)
    } else if color == AMBER {
        Color32::from_rgb(255, 242, 219)
    } else if color == BLUE {
        SOFT_BLUE
    } else {
        CANVAS
    };
    Frame::new()
        .fill(fill)
        .corner_radius(6)
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.label(text(label, 12.5, color));
        });
}

fn age(time: SystemTime) -> String {
    let seconds = time.elapsed().unwrap_or_default().as_secs();
    match seconds {
        0..=9 => "刚刚".into(),
        10..=59 => format!("{seconds} 秒前"),
        60..=3599 => format!("{} 分钟前", seconds / 60),
        3600..=86399 => format!("{} 小时前", seconds / 3600),
        _ => format!("{} 天前", seconds / 86400),
    }
}

fn bytes(n: u128) -> String {
    let (unit, divisor) = match n {
        0..=999 => return format!("{n} B"),
        1_000..=999_999 => ("KB", 1_000.0),
        1_000_000..=999_999_999 => ("MB", 1_000_000.0),
        _ => ("GB", 1_000_000_000.0),
    };
    format!("{:.2} {unit}", n as f64 / divisor)
}

fn number(n: u128) -> String {
    let digits = n.to_string();
    let mut result = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i != 0 && (digits.len() - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(c);
    }
    result
}

fn usd(value: f64) -> String {
    if value > 0.0 && value < 0.01 {
        format!("${value:.4}")
    } else {
        format!("${value:.2}")
    }
}

pub fn render(ui: &mut Ui, app: &mut Desktop) {
    navigation::sidebar(ui, app);
    let state = app.state.clone();
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(CANVAS)
                .inner_margin(Margin::symmetric(28, 23)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(text(app.page.title(), 26.0, INK).strong());
                right(ui, |ui| {
                    if let Some(op) = app.busy {
                        ui.spinner();
                        note(ui, op);
                    } else if secondary(ui, "刷新") {
                        app.refresh();
                    }
                });
            });
            ui.add_space(9.0);
            egui::ScrollArea::vertical()
                .id_salt(("content", app.page as u8))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 12.0;
                    if let Some(issue) = &app.tray_issue {
                        ui.label(text(issue, 13.0, AMBER));
                    }
                    if let Some(notice) = &app.notice {
                        let color = if notice.warning { AMBER } else { TEAL };
                        let mut close = false;
                        block(ui, WHITE, EDGE, 12, |ui| {
                            ui.horizontal_top(|ui| {
                                let width = ui.available_width() - 62.0;
                                ui.allocate_ui_with_layout(
                                    vec2(width, 22.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_width(width);
                                        ui.add(
                                            egui::Label::new(text(&notice.message, 14.0, color))
                                                .wrap(),
                                        );
                                    },
                                );
                                close = ui.small_button("关闭").clicked();
                            });
                        });
                        if close {
                            app.notice = None;
                        }
                    }
                    ui.add_enabled_ui(app.busy.is_none(), |ui| {
                        if state.engine.is_none()
                            && matches!(app.page, Page::Overview | Page::Hosts)
                            && app.busy.is_none()
                        {
                            versions::choose(ui, app, &state);
                        }
                        match app.page {
                            Page::Overview => navigation::overview(ui, app, &state),
                            Page::Hosts => hosts::show(ui, app, &state),
                            Page::Runtime => runtime::show(ui, app, &state),
                            Page::Savings => projects::show(ui, app, &state),
                            Page::Versions => versions::show(ui, app, &state),
                        }
                    });
                    ui.add_space(8.0);
                });
        });
    if app.dialog.is_some() {
        hosts::dialog(ui.ctx(), app, &state);
    }
    ui.ctx().request_repaint_after(Duration::from_secs(10));
}
