mod charts;
mod clients;
mod health;
mod home;
mod management;
mod reports;
#[cfg(test)]
mod tests;
mod versions;

use crate::app::{Action, Confirmation, Desktop, HostDraft, Metric, Page, Period, Progress};
use cpui::{
    Align, Button, Color, CursorIcon, Element, FileDialog, FileDialogOutcome, FontWeight,
    IconName as Icon, Key, Shortcut, Sizing, Theme, Ui,
};
use olem_desktop::manager::DownloadProgress;
use olem_desktop::usage::{Coverage, Day, Report};
use std::{fmt::Display, path::PathBuf, sync::LazyLock, time::Duration};

const CONTENT_MAX: f32 = 780.;
const HEADER_H: f32 = 64.;

fn download_status(ui: &mut Ui<'_>, download: DownloadProgress) {
    let (label, fraction) = match download {
        DownloadProgress::Connecting => ("正在连接下载服务".to_owned(), None),
        DownloadProgress::Verifying => ("正在校验程序和配置".to_owned(), None),
        DownloadProgress::Receiving { received, total } => {
            let mb = received as f64 / 1_000_000.;
            match total {
                Some(size) => {
                    let fraction = received as f64 / size as f64;
                    let percent = received * 100 / size;
                    let total_mb = size as f64 / 1_000_000.;
                    (
                        format!("下载 {percent}%  {mb:.1} / {total_mb:.1} MB"),
                        Some(fraction),
                    )
                }
                None => (format!("已下载 {mb:.1} MB"), None),
            }
        }
    };
    ui.row().items_center().gap(8).children(|ui| {
        ui.progress(fraction).w(76.);
        ui.text(label).text_size(12.).muted();
    });
}

#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub page: Color,
    pub nav: Color,
    pub card: Color,
    pub line: Color,
    pub ink: Color,
    pub body: Color,
    pub dim: Color,
    pub accent: Color,
    pub green: Color,
    pub purple: Color,
    pub blue: Color,
    pub plot: Color,
    pub danger: Color,
    pub warning: Color,
    pub shadow: Color,
}
impl Palette {
    fn new(dark: bool) -> Self {
        let c = |a, b| Color::hex(if dark { b } else { a });
        Self {
            page: c(0xf7f6f1, 0x191916),
            nav: c(0xebeae3, 0x34342e),
            card: c(0xfaf9f5, 0x22221f),
            line: c(0xdad9d0, 0x3e3e37),
            ink: c(0x1a1a18, 0xf4f2e8),
            body: c(0x41413c, 0xd3d1c6),
            dim: c(0x686861, 0xaba99f),
            accent: c(0x2f4fb8, 0xa4b8ff),
            green: c(0x406e32, 0xadd190),
            purple: c(0x6b55a3, 0xc6b4f1),
            blue: c(0x405995, 0xb1bef2),
            plot: c(0xcf3f2c, 0xff8e74),
            danger: c(0x992a25, 0xff9d96),
            warning: c(0x885216, 0xeecd7c),
            shadow: if dark {
                Color::hex(0x000000).alpha(0.35)
            } else {
                Color::hex(0x272418).alpha(0.06)
            },
        }
    }
}
pub(super) fn card(ui: &mut Ui<'_>, t: Palette, content: impl FnOnce(&mut Ui<'_>)) {
    ui.column()
        .w_fill()
        .p(20)
        .gap(14)
        .bg(t.card)
        .border(1, t.line)
        .rounded(12)
        .children(content);
}
pub(super) fn card_flush(ui: &mut Ui<'_>, t: Palette, content: impl FnOnce(&mut Ui<'_>)) {
    ui.column()
        .w_fill()
        .p(0)
        .gap(0)
        .bg(t.card)
        .border(1, t.line)
        .rounded(12)
        .children(content);
}
pub(super) fn card_header(
    ui: &mut Ui<'_>,
    title: impl Display,
    subtitle: Option<&str>,
    actions: impl FnOnce(&mut Ui<'_>),
) {
    ui.row().w_fill().items_center().gap(8).children(|ui| {
        ui.column().gap(2).children(|ui| {
            heading(ui, title);
            if let Some(sub) = subtitle {
                note(ui, sub);
            }
        });
        ui.spacer();
        actions(ui);
    });
}
pub(super) fn heading(ui: &mut Ui<'_>, label: impl Display) {
    ui.text(label).text_size(18.).font_weight(FontWeight(550));
}
pub(super) fn note(ui: &mut Ui<'_>, text: impl Display) {
    ui.text(text).w_fill().text_size(13.).muted();
}
pub(super) fn tag(ui: &mut Ui<'_>, text: &str, color: Color) {
    ui.row()
        .bg(color.alpha(0.08))
        .rounded(4)
        .px(6)
        .py(2)
        .items_center()
        .children(|ui| {
            ui.text(text).text_color(color).text_size(12.).font_medium();
        });
}
pub(super) fn icon_box(ui: &mut Ui<'_>, icon: Icon, color: Color, size: f32) {
    ui.row()
        .w(size)
        .h(size)
        .items_center()
        .justify_center()
        .rounded(size * 0.28)
        .bg(color.alpha(0.12))
        .children(|ui| {
            ui.icon(icon).size(size * 0.55).text_color(color);
        });
}
fn host_icon(id: &str) -> Option<(&'static cpui::Bitmap, f32)> {
    use cpui::Bitmap;
    use std::sync::LazyLock;

    // 图标原图的透明留白不同。保留统一的布局宽度，分别调整标志的显示大小。
    static ICONS: LazyLock<[(&str, Bitmap, f32); 8]> = LazyLock::new(|| {
        let png = |bytes: &[u8]| Bitmap::from_png(bytes).expect("无法解码内置宿主图标");
        [
            ("agy", png(include_bytes!("../assets/hosts/agy.png")), 1.0),
            (
                "claude",
                png(include_bytes!("../assets/hosts/claude.png")),
                0.72,
            ),
            (
                "codex",
                png(include_bytes!("../assets/hosts/codex.png")),
                0.84,
            ),
            ("dsh", png(include_bytes!("../assets/hosts/dsh.png")), 1.0),
            ("pi", png(include_bytes!("../assets/hosts/pi.png")), 0.6),
            (
                "codebuddy",
                png(include_bytes!("../assets/hosts/codebuddy.png")),
                0.8,
            ),
            ("kimi", png(include_bytes!("../assets/hosts/kimi.png")), 0.8),
            (
                "qoder",
                png(include_bytes!("../assets/hosts/qoder.png")),
                1.0,
            ),
        ]
    });
    ICONS
        .iter()
        .find(|(host, _, _)| *host == id)
        .map(|(_, icon, scale)| (icon, *scale))
}

fn host_logo(ui: &mut Ui<'_>, id: &str, slot: f32) {
    let Some((icon, scale)) = host_icon(id) else {
        let t = Palette::new(ui.theme().is_dark());
        return icon_box(ui, Icon::Plug, t.dim, slot);
    };
    let size = (slot * scale).round();
    ui.row()
        .w(slot)
        .h(slot)
        .items_center()
        .justify_center()
        .children(|ui| {
            ui.image(icon).size(size, size);
        });
}
pub(super) fn source_label(source: &str) -> &'static str {
    match source {
        "npm" => "npm",
        "homebrew" => "Homebrew",
        "cargo_dev_build" => "开发构建",
        _ => "独立安装",
    }
}
pub(super) fn tile(ui: &mut Ui<'_>, t: Palette, content: impl FnOnce(&mut Ui<'_>)) -> bool {
    let (_, r) = ui
        .row()
        .w_fill()
        .px(12)
        .py(10)
        .gap(10)
        .items_center()
        .rounded(9)
        .hover(|s| s.bg(t.nav))
        .active(|s| s.bg(t.line))
        .children_with_response(|ui| {
            content(ui);
            ui.icon(Icon::ChevronRight).size(16.).text_color(t.dim);
        });
    if r.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    r.clicked()
}
pub(super) fn more(ui: &mut Ui<'_>, label: &str) -> bool {
    ui.button(label)
        .icon_end(Icon::ChevronRight)
        .ghost()
        .small()
        .clicked()
}
pub(super) fn setting_row<R>(
    ui: &mut Ui<'_>,
    details: impl FnOnce(&mut Ui<'_>),
    control: impl FnOnce(&mut Ui<'_>) -> R,
) -> R {
    ui.row()
        .w_fill()
        .px(20)
        .py(16)
        .gap(16)
        .items_center()
        .children(|ui| {
            ui.column().w_fill().gap(3).children(details);
            control(ui)
        })
}
pub(super) fn path_line(ui: &mut Ui<'_>, t: Palette, path: impl Display) {
    let text = path.to_string();
    ui.row().w_fill().gap(6).items_center().children(|ui| {
        ui.text(&text)
            .mono()
            .text_size(12.5)
            .text_color(t.body)
            .selectable()
            .truncate()
            .w_fill()
            .tooltip(&text);
        if icon_button(ui, Icon::Copy, "复制路径") {
            ui.copy_text(&text);
            ui.toast("已复制路径").success();
        }
    });
}
pub(super) fn file_size(bytes: u64) -> String {
    let (scale, unit) = match bytes {
        ..1_000 => return format!("{bytes} B"),
        1_000..1_000_000 => (1e3, "KB"),
        1_000_000..1_000_000_000 => (1e6, "MB"),
        _ => (1e9, "GB"),
    };
    format!("{:.1} {unit}", bytes as f64 / scale)
}
pub fn number(n: Option<impl ToString>) -> String {
    let Some(value) = n else { return "—".into() };
    let s = value.to_string();
    let digits = s.trim_start_matches('-');
    let mut out = String::new();
    if s.starts_with('-') {
        out.push('-')
    }
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',')
        }
        out.push(c)
    }
    out
}
fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("/usr/bin/open");
    #[cfg(windows)]
    let mut cmd = std::process::Command::new("explorer.exe");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(url).spawn().map(|_| ())
}
fn theme(dark: bool) -> Theme {
    let t = Palette::new(dark);
    let base = if dark { Theme::dark() } else { Theme::light() };
    Theme {
        background: t.page,
        surface: t.card,
        muted: t.nav,
        muted_foreground: t.dim,
        border: t.line,
        foreground: t.ink,
        shadow: t.shadow,
        control_height: 34.,
        row_height: 38.,
        ..base.with_accent(t.ink).with_font_size(14.).with_radius(12.)
    }
}

static LIGHT_THEME: LazyLock<Theme> = LazyLock::new(|| theme(false));
static DARK_THEME: LazyLock<Theme> = LazyLock::new(|| theme(true));
fn icon_button(ui: &mut Ui<'_>, icon: Icon, label: &str) -> bool {
    ui.button(label)
        .icon(icon)
        .icon_only()
        .ghost()
        .tooltip(label)
        .clicked()
}
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Stage {
    Idle,
    Running,
    Done,
}
pub(super) struct Feedback {
    job: Option<Action>,
    stage: Stage,
}
impl Feedback {
    fn of(&self, action: &Action) -> Stage {
        if self.job.as_ref().is_some_and(|job| job.same(action)) {
            self.stage
        } else {
            Stage::Idle
        }
    }
}
// 触发操作的按钮原地转圈，成功后短暂打勾；其余操作按钮在此期间禁用。
pub(super) trait Act {
    fn act(self, fb: &Feedback, action: &Action) -> Self;
}
impl Act for Element<'_, '_, Button> {
    fn act(self, fb: &Feedback, action: &Action) -> Self {
        match fb.of(action) {
            Stage::Running => self.loading(true),
            Stage::Done => self.icon(Icon::Check),
            Stage::Idle if fb.stage == Stage::Running => self.disabled(true),
            Stage::Idle => self,
        }
    }
}
impl Desktop {
    pub(super) fn navigate(&mut self, p: Page) {
        if p == Page::Versions {
            self.updates.query.clear();
        }
        self.page = p;
        self.editing = None;
    }
    fn back_page(&self) -> Page {
        match self.page {
            Page::Manual => Page::Hosts,
            _ => Page::Home,
        }
    }
    pub(super) fn feedback(&self) -> Feedback {
        Feedback {
            job: self.job.clone(),
            stage: if self.busy.is_some() {
                Stage::Running
            } else if matches!(self.progress, Progress::Done(_)) {
                Stage::Done
            } else {
                Stage::Idle
            },
        }
    }
    fn syncing(&self) -> bool {
        matches!(self.page, Page::Home | Page::Usage) && self.loading
    }
    fn settle(&mut self, ui: &mut Ui<'_>) {
        let syncing = self.syncing() && self.job == Some(Action::Scan);
        let mut settle = |progress: &mut Progress, running: bool, unfinished: bool| {
            if *progress == Progress::Running && !running {
                // 等待确认或出错时不显示完成标记。
                *progress = if unfinished {
                    Progress::Idle
                } else {
                    Progress::Done(ui.elapsed() + Duration::from_secs(1))
                };
            }
            if let Progress::Done(until) = *progress {
                match until.checked_sub(ui.elapsed()) {
                    Some(left) if !left.is_zero() => ui.request_repaint_after(left),
                    _ => *progress = Progress::Idle,
                }
            }
        };
        settle(
            &mut self.progress,
            self.busy.is_some() || syncing,
            self.dialog.is_some() || matches!(self.notice, Some((true, _))),
        );
        settle(
            &mut self.updates.progress,
            self.updates.pending.is_some(),
            self.updates.error.is_some(),
        );
        settle(
            &mut self.desktop_update.progress,
            self.desktop_update.pending.is_some(),
            self.desktop_update.error.is_some(),
        );
    }
    fn refresh(&mut self) {
        if self.page == Page::Preferences || self.busy.is_some() || self.syncing() {
            return;
        }
        self.run(Action::Scan);
        if matches!(self.page, Page::Home | Page::Usage) {
            self.query(true, None);
        }
    }
    fn shortcuts(&mut self, ui: &mut Ui<'_>) {
        if self.updates.notes.is_some() || self.desktop_update.notes_open {
            return;
        }
        const PAGES: [(char, Page); 5] = [
            ('1', Page::Home),
            ('2', Page::Usage),
            ('3', Page::Hosts),
            ('4', Page::Versions),
            ('5', Page::Health),
        ];
        for (ch, page) in PAGES {
            if ui.shortcut_pressed(Shortcut::command(ch)) {
                self.navigate(page);
            }
        }
        if ui.shortcut_pressed(Shortcut::command(',')) {
            self.navigate(Page::Preferences);
        }
        if ui.shortcut_pressed(Shortcut::command('r')) {
            self.refresh();
        }
        if self.page == Page::Home || self.dialog.is_some() {
            return;
        }
        let escape = ui.key_pressed(Key::Escape);
        if escape && self.editing.is_some() {
            self.editing = None;
        } else if escape || ui.back_pressed() || ui.shortcut_pressed(Shortcut::command('[')) {
            self.navigate(self.back_page());
        }
    }
    pub fn draw(&mut self, ui: &mut Ui<'_>) {
        ui.set_themes(*LIGHT_THEME, *DARK_THEME);
        let t = Palette::new(ui.theme().is_dark());
        self.files(ui);
        self.shortcuts(ui);
        self.settle(ui);
        if let Some((false, _)) = &self.notice {
            let (_, msg) = self.notice.take().unwrap();
            ui.toast(msg).success();
        }
        let (w, _) = ui.window_size();
        let content = (w - 48.).min(CONTENT_MAX);
        let pad = ((w - content) / 2.).floor();
        ui.column().fill().gap(0).bg(t.page).children(|ui| {
            self.header(ui, t, pad);
            self.banners(ui, t, pad);
            if self.page == Page::Usage {
                self.filter_bar(ui, pad);
            }
            ui.key(self.page, |ui| {
                ui.scroll()
                    .fill()
                    .px(pad)
                    .pt(4)
                    .pb(28)
                    .gap(14)
                    .children(|ui| match self.page {
                        Page::Home => self.home(ui, t),
                        Page::Usage => self.usage(ui, t, content),
                        Page::Hosts => self.hosts(ui, t),
                        Page::Manual => self.manual_setup(ui, t),
                        Page::Versions => self.versions(ui, t),
                        Page::Health => self.health(ui, t),
                        Page::Preferences => self.preferences(ui, t),
                    });
            });
        });
        self.dialogs(ui, t);
        versions::notes_dialog(ui, t, &mut self.updates);
        self.desktop_update_dialog(ui, t);
        self.save();
    }

    fn header(&mut self, ui: &mut Ui<'_>, t: Palette, pad: f32) {
        let bar = ui.title_bar_insets();
        let fb = self.feedback();
        let scan = fb.of(&Action::Scan);
        let spinning = scan == Stage::Running || self.syncing();
        let working = self.busy.filter(|_| scan != Stage::Running);
        let sync = if let Some(label) = working {
            label.to_owned()
        } else if self.loading {
            "正在同步…".to_owned()
        } else if !self.refreshed.is_empty() {
            format!("更新于 {}", self.refreshed)
        } else {
            String::new()
        };
        let (title, subtitle) = match self.page {
            Page::Home => ("", ""),
            Page::Usage if sync.is_empty() => ("收益明细", "本机 Olem 用量统计"),
            Page::Usage => ("收益明细", sync.as_str()),
            Page::Hosts => ("宿主接入", "管理本机的全局配置"),
            Page::Manual if self.editor.copy_only => ("复制配置", "手动接入其他宿主，不会写入文件"),
            Page::Manual => ("添加自定义宿主", "仅管理全局 MCP 服务"),
            Page::Versions => ("版本管理", "本机 Olem CLI 与官方发布版本"),
            Page::Health => ("健康检查", "宿主插件、终端与守护进程"),
            Page::Preferences => ("偏好设置", "运行方式、数据与关于"),
        };
        let subtitle = working.unwrap_or(subtitle).to_owned();
        let mut go = None;
        ui.row()
            .w_fill()
            .h((bar.height + 48.).max(HEADER_H))
            .pt(bar.height)
            .px(pad)
            .gap(8)
            .items_center()
            .drag_window()
            .children(|ui| {
                if self.page == Page::Home {
                    charts::logo(ui, 25.);
                    ui.text("Olem").text_size(23.).font_semibold();
                    ui.text("Desktop").text_size(16.).text_color(t.dim);
                    ui.spacer();
                    if let Some(download) = self.download {
                        download_status(ui, download);
                    } else {
                        ui.text(&sync).text_size(12.).muted();
                    }
                } else {
                    if ui
                        .button("返回")
                        .icon(Icon::ArrowLeft)
                        .icon_only()
                        .ghost()
                        .tooltip("返回（Esc）")
                        .clicked()
                    {
                        go = Some(self.back_page());
                    }
                    ui.column().w_fill().gap(1).children(|ui| {
                        ui.text(title)
                            .w_fill()
                            .text_size(19.)
                            .font_weight(FontWeight(550))
                            .truncate();
                        if let Some(download) = self.download {
                            download_status(ui, download);
                        } else {
                            ui.text(subtitle).w_fill().text_size(12.).muted().truncate();
                        }
                    });
                }
                if self.page == Page::Hosts {
                    let copy = ui
                        .button("复制配置")
                        .icon(Icon::Copy)
                        .outline()
                        .disabled(self.busy.is_some())
                        .clicked();
                    let add = ui
                        .button("添加自定义宿主")
                        .icon(Icon::Plus)
                        .primary()
                        .disabled(self.busy.is_some())
                        .clicked();
                    if copy || add {
                        self.editor = Default::default();
                        self.editor.copy_only = copy;
                        go = Some(Page::Manual);
                    }
                }
                if self.page == Page::Versions {
                    if ui
                        .button("选择本机程序")
                        .icon(Icon::Folder)
                        .outline()
                        .act(&fb, &Action::Import(PathBuf::new()))
                        .clicked()
                    {
                        ui.show_file_dialog(
                            "import",
                            FileDialog::open_file().title("选择可信的 Olem 可执行文件"),
                        );
                    }
                    versions::check_button(ui, &mut self.updates);
                }
                if self.page == Page::Health
                    && ui
                        .button("运行诊断")
                        .icon(Icon::ShieldCheck)
                        .primary()
                        .act(&fb, &Action::Diagnostics)
                        .clicked()
                {
                    self.run(Action::Diagnostics);
                }
                if self.page != Page::Preferences {
                    if spinning || scan == Stage::Done {
                        let side = ui.theme().control_height;
                        let ink = ui.theme().foreground;
                        ui.row()
                            .w(side)
                            .h(side)
                            .items_center()
                            .justify_center()
                            .children(|ui| {
                                if spinning {
                                    charts::spin(ui, 16., ink);
                                } else {
                                    ui.icon(Icon::Check).size(16).text_color(t.green);
                                }
                            });
                    } else if ui
                        .button("刷新")
                        .icon(Icon::Refresh)
                        .icon_only()
                        .ghost()
                        .tooltip("刷新（⌘R / Ctrl+R）")
                        .disabled(self.busy.is_some())
                        .clicked()
                    {
                        self.refresh();
                    }
                }
                if self.page == Page::Home
                    && ui
                        .button("偏好设置")
                        .icon(Icon::Settings)
                        .icon_only()
                        .ghost()
                        .tooltip("偏好设置（⌘, / Ctrl+,）")
                        .clicked()
                {
                    go = Some(Page::Preferences);
                }
            });
        if let Some(page) = go {
            self.navigate(page);
        }
    }

    fn filter_bar(&mut self, ui: &mut Ui<'_>, pad: f32) {
        ui.row()
            .w_fill()
            .px(pad)
            .pb(12)
            .gap(10)
            .items_center()
            .children(|ui| {
                self.filters(ui);
                ui.spacer();
                if self.period == Period::Custom {
                    let mut dates = self.custom;
                    if ui
                        .date_range_picker(&mut dates)
                        .w(236)
                        .max(cpui::Date::today())
                        .changed()
                        && dates.is_some()
                    {
                        self.custom = dates;
                        self.query(false, None);
                    }
                }
            });
    }

    fn banners(&mut self, ui: &mut Ui<'_>, t: Palette, pad: f32) {
        let Some((true, text)) = &self.notice else {
            return;
        };
        let mut clear = false;
        ui.column().w_fill().px(pad).pb(12).children(|ui| {
            ui.row()
                .w_fill()
                .p(12)
                .gap(10)
                .items_start()
                .rounded(10)
                .bg(t.danger.alpha(0.07))
                .border(1, t.danger.alpha(0.22))
                .children(|ui| {
                    ui.icon(Icon::Warning).text_color(t.danger);
                    ui.column().w_fill().gap(2).children(|ui| {
                        ui.text("操作未完成")
                            .font_semibold()
                            .text_size(13.)
                            .text_color(t.danger);
                        ui.text(text)
                            .w_fill()
                            .selectable()
                            .text_size(13.)
                            .text_color(t.body);
                    });
                    clear = icon_button(ui, Icon::Close, "关闭提示");
                });
        });
        if clear {
            self.notice = None;
        }
    }

    fn files(&mut self, ui: &mut Ui<'_>) {
        for key in ["import", "project", "export", "client-config"] {
            match ui.file_dialog_outcome(key) {
                Some(FileDialogOutcome::Chosen(paths)) => {
                    let path = paths[0].clone();
                    match key {
                        "import" => self.run(Action::Import(path)),
                        "client-config" => {
                            let Some(draft) =
                                self.client_draft_mut().filter(|draft| draft.custom())
                            else {
                                continue;
                            };
                            let Some(path) = path.to_str() else {
                                self.error("配置文件路径需要使用 UTF-8 编码");
                                continue;
                            };
                            draft.path = path.into();
                            draft.change_path();
                            self.inspect_client();
                        }
                        "project" => {
                            if !self.prefs.projects.contains(&path) {
                                self.prefs.projects.push(path)
                            }
                            self.query(true, None)
                        }
                        _ => match self.export_csv(&path) {
                            Ok(()) => {
                                self.notice = Some((false, format!("已导出到 {}", path.display())))
                            }
                            Err(e) => self.error(format!("无法导出。{e:#}")),
                        },
                    }
                }
                Some(FileDialogOutcome::Unavailable) => self.error("无法打开系统文件选择器"),
                _ => (),
            }
        }
    }
}
