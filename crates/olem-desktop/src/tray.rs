use crate::{
    app::{Desktop, Page},
    releases::Request,
    ui::number,
};
use cpui::{App, AppControl, Locale, Options, Ui, Window};
use cpui_desktop::{SingleInstance, Tray, TrayEvent, TrayItem, TrayMenu};
pub const ID: &str = "com.supergness.olem.desktop";

pub fn options() -> Options {
    Options::new("Olem Desktop")
        .app_id(ID)
        .appearance(cpui::Appearance::System)
        .size(720, 800)
        .min_size(640, 600)
        .integrated_title_bar(true)
        .centered()
        .locale(Locale::zh_cn())
        .icon(crate::APP_ICON.clone())
}
pub struct Client {
    instance: SingleInstance,
    tray: Option<Tray>,
    desktop: Desktop,
    started: bool,
}
impl Client {
    pub fn new(instance: SingleInstance, desktop: Desktop) -> Self {
        Self {
            instance,
            desktop,
            tray: None,
            started: false,
        }
    }
    fn menu(&self) -> TrayMenu {
        let d = &self.desktop;
        let count = d
            .state
            .hosts
            .iter()
            .filter(|h| h.configured && !h.read_only)
            .count()
            + d.state.managed().count();
        let mut menu = TrayMenu::new()
            .item(TrayItem::new("open", "打开 Olem Desktop"))
            .item(
                TrayItem::new(
                    "today",
                    format!("今日预估净节省   {} Token", number(d.today)),
                )
                .disabled(true),
            )
            .item(
                TrayItem::new(
                    "cli",
                    format!(
                        "CLI {}   ·   已配置 {count} 个宿主",
                        d.state.active.as_deref().unwrap_or("未启用")
                    ),
                )
                .disabled(true),
            )
            .separator();
        if let Some(release) = d.desktop_update.available() {
            menu = menu.item(TrayItem::new(
                "desktop-update",
                format!("客户端可更新至 v{}", release.version),
            ));
        }
        menu.item(TrayItem::new("update", "检查 CLI 更新").disabled(d.updates.pending.is_some()))
            .item(TrayItem::new("prefs", "偏好设置"))
            .separator()
            .item(TrayItem::new("quit", "退出 Olem Desktop"))
    }
}
impl App for Client {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        self.desktop.draw(ui)
    }
    fn update(&mut self, app: &mut AppControl<'_>) {
        let first = !self.started;
        if first {
            self.started = true;
            self.instance.wake_with(app.waker());
            self.desktop.start(app.waker());
            match Tray::new(ID, &crate::APP_ICON) {
                Ok(tray) => {
                    tray.wake_with(app.waker());
                    tray.set_tooltip("Olem Desktop");
                    self.tray = Some(tray)
                }
                Err(e) => self
                    .desktop
                    .error(format!("无法创建托盘，关闭窗口后将退出。{e}")),
            }
        }
        if (self.desktop.receive() || first)
            && let Some(tray) = &self.tray
        {
            tray.set_menu(&self.menu())
        }
        let mut open = self.instance.activations().count() > 0;
        if let Some(tray) = &self.tray {
            for event in tray.events() {
                open = true;
                match event {
                    TrayEvent::Menu(id) if id == "quit" => self.desktop.quit = true,
                    TrayEvent::Menu(id) if id == "prefs" => self.desktop.page = Page::Preferences,
                    TrayEvent::Menu(id) if id == "desktop-update" => {
                        self.desktop.desktop_update.reveal();
                        self.desktop.navigate(Page::Home);
                    }
                    TrayEvent::Menu(id) if id == "update" => {
                        self.desktop.navigate(Page::Versions);
                        self.desktop.updates.request(Request::Check)
                    }
                    _ => (),
                }
            }
        }
        if self.desktop.quit {
            app.quit()
        } else if open {
            if app.windows().is_empty() {
                app.open_window(Window::MAIN, options());
            } else {
                app.focus_window(Window::MAIN);
            }
        } else if app.windows().is_empty() && (!self.desktop.prefs.stay || self.tray.is_none()) {
            app.quit()
        }
    }
}
