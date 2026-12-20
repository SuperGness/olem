use anyhow::Result;
use eframe::egui;
use std::sync::{Arc, mpsc};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Projects,
    Quit,
}

pub struct Tray {
    icon: TrayIcon,
    summary: MenuItem,
    pub events: mpsc::Receiver<TrayAction>,
}

impl Tray {
    /// Called from the main thread once the native event loop is running.
    pub fn new(ctx: egui::Context) -> Result<Self> {
        let summary = MenuItem::new("正在检查本机状态", false, None);
        let show = MenuItem::with_id("open", "打开 Olem", true, None);
        let projects = MenuItem::with_id("projects", "查看项目收益", true, None);
        let quit = MenuItem::with_id("quit", "退出桌面应用", true, None);
        let menu = Menu::with_items(&[
            &summary,
            &PredefinedMenuItem::separator(),
            &show,
            &projects,
            &PredefinedMenuItem::separator(),
            &quit,
        ])?;
        let image = Icon::from_rgba(
            olem_desktop::icon::rgba(36, cfg!(target_os = "macos")),
            36,
            36,
        )?;
        let builder = TrayIconBuilder::new()
            .with_tooltip("Olem")
            .with_menu(Box::new(menu));
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(image);
        #[cfg(windows)]
        let builder = builder.with_icon(image).with_menu_on_left_click(false);
        let icon = builder.build()?;
        let (sender, events) = mpsc::channel();
        #[cfg(windows)]
        {
            use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
            let tx = sender.clone();
            let wake = ctx.clone();
            TrayIconEvent::set_event_handler(Some(move |event| {
                if matches!(
                    event,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                ) {
                    let _ = tx.send(TrayAction::Show);
                    wake.request_repaint();
                }
            }));
        }
        MenuEvent::set_event_handler(Some(Arc::new(move |event| {
            let action = match event.id.as_ref() {
                "open" => TrayAction::Show,
                "projects" => TrayAction::Projects,
                "quit" => TrayAction::Quit,
                _ => return,
            };
            let _ = sender.send(action);
            ctx.request_repaint();
        })));
        Ok(Self {
            icon,
            summary,
            events,
        })
    }

    pub fn update(&self, running: usize, total: usize) {
        let text = format!("{running} 个仓库进程 · {total} 个项目");
        self.summary.set_text(&text);
        let _ = self.icon.set_tooltip(Some(format!("Olem · {text}")));
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        MenuEvent::set_event_handler(None);
    }
}
