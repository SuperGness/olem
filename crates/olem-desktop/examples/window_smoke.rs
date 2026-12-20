//! Native integration check for a logged-in desktop session. No system input is sent.
//! Exercise the real event loop and tray callback, including updates while hidden.
#[cfg(any(windows, target_os = "macos"))]
#[path = "../src/app.rs"]
mod app;
#[cfg(any(windows, target_os = "macos"))]
#[path = "../src/platform/mod.rs"]
mod platform;
#[cfg(any(windows, target_os = "macos"))]
#[path = "../src/views/mod.rs"]
mod views;

#[cfg(any(windows, target_os = "macos"))]
fn main() -> anyhow::Result<()> {
    use anyhow::ensure;
    use eframe::{App, Frame, egui};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tray_icon::menu::MenuEvent;

    if std::env::args().nth(1).as_deref() != Some("--isolated") {
        let home = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--isolated")
            .current_dir(home.path())
            .env("OLEM_DESKTOP_DIR", home.path().join("data"))
            .env("OLEM_INSTALL_DIR", home.path().join("bin"))
            .env_remove("OLEM_BINARY_PATH")
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("LOCALAPPDATA", home.path().join("Local"))
            .env("APPDATA", home.path().join("Roaming"))
            .env("PATH", home.path())
            .status()?;
        ensure!(status.success(), "window lifecycle failed");
        return Ok(());
    }

    struct Check {
        desktop: app::Desktop,
        phase: usize,
        done: Arc<AtomicBool>,
        deadline: Instant,
    }

    fn menu(id: &str) {
        let callback = MenuEvent::set_event_handler(None).expect("missing tray callback");
        MenuEvent::set_event_handler(Some(callback.clone()));
        callback(MenuEvent { id: id.into() });
    }

    impl App for Check {
        fn logic(&mut self, ctx: &egui::Context, frame: &mut Frame) {
            self.desktop.logic(ctx, frame);
            assert!(
                self.desktop.tray_issue.is_none(),
                "tray initialization failed"
            );
            assert!(
                Instant::now() < self.deadline,
                "timed out in phase {}",
                self.phase
            );
            let visible = frame.winit_window().unwrap().is_visible().unwrap();
            match self.phase {
                0 if visible && self.desktop.busy.is_none() => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    self.phase = 1;
                }
                1 if !visible => {
                    menu("projects");
                    self.phase = 2;
                }
                2 if visible && self.desktop.page == app::Page::Savings => {
                    self.done.store(true, Ordering::SeqCst);
                    menu("quit");
                    self.phase = 3;
                }
                _ => {}
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        fn ui(&mut self, ui: &mut egui::Ui, frame: &mut Frame) {
            self.desktop.ui(ui, frame);
        }
    }

    let done = Arc::new(AtomicBool::new(false));
    let result = done.clone();
    eframe::run_native(
        "Olem window test",
        Default::default(),
        Box::new(move |cc| {
            Ok(Box::new(Check {
                desktop: app::Desktop::new(&cc.egui_ctx),
                phase: 0,
                done,
                deadline: Instant::now() + Duration::from_secs(30),
            }))
        }),
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;
    ensure!(
        result.load(Ordering::SeqCst),
        "window closed before tray restore"
    );
    println!("Window hidden, restored from the tray callback, projects selected, quit successful.");
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn main() {}
