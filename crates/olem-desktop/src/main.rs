#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(any(windows, target_os = "macos"))]
mod app;
#[cfg(any(windows, target_os = "macos"))]
mod platform;
#[cfg(any(windows, target_os = "macos"))]
mod views;

#[cfg(any(windows, target_os = "macos"))]
fn main() -> eframe::Result {
    use eframe::egui;
    // A user may rename the app or link it to "olem" on PATH. An engine
    // probe must never start another window or produce a CLI version string.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--version")
    {
        println!("Olem Desktop {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let viewport = egui::ViewportBuilder::default()
        .with_title("Olem")
        .with_app_id("com.supergness.olem")
        .with_inner_size([1080.0, 730.0])
        .with_min_inner_size([850.0, 600.0])
        .with_icon(egui::IconData {
            rgba: olem_desktop::icon::rgba(128, false),
            width: 128,
            height: 128,
        });
    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Olem",
        options,
        Box::new(|cc| Ok(Box::new(app::Desktop::new(&cc.egui_ctx)))),
    )
}

#[cfg(not(any(windows, target_os = "macos")))]
fn main() {
    eprintln!("Olem Desktop requires macOS or Windows.");
}
