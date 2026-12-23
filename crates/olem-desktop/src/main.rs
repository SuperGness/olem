#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod desktop_update;
mod releases;
#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;
mod tray;
mod ui;

use anyhow::{Context, Result};
use cpui_desktop::{Acquired, SingleInstance};

static APP_ICON: std::sync::LazyLock<cpui::Bitmap> = std::sync::LazyLock::new(|| {
    cpui::Bitmap::from_png(include_bytes!("../../../assets/olem.png"))
        .expect("无法解码内置图标 assets/olem.png")
});

fn main() -> Result<()> {
    let Acquired::Held(instance) = SingleInstance::acquire(tray::ID)? else {
        return Ok(());
    };
    let root = olem_proto::user_home_dir()
        .context("无法定位用户目录")?
        .join(".olem/desktop");
    let desktop = app::Desktop::new(root)?;
    cpui::run(tray::options(), tray::Client::new(instance, desktop))?;
    Ok(())
}
