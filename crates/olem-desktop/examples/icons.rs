//! Generate native package icons from the same artwork as the window and tray.
use anyhow::{Context, Result};
use std::fs::{File, create_dir_all};
use std::path::PathBuf;

fn main() -> Result<()> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .context("provide output directory")?,
    );
    create_dir_all(&dir)?;
    for size in [16, 32, 44, 50, 64, 128, 150, 256, 512, 1024] {
        let file = File::create(dir.join(format!("{size}.png")))?;
        let mut encoder = png::Encoder::new(file, size, size);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder
            .write_header()?
            .write_image_data(&olem_desktop::icon::rgba(size, false))?;
    }
    Ok(())
}
