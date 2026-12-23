//! 从透明 PNG 生成 macOS 和 Windows 安装包使用的图标。
use anyhow::{Result, ensure};
use cpui::Bitmap;
use std::{fs, path::PathBuf};

const SOURCE: &[u8] = include_bytes!("../../../assets/olem.png");

fn png(icon: &Bitmap, size: u32) -> Result<Vec<u8>> {
    let (width, height) = icon.size();
    ensure!(
        width == height && width.is_multiple_of(size),
        "图标需为正方形，边长是 {size} 的倍数"
    );
    if width == size {
        return Ok(SOURCE.to_vec());
    }
    let step = width / size;
    let mut image = Vec::with_capacity((size * size * 4) as usize);
    // 每个尺寸都从原图采样，按透明度加权，避免小图标边缘出现黑边。
    for y in 0..size {
        for x in 0..size {
            let mut rgb = [0u64; 3];
            let mut alpha = 0u64;
            for row in y * step..(y + 1) * step {
                let offset = ((row * width + x * step) * 4) as usize;
                let pixels = &icon.rgba()[offset..offset + step as usize * 4];
                for pixel in pixels.chunks_exact(4) {
                    let a = pixel[3] as u64;
                    alpha += a;
                    for (sum, &channel) in rgb.iter_mut().zip(pixel) {
                        *sum += channel as u64 * a;
                    }
                }
            }
            image.extend(rgb.map(|v| ((v + alpha / 2) / alpha.max(1)) as u8));
            let count = u64::from(step * step);
            image.push(((alpha + count / 2) / count) as u8);
        }
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, size, size);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&image)?;
    Ok(out)
}

fn ico(images: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0, 0, 1, 0];
    out.extend((images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len() as u32;
    for (size, data) in images {
        // ICO 目录中 256 像素用 0 表示。
        out.extend([*size as u8, *size as u8, 0, 0, 1, 0, 32, 0]);
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in images {
        out.extend(data);
    }
    out
}

fn main() -> Result<()> {
    let out = PathBuf::from(std::env::args_os().nth(1).expect("output directory"));
    let icon = Bitmap::from_png(SOURCE)?;
    let mut mac = b"icns\0\0\0\0".to_vec();
    let mut images = Vec::new();
    for (size, kind) in [
        (16, b"icp4"),
        (32, b"icp5"),
        (64, b"icp6"),
        (128, b"ic07"),
        (256, b"ic08"),
        (512, b"ic09"),
    ] {
        let data = png(&icon, size)?;
        mac.extend(kind);
        mac.extend((data.len() as u32 + 8).to_be_bytes());
        mac.extend(&data);
        if size <= 256 {
            images.push((size, data));
        }
    }
    let len = mac.len() as u32;
    mac[4..8].copy_from_slice(&len.to_be_bytes());
    fs::write(out.join("Olem.icns"), mac)?;
    fs::write(out.join("Olem.ico"), ico(&images))?;
    Ok(())
}
