//! The nested hexagons follow site/public/favicon.svg. Use a monochrome mask
//! for the macOS menu bar, and an opaque plate for launcher icons.
pub fn rgba(size: u32, template: bool) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((size * size * 4) as usize);
    let scale = if template { 64.0 } else { 80.0 } / size as f32;
    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 + 0.5 - size as f32 / 2.0) * scale;
            let dy = (y as f32 + 0.5 - size as f32 / 2.0) * scale;
            let (a, b) = (dx.abs(), dy.abs());
            let hex = a.max((a * 7.0 + b * 12.0) / 14.0);
            let ink = ((hex - 24.0).abs() - 2.5).min(hex - 12.0);
            let plate = (a - 21.0).max(0.0).hypot((b - 21.0).max(0.0)) - 17.0;
            let coverage = |distance: f32| (0.5 - distance / scale).clamp(0.0, 1.0);
            if template {
                bytes.extend_from_slice(&[0, 0, 0, (255.0 * coverage(ink)) as u8]);
            } else {
                let t = (0.5 + (dx + dy) / 100.0).clamp(0.0, 1.0);
                let shade = |base: f32, from: f32, to: f32| {
                    (base + (from + (to - from) * t - base) * coverage(ink)) as u8
                };
                bytes.extend_from_slice(&[
                    shade(19.0, 92.0, 143.0),
                    shade(31.0, 200.0, 155.0),
                    shade(54.0, 255.0, 255.0),
                    (255.0 * coverage(plate)) as u8,
                ]);
            }
        }
    }
    bytes
}
