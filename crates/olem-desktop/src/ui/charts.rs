use super::*;
use chrono::Days;
use cpui::{
    ColorStop, FillRule, Font, GradientShape, LineCap, LineJoin, Painter, Path, Rect, StrokeStyle,
};

pub(super) fn logo(ui: &mut Ui<'_>, size: f32) {
    static LIGHT_ICON: std::sync::LazyLock<cpui::Bitmap> = std::sync::LazyLock::new(|| {
        cpui::Bitmap::from_png(include_bytes!("../../../../assets/olem-light.png"))
            .expect("无法解码内置图标 assets/olem-light.png")
    });
    let icon = if ui.theme().is_dark() {
        &crate::APP_ICON
    } else {
        &LIGHT_ICON
    };
    ui.image(icon).size(size, size).alt("Olem");
}
// 与内置刷新图标同形，24 格坐标，每秒顺时针转一圈。
pub(super) fn spin(ui: &mut Ui<'_>, size: f32, color: Color) {
    let turn = ui.elapsed().as_secs_f64().fract() as f32 * std::f32::consts::TAU;
    ui.canvas(size, size).aria_label("正在刷新").paint(|p| {
        let u = p.size().0 / 24.;
        let (sin, cos) = turn.sin_cos();
        let at = |x: f32, y: f32| {
            let (dx, dy) = (x - 12., y - 12.);
            (
                (12. + dx * cos - dy * sin) * u,
                (12. + dx * sin + dy * cos) * u,
            )
        };
        let mut path = Path::new();
        path.arc((12. * u, 12. * u), 8. * u, turn, turn + 315f32.to_radians());
        let corner = at(20., 8.4);
        let (up, left) = (at(20., 4.036), at(15.636, 8.4));
        path.line_to(corner.0, corner.1)
            .line_to(up.0, up.1)
            .move_to(corner.0, corner.1)
            .line_to(left.0, left.1);
        let style = StrokeStyle::new(2. * u)
            .cap(LineCap::Round)
            .join(LineJoin::Round);
        p.stroke_path(&path, style, color);
    });
    ui.request_repaint();
}
fn label(p: &mut Painter<'_>, at: (f32, f32), s: &str, size: f32, color: Color, align: f32) {
    let font = Font::ui(size).weight(FontWeight(if size > 16. { 660 } else { 490 }));
    let dx = p.measure(font, s) * align;
    p.text(font, (at.0 - dx, at.1 - size * 0.57), s, color);
}
fn dot(p: &mut Painter<'_>, x: f32, y: f32, r: f32, color: Color) {
    p.rounded(Rect::new(x - r, y - r, 2. * r, 2. * r), r, color);
}
// 在局部极值处保持水平切线，曲线不越过相邻记录的范围。
fn line(p: &mut Painter<'_>, points: &[(f32, f32)], baseline: f32, color: Color) {
    let last = points.len() - 1;
    if last == 0 {
        // 独立的一天只标记实际数值，不在缺失的日期之间连线。
        let (x, y) = points[0];
        p.rounded(
            Rect::new(x - 4., y.min(baseline), 8., (baseline - y).abs()),
            4.,
            color.alpha(0.24),
        );
        dot(p, x, y, 7., color.alpha(0.15));
        dot(p, x, y, 4., color);
        return;
    }
    let slope = |i: usize| {
        if i == 0 {
            return points[1].1 - points[0].1;
        }
        if i == last {
            return points[i].1 - points[i - 1].1;
        }
        let a = points[i].1 - points[i - 1].1;
        let b = points[i + 1].1 - points[i].1;
        if a * b <= 0. {
            0.
        } else {
            2. * a * b / (a + b)
        }
    };
    let mut path = Path::new();
    path.move_to(points[0].0, points[0].1);
    for i in 1..=last {
        let (x, y) = points[i];
        let dx = (x - points[i - 1].0) / 3.;
        path.cubic_to(
            x - 2. * dx,
            points[i - 1].1 + slope(i - 1) / 3.,
            x - dx,
            y - slope(i) / 3.,
            x,
            y,
        );
    }
    p.stroke_path(&path, StrokeStyle::new(2.6).cap(LineCap::Round), color);
    path.line_to(points[last].0, baseline)
        .line_to(points[0].0, baseline)
        .close();
    let (w, h) = p.size();
    p.fill_path_gradient(
        &path,
        FillRule::NonZero,
        GradientShape::Linear(180.),
        &[
            ColorStop::new(color.alpha(0.29), 0.),
            ColorStop::new(color.alpha(0.01), 1.),
        ],
        Rect::new(0., 0., w, h),
    );
}
fn tick(n: f32) -> String {
    if n.abs() >= 1_000_000. {
        format!("{:.1}m", n / 1_000_000.)
    } else if n.abs() >= 1000. {
        format!("{:.1}k", n / 1000.)
    } else {
        format!("{n:.0}")
    }
}
pub(super) fn trend(
    ui: &mut Ui<'_>,
    t: Palette,
    report: &Report,
    days: &[Day],
    color: Color,
    height: f32,
) {
    let mouse = ui.pointer();
    let bubble = if ui.theme().is_dark() {
        t.nav
    } else {
        Color::hex(0x111b22)
    };
    let n = (report.end - report.start).num_days();
    let values = days
        .iter()
        .filter_map(|d| {
            d.totals
                .net_saved_tokens
                .map(|v| ((d.date - report.start).num_days(), v))
        })
        .collect::<Vec<_>>();
    ui.canvas(Sizing::FILL, height)
        .track_pointer()
        .aria_label("每日预估净节省 Token")
        .paint(|p| {
            let (w, h) = p.size();
            if w < 2. || h < 2. {
                return;
            }
            if values.is_empty() {
                label(
                    p,
                    (w / 2., h / 2.),
                    "此期间暂无本地节省记录",
                    13.,
                    t.dim,
                    0.5,
                );
                return;
            }
            let area = Rect::new(48., 12., w - 68., h - 40.);
            let (min, max) = values
                .iter()
                .map(|(_, v)| *v as f32)
                .fold((0f32, 0f32), |(a, b), v| (a.min(v), b.max(v)));
            let min = (min * 1.1).floor();
            let max = (max * 1.1).ceil().max(min + 3.);
            let x = |i: i64| {
                if n == 0 {
                    area.x + area.w / 2.
                } else {
                    area.x + area.w * i as f32 / n as f32
                }
            };
            let y = |v: f32| area.y + area.h * (max - v) / (max - min);
            {
                for j in 0..4 {
                    let value = max - (max - min) * j as f32 / 3.;
                    let y = y(value);
                    label(p, (area.x - 10., y), &tick(value), 11.5, t.dim, 1.);
                    for i in (0..area.w as i32).step_by(7) {
                        p.rounded(Rect::new(area.x + i as f32, y, 3., 1.), 0., t.line);
                    }
                }
                let intervals = n.min((area.w / 58.).floor().max(1.) as i64);
                for tick in 0..=intervals {
                    let i = (tick * n + intervals / 2) / intervals.max(1);
                    let d = report.start + Days::new(i as u64);
                    label(
                        p,
                        (x(i), h - 10.),
                        &d.format("%-m/%d").to_string(),
                        11.8,
                        t.dim,
                        0.5,
                    );
                }
            }
            for days in values.chunk_by(|a, b| b.0 == a.0 + 1) {
                let points = days
                    .iter()
                    .map(|&(i, v)| (x(i), y(v as f32)))
                    .collect::<Vec<_>>();
                line(p, &points, y(0.), color);
            }
            let rect = p.response().rect();
            let Some((mx, my)) = mouse.map(|(x, y)| (x - rect.x, y - rect.y)) else {
                return;
            };
            if mx < area.x - 8. || mx > area.x + area.w + 8. || my < 0. || my > area.y + area.h + 4.
            {
                return;
            }
            let index = (((mx - area.x) / area.w * n as f32).round() as i64).clamp(0, n);
            let value = values
                .binary_search_by_key(&index, |p| p.0)
                .ok()
                .map(|i| values[i].1);
            let xx = x(index);
            let yy = y(value.unwrap_or_default() as f32);
            for i in (0..area.h as usize).step_by(6) {
                p.rounded(
                    Rect::new(xx, area.y + i as f32, 1., 3.),
                    0.,
                    color.alpha(0.6),
                );
            }
            if value.is_some() {
                dot(p, xx, yy, 10., color.alpha(0.15));
                dot(p, xx, yy, 6., t.card);
                dot(p, xx, yy, 4.4, color)
            }
            let d = report.start + Days::new(index as u64);
            let s = format!(
                "{}    {}",
                d.format("%m/%d"),
                if value.is_none() {
                    "无记录".into()
                } else {
                    number(value)
                }
            );
            let width = p.measure(Font::ui(13.), &s) + 25.;
            let left = (xx - width / 2.).clamp(0., (w - width).max(0.));
            let top = if yy < 46. { yy + 12. } else { yy - 43. };
            p.rounded(Rect::new(left, top, width, 30.), 7., bubble);
            label(
                p,
                (left + width / 2., top + 15.),
                &s,
                13.,
                Color::hex(0xffffff),
                0.5,
            );
        });
}
pub(super) fn donut(ui: &mut Ui<'_>, t: Palette, totals: &Totals, size: f32) {
    let sum = totals.calls.unwrap_or_default();
    let hosts = [
        ("claude", t.coral),
        ("codex", t.blue),
        ("agy", t.purple),
        ("dsh", t.gold),
        ("pi", t.green),
    ]
    .into_iter()
    .filter_map(|(id, color)| {
        let count = totals.by_host.get(id).copied().unwrap_or_default();
        (count > 0 && sum > 0).then_some((id, count, color))
    })
    .collect::<Vec<_>>();
    ui.canvas(size, size)
        .aria_label(format!("Olem 调用次数 {}", number(totals.calls)))
        .paint(|p| {
            let (w, h) = p.size();
            let (x, y) = (w / 2., h / 2.);
            let mut a = -std::f32::consts::FRAC_PI_2;
            let r = size / 2. - 10.;
            if hosts.is_empty() {
                dot(p, x, y, r + 8., t.nav);
                dot(p, x, y, r - 8., t.card)
            }
            for &(_, count, color) in &hosts {
                let arc = std::f32::consts::TAU * count as f32 / sum as f32;
                let gap = if sum == count {
                    0.
                } else {
                    (arc / 5.).min(0.026)
                };
                let mut path = Path::new();
                for k in 0..=120 {
                    let ang = a + gap + (arc - 2. * gap) * k as f32 / 120.;
                    let pos = (x + r * ang.cos(), y + r * ang.sin());
                    if k == 0 {
                        path.move_to(pos.0, pos.1);
                    } else {
                        path.line_to(pos.0, pos.1);
                    }
                }
                p.stroke_path(&path, StrokeStyle::new(14.), color);
                a += arc;
            }
            let total = number(totals.calls);
            label(
                p,
                (x, y - 9.),
                &total,
                (size / (total.len() as f32 * 0.88).max(5.5)).min(27.),
                t.ink,
                0.5,
            );
            label(p, (x, y + 16.), "调用次数", 12., t.dim, 0.5);
        });
    ui.column().w_fill().gap(5).children(|ui| {
        if hosts.is_empty() {
            note(ui, "此期间没有宿主调用。");
        }
        for &(key, count, color) in &hosts {
            let name = if key == "dsh" {
                "DSH"
            } else {
                reports::host(key)
            };
            let pct = 100. * count as f64 / sum as f64;
            ui.column().w_fill().gap(0).children(|ui| {
                ui.row().w_fill().items_center().gap(7).children(|ui| {
                    ui.row().w(8).h(8).rounded(2).bg(color).children(|_| {});
                    ui.text(name)
                        .text_size(13.)
                        .text_color(t.body)
                        .w_fill()
                        .truncate()
                        .tooltip(reports::host(key));
                    ui.text(if pct < 1. {
                        "<1%".to_owned()
                    } else if count < sum && pct > 99. {
                        ">99%".to_owned()
                    } else {
                        format!("{pct:.0}%")
                    })
                    .w(42)
                    .text_size(13.)
                    .text_align(Align::End)
                    .font_semibold()
                    .tabular_nums(true);
                });
                ui.row().w_fill().pl(15).children(|ui| {
                    ui.text(format!("{} 次", number(Some(count))))
                        .text_size(12.)
                        .muted()
                        .tabular_nums(true);
                });
            });
        }
    });
}
