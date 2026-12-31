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
fn line(p: &mut Painter<'_>, points: &[(f32, f32)], area: Rect, zero: f32, t: Palette) {
    let last = points.len() - 1;
    if last == 0 {
        let (x, y) = points[0];
        dot(p, x, y, 3.5, if y > zero { t.danger } else { t.plot });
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
    p.stroke_path(&path, StrokeStyle::new(2.).cap(LineCap::Round), t.plot);
    path.line_to(points[last].0, zero)
        .line_to(points[0].0, zero)
        .close();
    let baseline = (zero - area.y) / area.h;
    let stops = [
        ColorStop::new(t.plot.alpha(0.16), 0.),
        ColorStop::new(t.plot.alpha(0.), baseline),
        ColorStop::new(t.danger.alpha(0.), baseline),
        ColorStop::new(t.danger.alpha(0.16), 1.),
    ];
    let fill = if baseline == 1. {
        &stops[..2]
    } else if baseline == 0. {
        &stops[2..]
    } else {
        &stops[..]
    };
    p.fill_path_gradient(
        &path,
        FillRule::NonZero,
        GradientShape::Linear(180.),
        fill,
        area,
    );
}
fn tick(n: f32) -> String {
    if n.abs() >= 1_000_000_000. {
        format!("{n:.1e}")
    } else if n.abs() >= 1000. {
        let (value, suffix) = if n.abs() >= 1_000_000. {
            (n / 1_000_000., 'M')
        } else {
            (n / 1000., 'k')
        };
        let precision = usize::from(value.fract() != 0. && value.abs() < 100.);
        format!("{value:.precision$}{suffix}")
    } else {
        format!("{n:.0}")
    }
}
pub(super) fn trend(ui: &mut Ui<'_>, t: Palette, report: &Report, metric: Metric, compact: bool) {
    let mouse = if compact { None } else { ui.pointer() };
    let ink = metric.ink(t);
    let count = (report.end - report.start).num_days() + 1;
    let values = report
        .daily
        .iter()
        .filter_map(|d| {
            metric
                .daily(d)
                .map(|v| ((d.date - report.start).num_days(), v))
        })
        .collect::<Vec<_>>();
    let unit = match metric {
        Metric::Savings => "Token",
        Metric::Calls => "次",
        Metric::Events => "条",
    };
    let canvas = ui.canvas(Sizing::FILL, if compact { 86. } else { 164. });
    let canvas = if compact {
        canvas
    } else {
        canvas.track_pointer()
    };
    canvas
        .aria_label(format!("每日{} · {unit}", metric.label()))
        .paint(|p| {
            let (w, h) = p.size();
            if w < 48. || h < 60. {
                return;
            }
            let last = count - 1;
            let right = if count > 365 { 29. } else { 22. };
            let mut area = if compact {
                Rect::new(7., 10., w - 14., h - 20.)
            } else {
                Rect::new(48., 16., w - 48. - right, h - 50.)
            };
            if metric == Metric::Calls && !compact {
                area.x += 12.;
                area.w -= 12.;
            }
            let cell = area.w / last.max(1) as f32;
            let x = |i: i64| {
                area.x
                    + if last == 0 {
                        area.w / 2.
                    } else {
                        cell * i as f32
                    }
            };
            let (min, max) = values
                .iter()
                .map(|(_, v)| *v as f32)
                .fold((0f32, 0f32), |(lo, hi), v| (lo.min(v), hi.max(v)));
            let max = if max == min { 1. } else { max };
            let raw = ((max - min) / 3.).max(1.);
            let unit = 10_f32.powf(raw.log10().floor());
            let step = (raw / unit).ceil() * unit;
            let low = (min / step).floor() as i32;
            let high = (max / step).ceil() as i32;
            let y = |v: f32| area.y + area.h * (high as f32 - v / step) / (high - low) as f32;
            let rect = p.response().rect();
            let hover = mouse.and_then(|(mx, my)| {
                let (mx, my) = (mx - rect.x, my - rect.y);
                (mx >= area.x - 16. && mx < w && my >= 0. && my < h)
                    .then(|| (((mx - area.x) / cell).round() as i64).clamp(0, last))
            });
            if values.is_empty() && compact {
                p.rect(Rect::new(area.x, h / 2., area.w, 1.), t.line);
                return;
            }
            if values.is_empty() {
                label(
                    p,
                    (w / 2., h / 2.),
                    &format!("此期间暂无{}记录", metric.label()),
                    13.,
                    t.dim,
                    0.5,
                );
            } else {
                for j in low..=high {
                    let value = step * j as f32;
                    let yy = y(value).round();
                    if !compact {
                        label(p, (39., yy), &tick(value), 10.5, t.dim, 1.);
                    } else if j != 0 {
                        continue;
                    }
                    let rule = if j == 0 && low < 0 {
                        t.dim.alpha(0.58)
                    } else {
                        t.line.alpha(0.65)
                    };
                    p.rect(Rect::new(area.x, yy, area.w, 1.), rule);
                }
            }
            if !compact {
                let spacing = if count > 365 { 70. } else { 42. };
                let capacity = ((area.w / spacing) as i64).max(1);
                let ticks = if last > capacity && last < capacity * 2 {
                    last / 2
                } else {
                    last.min(capacity)
                };
                for j in 0..=ticks {
                    let i = (j * last + ticks / 2) / ticks.max(1);
                    let d = report.start + Days::new(i as u64);
                    label(
                        p,
                        (x(i), h - 12.),
                        &d.format(if count > 365 { "%Y/%m" } else { "%m/%d" })
                            .to_string(),
                        11.5,
                        if hover == Some(i) { ink } else { t.dim },
                        0.5,
                    );
                }
            }
            if metric == Metric::Savings {
                for run in values.chunk_by(|a, b| b.0 == a.0 + 1) {
                    let points = run
                        .iter()
                        .map(|&(i, v)| (x(i), y(v as f32)))
                        .collect::<Vec<_>>();
                    line(p, &points, area, y(0.), t);
                }
            }
            if let Some(i) = hover {
                p.rect(Rect::new(x(i).round(), area.y, 1., area.h), ink.alpha(0.46));
            }
            for &(i, v) in &values {
                let active = hover.unwrap_or(last) == i;
                let (xx, yy) = (x(i), y(v as f32));
                let color = if v < 0 { t.danger } else { ink };
                let baseline = y(0.);
                match metric {
                    Metric::Savings => {
                        if !active && (count > 14 || compact) {
                            continue;
                        }
                    }
                    Metric::Calls => {
                        let width = (cell * 0.54).clamp(1., if compact { 10. } else { 22. });
                        let height = (baseline - yy).max(1.);
                        let bar = Rect::new(xx - width / 2., baseline - height, width, height);
                        p.rounded(
                            bar,
                            (width / 3.).min(3.),
                            if active { ink } else { ink.alpha(0.56) },
                        );
                        continue;
                    }
                    Metric::Events => {
                        p.line(
                            (xx, baseline),
                            (xx, yy),
                            if compact { 1.5 } else { 2. },
                            ink.alpha(0.45),
                        );
                        if !active {
                            dot(
                                p,
                                xx,
                                yy,
                                (cell * 0.24).clamp(1., if compact { 3.5 } else { 4.5 }),
                                ink,
                            );
                            continue;
                        }
                    }
                }
                if active {
                    dot(p, xx, yy, if compact { 6. } else { 9. }, color.alpha(0.14));
                    dot(p, xx, yy, 5., t.card);
                    dot(p, xx, yy, 3.5, color);
                } else {
                    dot(p, xx, yy, 3.5, color);
                    dot(p, xx, yy, 2., t.card);
                }
            }
            let Some(i) = hover else {
                return;
            };
            let date = report.start + Days::new(i as u64);
            let day = report
                .daily
                .binary_search_by_key(&date, |d| d.date)
                .ok()
                .map(|i| &report.daily[i]);
            let rows = [
                (Metric::Savings, "净节省 Token"),
                (Metric::Calls, "调用次数"),
                (Metric::Events, "本地事件"),
            ]
            .map(|(m, title)| (m, title, number(day.and_then(|d| m.daily(d)))));
            let width = rows
                .iter()
                .map(|(_, _, v)| p.measure(Font::ui(12.), v))
                .fold(52., f32::max)
                + 109.;
            let left = if x(i) <= w / 2. {
                (x(i) + 15.).min(w - width)
            } else {
                (x(i) - width - 15.).max(0.)
            };
            let top = 18.;
            let surface = if p.theme().is_dark() { t.nav } else { t.card };
            p.rounded(Rect::new(left, top + 3., width, 100.), 10., t.shadow);
            p.rounded(Rect::new(left, top, width, 100.), 10., t.line);
            p.rounded(Rect::new(left + 1., top + 1., width - 2., 98.), 9., surface);
            label(
                p,
                (left + 13., top + 16.),
                &date.to_string(),
                12.,
                t.dim,
                0.,
            );
            for (k, (m, title, amount)) in rows.iter().enumerate() {
                let yy = top + 39. + k as f32 * 21.;
                let color = if *m == metric { ink } else { t.body };
                label(p, (left + 13., yy), title, 12., color, 0.);
                label(p, (left + width - 13., yy), amount, 12., color, 1.);
            }
        });
}
pub(super) fn meter(ui: &mut Ui<'_>, t: Palette, color: Color, n: u128, max: u128) {
    ui.canvas(Sizing::FILL, 4.)
        .aria_label("相对大小")
        .paint(|p| {
            let (w, h) = p.size();
            p.rounded(Rect::new(0., 0., w, h), 2., t.nav);
            if n > 0 {
                p.rounded(
                    Rect::new(0., 0., (w * n as f32 / max as f32).max(1.), h),
                    2.,
                    color,
                );
            }
        });
}
