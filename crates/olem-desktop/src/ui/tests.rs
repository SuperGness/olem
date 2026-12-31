use super::*;
use chrono::Days;

mod clients;
use cpui::{App, Context, Offscreen, TitleBarInsets};
use olem_desktop::{
    manager::{Host, Program, Release, ReleaseCatalog, Settings},
    usage::{LocalOlemGain, Snapshot, Totals},
};
use std::sync::Arc;

struct Harness(Desktop);
impl App for Harness {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        self.0.draw(ui)
    }
}
fn fixture() -> Report {
    let mut r = Snapshot::default()
        .report(Period::default().range(None).unwrap())
        .unwrap();
    let totals = |n: i128| Totals {
        calls: Some(10),
        by_host: [
            ("claude".into(), 4),
            ("codex".into(), 3),
            ("agy".into(), 1),
            ("dsh".into(), 1),
            ("pi".into(), 1),
        ]
        .into(),
        savings_coverage: Coverage::Complete,
        calls_coverage: Coverage::Complete,
        net_saved_tokens: Some(n),
        ..Default::default()
    };
    r.daily = (0..=(r.end - r.start).num_days() as u64)
        .map(|d| Day {
            date: r.start + Days::new(d),
            unassigned_calls: 0,
            totals: Totals {
                calls: Some([62, 96, 38, 104, 72, 120, 68][d as usize]),
                local: Some(LocalOlemGain {
                    event_count: 40 + (d * 37 % 90) as usize,
                    ..Default::default()
                }),
                ..totals(5900 + ((d * 2373 + d * d * 93) % 8300) as i128)
            },
        })
        .collect();
    let total = r
        .daily
        .iter()
        .map(|d| d.totals.net_saved_tokens.unwrap())
        .sum::<i128>();
    r.tools = [
        ("olem_explore", 298, Some(total - 42366)),
        ("olem_verify", 105, Some(42366)),
        ("olem_apply", 80, None),
        ("olem_impact", 48, None),
        ("olem_code_mode", 18, None),
        ("olem_exec", 11, None),
    ]
    .into_iter()
    .map(|(name, n, saved)| olem_desktop::usage::ToolUsage {
        name: name.into(),
        calls: Some(n),
        net_saved_tokens: saved,
        net_saved_bytes: saved.map(|x| x * 4),
        by_host: Default::default(),
    })
    .collect();
    r.totals = totals(total);
    r.totals.calls = Some(560);
    for v in r.totals.by_host.values_mut() {
        *v *= 56
    }
    r.hosts = r
        .totals
        .by_host
        .iter()
        .map(|(host, &n)| olem_desktop::usage::HostUsage {
            host: host.clone(),
            unassigned: 0,
            calls: Some(n),
            share: Some(n as f64 / 560.),
            coverage: Coverage::Complete,
            files_read: 1,
            files_unavailable: 0,
            malformed: 0,
            missing_timestamp: 0,
            missing_workspace: 0,
        })
        .collect();
    r.totals.local = Some(LocalOlemGain {
        event_count: r
            .daily
            .iter()
            .map(|day| day.totals.local.as_ref().unwrap().event_count)
            .sum(),
        redaction_count: 28,
        duplicate_read_saved_bytes: 180_420,
        log_saved_bytes: 136_296,
        expanded_log_bytes: 41_260,
        spill_read_bytes: 9_872,
        net_saved_bytes: total * 4,
        ..Default::default()
    });
    r.previous = Some(totals(115000));
    r
}
fn save(target: &Offscreen, name: &str, w: u32, h: u32) {
    let Some(dir) = std::env::var_os("OLEM_DESKTOP_RENDER_DIR") else {
        return;
    };
    let img = target.snapshot();
    let file =
        std::fs::File::create(std::path::PathBuf::from(dir).join(format!("{name}.png"))).unwrap();
    let mut png = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    png.set_color(png::ColorType::Rgb);
    png.set_depth(png::BitDepth::Eight);
    let rgb: Vec<_> = img
        .pixels
        .iter()
        .flat_map(|&v| [(v >> 16) as u8, (v >> 8) as u8, v as u8])
        .collect();
    png.write_header().unwrap().write_image_data(&rgb).unwrap();
}
fn click(
    ctx: &mut Context,
    target: &mut Offscreen,
    app: &mut Harness,
    at: (f32, f32),
) -> cpui::FrameOutput {
    ctx.input.pointer = Some(at);
    ctx.frame(target, app);
    ctx.input.pressed = true;
    ctx.frame(target, app);
    ctx.input.released = true;
    let output = ctx.frame(target, app);
    ctx.frame(target, app);
    output
}
fn center(ctx: &Context, text: &str) -> (f32, f32) {
    let tree = ctx.accessibility();
    let bounds = tree
        .nodes
        .iter()
        .find_map(|(_, node)| {
            (node.label() == Some(text) || node.value() == Some(text))
                .then(|| node.bounds())
                .flatten()
        })
        .unwrap_or_else(|| panic!("找不到控件 {text}"));
    (
        (bounds.x0 + bounds.x1) as f32 / 2.,
        (bounds.y0 + bounds.y1) as f32 / 2.,
    )
}
fn populate(d: &mut Desktop) {
    d.overview = Some(Arc::new(fixture()));
    d.report = d.overview.clone();
    d.today = Some(11_842);
    d.history_bytes = Some(Ok(1_500_000));
    d.state.active = Some("0.1.16".into());
    d.state.binary = "/temp/.local/bin/olem".into();
    d.state.local.push(Program {
        version: "0.1.16".into(),
        path: d.state.binary.clone(),
        source: "GitHub Releases".into(),
    });
    d.updates.limit = olem_desktop::release_api::RELEASES_PER_PAGE;
    d.updates.catalog = Some(ReleaseCatalog {
        entries: vec![Release {
            version: "0.1.16".into(),
            prerelease: false,
            published_at: None,
            notes: None,
        }],
        next_offset: None,
    });
    for (id, name, version) in [
        ("claude", "Claude Code", "2.1.346"),
        ("codex", "Codex CLI", "0.177.4"),
        ("agy", "Google Antigravity", "2.43.0"),
        ("dsh", "DeepSeek Harness", "0.3.0-rc.3"),
        ("pi", "Pi Coding Agent", "1.9.0"),
    ] {
        d.state.hosts.push(Host {
            id,
            name,
            detected: true,
            configured: id != "pi",
            magpie: id == "claude",
            magpie_project: false,
            read_only: id == "claude",
            settings: Settings::default(),
            installation: Some(olem_desktop::manager::HostInstallation {
                path: PathBuf::from("/temp/bin").join(id),
                version: Ok(version.into()),
            }),
            olem_version: (id != "pi").then(|| "0.1.16".into()),
            command: None,
            issues: Vec::new(),
            conflicts: Default::default(),
        })
    }
}

#[test]
fn health_summarizes_conflicting_plugins_and_failed_checks() {
    use olem_desktop::manager::Diagnostic;
    use olem_host::{ConflictSeverity, DetectedConflict};

    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Health;
    let t = Palette::new(false);
    assert_eq!(app.0.health_status(t).2, "配置正常");
    app.0.state.diagnostics = vec![
        Diagnostic {
            label: "终端命令",
            result: Ok("与所选 CLI 路径一致".into()),
        },
        Diagnostic {
            label: "守护进程",
            result: Err("守护进程检查超时，请稍后重试".into()),
        },
    ];
    assert_eq!(app.0.health_status(t).2, "1 项需关注");
    for h in &mut app.0.state.hosts {
        h.configured = matches!(h.id, "agy" | "dsh");
        if h.configured {
            h.command = Some(app.0.state.binary.clone());
        }
        if h.id == "agy" {
            for (plugin_id, kind, path) in [
                ("agy-fast", "agy_plugin", "antigravity/plugins/agy-fast"),
                ("codegraph", "mcp_server", "antigravity/mcp_config.json"),
                ("codegraph", "managed_rule", "GEMINI.md"),
            ] {
                h.conflicts
                    .entry(plugin_id)
                    .or_default()
                    .push(DetectedConflict {
                        host: h.id,
                        plugin_id,
                        scope: "global",
                        server_key: None,
                        severity: ConflictSeverity::HardConflict,
                        config_path: PathBuf::from("/temp/.gemini").join(path),
                        kind,
                        estimated_turn1_tokens: 0,
                        summary: String::new(),
                    });
            }
        }
    }
    assert_eq!(app.0.health_status(t).2, "3 项需关注");
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "HealthFailed", 1440, 1600);
    app.0.state.diagnostics[1].result = Ok("已检查 3 个工作树，1 个守护进程正在运行".into());
    assert_eq!(app.0.health_status(t).2, "2 项插件冲突");
    ctx.frame(&mut target, &mut app);
    save(&target, "HealthConflicts", 1440, 1600);
    ctx.set_system_dark(true);
    let mut narrow = Offscreen::new(640., 600., 2.).unwrap();
    for _ in 0..24 {
        ctx.frame(&mut narrow, &mut app);
    }
    assert!(ctx.theme().is_dark());
    save(&narrow, "HealthDark", 1280, 1200);
    click(&mut ctx, &mut narrow, &mut app, (560., 200.));
    assert_eq!(app.0.page, Page::Hosts);
}

#[test]
fn desktop_pages_render_and_navigate() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "Fresh", 720, 800);
    let at = center(&ctx, "选择版本");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.page, Page::Versions);
    populate(&mut app.0);
    for page in [
        Page::Home,
        Page::Usage,
        Page::Hosts,
        Page::Versions,
        Page::Health,
        Page::Preferences,
    ] {
        app.0.page = page;
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((430., 560.));
        ctx.frame(&mut target, &mut app);
        save(&target, &format!("{page:?}"), 720, 800);
        if page == Page::Hosts {
            let tree = ctx.accessibility();
            let labels: Vec<_> = tree.nodes.iter().filter_map(|(_, n)| n.value()).collect();
            for version in ["v2.1.346", "v0.177.4", "v2.43.0", "v0.3.0-rc.3", "v1.9.0"] {
                assert!(
                    labels.contains(&version),
                    "{version} missing from {labels:?}"
                );
            }
            assert!(!labels.contains(&"v0.1.16"));
            assert!(
                tree.nodes
                    .iter()
                    .all(|(_, n)| n.label() != Some("一键接入"))
            );
        }
    }
    let mut tall = Offscreen::new(720., 1560., 1.).unwrap();
    app.0.page = Page::Usage;
    for _ in 0..2 {
        ctx.frame(&mut tall, &mut app);
    }
    save(&tall, "UsageFull", 720, 1560);

    app.0.page = Page::Home;
    ctx.frame(&mut target, &mut app);
    let at = center(&ctx, "Olem CLI");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.page, Page::Versions);
    click(&mut ctx, &mut target, &mut app, (41., 30.));
    assert_eq!(app.0.page, Page::Home);
    let at = center(&ctx, "健康状态");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.page, Page::Health);
    ctx.input.keys.push(Key::Escape);
    ctx.frame(&mut target, &mut app);
    ctx.input.keys.clear();
    assert_eq!(app.0.page, Page::Home);
    ctx.frame(&mut target, &mut app);
    let at = center(&ctx, "Claude Code");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.page, Page::Hosts);
    ctx.input.back = true;
    ctx.frame(&mut target, &mut app);
    ctx.input.back = false;
    assert_eq!(app.0.page, Page::Home);
    ctx.frame(&mut target, &mut app);
    let at = center(&ctx, "明细");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.page, Page::Usage);
    ctx.input.shortcuts.push(Shortcut::command(','));
    ctx.frame(&mut target, &mut app);
    ctx.input.shortcuts.clear();
    assert_eq!(app.0.page, Page::Preferences);
    ctx.input.shortcuts.push(Shortcut::command('['));
    ctx.frame(&mut target, &mut app);
    ctx.input.shortcuts.clear();
    assert_eq!(app.0.page, Page::Home);

    ctx.input.pointer = None;
    ctx.set_system_dark(true);
    ctx.set_title_bar_insets(TitleBarInsets::new(78., 0., 28.));
    app.0.state.hosts[1]
        .issues
        .push("钩子指向的程序不存在".into());
    let mut target = Offscreen::new(640., 600., 2.).unwrap();
    for _ in 0..24 {
        ctx.frame(&mut target, &mut app);
    }
    assert!(ctx.theme().is_dark());
    save(&target, "Dark", 1280, 1200);
    assert!(
        target
            .snapshot()
            .pixels
            .iter()
            .any(|&v| v & 0xffffff == 0x191916)
    );
    for (page, name) in [(Page::Hosts, "DarkHosts"), (Page::Usage, "DarkUsage")] {
        app.0.page = page;
        app.0.period = Period::Custom;
        let report = app.0.report.as_ref().unwrap();
        let date = |d: chrono::NaiveDate| {
            use chrono::Datelike;
            cpui::Date::new(d.year(), d.month() as u8, d.day() as u8)
        };
        app.0.custom = date(report.start).zip(date(report.end));
        for _ in 0..2 {
            ctx.frame(&mut target, &mut app);
        }
        save(&target, name, 1280, 1200);
    }
    app.0.page = Page::Home;
    app.0.overview = Some(Arc::new(
        Snapshot::default()
            .report(Period::Week.range(None).unwrap())
            .unwrap(),
    ));
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "Empty", 1280, 1200);
    center(&ctx, "这段时间还没有用量记录");
}
#[test]
fn home_shows_a_week_and_connected_hosts_then_offers_detected_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    assert!(app.0.period == Period::Week);
    assert_eq!(app.0.overview.as_ref().unwrap().daily.len(), 7);
    for h in &mut app.0.state.hosts {
        h.configured = matches!(h.id, "agy" | "dsh");
        h.magpie = false;
        h.read_only = false;
        h.detected = h.id != "pi";
    }
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "HomeTwoHosts", 720, 800);
    let tree = ctx.accessibility();
    assert!(
        tree.nodes
            .iter()
            .all(|(_, n)| !matches!(n.label(), Some("一键接入" | "统计周期")))
    );
    let before = target.snapshot().pixels.clone();
    app.0.period = Period::Month;
    app.0.report = Some(Arc::new(
        Snapshot::default()
            .report(Period::Month.range(None).unwrap())
            .unwrap(),
    ));
    ctx.frame(&mut target, &mut app);
    assert!(target.snapshot().pixels == before);
    let is_host = |s: &str| app.0.state.hosts.iter().any(|h| reports::host(h.id) == s);
    let labels: Vec<_> = tree
        .nodes
        .iter()
        .flat_map(|(_, n)| [n.label(), n.value()])
        .flatten()
        .filter(|s| is_host(s) || *s == "接入宿主")
        .collect();
    assert_eq!(labels, ["接入宿主", "Antigravity", "DeepSeek Harness"]);
    let (_, button) = tree
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some("接入宿主"))
        .unwrap();
    let add = button.bounds().unwrap();
    let point = ((add.x0 + add.x1) as f32 / 2., (add.y0 + add.y1) as f32 / 2.);
    click(&mut ctx, &mut target, &mut app, point);
    save(&target, "ConnectMenu", 720, 800);
    let menu = ctx.accessibility();
    let choices: Vec<_> = menu
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label())
        .filter(|s| matches!(*s, "Claude Code" | "Codex" | "Pi"))
        .collect();
    assert_eq!(choices, ["Claude Code", "Codex"]);
    assert_eq!(app.0.page, Page::Home);
}
#[test]
fn dashboard_switches_metrics_without_reloading() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(640., 760., 1.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    let at = center(&ctx, "Olem 调用次数");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.trend_metric, Metric::Calls);
    ctx.input.pointer = Some((382., 270.));
    let start = std::time::Instant::now();
    for ms in [0, 100, 200, 300] {
        ctx.input.time = Some(start + Duration::from_millis(ms));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "Calls", 640, 760);
    let at = center(&ctx, "517");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.trend_metric, Metric::Events);
    ctx.input.pointer = None;
    ctx.frame(&mut target, &mut app);
    save(&target, "Events", 640, 760);
    let at = center(&ctx, "预估净节省");
    click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(app.0.trend_metric, Metric::Savings);
    assert!(app.0.notice.is_none());
}

#[test]
fn dashboard_keeps_large_savings_beside_the_chart() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    let report = Arc::make_mut(app.0.overview.as_mut().unwrap());
    report.previous = None;
    for day in &mut report.daily {
        *day.totals.net_saved_tokens.as_mut().unwrap() *= -10_000;
    }
    report.totals.net_saved_tokens = Some(-663_960_000);
    for (width, metric, name) in [
        (640, Metric::Calls, "LargeCompact"),
        (980, Metric::Savings, "LargeMain"),
    ] {
        app.0.trend_metric = metric;
        let mut ctx = Context::new(Theme::light());
        let mut target = Offscreen::new(width as f32, 760., 1.).unwrap();
        for _ in 0..2 {
            ctx.frame(&mut target, &mut app);
        }
        save(&target, name, width, 760);
        let tree = ctx.accessibility();
        let bounds = |text: &str| {
            tree.nodes
                .iter()
                .find(|(_, node)| node.value() == Some(text) || node.label() == Some(text))
                .unwrap()
                .1
                .bounds()
                .unwrap()
        };
        let amount = bounds("-663,960,000");
        let unit = bounds("Token");
        assert!(amount.x1 - amount.x0 >= 100.);
        assert!(amount.x1 <= unit.x0);
        assert!(unit.x1 <= bounds("每日净节省 · Token").x0);
    }
}

#[test]
fn trend_distinguishes_negative_zero_and_missing_days_at_minimum_width() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Usage;
    let mut target = Offscreen::new(640., 600., 1.).unwrap();
    for (period, days, name) in [
        (Period::Today, 1, "SingleDay"),
        (Period::Week, 7, "SignedWeek"),
        (Period::Month, 30, "SignedMonth"),
        (Period::All, 64, "LongTrend"),
    ] {
        let mut r = Snapshot::default()
            .report(Period::Week.range(None).unwrap())
            .unwrap();
        r.start = r.end - Days::new(days - 1);
        r.daily = (0..days)
            .filter(|i| i % 11 != 2)
            .map(|i| Day {
                date: r.start + Days::new(i),
                totals: Totals {
                    net_saved_tokens: Some([-920, 0, 310, 780, -320, 460, 1150][i as usize % 7]),
                    ..Default::default()
                },
                unassigned_calls: 0,
            })
            .collect();
        r.totals.net_saved_tokens = Some(
            r.daily
                .iter()
                .filter_map(|d| d.totals.net_saved_tokens)
                .sum(),
        );
        let mut ctx = Context::new(Theme::light());
        app.0.period = period;
        app.0.report = Some(Arc::new(r));
        for _ in 0..2 {
            ctx.frame(&mut target, &mut app);
        }
        save(&target, name, 640, 600);
        if days == 7 {
            let with_zero = target.snapshot().pixels.clone();
            let r = Arc::make_mut(app.0.report.as_mut().unwrap());
            r.daily[1].totals.net_saved_tokens = None;
            ctx.frame(&mut target, &mut app);
            assert!(with_zero != target.snapshot().pixels);
        }
    }
}

#[test]
fn usage_aligns_single_host_with_savings_and_shows_tools_next() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Usage;
    let report = Arc::make_mut(app.0.report.as_mut().unwrap());
    report.hosts.retain(|h| h.host == "agy");
    report.hosts[0].calls = report.totals.calls;
    report.hosts[0].share = Some(1.);
    report.totals.by_host = [("agy".into(), report.totals.calls.unwrap())].into();
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 1100., 1.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "UsageSingleHost", 720, 1100);
    let hosts = center(&ctx, "宿主调用占比");
    let savings = center(&ctx, "本地节省构成");
    assert!((hosts.1 - savings.1).abs() < 1.);
    assert!(center(&ctx, "工具使用情况").1 > savings.1);
    assert!(ctx.accessibility().nodes.iter().all(|(_, node)| {
        node.value() != Some("项目排行") && node.label() != Some("项目排行")
    }));
}

#[test]
fn usage_hides_hosts_without_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Usage;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 1560., 1.).unwrap();
    let mut render = |app: &mut Harness, report: &Report, name: &str| {
        app.0.report = Some(Arc::new(report.clone()));
        for _ in 0..2 {
            ctx.frame(&mut target, app);
        }
        save(&target, name, 720, 1560);
        target.snapshot().pixels.clone()
    };
    let mut report = fixture();
    let full = render(&mut app, &report, "UsageHosts");
    report.totals.by_host.remove("claude");
    report.totals.by_host.remove("pi");
    report.totals.calls = Some(280);
    report
        .hosts
        .retain(|h| report.totals.by_host.contains_key(&h.host));
    for h in &mut report.hosts {
        h.share = h.calls.map(|n| n as f64 / 280.);
    }
    let trimmed = render(&mut app, &report, "UsageTrimmed");
    assert!(full != trimmed);

    report.totals.by_host.insert("pi".into(), 0);
    report.hosts.push(olem_desktop::usage::HostUsage {
        host: "pi".into(),
        calls: Some(0),
        share: Some(0.),
        ..report.hosts[0].clone()
    });
    assert!(trimmed == render(&mut app, &report, "UsageTrimmed"));

    report.hosts.clear();
    report.totals.by_host.clear();
    report.totals.calls = None;
    assert!(trimmed != render(&mut app, &report, "UsageNoHosts"));
}
#[test]
fn refresh_spins_then_confirms_for_one_second() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    let start = std::time::Instant::now();
    let mut frame = |app: &mut Harness, ms: u64, name: &str| {
        ctx.input.time = Some(start + Duration::from_millis(ms));
        let out = ctx.frame(&mut target, app);
        save(&target, name, 720, 800);
        out
    };
    let idle = frame(&mut app, 0, "RefreshIdle");
    assert!(!idle.repaint);

    app.0.busy = Some("正在检测本机程序和全局配置");
    app.0.loading = true;
    app.0.job = Some(Action::Scan);
    app.0.progress = Progress::Running;
    assert!(frame(&mut app, 100, "Refreshing").repaint);
    assert_eq!(app.0.progress, Progress::Running);
    app.0.busy = None;
    assert!(frame(&mut app, 200, "Refreshing").repaint);
    assert_eq!(app.0.progress, Progress::Running);

    app.0.loading = false;
    let done = frame(&mut app, 300, "Refreshed");
    assert_eq!(app.0.progress, Progress::Done(Duration::from_millis(1300)));
    assert_eq!(done.wake, Some(start + Duration::from_millis(1300)));
    frame(&mut app, 1200, "Refreshed");
    assert!(matches!(app.0.progress, Progress::Done(_)));
    frame(&mut app, 1300, "RefreshIdle");
    assert_eq!(app.0.progress, Progress::Idle);

    app.0.progress = Progress::Running;
    app.0.error("统计读取失败。");
    frame(&mut app, 1400, "RefreshFailed");
    assert_eq!(app.0.progress, Progress::Idle);
}
#[test]
fn download_progress_at_minimum_window_size() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.job = Some(Action::Download("0.2.0".into()));
    app.0.busy = Some("正在下载并校验程序");
    app.0.progress = Progress::Running;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(640., 600., 1.).unwrap();
    for (page, total) in [(Page::Versions, Some(19_366_701)), (Page::Home, None)] {
        app.0.page = page;
        app.0.download = Some(DownloadProgress::Receiving {
            received: 12_000_000,
            total,
        });
        ctx.frame(&mut target, &mut app);
        save(&target, &format!("Download{page:?}"), 640, 600);
    }
}

#[test]
fn actions_report_progress_without_moving_the_page() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.updates.catalog.as_mut().unwrap().entries.insert(
        0,
        Release {
            version: "0.1.17".into(),
            prerelease: false,
            published_at: None,
            notes: None,
        },
    );
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    let start = std::time::Instant::now();
    // 取卡片左边缘内侧的一列像素，卡片上下移动时这一列会变化。
    let mut frame = |app: &mut Harness, ms: u64, name: &str| {
        ctx.input.time = Some(start + Duration::from_millis(ms));
        let out = ctx.frame(&mut target, app);
        save(&target, name, 720, 800);
        let edge: Vec<u32> = target
            .snapshot()
            .pixels
            .iter()
            .skip(26)
            .step_by(720)
            .copied()
            .collect();
        (out, edge)
    };
    let connect = |id| Action::Host(id, Some(Settings::default()));
    let apply = "正在检查并应用全局配置";
    let cases = [
        ("HomeConnect", Page::Home, connect("pi"), apply),
        ("HostsConnect", Page::Hosts, connect("pi"), apply),
        ("HostsReconnect", Page::Hosts, connect("codex"), apply),
        ("HostsUnlink", Page::Hosts, Action::Host("agy", None), apply),
        (
            "VersionsDownload",
            Page::Versions,
            Action::Download("0.1.17".into()),
            "正在下载并校验程序",
        ),
        (
            "HealthDiagnostics",
            Page::Health,
            Action::Diagnostics,
            "正在检查终端、宿主和守护进程",
        ),
    ];
    let mut ms = 0;
    for (name, page, action, label) in cases {
        app.0.page = page;
        frame(&mut app, ms, name);
        let (idle, before) = frame(&mut app, ms, name);
        assert!(!idle.repaint, "{name}");
        assert!(before.iter().any(|&v| v != before[0]), "{name}");

        app.0.busy = Some(label);
        if matches!(action, Action::Download(_)) {
            app.0.download = Some(DownloadProgress::Receiving {
                received: 4_000_000,
                total: Some(9_366_701),
            });
        }
        app.0.job = Some(action);
        app.0.progress = Progress::Running;
        let (busy, during) = frame(&mut app, ms + 100, &format!("{name}Busy"));
        assert!(busy.repaint, "{name}");
        assert!(before == during, "{name} 执行时页面发生了移动");

        app.0.busy = None;
        app.0.download = None;
        let (done, after) = frame(&mut app, ms + 200, &format!("{name}Done"));
        let until = Duration::from_millis(ms + 1200);
        assert_eq!(app.0.progress, Progress::Done(until), "{name}");
        assert_eq!(done.wake, Some(start + until), "{name}");
        assert!(before == after, "{name} 完成时页面发生了移动");

        let (_, restored) = frame(&mut app, ms + 1200, name);
        assert_eq!(app.0.progress, Progress::Idle, "{name}");
        assert!(before == restored, "{name}");
        ms += 2000;
    }

    app.0.page = Page::Versions;
    frame(&mut app, ms, "VersionsReleases");
    let (idle, before) = frame(&mut app, ms, "VersionsReleases");
    assert!(!idle.repaint && before.iter().any(|&v| v != before[0]));
    app.0.updates.pending = Some(crate::releases::Request::Check);
    app.0.updates.progress = Progress::Running;
    let (busy, during) = frame(&mut app, ms + 100, "VersionsReleasesBusy");
    assert!(busy.repaint && before == during);
    app.0.updates.pending = None;
    let (done, after) = frame(&mut app, ms + 200, "VersionsReleasesDone");
    let until = Duration::from_millis(ms + 1200);
    assert_eq!(app.0.updates.progress, Progress::Done(until));
    assert_eq!(done.wake, Some(start + until));
    assert!(before == after);
    let (_, restored) = frame(&mut app, ms + 1200, "VersionsReleases");
    assert_eq!(app.0.updates.progress, Progress::Idle);
    assert!(before == restored);
    ms += 2000;

    app.0.page = Page::Health;
    app.0.busy = Some(apply);
    app.0.progress = Progress::Running;
    frame(&mut app, ms, "HealthDiagnostics");
    app.0.busy = None;
    app.0.confirm(Confirmation::Remove("0.1.15".into()));
    frame(&mut app, ms + 100, "HealthDiagnostics");
    assert_eq!(app.0.progress, Progress::Idle);

    let path = |s: &str| std::path::PathBuf::from(s);
    assert!(connect("pi").same(&Action::Host("pi", Some(Settings::default()))));
    assert!(!connect("pi").same(&Action::Host("pi", None)));
    assert!(!connect("pi").same(&connect("codex")));
    assert!(Action::Import(path("a")).same(&Action::Import(path("b"))));
    assert!(!Action::Use(path("a")).same(&Action::Use(path("b"))));
}
#[test]
fn versions_show_five_filter_by_tag_and_open_notes_without_installing() {
    let markdown = "自 `v0.1.16` 以来共包含 **3** 项变更：\n\n\
        ## 🚀 新特性\n\n\
        - **改进版本管理**：支持按版本号查询和查看更新说明。([`0123456`](https://github.com/SuperGness/olem/commit/0123456789abcdef0123456789abcdef01234567))\n\
        - 支持在 `olem update` 中查看可用版本。\n\n\
        ## 🐛 问题修复\n\n\
        - 优化网络不可用时的提示。\n\n\
        ---\n\n\
        ### 📥 安装与升级\n\n\
        ```bash\n# 已安装用户一键自升级\nolem update\n```\n\n\
        **完整变更对比**: https://github.com/SuperGness/olem/compare/v0.1.16...v0.1.17\n";
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.updates.catalog = Some(ReleaseCatalog {
        entries: (11..=18)
            .rev()
            .map(|n| Release {
                version: if n == 18 {
                    "0.1.18-rc.1".into()
                } else {
                    format!("0.1.{n}")
                },
                prerelease: n == 18,
                published_at: Some(format!("2026-12-{:02}T00:00:00Z", n + 6)),
                notes: (n == 17).then(|| markdown.to_owned()),
            })
            .collect(),
        next_offset: None,
    });
    app.0.updates.checked_at = Some(chrono::Utc::now());
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.).unwrap();
    let labels = |ctx: &Context| {
        ctx.accessibility()
            .nodes
            .iter()
            .flat_map(|(_, n)| [n.label(), n.value()])
            .flatten()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    assert!(labels(&ctx).iter().any(|s| s == "可升级 v0.1.17"));
    save(&target, "HomeUpgrade", 1440, 1600);
    app.0.page = Page::Versions;
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "OfficialVersions", 1440, 1600);
    let list = labels(&ctx);
    assert_eq!(list.iter().filter(|s| s.starts_with("查看 v")).count(), 5);
    assert!(list.iter().any(|s| s == "加载更多"));
    assert!(!list.iter().any(|s| s == "v0.1.12"));
    let at = center(&ctx, "查看 v0.1.17 更新内容");
    click(&mut ctx, &mut target, &mut app, at);
    let (release, _) = app.0.updates.notes.as_ref().unwrap();
    assert_eq!(release.version, "0.1.17");
    assert_eq!(release.notes.as_deref(), Some(markdown));
    assert!(app.0.job.is_none() && app.0.dialog.is_none());
    let start = std::time::Instant::now();
    for frame in 1..=16 {
        ctx.input.time = Some(start + Duration::from_millis(frame * 16));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "ReleaseNotes", 1440, 1600);
    let shown = labels(&ctx);
    assert!(shown.iter().any(|s| s == "🚀 新特性"));
    assert!(
        shown
            .iter()
            .any(|s| s == "自 v0.1.16 以来共包含 3 项变更：")
    );
    assert!(
        shown
            .iter()
            .any(|s| s == "改进版本管理：支持按版本号查询和查看更新说明。(0123456)")
    );
    assert!(shown.iter().any(|s| s == "0123456"));
    assert!(
        shown
            .iter()
            .any(|s| s == "# 已安装用户一键自升级\nolem update")
    );
    let at = center(&ctx, "复制内容");
    let copied = click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(copied.clipboard.as_deref(), Some(markdown));
    ctx.input.keys.push(Key::Escape);
    ctx.frame(&mut target, &mut app);
    ctx.input.keys.clear();
    assert_eq!(app.0.page, Page::Versions);
    assert!(app.0.updates.notes.is_none());
    ctx.input.time = Some(start + Duration::from_secs(1));
    ctx.frame(&mut target, &mut app);
    let at = center(&ctx, "搜索版本号");
    click(&mut ctx, &mut target, &mut app, at);
    ctx.input.text = "v0.1.12".into();
    ctx.frame(&mut target, &mut app);
    ctx.input.text.clear();
    ctx.frame(&mut target, &mut app);
    assert_eq!(app.0.updates.query, "v0.1.12");
    let list = labels(&ctx);
    assert!(list.iter().any(|s| s == "查看 v0.1.12 更新内容"));
    assert!(!list.iter().any(|s| s == "最新稳定版"));
    assert!(app.0.updates.pending.is_none());
    save(&target, "VersionSearch", 1440, 1600);
    app.0.updates.query.clear();
    ctx.set_system_dark(true);
    let mut small = Offscreen::new(640., 800., 2.).unwrap();
    for frame in 1..=20 {
        ctx.input.time = Some(start + Duration::from_millis(1000 + frame * 20));
        ctx.frame(&mut small, &mut app);
    }
    save(&small, "VersionsDark", 1280, 1600);
}

#[test]
#[ignore = "reads the public release service without downloading any binaries"]
fn published_release_notes_render() -> anyhow::Result<()> {
    use olem_cli::update::SemVer;
    use olem_desktop::release_api::RELEASES_PER_PAGE;
    let tmp = tempfile::tempdir()?;
    let mut app = Harness(Desktop::new(tmp.path().into())?);
    populate(&mut app.0);
    let catalog = ReleaseCatalog::default().load(RELEASES_PER_PAGE)?;
    let stable = catalog.latest_stable().unwrap();
    let by_tag = Release::lookup(&SemVer::parse(&stable.version)?)?;
    assert_eq!(stable, &by_tag);
    assert!(!by_tag.notes.as_deref().unwrap().trim().is_empty());
    app.0.updates.catalog = Some(catalog);
    app.0.updates.checked_at = Some(chrono::Utc::now());
    app.0.page = Page::Versions;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.)?;
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "OfficialLive", 1440, 1600);
    let tree = ctx.accessibility();
    let label = format!("查看 v{} 更新内容", by_tag.version);
    let (_, button) = tree
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some(label.as_str()))
        .unwrap();
    let b = button.bounds().unwrap();
    click(
        &mut ctx,
        &mut target,
        &mut app,
        ((b.x0 + b.x1) as f32 / 2., (b.y0 + b.y1) as f32 / 2.),
    );
    let start = std::time::Instant::now();
    for frame in 1..=16 {
        ctx.input.time = Some(start + Duration::from_millis(frame * 16));
        ctx.frame(&mut target, &mut app);
    }
    let (opened, _) = app.0.updates.notes.as_ref().unwrap();
    assert_eq!(opened, &by_tag);
    save(&target, "ReleaseNotesLive", 1440, 1600);
    ctx.set_system_dark(true);
    ctx.input.pointer = Some((360., 400.));
    ctx.input.scroll = 5000.;
    for frame in 17..=36 {
        ctx.input.time = Some(start + Duration::from_millis(frame * 16));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "ReleaseNotesLiveDark", 1440, 1600);
    Ok(())
}

#[test]
fn host_settings_edit_a_draft_until_saved() {
    use olem_desktop::manager::{OlemMode, RulePolicy};

    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Hosts;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.).unwrap();
    let start = std::time::Instant::now();
    let settle = |ctx: &mut Context, target: &mut Offscreen, app: &mut Harness, ms: u64| {
        ctx.input.time = Some(start + Duration::from_millis(ms));
        for _ in 0..3 {
            ctx.frame(target, app);
        }
    };
    app.0.editing = Some(HostDraft::Direct("dsh", Settings::default()));
    settle(&mut ctx, &mut target, &mut app, 0);
    save(&target, "HostSettings", 1440, 1600);
    let labels: Vec<_> = ctx
        .accessibility()
        .nodes
        .iter()
        .flat_map(|(_, n)| [n.label(), n.value()])
        .flatten()
        .map(str::to_owned)
        .collect();
    assert!(labels.iter().any(|s| s == "工作流规则"));
    assert!(labels.iter().all(|s| s != "命令改写"));

    app.0.editing = Some(HostDraft::Direct("pi", Settings::default()));
    settle(&mut ctx, &mut target, &mut app, 1000);
    save(&target, "HostSettingsRewrite", 1440, 1600);
    for (i, label) in ["精简工具", "严格执行", "命令改写"].into_iter().enumerate() {
        let tree = ctx.accessibility();
        // 开关排在同名标题之后。
        let (_, node) = tree
            .nodes
            .iter()
            .rfind(|(_, n)| n.label() == Some(label))
            .unwrap();
        let b = node.bounds().unwrap();
        let point = ((b.x0 + b.x1) as f32 / 2., (b.y0 + b.y1) as f32 / 2.);
        ctx.input.time = Some(start + Duration::from_millis(2000 + i as u64 * 1000));
        click(&mut ctx, &mut target, &mut app, point);
    }
    let changed = Settings {
        mode: OlemMode::Lite,
        rules: RulePolicy::Strict,
        rewrite: true,
    };
    assert!(matches!(app.0.editing, Some(HostDraft::Direct("pi", s)) if s == changed));
    assert_eq!(app.0.state.hosts[4].settings, Settings::default());
    ctx.input.pointer = None;
    settle(&mut ctx, &mut target, &mut app, 6000);
    save(&target, "HostSettingsChanged", 1440, 1600);

    ctx.set_system_dark(true);
    for i in 0..24 {
        ctx.input.time = Some(start + Duration::from_millis(7000 + i * 100));
        ctx.frame(&mut target, &mut app);
    }
    assert!(ctx.theme().is_dark());
    save(&target, "HostSettingsDark", 1440, 1600);
}
#[test]
fn export_preserves_filter_dates_and_missing_values() {
    let mut report = fixture();
    report.tools[0].net_saved_tokens = None;
    report.tools[0].by_host = [("agy".into(), 142), ("dsh".into(), 2)].into();
    let s = reports::csv(&report);
    assert!(
        s.lines()
            .next()
            .unwrap()
            .ends_with("Antigravity,DeepSeek Harness")
    );
    assert!(s.lines().nth(1).unwrap().ends_with(",142,2"));
    assert!(s.contains(&format!(
        "{},{},\"olem_explore\",298,,",
        report.start, report.end
    )));
    assert!(!s.contains("工作树"));
    assert!(s.contains("\"olem_exec\",11,"));
    assert_eq!(s.lines().count(), 7);
}

#[test]
fn preferences_show_desktop_update_states_separately_from_cli() {
    use crate::desktop_update::{Event, tests::sample};
    use chrono::Utc;

    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Preferences;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.).unwrap();
    let mut render = |app: &mut Harness, name: &str, expected: &str, download: bool| {
        for _ in 0..2 {
            ctx.frame(&mut target, app);
        }
        save(&target, name, 1440, 1600);
        let tree = ctx.accessibility();
        let labels: Vec<_> = tree
            .nodes
            .iter()
            .flat_map(|(_, n)| [n.label(), n.value()])
            .flatten()
            .collect();
        assert!(labels.contains(&"检查客户端更新"));
        assert_eq!(labels.contains(&"下载安装包"), download);
        assert!(
            labels.iter().any(|label| label.contains(expected)),
            "{labels:?}"
        );
        assert!(app.0.updates.pending.is_none() && app.0.job.is_none());
    };
    render(&mut app, "DesktopIdle", env!("CARGO_PKG_VERSION"), false);
    assert!(!app.0.desktop_update.is_checking() && app.0.desktop_update.available().is_none());
    let (tx, _rx) = app.0.desktop_update.test_channel();
    app.0.desktop_update.request();
    assert!(!app.0.receive());
    render(&mut app, "DesktopChecking", "正在检查客户端更新", false);
    tx.send(Event::Error("无法连接更新服务".into())).unwrap();
    assert!(app.0.receive());
    render(&mut app, "DesktopFailed", "无法连接更新服务", false);
    app.0.desktop_update.request();
    tx.send(Event::Checked {
        release: None,
        checked_at: Utc::now(),
        warning: None,
    })
    .unwrap();
    assert!(app.0.receive());
    render(&mut app, "DesktopCurrent", "当前已是最新版本 · 上次检查", false);
    app.0.desktop_update.request();
    tx.send(Event::Checked {
        release: Some(sample()),
        checked_at: Utc::now(),
        warning: None,
    })
    .unwrap();
    assert!(app.0.receive());
    render(&mut app, "DesktopAvailable", "改进了宿主版本的显示。", true);
}

#[test]
fn home_shows_desktop_update_banner_details_dialog_and_dismiss() {
    use crate::desktop_update::{Event, tests::sample};
    use chrono::Utc;

    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    let release = sample();
    let (tx, _rx) = app.0.desktop_update.test_channel();
    tx.send(Event::Checked {
        release: Some(release.clone()),
        checked_at: Utc::now(),
        warning: None,
    })
    .unwrap();
    assert!(app.0.receive());
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.).unwrap();
    let labels = |ctx: &Context| -> Vec<String> {
        ctx.accessibility()
            .nodes
            .iter()
            .flat_map(|(_, n)| [n.label(), n.value()])
            .flatten()
            .map(str::to_owned)
            .collect()
    };
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "HomeDesktopUpdate", 1440, 1600);
    let shown = labels(&ctx);
    for text in [
        "Olem Desktop 有新版本",
        "v0.1.2",
        "查看详情",
        "下载更新",
        "暂不提示",
    ] {
        assert!(shown.iter().any(|s| s == text), "{text} missing: {shown:?}");
    }
    let at = center(&ctx, "查看详情");
    click(&mut ctx, &mut target, &mut app, at);
    assert!(app.0.desktop_update.notes_open);
    let start = std::time::Instant::now();
    for frame in 1..=16 {
        ctx.input.time = Some(start + Duration::from_millis(frame * 16));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "HomeDesktopUpdateDialog", 1440, 1600);
    let dialog_labels = labels(&ctx);
    assert!(dialog_labels.iter().any(|s| s.contains("改进了宿主版本的显示。")));
    let at = center(&ctx, "复制 SHA-256");
    let copied = click(&mut ctx, &mut target, &mut app, at);
    assert_eq!(copied.clipboard.as_deref(), Some(release.asset.sha256.as_str()));
    ctx.input.keys.push(Key::Escape);
    ctx.frame(&mut target, &mut app);
    ctx.input.keys.clear();
    assert!(!app.0.desktop_update.notes_open);
    assert_eq!(app.0.page, Page::Home);

    ctx.set_system_dark(true);
    let mut small = Offscreen::new(640., 600., 2.).unwrap();
    for frame in 1..=24 {
        ctx.input.time = Some(start + Duration::from_millis(500 + frame * 20));
        ctx.frame(&mut small, &mut app);
    }
    save(&small, "HomeDesktopUpdateDark", 1280, 1200);

    let at = center(&ctx, "暂不提示");
    click(&mut ctx, &mut small, &mut app, at);
    assert!(app.0.desktop_update.banner_release().is_none());
    assert!(!labels(&ctx).iter().any(|s| s == "Olem Desktop 有新版本"));
    app.0.page = Page::Preferences;
    for _ in 0..2 {
        ctx.frame(&mut small, &mut app);
    }
    let prefs = labels(&ctx);
    assert!(prefs.iter().any(|s| s.contains("可更新至 v0.1.2")));
    assert!(prefs.iter().any(|s| s == "下载安装包"));
}

#[test]
fn health_host_row_status_tags_align_horizontally_and_vertically() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.state.hosts.retain(|h| matches!(h.id, "agy" | "dsh"));
    for h in &mut app.0.state.hosts {
        h.configured = true;
        h.magpie = false;
        h.read_only = false;
        h.command = Some(PathBuf::from("/Users/kim/.local/bin/olem"));
    }
    app.0.page = Page::Health;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 2.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "HealthAligned", 1440, 1600);
    let tree = ctx.accessibility();
    let bounds_for = |text: &str| {
        let mut rects: Vec<_> = tree
            .nodes
            .iter()
            .filter(|(_, n)| n.value() == Some(text) || n.label() == Some(text))
            .map(|(_, n)| n.bounds().unwrap())
            .collect();
        rects.sort_by(|a, b| (a.y0 + a.y1).total_cmp(&(b.y0 + b.y1)));
        assert_eq!(rects.len(), 2, "expected 2 bounds for {text}: {rects:?}");
        rects
    };
    let mode_rects = bounds_for("已直连");
    let health_rects = bounds_for("未发现冲突");
    for (mode, health) in mode_rects.iter().zip(&health_rects) {
        let mode_cy = (mode.y0 + mode.y1) / 2.0;
        let health_cy = (health.y0 + health.y1) / 2.0;
        assert!(
            (mode_cy - health_cy).abs() <= 1.0,
            "vertical mismatch: mode={mode:?}, health={health:?}"
        );
        assert!(
            mode.x1 < health.x0 && (health.x0 - mode.x1) <= 24.0,
            "horizontal gap mismatch: mode={mode:?}, health={health:?}"
        );
    }
    assert!(
        (health_rects[0].x1 - health_rects[1].x1).abs() <= 1.0,
        "right edge mismatch: {health_rects:?}"
    );
    assert!(
        (mode_rects[0].x1 - mode_rects[1].x1).abs() <= 1.0,
        "mode tag right edge mismatch: {mode_rects:?}"
    );
    ctx.set_system_dark(true);
    let mut small = Offscreen::new(640., 600., 2.).unwrap();
    for _ in 0..24 {
        ctx.frame(&mut small, &mut app);
    }
    save(&small, "HealthAlignedDark", 1280, 1200);
}

#[test]
fn preferences_show_database_size_and_confirm_only_full_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = Harness(Desktop::new(tmp.path().into()).unwrap());
    populate(&mut app.0);
    app.0.page = Page::Preferences;
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(640., 600., 2.).unwrap();
    for _ in 0..2 {
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "PreferencesNarrow", 1280, 1200);
    let tree = ctx.accessibility();
    let labels: Vec<_> = tree
        .nodes
        .iter()
        .flat_map(|(_, n)| [n.label(), n.value()])
        .flatten()
        .collect();
    assert!(labels.contains(&"1.5 MB"));
    assert!(labels.contains(&"清除截至今天的本机用量统计，保留仓库数据和会话日志。"));
    assert!(!labels.contains(&"选择要清理的日期"));
    assert!(!labels.contains(&"清理所选日期"));
    let (_, button) = tree
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some("清理全部历史"))
        .unwrap();
    let b = button.bounds().unwrap();
    let point = ((b.x0 + b.x1) as f32 / 2., (b.y0 + b.y1) as f32 / 2.);
    click(&mut ctx, &mut target, &mut app, point);
    assert!(matches!(app.0.dialog, Some(Confirmation::ClearAll(_))));
    let start = std::time::Instant::now();
    for frame in 1..=16 {
        ctx.input.time = Some(start + Duration::from_millis(frame * 16));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "PreferencesConfirm", 1280, 1200);
}

#[test]
fn preferences_survive_reopening() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = Desktop::new(tmp.path().into()).unwrap();
    assert!(d.prefs.stay);
    d.prefs.stay = false;
    d.save();
    let loaded = Desktop::new(tmp.path().into()).unwrap();
    assert!(!loaded.prefs.stay);
    assert!(
        !std::fs::read_to_string(tmp.path().join("preferences.json"))
            .unwrap()
            .contains("dark")
    );
    assert_eq!(number(Some(-120034)), "-120,034");
}
