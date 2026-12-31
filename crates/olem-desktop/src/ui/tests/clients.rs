use super::*;
use olem_desktop::manager::HostInstallation;
use olem_host::installer::{
    GlobalHostPaths,
    managed::{Inventory, Operation, Options},
    mcp_config::ConfigFormat,
};
use std::{fs, path::Path};

fn inventory(root: &Path) -> Inventory {
    Inventory::load(&GlobalHostPaths::under_home(root)).unwrap()
}

fn app(root: &Path) -> Harness {
    let mut desktop = Desktop::new(root.into()).unwrap();
    populate(&mut desktop);
    let inventory = inventory(root);
    desktop.state.clients = inventory.statuses();
    desktop.state.specs = inventory.clients;
    desktop.state.supported = ["codebuddy", "kimi", "qoder", "custom"]
        .map(str::to_owned)
        .to_vec();
    for status in &mut desktop.state.clients {
        status.detected = false;
    }
    for host in &mut desktop.state.hosts {
        host.configured = true;
    }
    Harness(desktop)
}

fn labels(ctx: &Context) -> Vec<String> {
    ctx.accessibility()
        .nodes
        .iter()
        .flat_map(|(_, n)| [n.label(), n.value()])
        .flatten()
        .map(str::to_owned)
        .collect()
}

fn assert_products(shown: &[String]) {
    for name in ["CodeBuddy", "Kimi Code", "Qoder"] {
        let rows = shown
            .iter()
            .filter(|s| s.starts_with(name))
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(rows, [name], "{shown:?}");
    }
}

fn press(
    ctx: &mut Context,
    target: &mut Offscreen,
    app: &mut Harness,
    name: &str,
) -> cpui::FrameOutput {
    let tree = ctx.accessibility();
    let (_, button) = tree
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some(name))
        .unwrap_or_else(|| panic!("missing {name}: {:?}", labels(ctx)));
    let b = button.bounds().unwrap();
    click(
        ctx,
        target,
        app,
        ((b.x0 + b.x1) as f32 / 2., (b.y0 + b.y1) as f32 / 2.),
    )
}

fn press_settings(ctx: &mut Context, target: &mut Offscreen, app: &mut Harness, name: &str) {
    let tree = ctx.accessibility();
    let (_, button) = tree
        .nodes
        .iter()
        .skip_while(|(_, n)| n.value() != Some(name) && n.label() != Some(name))
        .find(|(_, n)| n.label() == Some("接入设置"))
        .unwrap_or_else(|| panic!("missing settings for {name}: {:?}", labels(ctx)));
    let b = button.bounds().unwrap();
    click(
        ctx,
        target,
        app,
        ((b.x0 + b.x1) as f32 / 2., (b.y0 + b.y1) as f32 / 2.),
    );
    draw(ctx, target, app);
    assert_eq!(app.0.page, Page::Hosts);
}

fn draw(ctx: &mut Context, target: &mut Offscreen, app: &mut Harness) {
    for _ in 0..3 {
        ctx.frame(target, app);
    }
}

#[test]
fn detected_hosts_have_icons_in_the_quick_menu() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app(tmp.path());
    for status in &mut app.0.state.clients {
        status.detected = true;
        assert!(host_icon(&status.id).is_some(), "{}", status.id);
    }
    assert!(host_icon("custom:editor").is_none());
    let mut ctx = Context::new(Theme::dark());
    ctx.set_system_dark(true);
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    press(&mut ctx, &mut target, &mut app, "接入宿主");
    assert_eq!(app.0.page, Page::Home);
    assert_products(&labels(&ctx));
    save(&target, "ProductMenuDark", 720, 800);
    press(&mut ctx, &mut target, &mut app, "查看全部宿主");
    assert_eq!(app.0.page, Page::Hosts);
}

#[test]
fn hosts_group_by_connection_and_offer_setup_only_for_detected_products() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app(tmp.path());
    for h in &mut app.0.state.hosts {
        h.configured = matches!(h.id, "agy" | "dsh");
        h.read_only = false;
        h.magpie = false;
    }
    let qoder = app
        .0
        .state
        .clients
        .iter_mut()
        .find(|s| s.id == "qoder")
        .unwrap();
    qoder.detected = true;
    app.0.state.client_installations.insert(
        "qoder",
        HostInstallation {
            path: "/Applications/Qoder.app".into(),
            version: Ok("0.6.11".into()),
        },
    );
    app.0.navigate(Page::Hosts);
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    save(&target, "HostsGrouped", 720, 800);
    let shown = labels(&ctx);
    assert_products(&shown);
    assert!(!shown.iter().any(|text| text == "接入宿主"));
    let index = |name| shown.iter().position(|v| v == name).unwrap();
    assert!(index("已接入") < index("DeepSeek Harness"));
    assert!(index("DeepSeek Harness") < index("未接入"));
    assert!(index("未接入") < index("Claude Code"));
    assert!(index("Qoder") < index("v0.6.11") && index("v0.6.11") < index("CodeBuddy"));
    assert!(!shown.iter().any(|s| s == "版本未知"));
    assert!(ctx.accessibility().nodes.iter().any(|(_, n)| {
        n.value() == Some("v0.6.11")
            && n.description() == Some("Qoder v0.6.11\n/Applications/Qoder.app")
    }));
    assert_eq!(
        shown.iter().filter(|v| *v == "接入").count(),
        4,
        "{shown:?}"
    );
    assert_eq!(shown.iter().filter(|v| *v == "未检测到").count(), 2);
    press_settings(&mut ctx, &mut target, &mut app, "Qoder");
    save(&target, "QoderInline", 720, 800);
    let preview = ctx
        .accessibility()
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some("预览接入"))
        .unwrap()
        .1
        .bounds()
        .unwrap();
    assert!(preview.y1 <= 800., "{preview:?}");
    press(&mut ctx, &mut target, &mut app, "取消");
    assert!(app.0.editing.is_none());
    app.0.start_client("codebuddy", false);
    app.0.start_client("kimi", true);
    assert_eq!(app.0.page, Page::Hosts);
    assert!(app.0.busy.is_none());

    for h in &mut app.0.state.hosts {
        h.configured = false;
        h.detected = false;
        h.installation = None;
    }
    for s in &mut app.0.state.clients {
        s.detected = false;
    }
    app.0.state.client_installations.clear();
    app.0.editing = Some(HostDraft::Direct("pi", Settings::default()));
    let mut target = Offscreen::new(640., 800., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    let missing = labels(&ctx);
    assert_eq!(missing.iter().filter(|v| *v == "未检测到").count(), 8);
    assert!(!missing.iter().any(|s| s == "版本未知" || s == "v0.6.11"));
    assert!(!missing.iter().any(|v| matches!(
        v.as_str(),
        "接入设置" | "接入" | "重新接入" | "保存并接入" | "工具模式"
    )));
    assert!(app.0.editing.is_none());
    assert!(missing.iter().any(|v| v == "添加自定义宿主"));
    save(&target, "HostsUndetected", 640, 800);
}

#[test]
fn settings_expand_one_host_at_a_time_and_discard_unsaved_changes() {
    use olem_desktop::manager::{OlemMode, RulePolicy};
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app(tmp.path());
    app.0.state.hosts.retain(|h| h.id == "pi");
    for s in &mut app.0.state.clients {
        s.detected = true;
    }
    app.0.navigate(Page::Hosts);
    let mut ctx = Context::new(Theme::dark());
    ctx.set_system_dark(true);
    let mut target = Offscreen::new(640., 800., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    for (name, id) in [
        ("CodeBuddy", "codebuddy"),
        ("Kimi Code", "kimi"),
        ("Qoder", "qoder"),
    ] {
        press_settings(&mut ctx, &mut target, &mut app, name);
        let shown = labels(&ctx);
        assert_products(&shown);
        assert_eq!(shown.iter().filter(|s| *s == "预览接入").count(), 1);
        assert!(!shown.iter().any(|s| s == "保存并接入"));
        let Some(HostDraft::Client(draft)) = &app.0.editing else {
            panic!()
        };
        assert_eq!(draft.id.as_deref(), Some(id));
        assert_eq!(draft.mode, OlemMode::Full);
        assert!(
            shown
                .iter()
                .any(|s| s == "提供全部 6 个工具，包括 impact、code_mode 和 exec"),
            "{shown:?}"
        );
        press(&mut ctx, &mut target, &mut app, "精简工具");
        press(&mut ctx, &mut target, &mut app, "严格执行");
        let Some(HostDraft::Client(draft)) = &app.0.editing else {
            panic!()
        };
        let Action::Client(Operation::Configure {
            id: product,
            options,
        }) = draft.action(&app.0.state).unwrap()
        else {
            panic!()
        };
        assert_eq!(product, id);
        assert_eq!(options.mode, Some(OlemMode::Lite));
        assert_eq!(options.rules, Some(RulePolicy::Strict));
    }
    let start = std::time::Instant::now();
    for i in 1..=15 {
        ctx.input.time = Some(start + Duration::from_millis(i * 16));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "QoderInlineDark", 640, 800);
    press_settings(&mut ctx, &mut target, &mut app, "Pi Coding Agent");
    assert!(matches!(app.0.editing, Some(HostDraft::Direct("pi", _))));
    assert!(!labels(&ctx).iter().any(|s| s == "预览接入"));
    press_settings(&mut ctx, &mut target, &mut app, "Qoder");
    let Some(HostDraft::Client(draft)) = &app.0.editing else {
        panic!()
    };
    assert_eq!(draft.mode, OlemMode::Full);
    assert_eq!(draft.rules, RulePolicy::Prefer);
    press_settings(&mut ctx, &mut target, &mut app, "Qoder");
    assert!(app.0.editing.is_none());
    press_settings(&mut ctx, &mut target, &mut app, "Kimi Code");
    ctx.input.keys.push(Key::Escape);
    ctx.frame(&mut target, &mut app);
    assert_eq!(app.0.page, Page::Hosts);
    assert!(app.0.editing.is_none());
    assert!(app.0.busy.is_none());
    assert!(app.0.state.clients.iter().all(|s| s.target.is_none()));
}

#[test]
fn refresh_hides_setup_when_a_detected_host_disappears() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app(tmp.path());
    app.0.state.hosts.clear();
    let qoder = app
        .0
        .state
        .clients
        .iter()
        .position(|s| s.id == "qoder")
        .unwrap();
    app.0.state.clients[qoder].detected = true;
    app.0.navigate(Page::Hosts);
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    press(&mut ctx, &mut target, &mut app, "接入设置");
    assert_eq!(app.0.page, Page::Hosts);
    draw(&mut ctx, &mut target, &mut app);
    assert!(labels(&ctx).iter().any(|s| s == "预览接入"));

    app.0.state.clients[qoder].detected = false;
    draw(&mut ctx, &mut target, &mut app);
    let shown = labels(&ctx);
    assert_eq!(shown.iter().filter(|s| *s == "未检测到").count(), 3);
    assert!(app.0.editing.is_none());
    assert!(
        !shown
            .iter()
            .any(|s| matches!(s.as_str(), "工具模式" | "预览接入" | "预览更新"))
    );
    assert!(app.0.busy.is_none());
}

#[test]
fn add_stays_available_and_manual_copy_does_not_write_files() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app(tmp.path());
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 920., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    press(&mut ctx, &mut target, &mut app, "接入宿主");
    assert_eq!(app.0.page, Page::Hosts);
    draw(&mut ctx, &mut target, &mut app);
    save(&target, "HostsWithMissingProducts", 720, 920);
    let shown = labels(&ctx);
    assert_products(&shown);
    assert!(shown.iter().any(|s| s == "添加自定义宿主"));
    assert!(!shown.iter().any(|s| s == "选择配置"));
    press(&mut ctx, &mut target, &mut app, "复制配置");
    assert_eq!(app.0.page, Page::Manual);
    let mut target = Offscreen::new(720., 1000., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    press(&mut ctx, &mut target, &mut app, "精简工具");
    press(&mut ctx, &mut target, &mut app, "TOML");
    let start = std::time::Instant::now();
    for i in 1..=20 {
        ctx.input.time = Some(start + Duration::from_millis(i * 16));
        ctx.frame(&mut target, &mut app);
    }
    save(&target, "CopyClient", 720, 1000);
    let snippet = press(&mut ctx, &mut target, &mut app, "复制 MCP 配置")
        .clipboard
        .unwrap();
    assert!(
        snippet.contains("mcp_servers") && snippet.contains("lite") && snippet.contains("custom")
    );
    for label in ["复制通用规则", "复制 Skill", "复制命令和参数"] {
        let copy = press(&mut ctx, &mut target, &mut app, label)
            .clipboard
            .unwrap();
        assert!(!copy.is_empty());
    }
    assert!(app.0.editor.action(&app.0.state).is_err());
    assert!(!tmp.path().join(".config/olem/hosts.json").exists());
    ctx.input.keys.push(Key::Escape);
    ctx.frame(&mut target, &mut app);
    assert_eq!(app.0.page, Page::Hosts);
    ctx.input.keys.clear();
    draw(&mut ctx, &mut target, &mut app);
    press(&mut ctx, &mut target, &mut app, "添加自定义宿主");
    assert_eq!(app.0.page, Page::Manual);
    assert!(app.0.editor.custom() && !app.0.editor.copy_only);
}

#[test]
fn ambiguous_nested_locations_require_a_choice_and_scroll_in_a_small_window() -> anyhow::Result<()>
{
    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("settings.jsonc");
    let before = "{\n// preserve\n\"tools\":{\"mcpServers\":{}},\"assistant\":{\"servers\":{}}}";
    fs::write(&file, before)?;
    let mut app = app(tmp.path());
    app.0.page = Page::Manual;
    app.0.editor.name = "My Editor".into();
    app.0.editor.path = file.display().to_string();
    app.0.editor.change_path();
    app.0.inspect_client();
    for _ in 0..100 {
        app.0.receive();
        if !app.0.editor.inspecting() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        app.0.editor.candidates,
        ["/tools/mcpServers", "/assistant/servers"]
    );
    assert!(app.0.editor.action(&app.0.state).is_err());
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(640., 600., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    save(&target, "ClientLocations", 640, 600);
    press(&mut ctx, &mut target, &mut app, "/assistant/servers");
    let Action::AddCustom(opts) = app.0.editor.action(&app.0.state)? else {
        panic!()
    };
    assert_eq!(opts.format, Some(ConfigFormat::Jsonc));
    assert_eq!(opts.segments.unwrap(), ["assistant", "servers"]);
    assert!(opts.rules.is_none() && opts.hooks.is_none() && opts.skills.is_none());
    ctx.input.pointer = Some((340., 400.));
    ctx.input.scroll = 5000.;
    draw(&mut ctx, &mut target, &mut app);
    save(&target, "ClientPreviewSmall", 640, 600);
    let tree = ctx.accessibility();
    let (_, apply) = tree
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some("预览接入"))
        .unwrap();
    let bounds = apply.bounds().unwrap();
    assert!(bounds.y0 > 0. && bounds.y1 <= 600., "{bounds:?}");
    assert_eq!(fs::read_to_string(file)?, before);
    Ok(())
}

#[test]
fn configured_clients_render_on_home_management_and_health() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut app = app(tmp.path());
    let mut changes = vec![Operation::Configure {
        id: "custom:editor".into(),
        options: Options {
            config: Some(tmp.path().join("other.json")),
            name: Some("My Editor".into()),
            ..Default::default()
        },
    }];
    for id in ["codebuddy", "kimi", "qoder"] {
        changes.push(Operation::Configure {
            id: id.into(),
            options: Options::default(),
        });
    }
    let plan = inventory(tmp.path()).plan(&app.0.state.binary, "0.1.16", &changes)?;
    let root = olem_proto::try_normalize_canon_path(tmp.path())?;
    for path in plan.files() {
        assert!(
            path.starts_with(&root) || path.starts_with(tmp.path()),
            "planned file outside the temporary home: {path:?}"
        );
    }
    plan.commit()?;
    app.0.state.clients = inventory(tmp.path()).statuses();
    for (product, name, version) in [
        ("codebuddy", "CodeBuddy.app", "3.4.1"),
        ("kimi", "kimi", "1.16.0"),
        ("qoder", "Qoder.app", "0.6.11"),
    ] {
        app.0.state.client_installations.insert(
            product,
            HostInstallation {
                path: tmp.path().join(name),
                version: Ok(version.into()),
            },
        );
    }
    let mut ctx = Context::new(Theme::light());
    for page in [Page::Home, Page::Hosts, Page::Health] {
        let mut target = Offscreen::new(720., 1200., 1.).unwrap();
        app.0.navigate(page);
        draw(&mut ctx, &mut target, &mut app);
        save(&target, &format!("Clients{page:?}"), 720, 1200);
        let shown = labels(&ctx);
        assert_products(&shown);
        assert!(shown.iter().any(|s| s == "My Editor"), "{page:?} {shown:?}");
        for version in ["v3.4.1", "v1.16.0", "v0.6.11"] {
            assert_eq!(
                shown.iter().filter(|s| *s == version).count(),
                usize::from(page != Page::Home),
                "{page:?}: {shown:?}"
            );
        }
        assert!(!shown.iter().any(|s| s == "版本未知"));
    }
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    app.0
        .state
        .client_installations
        .get_mut("kimi")
        .unwrap()
        .version = Err("版本查询失败".into());
    app.0.state.client_installations.remove("qoder");
    app.0.navigate(Page::Hosts);
    draw(&mut ctx, &mut target, &mut app);
    assert_eq!(labels(&ctx).iter().filter(|s| *s == "版本未知").count(), 2);
    assert!(ctx.accessibility().nodes.iter().any(|(_, n)| {
        n.description()
            .is_some_and(|s| s.starts_with("版本查询失败\n"))
    }));
    for id in ["codebuddy", "kimi", "qoder"] {
        app.0.state.supported = vec![id.to_owned()];
        app.0.start_client(id, false);
        assert_eq!(app.0.page, Page::Hosts);
        draw(&mut ctx, &mut target, &mut app);
        if id == "codebuddy" {
            save(&target, "ClientSettings", 720, 800);
        }
        let shown = labels(&ctx);
        assert!(shown.iter().any(|s| s == "Hooks") && shown.iter().any(|s| s == "Skills"));
        assert!(!shown.iter().any(|s| {
            matches!(s.as_str(), "命令改写" | "选择文件" | "全局配置文件")
                || s.contains("当前 CLI 未声明支持")
        }));
        assert!(shown.iter().any(|s| s == "预览更新"));
        let Some(HostDraft::Client(draft)) = &app.0.editing else {
            panic!()
        };
        let Action::Client(Operation::Configure { id: key, options }) =
            draft.action(&app.0.state)?
        else {
            panic!()
        };
        assert_eq!(key, id);
        assert!(options.config.is_none() && options.segments.is_none() && options.format.is_none());
    }
    app.0.state.supported = vec!["custom".into()];
    app.0.navigate(Page::Hosts);
    app.0.start_client("custom:editor", false);
    assert_eq!(app.0.page, Page::Hosts);
    draw(&mut ctx, &mut target, &mut app);
    save(&target, "CustomInline", 720, 800);
    let shown = labels(&ctx);
    assert!(shown.iter().any(|s| s == "选择文件"));
    assert!(shown.iter().any(|s| s == "只解除管理") && shown.iter().any(|s| s == "移除接入"));
    assert!(!shown.iter().any(|s| s == "复制 MCP 配置"));
    press(&mut ctx, &mut target, &mut app, "识别位置");
    for _ in 0..100 {
        app.0.receive();
        if !app.0.client_draft_mut().unwrap().inspecting() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let Some(HostDraft::Client(draft)) = &app.0.editing else {
        panic!()
    };
    assert_eq!(draft.candidates, ["/mcpServers"]);
    let Action::Client(Operation::Configure { id, options }) = draft.action(&app.0.state)? else {
        panic!()
    };
    assert_eq!(id, "custom:editor");
    assert_eq!(options.segments.unwrap(), ["mcpServers"]);
    assert!(options.hooks.is_none() && options.skills.is_none() && options.rules.is_none());
    draw(&mut ctx, &mut target, &mut app);
    press(&mut ctx, &mut target, &mut app, "手动配置和复制");
    draw(&mut ctx, &mut target, &mut app);
    assert!(labels(&ctx).iter().any(|s| s == "复制 MCP 配置"));
    assert_eq!(app.0.page, Page::Hosts);
    assert!(
        !shown
            .iter()
            .any(|s| s == "Hooks" || s == "Skills" || s == "命令改写")
    );
    Ok(())
}

#[test]
fn invalid_kimi_home_explains_the_fix_without_a_file_picker() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app(tmp.path());
    let mut catalog = inventory(tmp.path());
    let kimi = catalog
        .clients
        .iter_mut()
        .find(|c| c.product == "kimi")
        .unwrap();
    kimi.installations.cli = Some(tmp.path().join("bin/kimi"));
    kimi.mcp = None;
    kimi.hooks = None;
    kimi.skill = None;
    kimi.note = Some("请将 KIMI_CODE_HOME 设为绝对路径。".into());
    app.0.state.clients = catalog.statuses();
    app.0.state.specs = catalog.clients;
    app.0.start_client("kimi", true);
    assert_eq!(app.0.page, Page::Hosts);
    let mut ctx = Context::new(Theme::light());
    let mut target = Offscreen::new(720., 800., 1.).unwrap();
    draw(&mut ctx, &mut target, &mut app);
    save(&target, "KimiHomeInvalid", 720, 800);
    let shown = labels(&ctx);
    assert!(shown.iter().any(|s| s.contains("KIMI_CODE_HOME")));
    assert!(!shown.iter().any(|s| s == "选择文件" || s == "全局配置文件"));
    let Some(HostDraft::Client(draft)) = &app.0.editing else {
        panic!()
    };
    assert!(draft.action(&app.0.state).is_err());
}
