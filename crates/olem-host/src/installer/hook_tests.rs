use super::*;
use tempfile::tempdir;

fn options(root: &Path) -> InstallOptions {
    InstallOptions {
        target_dir: root.to_owned(),
        repo_root: root.to_owned(),
        olem_binary: root.join("olem"),
        mode: OlemMode::Full,
        policy: InstallPolicy::default(),
        dry_run: false,
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn codex_state_does_not_skip_global_hooks_or_hide_invalid_json() {
    let home = tempdir().unwrap();
    let gp = GlobalHostPaths::under_home(home.path());
    fs::create_dir_all(&gp.codex_dir).unwrap();
    let cfg = gp.codex_dir.join("config.toml");
    let hooks = gp.codex_dir.join("hooks.json");
    let state = "[hooks.state.'other:session_start:0:0']\nenabled = false\n";
    fs::write(&cfg, state).unwrap();
    let bin = gp.bin_install_dir.join("olem");
    let install = |dry| install_codex_global(&gp, &bin, OlemMode::Full, Default::default(), dry);

    let preview = install(true).unwrap();
    assert!(
        preview
            .actions
            .iter()
            .any(|a| a.path == hooks && !a.applied)
    );
    assert!(!hooks.exists());
    fs::write(&hooks, "{broken").unwrap();
    assert!(format!("{:#}", install(false).unwrap_err()).contains("hooks.json"));
    assert_eq!(fs::read_to_string(&cfg).unwrap(), state);
    fs::remove_file(&hooks).unwrap();

    install(false).unwrap();
    let first = fs::read(&hooks).unwrap();
    install(false).unwrap();
    assert_eq!(fs::read(&hooks).unwrap(), first);
    assert!(fs::read_to_string(&cfg).unwrap().contains(state));
    let json = read_json(&hooks);
    for (event, marker) in CODEX_HOOK_MARKERS {
        let groups = json["hooks"][event].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert!(
            groups[0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .ends_with(marker)
        );
    }
}

#[test]
fn codex_combines_inline_and_json_handlers_without_duplicates() {
    let dir = tempdir().unwrap();
    let opts = options(dir.path());
    let codex = dir.path().join(".codex");
    fs::create_dir(&codex).unwrap();
    let hooks = codex.join("hooks.json");
    let cfg = codex.join("config.toml");
    let inline = r#"[[hooks.SessionStart]]
[[hooks.SessionStart.hooks]]
type = "command"
command = "'/my tools/olem' hook session-start --host codex"

[[hooks.PreCompact]]
hooks = [{ type = "command", command = "other hook pre-compact --host codex" }]
"#;
    fs::write(&cfg, inline).unwrap();
    let other = json!({"type":"command","command":"echo keep"});
    let duplicate = json!({"type":"command","command":"olem hook session-start --host codex"});
    fs::write(
        &hooks,
        json!({"hooks":{"SessionStart":[{"matcher":"startup","hooks":[duplicate, other]}]}})
            .to_string(),
    )
    .unwrap();

    for _ in 0..2 {
        install_codex(&opts).unwrap();
        let json = read_json(&hooks);
        assert_eq!(
            json["hooks"]["SessionStart"],
            json!([{"matcher":"startup","hooks":[other]}])
        );
        assert_eq!(json["hooks"]["PreCompact"].as_array().unwrap().len(), 1);
        assert!(
            json["hooks"]["PreCompact"][0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .ends_with(" hook pre-compact --host codex")
        );
        assert!(fs::read_to_string(&cfg).unwrap().contains(inline));
    }
    uninstall_codex(dir.path(), false).unwrap();
    assert_eq!(fs::read_to_string(&cfg).unwrap(), inline);
    assert_eq!(
        read_json(&hooks)["hooks"],
        json!({"SessionStart":[{"matcher":"startup","hooks":[other]}]})
    );
}

#[test]
fn codex_keeps_complementary_session_matchers_on_reinstall() {
    let root = tempdir().unwrap();
    let opts = options(root.path());
    let dir = root.path().join(".codex");
    fs::create_dir(&dir).unwrap();
    let config = dir.join("config.toml");
    let file = dir.join("hooks.json");
    let command = "olem hook session-start --host codex";
    let entry = |matcher| json!({"matcher":matcher,"hooks":[{"type":"command","command":command}]});
    let groups = json!([entry("startup"), entry("^(resume|compact|clear|fork)$")]);
    fs::write(&file, json!({"hooks":{"SessionStart":groups}}).to_string()).unwrap();
    for _ in 0..2 {
        install_codex(&opts).unwrap();
        assert_eq!(read_json(&file)["hooks"]["SessionStart"], groups);
        assert!(missing_codex_hooks(&dir).unwrap().is_empty());
    }

    // 用户把启动钩子放在 TOML，恢复会话的钩子仍在 JSON。
    fs::write(
        &config,
        format!("[[hooks.SessionStart]]\nmatcher = 'startup'\nhooks = [{{type = 'command', command = '{command}'}}]\n"),
    )
    .unwrap();
    install_codex(&opts).unwrap();
    let mut json = read_json(&file);
    assert_eq!(json["hooks"]["SessionStart"], json!([groups[1]]));
    assert!(missing_codex_hooks(&dir).unwrap().is_empty());
    json["hooks"]["SessionStart"][0]["matcher"] = json!("clear|compact");
    fs::write(&file, json.to_string()).unwrap();
    assert_eq!(missing_codex_hooks(&dir).unwrap(), ["SessionStart"]);

    // 用户的命令仍匹配所有来源，Olem 只处理 TOML 未覆盖的来源。
    let other = json!({"type":"command","command":"echo keep"});
    let mut shared = entry("*");
    shared["hooks"][0]["timeout"] = json!(9);
    shared["hooks"].as_array_mut().unwrap().push(other.clone());
    json["hooks"]["SessionStart"] = json!([shared]);
    fs::write(&file, json.to_string()).unwrap();
    for _ in 0..2 {
        install_codex(&opts).unwrap();
        let updated = read_json(&file);
        let starts = updated["hooks"]["SessionStart"].as_array().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[0], json!({"matcher":"*","hooks":[other]}));
        assert_eq!(starts[1]["matcher"], "resume|clear|compact|fork");
        assert_eq!(starts[1]["hooks"][0]["timeout"], 9);
        assert!(missing_codex_hooks(&dir).unwrap().is_empty());
    }
}

#[test]
fn codex_complete_inline_hooks_need_no_json_file() {
    let dir = tempdir().unwrap();
    let codex = dir.path().join(".codex");
    fs::create_dir(&codex).unwrap();
    fs::write(
        codex.join("config.toml"),
        r#"[hooks]
SessionStart = [{hooks = [{type = "command", command = "olem hook session-start --host codex"}]}]
PreCompact = [{hooks = [{type = "command", command = "olem hook pre-compact --host codex"}]}]
"#,
    )
    .unwrap();
    install_codex(&options(dir.path())).unwrap();
    assert!(!codex.join("hooks.json").exists());
}

#[test]
fn codex_invalid_handler_reports_the_source_before_writing() {
    let dir = tempdir().unwrap();
    let codex = dir.path().join(".codex");
    fs::create_dir(&codex).unwrap();
    let cfg = codex.join("config.toml");
    for (name, data) in [
        (
            "config.toml",
            "[[hooks.SessionStart]]\nhooks = [{command = 'echo hello'}]\n",
        ),
        (
            "hooks.json",
            r#"{"hooks":{"SessionStart":[{"hooks":[{"command":"echo hello"}]}]}}"#,
        ),
    ] {
        fs::write(
            &cfg,
            "[mcp_servers.olem]\ncommand = 'olem'\n[hooks.state.other]\nenabled = false\n",
        )
        .unwrap();
        fs::write(codex.join(name), data).unwrap();
        let before = fs::read(&cfg).unwrap();
        let err = install_codex(&options(dir.path())).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(name) && message.contains("SessionStart[0].hooks[0].type"),
            "{message}"
        );
        assert_eq!(fs::read(&cfg).unwrap(), before);
        assert!(!dir.path().join("AGENTS.md").exists());
    }
    assert!(missing_codex_hooks(&codex).is_err());
    let before = fs::read(&cfg).unwrap();
    assert!(uninstall_codex(dir.path(), false).is_err());
    assert_eq!(fs::read(&cfg).unwrap(), before);
    assert!(!codex.join("config.toml.olem.bak").exists());
}

#[test]
fn codex_recognizes_custom_binary_on_install_update_and_uninstall() {
    let dir = tempdir().unwrap();
    let mut opts = options(dir.path());
    let codex = dir.path().join(".codex");
    fs::create_dir(&codex).unwrap();
    let hooks = codex.join("hooks.json");
    opts.olem_binary = dir.path().join("custom binary");
    let command = format_shell_hook_cmd(
        &opts.olem_binary.to_string_lossy(),
        "hook session-start --host codex",
    );
    fs::write(
        &hooks,
        json!({"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":command}]}]}})
            .to_string(),
    )
    .unwrap();
    for name in ["custom binary", "new binary"] {
        opts.olem_binary = dir.path().join(name);
        fs::write(&opts.olem_binary, b"fixture").unwrap();
        install_codex(&opts).unwrap();
        assert!(missing_codex_hooks(&codex).unwrap().is_empty());
        let json = read_json(&hooks);
        for (event, _) in CODEX_HOOK_MARKERS {
            let groups = json["hooks"][event].as_array().unwrap();
            assert_eq!(groups.len(), 1);
            assert!(
                groups[0]["hooks"][0]["command"]
                    .as_str()
                    .unwrap()
                    .contains(name)
            );
        }
    }
    uninstall_codex(dir.path(), false).unwrap();
    assert!(!hooks.exists());
}

#[test]
fn codex_updates_in_place_and_removes_only_olem_handlers() {
    let dir = tempdir().unwrap();
    let codex = dir.path().join(".codex");
    fs::create_dir(&codex).unwrap();
    let hooks = codex.join("hooks.json");
    let other = json!({"type":"command","command":"other hook session-start --host codex"});
    let olem = json!({"type":"command","command":"/old/olem hook session-start --host codex","timeout":12});
    let last = json!({"hooks":[{"type":"command","command":"echo keep"}]});
    fs::write(
        &hooks,
        json!({"hooks":{"SessionStart":[
            {"hooks":[olem,other]}, last, {"hooks":[olem]}
        ]}})
        .to_string(),
    )
    .unwrap();
    for _ in 0..2 {
        install_codex(&options(dir.path())).unwrap();
        let json = read_json(&hooks);
        let groups = json["hooks"]["SessionStart"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(
            groups[0]["hooks"][0]["command"],
            "olem hook session-start --host codex"
        );
        assert_eq!(groups[0]["hooks"][0]["timeout"], 12);
        assert_eq!(groups[0]["hooks"][1], other);
        assert_eq!(groups[1], last);
    }
    uninstall_codex(dir.path(), false).unwrap();
    assert_eq!(
        read_json(&hooks),
        json!({"hooks":{"SessionStart":[{"hooks":[other]},last]}})
    );
}

#[test]
fn claude_mixed_hook_groups_keep_other_handlers_and_matcher() {
    let dir = tempdir().unwrap();
    let claude = dir.path().join(".claude");
    fs::create_dir(&claude).unwrap();
    let settings = claude.join("settings.local.json");
    let other = json!({"type":"command","command":"other hook pre-tool-use --host claude"});
    let olem = json!({"type":"command","command":"olem hook pre-tool-use --host claude"});
    fs::write(
        &settings,
        json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[other,olem]}]}}).to_string(),
    )
    .unwrap();
    install_claude(&options(dir.path())).unwrap();
    assert_eq!(
        read_json(&settings)["hooks"]["PreToolUse"][0]["hooks"][0],
        other
    );
    uninstall_claude(dir.path(), false).unwrap();
    assert_eq!(
        read_json(&settings)["hooks"]["PreToolUse"],
        json!([{"matcher":"Bash","hooks":[other]}])
    );
}
