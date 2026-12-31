use super::*;
use olem_host::installer::{GlobalHostPaths, migration::matching_command};
use std::io::Write;
use std::process::Stdio;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const RULES: &str = "User instructions.\r\n\r\n<!-- OLEM_MANAGED_START -->\r\n## Olem (Codex, mode=full, v0.1.11)\r\nOld rules\r\n<!-- OLEM_MANAGED_END -->\r\n";

fn legacy_codex(home: &Path, command: &str, scope: &str) {
    let dir = home.join(".codex");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("config.toml"), format!(
        "model = 'my-model'\n[mcp_servers.olem]\ncommand = '{command}'\nargs = ['mcp',{scope},'--host','codex','--mode','lite']\nenabled = false\n[mcp_servers.olem.env]\nSAMPLE = 'keep'\n"
    )).unwrap();
    fs::write(
        if scope.contains("--global") {
            dir.join("AGENTS.md")
        } else {
            home.join("AGENTS.md")
        },
        RULES,
    )
    .unwrap();
}

fn stdio(home: &Path, args: &[&str], input: Value) -> Value {
    let mut child = command(home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{input}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
}

#[test]
fn exec_keeps_host_migration_out_of_command_output() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    legacy_codex(home, "olem", "'--global'");
    let out = command(home)
        .args(["exec", "--root", ".", "--", OLEM, "--version"])
        .env_remove("OLEM_EXEC_STREAM")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    assert!(String::from_utf8(out.stdout).unwrap().contains(VERSION));
    assert!(!home.join(".codex/olem-install.json").exists());
}

#[test]
fn first_session_migrates_legacy_codex_before_rendering_and_only_once() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let ws = home.join("project");
    fs::create_dir(&ws).unwrap();
    legacy_codex(home, "olem", "'--global'");
    let codex = home.join(".codex");
    let session = || {
        stdio(
            home,
            &["hook", "session-start", "--host", "codex"],
            json!({"cwd": ws, "session_id":"test"}),
        )
    };
    let context = session()["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(context.contains("Call Olem directly"), "{context}");
    assert!(!context.contains("olem_impact"));
    assert_eq!(
        read(codex.join("olem-install.json")),
        json!({"version":VERSION,"mode":"lite","rules":"strict","rewrite":false})
    );
    assert_eq!(
        fs::read_to_string(codex.join("AGENTS.md")).unwrap(),
        "User instructions.\r\n"
    );
    assert_eq!(
        fs::read_to_string(codex.join("AGENTS.md.olem.bak")).unwrap(),
        RULES
    );
    let config = fs::read_to_string(codex.join("config.toml")).unwrap();
    for key in ["my-model", "enabled = false", "SAMPLE = 'keep'"] {
        assert!(config.contains(key), "{config}");
    }
    let hooks = read(codex.join("hooks.json"));
    for name in ["SessionStart", "PreCompact"] {
        assert_eq!(hooks["hooks"][name].as_array().unwrap().len(), 1);
    }
    let backup = codex.join("config.toml.olem.bak");
    fs::write(&backup, "leave this backup alone").unwrap();
    session();
    assert_eq!(
        fs::read_to_string(backup).unwrap(),
        "leave this backup alone"
    );
    assert_eq!(read(codex.join("hooks.json")), hooks);
    assert!(!codex.join("hooks.json.olem.bak").exists());
}

#[test]
fn current_binary_repairs_stale_hosts_but_previews_and_no_refresh_do_not_write() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    legacy_codex(home, "olem", "'--global'");
    let state = home.join(".codex/olem-install.json");
    let version = ["update", "--version", VERSION, "--binary", OLEM];
    for args in [
        vec!["--version"],
        vec!["migrate", "--dry-run"],
        vec!["setup", "--host", "codex", "--dry-run"],
        vec!["uninstall", "--global", "--host", "codex", "--dry-run"],
    ] {
        ok(home, &args);
    }
    for flag in ["--check", "--dry-run", "--no-refresh"] {
        let mut args = version.to_vec();
        args.push(flag);
        report(home, &args);
    }
    assert!(!state.exists());
    assert!(!home.join("xdg/olem/migration.lock").exists());
    assert_eq!(
        fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap(),
        RULES
    );
    let result = report(home, &version);
    assert_eq!(result["status"], "up_to_date");
    assert_eq!(
        result["refreshed_hosts"],
        json!([{"host":"codex","mode":"lite","refreshed":true}])
    );
    assert_eq!(read(&state)["version"], VERSION);
    assert!(report(home, &version).get("refreshed_hosts").is_none());
}

#[test]
fn mcp_start_migrates_only_the_active_project_without_polluting_json_rpc() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let project = home.join("repo");
    let other = home.join("other");
    for root in [&project, &other] {
        legacy_codex(root, "olem", "'--root','.'");
    }
    let response = stdio(
        home,
        &[
            "mcp",
            "--root",
            project.to_str().unwrap(),
            "--direct",
            "--host",
            "codex",
        ],
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"codex","version":"1"},"capabilities":{}}}),
    );
    assert_eq!(response["result"]["serverInfo"]["version"], VERSION);
    assert_eq!(
        read(project.join(".codex/olem-install.json"))["mode"],
        "lite"
    );
    assert_eq!(
        fs::read_to_string(project.join("AGENTS.md")).unwrap(),
        "User instructions.\r\n"
    );
    assert_eq!(fs::read_to_string(other.join("AGENTS.md")).unwrap(), RULES);
    assert!(!home.join(".codex").exists());
}

#[test]
fn builtin_hosts_keep_per_host_settings_and_only_managed_dsh_profiles() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let hosts = [
        ("claude", ".claude", "off", true),
        ("codex", ".codex", "prefer", false),
        ("dsh", ".dsh", "strict", false),
        ("pi", ".pi/agent", "prefer", true),
        ("agy", ".gemini/config/plugins/olem", "off", false),
    ];
    for (host, base, rules, rewrite) in hosts {
        let mut args = vec![
            "install", "--host", host, "--global", "--mode", "lite", "--rules", rules,
        ];
        if rewrite {
            args.push("--rewrite");
        }
        if host == "dsh" {
            args.extend(["--dsh-profile", "web"]);
        }
        ok(home, &args);
        let prefs = home.join(base).join("olem-install.json");
        let mut state = read(&prefs);
        state["version"] = json!("0.1.13");
        fs::write(prefs, state.to_string()).unwrap();
    }
    let agy = home.join(".gemini/config/plugins/olem");
    let mut mcp = read(agy.join("mcp_config.json"));
    mcp["mcpServers"]["other"] = json!({"command":"my-server"});
    fs::write(agy.join("mcp_config.json"), mcp.to_string()).unwrap();
    let mut hooks = read(agy.join("hooks.json"));
    hooks["other-plugin"] = json!({"SessionStart":[]});
    fs::write(agy.join("hooks.json"), hooks.to_string()).unwrap();
    let manual = home.join(".dsh/profiles/manual");
    fs::create_dir_all(&manual).unwrap();
    fs::write(manual.join("cordis.patch.yml"), "# user\n").unwrap();
    ok(home, &["migrate"]);
    for (_, base, rules, rewrite) in hosts {
        assert_eq!(
            read(home.join(base).join("olem-install.json")),
            json!({"version":VERSION,"mode":"lite","rules":rules,"rewrite":rewrite}),
            "{base}"
        );
    }
    assert_eq!(
        fs::read_to_string(manual.join("cordis.patch.yml")).unwrap(),
        "# user\n"
    );
    assert!(!home.join(".dsh/profiles/desktop").exists());
    assert_eq!(
        read(agy.join("hooks.json"))["other-plugin"],
        hooks["other-plugin"]
    );
    assert_eq!(
        read(agy.join("mcp_config.json"))["mcpServers"]["other"],
        mcp["mcpServers"]["other"]
    );
}

#[test]
fn skip_unmanaged_other_installations_and_newer_settings() {
    for executable in ["magpie", "wrapper", "olem"] {
        let dir = tempdir().unwrap();
        let home = dir.path();
        legacy_codex(home, executable, "'--global'");
        if executable == "olem" {
            fs::remove_file(home.join(".codex/AGENTS.md")).unwrap();
        }
        ok(home, &["migrate"]);
        assert!(!home.join(".codex/olem-install.json").exists());
        assert!(!home.join(".codex/hooks.json").exists());
    }
    let dir = tempdir().unwrap();
    let home = dir.path();
    let binary = home.join("other/olem");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::write(&binary, "other installation").unwrap();
    legacy_codex(home, binary.to_str().unwrap(), "'--global'");
    ok(home, &["migrate"]);
    let prefs = home.join(".codex/olem-install.json");
    assert!(!prefs.exists());
    legacy_codex(home, "olem", "'--global'");
    fs::write(
        &prefs,
        json!({"version":"99.0.0","mode":"lite","rules":"off","rewrite":false}).to_string(),
    )
    .unwrap();
    ok(home, &["migrate"]);
    assert_eq!(read(&prefs)["version"], "99.0.0");
    assert_eq!(
        fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap(),
        RULES
    );
}

#[test]
fn bare_command_owned_by_another_path_installation_is_not_migrated() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    legacy_codex(home, "olem", "'--global'");
    let other = home.join("other");
    fs::create_dir(&other).unwrap();
    fs::write(
        other.join(format!("olem{}", std::env::consts::EXE_SUFFIX)),
        "old CLI",
    )
    .unwrap();
    let out = command(home)
        .env("PATH", &other)
        .arg("migrate")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!home.join(".codex/olem-install.json").exists());
    assert_eq!(
        fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap(),
        RULES
    );
}

#[test]
fn temporary_installer_recognizes_only_its_unchanged_staged_copy() {
    let dir = tempdir().unwrap();
    let paths = GlobalHostPaths::under_home(dir.path());
    let name = format!("olem{}", std::env::consts::EXE_SUFFIX);
    let binary = dir.path().join("_npx/tool").join(&name);
    let staged = paths.bin_install_dir.join(&name);
    let other = dir.path().join("another").join(&name);
    let mut bytes = vec![1u8; 80_000];
    for path in [&binary, &staged, &other] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, &bytes).unwrap();
    }
    assert_eq!(
        matching_command(&paths, &staged, &binary).unwrap().as_ref(),
        Some(&staged)
    );
    assert!(matching_command(&paths, &other, &binary).unwrap().is_none());
    bytes[70_000] = 2;
    fs::write(&staged, bytes).unwrap();
    assert!(
        matching_command(&paths, &staged, &binary)
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn npm_launcher_matches_its_native_package_only() {
    let dir = tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let paths = GlobalHostPaths::under_home(&root);
    let cli = root.join("lib/node_modules/@olemer/cli");
    fs::create_dir_all(cli.join("bin")).unwrap();
    fs::write(cli.join("bin/olem.cjs"), "launcher").unwrap();
    let command = root.join("olem");
    std::os::unix::fs::symlink(cli.join("bin/olem.cjs"), &command).unwrap();
    for binary in [
        cli.join("vendor/olem"),
        cli.join("node_modules/@olemer/cli-linux-x64-gnu/bin/olem"),
        cli.with_file_name("cli-darwin-arm64/bin/olem"),
    ] {
        assert_eq!(
            matching_command(&paths, &command, &binary)
                .unwrap()
                .as_ref(),
            Some(&command)
        );
    }
    assert!(
        matching_command(&paths, &command, &root.join("other/bin/olem"))
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn homebrew_upgrade_replaces_a_versioned_command_even_before_cleanup() {
    let dir = tempdir().unwrap();
    let prefix = dir.path();
    let paths = GlobalHostPaths::under_home(prefix);
    let old = prefix.join("Cellar/olem/0.1.11/bin/olem");
    let new = prefix.join("Cellar/olem/0.1.17/bin/olem");
    let link = prefix.join("bin/olem");
    for bin in [&old, &new] {
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(bin, "binary").unwrap();
    }
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&new, &link).unwrap();
    assert_eq!(
        matching_command(&paths, &old, &new).unwrap().as_ref(),
        Some(&link)
    );
    assert_eq!(
        matching_command(&paths, &link, &new).unwrap().as_ref(),
        Some(&link)
    );
}

#[cfg(unix)]
#[test]
fn archive_upgrade_refreshes_legacy_hosts_and_leaves_other_services_alone() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let bin = home.join("bin/olem");
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    legacy_codex(home, bin.to_str().unwrap(), "'--global'");
    let custom = json!({"mcpServers":{"olem":{"command":"magpie","args":["proxy"]}}});
    fs::write(home.join(".claude.json"), custom.to_string()).unwrap();
    fs::write(
        home.join("olem"),
        "#!/bin/sh\nexec \"$TEST_OLEM_BINARY\" \"$@\"\n",
    )
    .unwrap();
    assert!(
        Command::new("tar")
            .current_dir(home)
            .args(["-czf", "release.tar.gz", "olem"])
            .status()
            .unwrap()
            .success()
    );
    let result = report(
        home,
        &[
            "update",
            "--binary",
            bin.to_str().unwrap(),
            "--from-archive",
            "release.tar.gz",
        ],
    );
    assert_eq!(
        result["refreshed_hosts"],
        json!([{"host":"codex","mode":"lite","refreshed":true}])
    );
    assert_eq!(
        read(home.join(".codex/olem-install.json"))["rules"],
        "strict"
    );
    assert_eq!(
        fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap(),
        "User instructions.\r\n"
    );
    assert_eq!(read(home.join(".claude.json")), custom);
}

#[test]
fn concurrent_starts_remove_restored_rules_without_changing_saved_policy() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    legacy_codex(home, "olem", "'--global'");
    let prefs = home.join(".codex/olem-install.json");
    let settings = json!({"version":VERSION,"mode":"full","rules":"off","rewrite":false});
    fs::write(&prefs, settings.to_string()).unwrap();
    let processes: Vec<_> = (0..5)
        .map(|_| {
            command(home)
                .arg("migrate")
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut migrations = 0;
    for child in processes {
        let output = child.wait_with_output().unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{log}");
        migrations += log.matches("migrated codex").count();
    }
    assert_eq!(migrations, 1);
    assert_eq!(read(&prefs), settings);
    assert_eq!(
        fs::read_to_string(home.join(".codex/AGENTS.md.olem.bak")).unwrap(),
        RULES
    );
    assert!(!home.join(".codex/skills/olem").exists());
}

#[test]
fn legacy_claude_and_pi_keep_rewriting_and_recover_modes_from_mcp() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let claude = home.join(".claude");
    fs::create_dir_all(&claude).unwrap();
    fs::write(
        claude.join("CLAUDE.md"),
        RULES.replace("Olem (Codex, ", "Olem Workflow ("),
    )
    .unwrap();
    fs::write(home.join(".claude.json"), json!({"mcpServers":{"olem":{"command":"olem","args":["mcp","--global","--host","claude","--mode","ultra"],"env":{"CUSTOM":"keep"}}}}).to_string()).unwrap();
    fs::write(claude.join("settings.json"), json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"olem hook pre-tool-use --host claude"}]}]}}).to_string()).unwrap();
    let pi = home.join(".pi/agent");
    fs::create_dir_all(pi.join("extensions")).unwrap();
    fs::write(
        pi.join("AGENTS.md"),
        RULES.replace("Olem (Codex, ", "Olem Workflow (Pi, "),
    )
    .unwrap();
    fs::write(pi.join("mcp.json"), json!({"mcpServers":{"olem":{"command":"olem","args":["mcp","--global","--host","pi","--mode","lite"],"enabled":true,"exposure":"direct","description":"Olem AST/lexical code exploration, impact analysis, syntax-gated edits, and isolated verification"}}}).to_string()).unwrap();
    fs::write(pi.join("extensions/olem.ts"), "// OLEM_MANAGED_EXTENSION (v0.1.12)\nconst OLEM_BIN: string = \"olem\";\nconst FIXED_ROOT: string | null = null;\n").unwrap();
    ok(home, &["mcp", "--global", "--host", "pi", "--direct"]);
    for (base, mode) in [(&claude, "full"), (&pi, "lite")] {
        assert_eq!(
            read(base.join("olem-install.json")),
            json!({"version":VERSION,"mode":mode,"rules":"strict","rewrite":true})
        );
    }
    assert_eq!(
        read(home.join(".claude.json"))["mcpServers"]["olem"]["env"]["CUSTOM"],
        "keep"
    );
    assert!(
        read(pi.join("mcp.json"))["mcpServers"]
            .get("olem")
            .is_none()
    );
    assert!(
        fs::read_to_string(pi.join("extensions/olem.ts"))
            .unwrap()
            .contains("const CONFIG = ")
    );
}

#[test]
fn broken_host_is_retryable_and_does_not_block_independent_hosts() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    legacy_codex(home, "olem", "'--global'");
    let hooks = home.join(".codex/hooks.json");
    fs::write(&hooks, "bad JSON").unwrap();
    let other = home.join("other.json");
    report(
        home,
        &[
            "setup",
            "--custom",
            "editor",
            "--config",
            other.to_str().unwrap(),
            "--mode",
            "lite",
        ],
    );
    let mut registry = read(home.join(REGISTRY));
    registry["targets"]["custom:editor"]["version"] = json!("0.1.12");
    fs::write(home.join(REGISTRY), registry.to_string()).unwrap();
    fails(home, &["migrate"], "hooks.json");
    let target = &read(home.join(REGISTRY))["targets"]["custom:editor"];
    assert_eq!(target["version"], VERSION);
    assert_eq!(target["mode"], "lite");
    assert!(!home.join(".codex/olem-install.json").exists());
    assert_eq!(
        fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap(),
        RULES
    );
    fs::remove_file(hooks).unwrap();
    ok(home, &["migrate"]);
    assert_eq!(
        read(home.join(".codex/olem-install.json"))["version"],
        VERSION
    );
}
