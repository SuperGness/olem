use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

const OLEM: &str = env!("CARGO_BIN_EXE_olem");
const REGISTRY: &str = "xdg/olem/hosts.json";

#[path = "global_integrations/migration.rs"]
mod migration;

fn command(home: &Path) -> Command {
    let mut cmd = Command::new(OLEM);
    let mut paths = vec![Path::new(OLEM).parent().unwrap().to_path_buf()];
    #[cfg(unix)]
    paths.extend(["/usr/bin".into(), "/bin".into()]);
    #[cfg(windows)]
    paths.push(std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32"));
    cmd.current_dir(home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("XDG_CONFIG_HOME", home.join("xdg"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("local"))
        .env("APPDATA", home.join("roaming"))
        .env("OLEM_INSTALL_DIR", home.join("bin"))
        .env("OLEM_CACHE_DIR", home.join("cache"))
        .env("OLEM_WORKSPACE_DATA_DIR", home.join("workspaces"))
        .env("OLEM_NON_INTERACTIVE", "1")
        .env("TEST_OLEM_BINARY", OLEM);
    for key in [
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "GEMINI_HOME",
        "PI_CODING_AGENT_DIR",
        "DSH_HOME",
        "CODEBUDDY_CONFIG_DIR",
        "KIMI_CODE_HOME",
        "QODER_CONFIG_DIR",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

fn run(home: &Path, args: &[&str]) -> Output {
    command(home).args(args).output().unwrap()
}

fn ok(home: &Path, args: &[&str]) -> String {
    let out = run(home, args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn report(home: &Path, args: &[&str]) -> Value {
    let mut args = args.to_owned();
    args.push("--json");
    serde_json::from_str(&ok(home, &args)).unwrap()
}

fn fails(home: &Path, args: &[&str], message: &str) {
    let out = run(home, args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains(message),
        "{args:?}: {err}"
    );
}

fn read(file: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
}

#[test]
fn printing_and_preview_never_register_or_install() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let stable = if cfg!(windows) {
        r"C:\Programs\Olem\olem.exe"
    } else {
        "/usr/local/bin/olem"
    };
    for format in ["json", "jsonc", "toml"] {
        let copy = ok(
            home,
            &[
                "setup",
                "--print",
                "mcp",
                "--binary",
                stable,
                "--format",
                format,
                "--mcp-path",
                "/tools/mcpServers",
                "--mode",
                "lite",
            ],
        );
        if format == "toml" {
            assert!(
                copy.contains("mcpServers") && copy.contains("custom"),
                "{copy}"
            );
        } else {
            let doc: Value = serde_json::from_str(&copy).unwrap();
            assert_eq!(
                doc["tools"]["mcpServers"]["olem"],
                json!({"command":stable,"args":["mcp","--global","--host","custom","--mode","lite"]})
            );
        }
    }
    let rules = ok(home, &["setup", "--print", "rules", "--mode", "lite"]);
    assert!(rules.contains("olem_explore") && !rules.contains("olem_impact"));
    let skill = ok(home, &["setup", "--print", "skill"]);
    assert!(skill.starts_with("---\nname: olem") && skill.contains("olem_impact"));
    let path = home.join("other/settings.json");
    let preview = report(
        home,
        &[
            "setup",
            "--custom",
            "my-editor",
            "--name",
            "My Editor",
            "--config",
            path.to_str().unwrap(),
            "--mcp-path",
            "/tools/mcpServers",
            "--dry-run",
        ],
    );
    assert_eq!(preview["scope"], "global");
    let row = &preview["reports"][0];
    assert_eq!(row["host"], "custom:my-editor");
    assert!(row.get("client").is_none());
    assert!(
        row["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["applied"] == false)
    );
    assert!(fs::read_dir(home).unwrap().next().is_none());
}

#[test]
fn global_host_flags_reject_ambiguous_and_workspace_targets_before_writing() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    for host in ["codebuddy", "kimi", "qoder"] {
        for action in ["install", "uninstall"] {
            fails(
                home,
                &[action, "--target-dir", ".", "--host", host],
                "--global",
            );
        }
    }
    for action in ["setup", "install", "uninstall"] {
        let help = ok(home, &[action, "--help"]);
        assert!(!help.contains("--client"));
        assert_eq!(help.contains("--config"), action == "setup");
        for host in ["codebuddy", "kimi", "qoder"] {
            assert!(help.contains(host), "{help}");
        }
        fails(
            home,
            &[action, "--host", "codebuddy", "--client", "cli"],
            "--client",
        );
    }
    for args in [
        &["setup", "--host", "codebuddy,kimi", "--adopt"][..],
        &["setup", "--host", "codex", "--adopt"],
        &["setup", "--all", "--adopt"],
        &["setup", "--yes", "--adopt"],
        &["install", "--global", "--host", "claude", "--adopt"],
    ] {
        fails(home, args, "--adopt");
    }
    fails(home, &["setup", "--host", "kimi", "--rewrite"], "--rewrite");
    fails(
        home,
        &["setup", "--host", "qoder", "--config", "settings.json"],
        "--custom",
    );
    fails(
        home,
        &["setup", "--custom", "a", "--hooks", "off"],
        "--hooks",
    );
    fails(
        home,
        &["setup", "--custom", "a", "--config", "settings.json"],
        "absolute",
    );
    fails(
        home,
        &["setup", "--print", "mcp", "--host", "codex"],
        "--print",
    );
    fails(home, &["uninstall", "--global", "--forget"], "--custom");
    fails(
        home,
        &["uninstall", "--global", "--managed-only", "--host", "codex"],
        "--managed-only",
    );
    assert!(fs::read_dir(home).unwrap().next().is_none());
}

#[test]
fn qoder_uses_global_settings_and_adoption_restores_the_original_entry() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let plugin = home.join(".qoder/shared_client/mcp.json");
    let settings = home.join(".qoder/settings.json");
    fs::create_dir_all(plugin.parent().unwrap()).unwrap();
    let untouched = json!({"mcpServers":{"keep":{"command":"other"}}});
    fs::write(&plugin, untouched.to_string()).unwrap();
    let existing = json!({"mcpServers":{"olem":{"command":"old"}}});
    fs::write(&settings, existing.to_string()).unwrap();
    fails(home, &["setup", "--host", "qoder"], "--adopt");
    report(
        home,
        &[
            "setup", "--host", "qoder", "--adopt", "--mode", "lite", "--rules", "strict",
        ],
    );
    report(home, &["setup", "--host", "qoder"]);
    let active = read(&settings);
    assert_eq!(active["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    assert_eq!(active["mcpServers"]["olem"]["args"][3], "qoder");
    assert_eq!(active["mcpServers"]["olem"]["args"][5], "lite");
    assert!(
        active["hooks"]["SessionStart"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("--rules strict")
    );
    assert_eq!(read(&plugin), untouched);
    report(home, &["uninstall", "--global", "--host", "qoder"]);
    assert_eq!(read(&settings), existing);
    assert_eq!(read(&plugin), untouched);
}

fn single_host<'a>(rows: &'a Value, host: &str) -> &'a Value {
    let mut matching = rows
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["host"] == host);
    let row = matching
        .next()
        .unwrap_or_else(|| panic!("missing {host} in {rows}"));
    assert!(matching.next().is_none(), "duplicate {host} in {rows}");
    assert!(row.get("client").is_none(), "{row}");
    row
}

#[test]
fn explicit_global_hosts_use_one_configuration_and_report_per_product() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let cb = report(
        home,
        &[
            "setup",
            "--host",
            "codebuddy",
            "--mode",
            "lite",
            "--rules",
            "strict",
        ],
    );
    single_host(&cb["reports"], "codebuddy");
    let cb_file = home.join(".codebuddy/mcp.json");
    assert_eq!(read(&cb_file)["mcpServers"]["olem"]["args"][3], "codebuddy");
    let hook = fs::read_to_string(home.join(".codebuddy/settings.json")).unwrap();
    assert!(hook.contains("--host codebuddy --mode lite --rules strict"));
    assert!(home.join(".codebuddy/skills/olem/SKILL.md").is_file());
    let kimi = report(
        home,
        &[
            "install", "--global", "--host", "kimi", "--hooks", "off", "--skills", "off",
            "--rules", "prefer",
        ],
    );
    single_host(&kimi["reports"], "kimi");
    let kimi_file = home.join(".kimi-code/mcp.json");
    assert_eq!(
        read(&kimi_file)["mcpServers"]["olem"]["args"],
        json!([
            "mcp", "--global", "--host", "kimi", "--mode", "full", "--rules", "prefer"
        ])
    );
    assert!(!home.join(".kimi-code/config.toml").exists());
    assert!(!home.join(".kimi-code/skills/olem/SKILL.md").exists());
    report(
        home,
        &[
            "setup", "--host", "kimi", "--hooks", "auto", "--skills", "auto",
        ],
    );
    assert!(
        fs::read_to_string(home.join(".kimi-code/config.toml"))
            .unwrap()
            .contains("SessionStart")
    );
    assert!(home.join(".kimi-code/skills/olem/SKILL.md").is_file());
    let setup = report(home, &["setup", "--host", "qoder,qoder"]);
    single_host(&setup["reports"], "qoder");
    let qoder = home.join(".qoder/settings.json");
    let before = fs::read(&qoder).unwrap();
    let preview = report(
        home,
        &["uninstall", "--global", "--host", "qoder", "--dry-run"],
    );
    single_host(&preview["reports"], "qoder");
    assert_eq!(fs::read(&qoder).unwrap(), before);
    let doctor = report(home, &["doctor", "--global"]);
    for host in ["codebuddy", "kimi", "qoder"] {
        let row = single_host(&doctor["hosts"], host);
        assert_eq!(row["global_configured"], true);
        assert_eq!(row["workspace_configured"], false);
        assert_eq!(row["hooks"], true);
        assert_eq!(row["skills"], true);
    }
    let cb = single_host(&doctor["hosts"], "codebuddy");
    assert_eq!(cb["global_mode"], "lite");
    assert_eq!(cb["global_policy"]["rules"], "strict");
    let removed = report(
        home,
        &["uninstall", "--global", "--host", "codebuddy,kimi,qoder"],
    );
    assert_eq!(removed["reports"].as_array().unwrap().len(), 3);
    for host in ["codebuddy", "kimi", "qoder"] {
        single_host(&removed["reports"], host);
    }
    for path in [kimi_file, cb_file, qoder, home.join(REGISTRY)] {
        assert!(
            !path.exists(),
            "{} still exists after uninstall: {:?}",
            path.display(),
            fs::read_to_string(&path)
        );
    }
    let repeated = report(home, &["uninstall", "--global", "--host", "qoder"]);
    assert_eq!(repeated["skipped"], true);
}

#[test]
fn shared_custom_entries_detect_drift_and_support_forget_without_exposing_other_settings() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let path = home.join("settings.json");
    let original = json!({"credential":"never-echo-this","tools":{"mcpServers":{"other":{"command":"other"}}}});
    fs::write(&path, original.to_string()).unwrap();
    let configured = report(
        home,
        &[
            "setup",
            "--custom",
            "editor",
            "--name",
            "My Editor",
            "--config",
            path.to_str().unwrap(),
            "--format",
            "json",
            "--mcp-path",
            "/tools/mcpServers",
            "--mode",
            "lite",
        ],
    );
    assert!(!configured.to_string().contains("never-echo-this"));
    let update = report(home, &["setup", "--custom", "editor", "--mode", "full"]);
    assert_eq!(update["reports"][0]["mode"], "full");
    assert_eq!(
        read(&path)["tools"]["mcpServers"]["olem"]["args"][5],
        "full"
    );
    report(
        home,
        &[
            "setup",
            "--custom",
            "second",
            "--config",
            path.to_str().unwrap(),
        ],
    );
    report(home, &["uninstall", "--custom", "second"]);
    let mut changed = read(&path);
    changed["tools"]["mcpServers"]["olem"]["command"] = "edited".into();
    fs::write(&path, changed.to_string()).unwrap();
    let health = report(home, &["doctor", "--global"]);
    assert_eq!(health["healthy"], false);
    assert!(!health.to_string().contains("never-echo-this"));
    let editor = single_host(&health["hosts"], "custom:editor");
    assert_eq!(editor["name"], "My Editor");
    assert_eq!(editor["rules_up_to_date"], false);
    fails(home, &["uninstall", "--custom", "editor"], "changed");
    report(home, &["uninstall", "--custom", "editor", "--forget"]);
    assert_eq!(read(&path), changed);
    assert!(!home.join(REGISTRY).exists());
}

#[test]
fn adoption_restores_the_original_entry_and_magpie_is_read_only() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let file = home.join("client.jsonc");
    let args = [
        "setup",
        "--custom",
        "mine",
        "--config",
        file.to_str().unwrap(),
    ];
    fs::write(
        &file,
        "{\n// mine\n\"mcpServers\":{\"olem\":{\"command\":\"old\"}}}",
    )
    .unwrap();
    fails(home, &args, "--adopt");
    let mut adopt = args.to_vec();
    adopt.push("--adopt");
    report(home, &adopt);
    report(home, &["uninstall", "--global", "--custom", "mine"]);
    let restored = fs::read_to_string(&file).unwrap();
    assert!(restored.contains("// mine") && restored.contains("\"old\""));
    let magpie = r#"{"mcpServers":{"olem":{"command":"magpie"}}}"#;
    fs::write(&file, magpie).unwrap();
    fails(home, &adopt, "Magpie");
    assert_eq!(fs::read_to_string(file).unwrap(), magpie);
}

#[test]
fn cleanup_preserves_comments_in_an_otherwise_empty_file() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let file = home.join("editor.jsonc");
    report(
        home,
        &[
            "setup",
            "--custom",
            "editor",
            "--config",
            file.to_str().unwrap(),
        ],
    );
    let config = fs::read_to_string(&file).unwrap();
    fs::write(&file, config.replacen('{', "{\n// keep this comment", 1)).unwrap();
    report(home, &["uninstall", "--custom", "editor"]);
    let result = fs::read_to_string(file).unwrap();
    assert!(
        result.contains("// keep this comment") && !result.contains("mcpServers"),
        "{result}"
    );
}

#[test]
fn invalid_kimi_home_reports_the_required_fix_without_selecting_a_file() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let run = |args: &[&str]| {
        command(home)
            .env("KIMI_CODE_HOME", "relative")
            .args(args)
            .output()
            .unwrap()
    };
    let explicit = run(&["setup", "--host", "kimi"]);
    assert!(!explicit.status.success());
    let error = String::from_utf8_lossy(&explicit.stderr);
    assert!(
        error.contains("KIMI_CODE_HOME") && !error.contains("--config"),
        "{error}"
    );
    assert!(fs::read_dir(home).unwrap().next().is_none());
    let plugin = home.join(".vscode/extensions/moonshot-ai.kimi-code-1.0");
    fs::create_dir_all(&plugin).unwrap();
    fs::write(plugin.join("package.json"), "{}").unwrap();
    for flag in ["--yes", "--all"] {
        let preview = run(&["setup", flag, "--dry-run", "--json"]);
        assert!(preview.status.success(), "{preview:?}");
        let data: Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert!(data["notes"].to_string().contains("KIMI_CODE_HOME"));
        assert!(
            data["reports"]
                .as_array()
                .unwrap()
                .iter()
                .all(|h| h["host"] != "kimi")
        );
    }
}

#[test]
fn migration_preserves_global_product_settings_and_ids() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    report(
        home,
        &[
            "setup",
            "--host",
            "kimi,qoder",
            "--mode",
            "lite",
            "--hooks",
            "off",
        ],
    );
    let mut registry = read(home.join(REGISTRY));
    for id in ["kimi", "qoder"] {
        registry["targets"][id]["version"] = json!("0.1.12");
    }
    fs::write(home.join(REGISTRY), registry.to_string()).unwrap();
    ok(home, &["migrate"]);
    let updated = read(home.join(REGISTRY));
    for id in ["kimi", "qoder"] {
        let target = &updated["targets"][id];
        assert_eq!(target["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(target["mode"], "lite");
        assert_eq!(target["hooks"], false);
    }
}

#[cfg(windows)]
#[test]
fn windows_detects_apps_commands_and_extensions_outside_process_path() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let tools = home.join("开发工具/Custom Tools");
    for path in [
        "local/Programs/Antigravity IDE/Antigravity IDE.exe",
        "local/Programs/DeepSeek Harness/DeepSeek Harness.exe",
        "npm/claude.cmd",
        "standalone/codex.exe",
        "managed/pi.cmd",
        "plugins/tencent-cloud.coding-copilot-1.0/package.json",
        "kimi/bin/kimi.exe",
        "npm/qodercli.cmd",
    ] {
        let file = tools.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "{}").unwrap();
    }
    let run = |args: &[&str]| -> Value {
        let out = command(home)
            .env("LOCALAPPDATA", tools.join("local"))
            .env("NPM_CONFIG_PREFIX", tools.join("npm"))
            .env("CODEX_INSTALL_DIR", tools.join("standalone"))
            .env("PI_MANAGED_BIN_DIR", tools.join("managed"))
            .env("VSCODE_EXTENSIONS", tools.join("plugins"))
            .env("KIMI_INSTALL_DIR", tools.join("kimi"))
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let doctor = run(&["doctor", "--global"]);
    let plan = run(&["setup", "--yes", "--dry-run"]);
    for id in [
        "agy",
        "dsh",
        "claude",
        "codex",
        "pi",
        "codebuddy",
        "kimi",
        "qoder",
    ] {
        assert_eq!(single_host(&doctor["hosts"], id)["detected"], true, "{id}");
        single_host(&plan["reports"], id);
    }
    assert!(!home.join(REGISTRY).exists());
}

#[test]
fn automatic_detection_and_managed_only_leave_other_hosts_alone() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let plugin = home.join(".vscode/extensions/moonshot-ai.kimi-code-1.0");
    fs::create_dir_all(&plugin).unwrap();
    fs::write(plugin.join("package.json"), "{}").unwrap();
    let detected = report(home, &["setup", "--yes", "--dry-run"]);
    single_host(&detected["reports"], "kimi");
    let batch = report(home, &["setup", "--host", "codex,kimi"]);
    single_host(&batch["reports"], "codex");
    single_host(&batch["reports"], "kimi");
    let other = home.join("other.toml");
    report(
        home,
        &[
            "setup",
            "--custom",
            "other",
            "--config",
            other.to_str().unwrap(),
            "--mode",
            "lite",
        ],
    );
    let codex = home.join(".codex/config.toml");
    let original = fs::read(&codex).unwrap();
    let cleared = report(home, &["uninstall", "--global", "--managed-only"]);
    assert!(
        cleared["reports"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["host"] != "codex")
    );
    assert_eq!(fs::read(&codex).unwrap(), original);
    assert!(!other.exists() && !home.join(REGISTRY).exists());
    assert_eq!(
        report(home, &["uninstall", "--global", "--managed-only"])["skipped"],
        true
    );
    let all = report(home, &["setup", "--all", "--dry-run"]);
    for host in ["codebuddy", "kimi", "qoder"] {
        single_host(&all["reports"], host);
    }
    report(home, &["setup", "--host", "kimi"]);
    report(home, &["uninstall", "--global", "--all"]);
    assert!(!home.join(REGISTRY).exists());
}

#[cfg(unix)]
#[test]
fn updater_uses_the_installed_cli_for_one_batch_and_preserves_each_mode() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let copied = home.join("manual.json");
    let manual = ok(
        home,
        &["setup", "--print", "mcp", "--binary", "/usr/local/bin/olem"],
    );
    fs::write(&copied, &manual).unwrap();
    report(
        home,
        &[
            "setup", "--host", "kimi", "--mode", "lite", "--hooks", "off",
        ],
    );
    report(home, &["setup", "--host", "codebuddy"]);
    let other = home.join("other.json");
    report(
        home,
        &[
            "setup",
            "--custom",
            "editor",
            "--config",
            other.to_str().unwrap(),
        ],
    );
    let source = home.join("release");
    fs::create_dir_all(&source).unwrap();
    fs::write(
        source.join("olem"),
        "#!/bin/sh\nexec \"$TEST_OLEM_BINARY\" \"$@\"\n",
    )
    .unwrap();
    assert!(
        Command::new("tar")
            .current_dir(home)
            .args(["-czf", "release.tar.gz", "-C", "release", "olem"])
            .status()
            .unwrap()
            .success()
    );
    let bin = home.join("installed/olem");
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    let args = [
        "update",
        "--binary",
        bin.to_str().unwrap(),
        "--from-archive",
        "release.tar.gz",
    ];
    let before = fs::read(home.join(REGISTRY)).unwrap();
    let mut skip = args.to_vec();
    skip.push("--no-refresh");
    assert!(report(home, &skip).get("refreshed_hosts").is_none());
    assert_eq!(fs::read(home.join(REGISTRY)).unwrap(), before);
    let result = report(home, &args);
    let refreshed = result["refreshed_hosts"].as_array().unwrap();
    assert_eq!(refreshed.len(), 3, "{result}");
    assert!(refreshed.iter().all(|h| h["refreshed"] == true), "{result}");
    for host in ["kimi", "codebuddy", "custom:editor"] {
        single_host(&result["refreshed_hosts"], host);
    }
    let target = read(home.join(REGISTRY));
    assert_eq!(target["targets"]["kimi"]["mode"], "lite");
    assert_eq!(target["targets"]["kimi"]["hooks"], false);
    assert_eq!(target["targets"]["codebuddy"]["mode"], "full");
    assert_eq!(target["targets"]["custom:editor"]["mode"], "full");
    assert_eq!(
        read(&other)["mcpServers"]["olem"]["command"],
        bin.canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(fs::read_to_string(copied).unwrap(), manual);
}
