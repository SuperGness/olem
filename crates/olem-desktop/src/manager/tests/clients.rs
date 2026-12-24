use super::*;
use installer::mcp_config::{self, ConfigFormat};

fn ready() -> Result<(tempfile::TempDir, Manager)> {
    let (tmp, manager) = fixture();
    for (version, names) in [
        ("0.1.0", "codex"),
        ("0.1.1", "codex, codebuddy, kimi, qoder, custom"),
        ("0.1.2", "codex, codebuddy, kimi, qoder, custom"),
    ] {
        install_fixture(&manager, version);
        let path = manager.stored(version)?;
        let help = format!(
            r#"if [ "$1" = mcp ] && [ "$2" = --help ]; then
    [ "$HOME" -ef . ] || exit 21
    echo '    --host <HOST>  custom and codebuddy require --global'
    echo '        [possible values: {names}]'
    echo '    --rules <RULES> [possible values: strict, prefer, off]'
    exit 0
fi
id="$3""#
        );
        fs::write(
            &path,
            fs::read_to_string(&path)?.replace("id=\"$3\"", &help),
        )?;
    }
    manager.apply(&manager.preview_switch("0.1.1")?, false)?;
    Ok((tmp, manager))
}

fn configure(id: &str, options: ClientOptions) -> Operation {
    Operation::Configure {
        id: id.into(),
        options,
    }
}
fn remove(id: &str, forget: bool) -> Operation {
    Operation::Remove {
        id: id.into(),
        forget,
    }
}

#[test]
fn products_update_independently_and_switch_or_roll_back_together() -> Result<()> {
    let (_tmp, manager) = ready()?;
    let home = &manager.paths.home_dir;
    let clients = [("codebuddy", "CodeBuddy"), ("qoder", "Qoder")];
    for (id, name) in clients {
        let preview = manager.preview_client(configure(id, ClientOptions::default()))?;
        let plan = preview.clients.as_ref().unwrap();
        assert_eq!(plan.names, [(id.to_owned(), name.to_owned())].into());
        assert_eq!(plan.plan.reports(true)[0].host, id);
        assert!(preview.needs_confirmation());
        assert!(
            preview
                .files
                .iter()
                .all(|p| p.starts_with(home)
                    || p.starts_with(olem_proto::normalize_canon_path(home)))
        );
        assert!(manager.apply(&preview, false).is_err());
        manager.apply(&preview, true)?;
    }
    let state = manager.state()?;
    assert_eq!(state.managed().count(), 2);
    assert!(
        state
            .managed()
            .all(|s| s.issues.is_empty() && s.siblings.is_empty())
    );
    let opts = ClientOptions {
        rules: Some(RulePolicy::Strict),
        mode: Some(OlemMode::Lite),
        hooks: Some(false),
        skills: Some(false),
        ..Default::default()
    };
    let other_file = home.join(".qoder/settings.json");
    let other_content = fs::read(&other_file)?;
    let update = manager.preview_client(configure("codebuddy", opts))?;
    assert_eq!(update.clients.as_ref().unwrap().names.len(), 1);
    manager.apply(&update, true)?;
    assert_eq!(fs::read(&other_file)?, other_content);
    let file = home.join(".codebuddy/mcp.json");
    let content = fs::read_to_string(&file)?;
    assert!(content.contains("strict") && content.contains("lite"));
    assert!(!home.join(".codebuddy/skills/olem/SKILL.md").exists());
    let old = manager.preview_switch("0.1.0").unwrap_err();
    assert!(old.to_string().contains("CodeBuddy、Qoder"));
    assert_eq!(fs::read_to_string(&file)?, content);
    let preview = manager.preview_switch("0.1.2")?;
    let reports = preview.clients.as_ref().unwrap().plan.reports(true);
    let ids = reports.iter().map(|r| r.host.as_str()).collect::<Vec<_>>();
    assert_eq!(ids, ["codebuddy", "qoder"]);
    manager.apply(&preview, true)?;
    assert!(
        manager
            .state()?
            .managed()
            .all(|s| s.target.as_ref().unwrap().version == "0.1.2")
    );
    manager.apply(&manager.preview_rollback()?, true)?;
    assert!(
        manager
            .state()?
            .managed()
            .all(|s| s.target.as_ref().unwrap().version == "0.1.1")
    );
    manager.apply(&manager.preview_client(remove("codebuddy", false))?, true)?;
    assert!(!file.exists());
    assert_eq!(fs::read(&other_file)?, other_content);
    manager.apply(&manager.preview_client(remove("qoder", false))?, true)?;
    assert!(!other_file.exists());
    Ok(())
}

#[test]
fn shared_custom_hosts_update_mode_together_and_keep_their_names() -> Result<()> {
    let (_tmp, manager) = ready()?;
    let file = manager.paths.home_dir.join("shared/mcp.json");
    for name in ["First", "Second"] {
        let preview = manager.preview_custom(ClientOptions {
            name: Some(name.into()),
            config: Some(file.clone()),
            ..Default::default()
        })?;
        manager.apply(&preview, true)?;
    }
    let options = ClientOptions {
        mode: Some(OlemMode::Lite),
        name: Some("Renamed".into()),
        ..Default::default()
    };
    let update = manager.preview_client(configure("custom:first", options))?;
    let plan = update.clients.as_ref().unwrap();
    assert_eq!(plan.names["custom:first"], "Renamed");
    assert_eq!(plan.names["custom:second"], "Second");
    assert_eq!(plan.plan.shared.len(), 1);
    manager.apply(&update, true)?;
    assert!(
        manager.state()?.managed().all(|s| {
            s.siblings.len() == 1 && s.target.as_ref().unwrap().mode == OlemMode::Lite
        })
    );
    let content = fs::read_to_string(&file)?;
    assert!(content.contains("lite"));
    manager.apply(
        &manager.preview_client(remove("custom:first", false))?,
        true,
    )?;
    assert_eq!(fs::read_to_string(&file)?, content);
    manager.apply(
        &manager.preview_client(remove("custom:second", false))?,
        true,
    )?;
    assert!(!file.exists());
    Ok(())
}

#[test]
fn adoption_stale_preview_restore_and_forget_are_distinct() -> Result<()> {
    let (_tmp, manager) = ready()?;
    let file = manager.paths.home_dir.join("editor/global.jsonc");
    let before = "{\n// keep this\n\"tools\":{\"servers\":{\"olem\":{\"command\":\"previous\",\"secret\":\"not-for-debug\"}}}}";
    write(&file, before);
    let mut options = ClientOptions {
        name: Some("My Editor".into()),
        config: Some(file.clone()),
        ..Default::default()
    };
    assert!(manager.preview_custom(options.clone()).is_err());
    options.adopt = true;
    let preview = manager.preview_custom(options.clone())?;
    assert!(preview.clients.as_ref().unwrap().adopts);
    assert!(!format!("{preview:?}").contains("not-for-debug"));
    assert!(manager.apply(&preview, false).is_err());
    assert_eq!(fs::read_to_string(&file)?, before);
    write(&file, format!("{before}\n"));
    assert!(manager.apply(&preview, true).is_err());
    let revised = manager.apply_confirmed(&preview)?.unwrap();
    assert_ne!(*revised, preview);
    assert!(!file.with_added_extension("olem-original.bak").exists());
    manager.apply(&revised, true)?;
    assert!(fs::read_to_string(&file)?.contains("keep this"));
    let id = "custom:my-editor";
    let status = manager.state()?.managed().next().unwrap().clone();
    assert_eq!(status.id, id);
    let target = status.target.unwrap();
    assert_eq!(target.location.segments, ["tools", "servers"]);
    assert!(!target.hooks && !target.skills && target.rules == RulePolicy::Off);
    manager.apply(&manager.preview_client(remove(id, false))?, true)?;
    let restored = mcp_config::read_server(
        ConfigFormat::Jsonc,
        &fs::read_to_string(&file)?,
        &target.location.segments,
    )?
    .unwrap();
    assert_eq!(restored["command"], "previous");
    manager.apply(&manager.preview_custom(options)?, true)?;
    write(&file, before);
    assert!(!manager.state()?.managed().next().unwrap().issues.is_empty());
    assert!(manager.preview_client(remove(id, false)).is_err());
    fs::remove_file(manager.binary())?;
    let forget = manager.preview_client(remove(id, true))?;
    assert_eq!(forget.client_removal(), Some(true));
    assert!(!forget.files.contains(&file));
    manager.apply(&forget, true)?;
    assert_eq!(fs::read_to_string(&file)?, before);
    assert_eq!(manager.state()?.managed().count(), 0);
    Ok(())
}

#[test]
fn legacy_validation_failure_rolls_back_managed_updates_and_program() -> Result<()> {
    let (_tmp, manager) = ready()?;
    let file = manager.paths.home_dir.join("editor/global.toml");
    let options = ClientOptions {
        name: Some("Other editor".into()),
        config: Some(file.clone()),
        ..Default::default()
    };
    manager.apply(&manager.preview_custom(options)?, true)?;
    let before = fs::read(&file)?;
    let registry = Inventory::load(&manager.paths)?.registry_path;
    let saved = fs::read(&registry)?;
    write(
        &manager.paths.codex_dir.join("config.toml"),
        "[mcp_servers.olem]\ncommand='olem'\nargs=['mcp','--global','--host','codex','--mode','lite']\n",
    );
    let preview = manager.preview_switch("0.1.2")?;
    assert!(preview.clients.is_some() && preview.changes.len() == 1);
    let error = manager.apply(&preview, true).unwrap_err();
    assert!(format!("{error:#}").contains("验证失败"), "{error:#}");
    assert_eq!(fs::read(&file)?, before);
    assert_eq!(fs::read(&registry)?, saved);
    assert_eq!(discovery::probe(&manager.binary())?, "0.1.1");
    Ok(())
}

#[test]
fn builtins_reject_path_overrides_and_respect_magpie_assignments() -> Result<()> {
    let (_tmp, manager) = ready()?;
    let id = "qoder";
    let file = manager.paths.home_dir.join(".qoder/settings.json");
    let override_path = manager.paths.home_dir.join("other/mcp.json");
    let options = ClientOptions {
        config: Some(override_path.clone()),
        ..Default::default()
    };
    assert!(manager.preview_client(configure(id, options)).is_err());
    assert!(!override_path.exists());
    let preview = manager.preview_client(configure(id, ClientOptions::default()))?;
    write(
        &manager.libraries[0],
        br#"{"mcp":[{"name":"olem","agents":["qoder"]}]}"#,
    );
    assert!(manager.apply(&preview, true).is_err());
    assert!(manager.state()?.read_only_clients.contains(id));
    assert!(!file.exists());
    fs::remove_file(&manager.libraries[0])?;
    manager.apply(&preview, true)?;
    assert!(fs::read_to_string(file)?.contains("qoder"));
    Ok(())
}

#[test]
#[ignore = "requires cargo build -p olem-cli --bin olem"]
fn real_cli_exposes_supported_managed_hosts() -> Result<()> {
    let binary = std::env::current_exe()?
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(EXE);
    let (_tmp, manager) = fixture();
    let paths = &manager.paths;
    let config = paths.home_dir.join("new-client/global.toml");
    let options = ClientOptions {
        config: Some(config),
        name: Some("Other editor".into()),
        ..Default::default()
    };
    let program = manager.preview_use(&binary)?;
    manager.apply(&program, true)?;
    let names = manager.state()?.supported;
    for product in ["codebuddy", "kimi", "qoder", "custom"] {
        assert!(names.iter().any(|name| name == product), "{names:?}");
    }
    manager.apply(&manager.preview_custom(options)?, true)?;
    let state = manager.state()?;
    let client = state.managed().next().unwrap();
    assert!(client.issues.is_empty(), "{:?}", client.issues);
    assert_eq!(client.target.as_ref().unwrap().binary, program.entry);

    let home = &paths.home_dir;
    let cli = |args: &[&str]| -> Result<serde_json::Value> {
        let output = std::process::Command::new(&program.entry)
            .env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .env("OLEM_INSTALL_DIR", program.entry.parent().unwrap())
            .current_dir(home)
            .args(args)
            .arg("--json")
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    for id in ["codebuddy", "qoder"] {
        manager.apply(
            &manager.preview_client(configure(id, ClientOptions::default()))?,
            true,
        )?;
    }
    cli(&[
        "setup",
        "--host",
        "kimi",
        "--binary",
        program.entry.to_str().unwrap(),
    ])?;
    let report = cli(&["doctor", "--global"])?;
    let state = manager.state()?;
    assert_eq!(state.managed().count(), 4);
    for host in ["codebuddy", "kimi", "qoder"] {
        let rows: Vec<_> = report["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["host"] == host)
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["global_configured"], true);
        assert!(rows[0].get("client").is_none());
        assert!(state.managed().any(|s| s.id == host && s.issues.is_empty()));
    }
    cli(&["uninstall", "--global", "--host", "codebuddy,kimi,qoder"])?;
    let after = manager.state()?;
    assert_eq!(after.managed().count(), 1);
    assert_eq!(after.managed().next().unwrap().id, client.id);
    Ok(())
}
