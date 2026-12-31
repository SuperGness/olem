use super::*;
use serde_json::json;

mod client_versions;
#[cfg(unix)]
mod clients;

fn fixture() -> (tempfile::TempDir, Manager) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("Olem test home");
    fs::create_dir(&home).unwrap();
    let manager = Manager {
        paths: GlobalHostPaths::under_home(&home),
        root: home.join(".olem/desktop"),
        search: vec![home.join("external")],
        libraries: vec![home.join(".magpie/library.json")],
    };
    (tmp, manager)
}

#[test]
fn manager_lock_excludes_other_windows_until_released() -> Result<()> {
    let (_tmp, manager) = fixture();
    let lock = manager.lock()?;
    let error = manager.lock().err().expect("另一个窗口不能同时取得管理锁");
    assert!(error.to_string().contains("另一个窗口"));
    drop(lock);
    let _next = manager.lock()?;
    Ok(())
}

fn write(path: &Path, data: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

#[cfg(unix)]
#[test]
fn host_versions_are_independent_of_olem_and_connection_status() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, mut manager) = fixture();
    let bin = manager.search[0].clone();
    let bundled = bin.join("codex-cli/bin");
    manager.search.insert(0, bundled.clone());
    let executable = |path: &Path, output: &str| {
        write(
            path,
            format!("#!/bin/sh\n[ \"$1\" = --version ] || exit 1\necho '{output}'\n"),
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    executable(&bundled.join("codex"), "codex-cli 0.180.0-alpha.5");
    executable(&bin.join("codex"), "codex-cli 0.177.4");
    executable(&bin.join("claude"), "2.1.346 (Claude Code)");
    executable(&bin.join("pi"), "pi v1.9.0");
    executable(&bin.join("agy"), "1.5.32");
    executable(&bin.join("dsh"), "dsh v0.3.0-rc.3");
    write(
        &manager.paths.codex_dir.join("config.toml"),
        "[mcp_servers.olem]\ncommand='olem'\nargs=['mcp','--global']\n",
    );
    write(
        &manager.paths.codex_dir.join("olem-install.json"),
        br#"{"version":"0.1.16","mode":"full","rules":"prefer","rewrite":false}"#,
    );
    let state = manager.state().unwrap();
    let host = |id| state.hosts.iter().find(|h| h.id == id).unwrap();
    assert!(host("codex").connected());
    assert_eq!(host("codex").olem_version.as_deref(), Some("0.1.16"));
    assert!(!host("pi").configured);
    assert_eq!(host("dsh").name, "DeepSeek Harness");
    for (id, version) in [
        ("codex", "0.177.4"),
        ("claude", "2.1.346"),
        ("pi", "1.9.0"),
        ("agy", "1.5.32"),
        ("dsh", "0.3.0-rc.3"),
    ] {
        let installed = host(id).installation.as_ref().unwrap();
        assert_eq!(installed.version.as_deref().unwrap(), version);
        assert_eq!(installed.path, bin.join(id));
    }
    executable(&bin.join("codex"), "invalid");
    fs::remove_file(bin.join("pi")).unwrap();
    let state = manager.state().unwrap();
    let host = |id| state.hosts.iter().find(|h| h.id == id).unwrap();
    assert!(
        host("codex")
            .installation
            .as_ref()
            .unwrap()
            .version
            .is_err()
    );
    assert!(host("pi").installation.is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn desktop_host_versions_come_from_the_application_bundle() {
    let (_tmp, manager) = fixture();
    let apps = manager.paths.home_dir.join("Applications");
    for (name, version) in [
        ("Antigravity", "2.43.0"),
        ("DeepSeek Harness", "0.3.0-rc.3"),
    ] {
        write(
            &apps.join(format!("{name}.app/Contents/Info.plist")),
            format!(
                r#"<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"#
            ),
        );
    }
    let state = manager.state().unwrap();
    for (id, version) in [("agy", "2.43.0"), ("dsh", "0.3.0-rc.3")] {
        let host = state.hosts.iter().find(|h| h.id == id).unwrap();
        assert!(host.detected && !host.configured);
        let app = host.installation.as_ref().unwrap();
        assert_eq!(app.version.as_deref().unwrap(), version);
        assert!(app.path.starts_with(&apps));
    }
}

fn cli_release(version: &str, target: &str) -> serde_json::Value {
    json!({
        "version": version, "tag": format!("v{version}"), "targets": [target],
        "publishedAt": 1797959242, "releaseNotes": "## 改进\n\n- 修复旧版升级问题",
        "releaseUrl": "https://example.org/not-a-download-source"
    })
}

#[test]
fn cli_list_and_lookup_share_notes_date_and_platform_checks() -> Result<()> {
    let target = "x86_64-pc-windows-msvc";
    let release = cli_release("0.1.10", target);
    let page = json!({
        "items": [cli_release("0.1.2", target), release],
        "offset": 0, "limit": 5, "total": 2
    });
    let catalog = ReleaseCatalog::default().load_with(5, target, |offset| {
        assert_eq!(offset, 0);
        Ok(serde_json::to_vec(&page)?)
    })?;
    assert_eq!(catalog.next_offset, None);
    let latest = catalog.latest_stable().unwrap();
    assert_eq!(latest.version, "0.1.10");
    assert_eq!(
        latest.notes.as_deref(),
        Some("## 改进\n\n- 修复旧版升级问题")
    );
    let date = chrono::DateTime::parse_from_rfc3339(latest.published_at.as_ref().unwrap())?;
    assert_eq!(date.timestamp(), 1797959242);
    let version = SemVer::parse("v0.1.10")?;
    let raw = serde_json::to_vec(&release)?;
    assert_eq!(&Release::from_response(&raw, &version, target)?, latest);
    assert!(Release::from_response(&raw, &SemVer::parse("0.1.2")?, target).is_err());
    assert!(Release::from_response(&raw, &version, "aarch64-apple-darwin").is_err());
    for (field, value) in [
        ("tag", json!("magpie-v0.1.10")),
        ("targets", json!([])),
        ("publishedAt", json!("invalid")),
        ("releaseNotes", json!(null)),
    ] {
        let mut bad = page.clone();
        bad["items"][1][field] = value;
        let result =
            ReleaseCatalog::default().load_with(5, target, |_| Ok(serde_json::to_vec(&bad)?));
        assert!(result.is_err(), "{field}");
    }
    let rc = cli_release("0.2.0-rc.1", target);
    let candidate = SemVer::parse("0.2.0-rc.1")?;
    assert!(Release::from_response(&serde_json::to_vec(&rc)?, &candidate, target).is_err());
    Ok(())
}

#[test]
fn releases_stop_after_five_and_resume_without_repeating_pages() -> Result<()> {
    let target = "aarch64-apple-darwin";
    let page = |offset, total, versions: &[u32]| {
        let items: Vec<_> = versions
            .iter()
            .map(|n| cli_release(&format!("0.1.{n}"), target))
            .collect();
        serde_json::to_vec(&json!({"items":items, "offset":offset, "limit":5, "total":total}))
            .unwrap()
    };
    let first = ReleaseCatalog::default().load_with(5, target, |offset| {
        assert_eq!(offset, 0);
        Ok(page(0, 10, &[10, 9, 8, 7, 6]))
    })?;
    assert_eq!(first.entries.len(), 5);
    assert_eq!(first.next_offset, Some(5));
    let more = first.load_with(10, target, |offset| {
        Ok(match offset {
            5 => page(5, 11, &[6, 5, 4, 3, 2]),
            10 => page(10, 11, &[1]),
            _ => panic!("不应查询偏移量 {offset}"),
        })
    })?;
    assert_eq!(more.entries.len(), 10);
    assert_eq!(more.entries[5].version, "0.1.5");
    assert_eq!(more.next_offset, None);
    let empty = ReleaseCatalog::default().load_with(5, target, |_| Ok(page(0, 0, &[])))?;
    assert!(empty.entries.is_empty() && empty.next_offset.is_none());
    assert!(
        ReleaseCatalog::default()
            .load_with(5, target, |_| Ok(page(5, 6, &[1])))
            .is_err()
    );
    let complete =
        ReleaseCatalog::default().load_with(5, target, |_| Ok(page(0, 5, &[5, 4, 3, 2, 1])))?;
    assert_eq!(complete.next_offset, None);
    Ok(())
}

#[test]
fn empty_magpie_lists_preserve_host_detection_and_invalid_data_blocks_writes() {
    let (_tmp, manager) = fixture();
    let library = &manager.libraries[0];
    write(library, br#"{"mcp":null,"projects":null}"#);
    let state = manager.state().unwrap();
    assert!(state.warnings.is_empty());
    assert_eq!(state.hosts.len(), 5);
    assert!(state.hosts.iter().all(|h| !h.magpie && !h.read_only));
    write(
        library,
        br#"{"mcp":[{"name":"olem","agents":["codex"]}],"projects":[{"servers":null}]}"#,
    );
    assert!(manager.health("codex").unwrap().magpie);
    write(library, br#"{"mcp":"invalid"}"#);
    assert!(manager.hosts().is_err());
    assert!(manager.preview_host("codex", None).is_err());
}

#[test]
fn magpie_global_assignments_and_foreign_commands_are_read_only() {
    let (_tmp, manager) = fixture();
    write(&manager.libraries[0], json!({
        "mcp": [{"name":"alias","command":"npx","args":["@olemer/cli@latest","mcp"],"agents":["antigravity", "claude"]}],
        "projects": [{"dir":"/demo","servers":{"alias":["pi"]}}]
    }).to_string());
    let config = manager.paths.codex_dir.join("config.toml");
    write(
        &config,
        "[mcp_servers.olem]\ncommand='other'\nargs=['mcp','--global']\n",
    );
    let state = manager.state().unwrap();
    assert_eq!(state.hosts.len(), 5);
    assert!(state.installed.is_empty() && state.active.is_none());
    for id in ["claude", "agy"] {
        assert!(manager.health(id).unwrap().magpie);
        assert!(manager.preview_host(id, None).is_err());
    }
    assert!(!manager.health("pi").unwrap().magpie);
    assert!(manager.health("pi").unwrap().read_only);
    assert!(manager.health("codex").unwrap().read_only);
    assert!(manager.preview_host("codex", None).is_err());
    assert!(!manager.root.exists());
}

#[test]
fn pi_mcp_advisories_leave_the_installation_and_other_extensions_alone() -> Result<()> {
    let (_tmp, manager) = fixture();
    let gp = &manager.paths;
    let bin = gp.bin_install_dir.join(EXE);
    write(&bin, "test");
    let settings = gp.pi_agent_dir.join("settings.json");
    let content = r#"{"packages":["npm:pi-hashline",{"source":"npm:pi-mcp-adapter","extensions":["*.ts"]}],"extensions":["-builtin:mcp"]}"#;
    write(&settings, content);
    installer::install_pi_global(gp, &bin, OlemMode::Full, Default::default(), false)?;
    let pi = manager.health("pi")?;
    assert!(pi.connected() && pi.conflicts.is_empty());
    assert!(pi.issues.iter().any(|s| s.contains("pi-mcp-adapter")));
    assert!(
        manager
            .hosts()?
            .iter()
            .find(|h| h.id == "pi")
            .unwrap()
            .issues
            .is_empty()
    );
    assert_eq!(fs::read_to_string(&settings)?, content);
    write(&settings, r#"{"extensions":["-builtin:mcp"]}"#);
    assert!(
        manager
            .health("pi")?
            .issues
            .iter()
            .any(|s| s.contains("内置 MCP"))
    );
    write(&settings, r#"{"packages":["npm:pi-hashline"]}"#);
    assert!(manager.health("pi")?.issues.is_empty());
    Ok(())
}

#[test]
fn health_groups_only_hard_conflicts_for_connected_hosts() {
    let (_tmp, manager) = fixture();
    let gp = &manager.paths;
    write(
        &manager.libraries[0],
        br#"{"mcp":[{"name":"olem","agents":["antigravity"]}],"projects":[{"servers":{"olem":["pi"]}}]}"#,
    );
    let config = gp.codex_dir.join("config.toml");
    let toml = "[mcp_servers.olem]\ncommand='olem'\nargs=['mcp','--global']\n\
                [mcp_servers.graph]\ncommand='codegraph'\n\
                [mcp_servers.serena]\nenabled=false\n\
                [mcp_servers.probe]\ncommand='probe-mcp'\n";
    write(&config, toml);
    write(
        &gp.codex_dir.join("AGENTS.md"),
        "<!-- CODEGRAPH_START -->\nUse codegraph\n<!-- CODEGRAPH_END -->",
    );
    write(
        &gp.agy_config_dir.join("plugins/agy-fast/plugin.json"),
        "{}",
    );
    let mcp = br#"{"mcpServers":{"serena":{"command":"serena"}}}"#;
    write(&gp.claude_json_path, mcp);
    write(&gp.pi_agent_dir.join("mcp.json"), mcp);
    let state = manager.state().unwrap();
    let host = |id| state.hosts.iter().find(|h| h.id == id).unwrap();
    let codex = host("codex");
    assert!(codex.connected() && codex.issues.is_empty());
    assert_eq!(codex.conflicts.len(), 1);
    let locations = &codex.conflicts["codegraph"];
    assert_eq!(locations.len(), 2);
    assert_eq!(locations[0].server_key.as_deref(), Some("graph"));
    assert_eq!(locations[1].kind, "managed_rule");
    assert_eq!(host("agy").conflicts["agy-fast"].len(), 1);
    assert!(manager.preview_conflict("agy", "agy-fast").is_err());
    assert!(manager.preview_conflict("codex", "probe").is_err());
    assert!(manager.preview_conflict("claude", "serena").is_err());
    assert!(host("claude").conflicts.is_empty());
    assert!(host("pi").magpie_project && host("pi").conflicts.is_empty());
    assert_eq!(fs::read_to_string(&config).unwrap(), toml);
    write(&config, "[mcp_servers.graph]\ncommand='codegraph'\n");
    assert!(manager.health("codex").unwrap().conflicts.is_empty());
}

#[test]
fn resolving_one_plugin_backs_up_all_its_locations_and_preserves_other_hosts() {
    let (_tmp, manager) = fixture();
    let gp = &manager.paths;
    let config = gp.codex_dir.join("config.toml");
    let rules = gp.codex_dir.join("AGENTS.md");
    let original = "[mcp_servers.olem]\ncommand='olem'\nargs=['mcp','--global']\n\
                    [mcp_servers.graph]\ncommand='codegraph'\n\
                    [mcp_servers.serena]\ncommand='serena'\n";
    let text = "keep me\n<!-- CODEGRAPH_START -->\nUse codegraph\n<!-- CODEGRAPH_END -->\n";
    write(&config, original);
    write(&rules, text);
    let claude =
        br#"{"mcpServers":{"olem":{"command":"olem","args":["mcp","--global"]},"codegraph":{}}}"#;
    write(&gp.claude_json_path, claude);
    let preview = manager.preview_conflict("codex", "codegraph").unwrap();
    let backups: BTreeMap<_, _> = preview
        .changes()
        .map(|(c, backup)| (c.config_path.clone(), backup.to_owned()))
        .collect();
    assert_eq!(backups.len(), 2);
    assert!(backups.values().all(|p| !p.exists()));
    assert_eq!(fs::read_to_string(&config).unwrap(), original);
    assert_eq!(fs::read_to_string(&rules).unwrap(), text);
    write(&config, format!("{original}# edited during preview\n"));
    assert!(manager.resolve_conflict(preview).is_err());
    assert!(backups.values().all(|p| !p.exists()));
    assert_eq!(fs::read_to_string(&rules).unwrap(), text);
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .ends_with("# edited during preview\n")
    );
    write(&config, original);
    let preview = manager.preview_conflict("codex", "codegraph").unwrap();
    manager.resolve_conflict(preview).unwrap();
    assert_eq!(fs::read_to_string(&backups[&config]).unwrap(), original);
    assert_eq!(fs::read_to_string(&backups[&rules]).unwrap(), text);
    assert_eq!(fs::read(&gp.claude_json_path).unwrap(), claude);
    assert_eq!(fs::read_to_string(&rules).unwrap().trim(), "keep me");
    let codex = manager.health("codex").unwrap();
    assert!(codex.connected());
    assert_eq!(
        codex.conflicts.keys().copied().collect::<Vec<_>>(),
        ["serena"]
    );
}

#[test]
fn plugin_directory_disable_rechecks_ownership_and_preserves_a_new_backup() {
    let (_tmp, manager) = fixture();
    let gp = &manager.paths;
    let dir = gp.agy_config_dir.join("plugins/agy-fast");
    write(&dir.join("plugin.json"), "{}");
    write(
        &gp.config_dir("agy").join("mcp_config.json"),
        br#"{"mcpServers":{"olem":{"command":"olem","args":["mcp","--global"]}}}"#,
    );
    let preview = manager.preview_conflict("agy", "agy-fast").unwrap();
    write(
        &manager.libraries[0],
        br#"{"mcp":[{"name":"olem","agents":["antigravity"]}]}"#,
    );
    assert!(manager.resolve_conflict(preview).is_err());
    assert!(dir.is_dir());
    fs::remove_file(&manager.libraries[0]).unwrap();
    let preview = manager.preview_conflict("agy", "agy-fast").unwrap();
    write(&dir.join("plugin.json"), br#"{"version":2}"#);
    assert!(manager.resolve_conflict(preview).is_err());
    assert!(dir.is_dir());
    let preview = manager.preview_conflict("agy", "agy-fast").unwrap();
    let dest = preview.changes().next().unwrap().1.to_owned();
    assert_eq!(dest, gp.agy_config_dir.join(".agy-fast.olem-disabled"));
    fs::create_dir(&dest).unwrap();
    assert!(manager.resolve_conflict(preview).is_err());
    assert!(dir.is_dir());
    let preview = manager.preview_conflict("agy", "agy-fast").unwrap();
    let backup = preview.changes().next().unwrap().1.to_owned();
    assert_ne!(dest, backup);
    manager.resolve_conflict(preview).unwrap();
    assert!(backup.join("plugin.json").exists() && dest.is_dir() && !dir.exists());
    assert!(manager.health("agy").unwrap().conflicts.is_empty());
}

#[test]
fn dsh_yaml_conflicts_are_manual_only() {
    let (_tmp, manager) = fixture();
    let path = manager.paths.dsh_dir.join("profiles/web/cordis.patch.yml");
    let text = format!(
        "{}\ncommand: \"olem\"\nargs:\n  - \"mcp\"\n  - \"--global\"\n{}\nserena:\n  command: serena\n",
        installer::DSH_YAML_BLOCK_START,
        installer::DSH_YAML_BLOCK_END
    );
    write(&path, &text);
    let host = manager.health("dsh").unwrap();
    assert!(host.connected());
    assert!(host.manual_resolution(&host.conflicts["serena"]).is_some());
    assert!(manager.preview_conflict("dsh", "serena").is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), text);
}
#[test]
fn rejects_launchers_and_untrusted_versions() {
    let (_tmp, manager) = fixture();
    let launcher = manager.search[0].join(EXE);
    write(&launcher, "#!/bin/sh\necho 'olem 0.1.0'\n");
    assert!(manager.preview_use(&launcher).is_err());
    assert!(manager.state().unwrap().local.is_empty());
    for input in [
        "../1.0.0",
        "1.0.0+build",
        "magpie-v0.1.0",
        "1.2.3/../../other",
    ] {
        assert!(manager.preview_switch(input).is_err());
        assert!(manager.remove(input).is_err());
    }
    assert!(!manager.root.exists());
}

#[cfg(unix)]
fn install_fixture(manager: &Manager, version: &str) {
    let binary = manager.stored(version).unwrap();
    let script = r##"#!/bin/sh
if [ "$1" = --version ]; then echo 'olem VERSION'; exit 0; fi
id="$3"
if [ "$id" = pi ]; then echo "invalid value 'pi' for '--host'" >&2; exit 2; fi
if [ "$id" != codex ]; then echo 'unexpected host' >&2; exit 2; fi
dry=false
for arg in "$@"; do if [ "$arg" = --dry-run ]; then dry=true; fi; done
config="$HOME/.codex/config.toml"
if [ "$dry" = false ]; then
    mkdir -p "$HOME/.codex"
    printf "[mcp_servers.olem]\ncommand='/invalid/olem'\nargs=['mcp','--global','--host','codex','--mode','lite']\n" > "$config"
fi
printf '{"scope":"global","dry_run":%s,"reports":[{"host":"codex","mode":"lite","dry_run":%s,"actions":[{"path":"%s","action":"replace","applied":false}]}]}' "$dry" "$dry" "$config"
"##;
    write(&binary, script.replace("VERSION", version));
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    write(&binary.parent().unwrap().join("source"), "fixture");
}

#[cfg(unix)]
#[test]
fn offline_switch_rollback_and_delete_leave_external_binaries_intact() {
    let (_tmp, manager) = fixture();
    let external = manager.search[0].join(EXE);
    write(&external, b"unrelated");
    install_fixture(&manager, "0.1.2");
    install_fixture(&manager, "0.1.10");
    let first = manager.preview_switch("v0.1.2").unwrap();
    assert!(!manager.binary().exists());
    manager.apply(&first, false).unwrap();
    for rc in first
        .files
        .iter()
        .skip(1)
        .filter(|path| path.extension().is_none_or(|ext| ext != "fish"))
    {
        let shell = std::process::Command::new("/bin/sh")
            .env("HOME", &manager.paths.home_dir)
            .env("PATH", &manager.search[0])
            .args(["-c", ". \"$1\" && olem --version", "sh"])
            .arg(rc)
            .output()
            .unwrap();
        assert_eq!(shell.stdout, b"olem 0.1.2\n");
    }
    assert!(manager.binary().is_file());
    let next = manager.preview_switch("0.1.10").unwrap();
    assert_eq!(next.files, [manager.binary()]);
    manager.apply(&next, false).unwrap();
    assert_eq!(discovery::probe(&manager.binary()).unwrap(), "0.1.10");
    manager
        .apply(&manager.preview_rollback(|_| {}).unwrap(), false)
        .unwrap();
    assert_eq!(discovery::probe(&manager.binary()).unwrap(), "0.1.2");
    manager.remove("0.1.10").unwrap();
    assert!(manager.preview_rollback(|_| {}).is_err());
    assert_eq!(fs::read(external).unwrap(), b"unrelated");
    assert_eq!(manager.state().unwrap().installed.len(), 1);
    // 旧版的历史副本与正在使用的入口是两个独立文件。
    manager.remove("0.1.2").unwrap();
    assert_eq!(discovery::probe(&manager.binary()).unwrap(), "0.1.2");
    assert_eq!(manager.state().unwrap().active.as_deref(), Some("0.1.2"));
}

#[cfg(unix)]
#[test]
fn terminal_update_is_recorded_and_previous_copy_can_still_be_restored() -> Result<()> {
    let (_tmp, manager) = fixture();
    install_fixture(&manager, "0.1.2");
    manager.apply(&manager.preview_switch("0.1.2")?, false)?;
    let binary = manager.binary();
    let original = fs::read_to_string(&binary)?;
    fs::write(&binary, original.replace("0.1.2", "0.1.3"))?;
    let state = manager.state()?;
    assert_eq!(state.active.as_deref(), Some("0.1.3"));
    assert_eq!(state.previous.as_deref(), Some("0.1.2"));
    assert!(!manager.stored("0.1.3")?.exists());
    manager.apply(&manager.preview_rollback(|_| {})?, false)?;
    assert_eq!(fs::read_to_string(&binary)?, original);
    Ok(())
}

#[cfg(unix)]
#[test]
fn incompatible_switch_requires_fresh_confirmation_and_validation_rolls_back() {
    let (_tmp, manager) = fixture();
    install_fixture(&manager, "0.1.16");
    install_fixture(&manager, "0.1.0");
    manager
        .apply(&manager.preview_switch("0.1.16").unwrap(), false)
        .unwrap();
    installer::install_pi_global(
        &manager.paths,
        &manager.binary(),
        OlemMode::Lite,
        installer::InstallPolicy::default(),
        false,
    )
    .unwrap();
    let pi = manager.paths.pi_agent_dir.join("extensions/olem.ts");
    let original_pi = fs::read(&pi).unwrap();
    let switch = manager.preview_switch("0.1.0").unwrap();
    assert!(switch.needs_confirmation());
    assert!(switch.changes[0].reason.is_some());
    assert!(switch.changes[0].files.contains(&pi));
    assert!(manager.apply(&switch, false).is_err());
    assert_eq!(fs::read(&pi).unwrap(), original_pi);
    let config = manager.paths.codex_dir.join("config.toml");
    let existing = "[mcp_servers.olem]\ncommand='olem'\nargs=['mcp','--global','--host','codex','--mode','lite']\n[mcp_servers.extra]\ncommand='another'\n";
    write(&config, existing);
    assert!(manager.apply(&switch, true).is_err());
    let fresh = manager.preview_switch("0.1.0").unwrap();
    let err = manager.apply(&fresh, true).unwrap_err();
    assert!(format!("{err:#}").contains("验证失败"), "{err:#}");
    assert_eq!(fs::read(&pi).unwrap(), original_pi);
    assert_eq!(fs::read_to_string(&config).unwrap(), existing);
    assert!(!config.with_file_name("config.toml.olem.bak").exists());
    assert_eq!(
        manager.selection().unwrap().active.as_deref(),
        Some("0.1.16")
    );
    assert_eq!(discovery::probe(&manager.binary()).unwrap(), "0.1.16");
    fs::remove_file(config).unwrap();
    manager
        .apply(&manager.preview_switch("0.1.0").unwrap(), true)
        .unwrap();
    assert!(!pi.exists());
    assert_eq!(discovery::probe(&manager.binary()).unwrap(), "0.1.0");
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "downloads and verifies two official CLI releases"]
fn published_release_roundtrip() -> Result<()> {
    let (_tmp, manager) = fixture();
    let versions = ReleaseCatalog::default()
        .load(crate::release_api::RELEASES_PER_PAGE)?
        .entries;
    let stable = versions
        .iter()
        .filter(|v| !v.prerelease)
        .take(2)
        .collect::<Vec<_>>();
    ensure!(stable.len() == 2, "缺少两个官方平台安装包");
    let first = stable[1];
    let second = stable[0];
    let mut events = Vec::new();
    let preview = manager.preview_download(&first.version, |event| events.push(event))?;
    assert_eq!(events.first(), Some(&DownloadProgress::Connecting));
    assert!(events.iter().any(
        |event| matches!(event, DownloadProgress::Receiving { received, .. } if *received > 0)
    ));
    assert_eq!(events.last(), Some(&DownloadProgress::Verifying));
    manager.apply(&preview, false)?;
    manager.apply(
        &manager.preview_host("codex", Some(Settings::default()))?,
        false,
    )?;
    for target in [&second.version, &first.version] {
        let plan = if target == &first.version {
            manager.preview_rollback(|_| {})?
        } else {
            manager.preview_download(target, |_| {})?
        };
        manager.apply(&plan, false)?;
        let shell = discovery::run(
            std::process::Command::new("/bin/zsh")
                .env_clear()
                .env("HOME", &manager.paths.home_dir)
                .env("PATH", "/bin:/usr/bin")
                .args(["-ic", "command -v olem && olem --version"]),
            10,
        )?;
        let text = String::from_utf8(shell.stdout)?;
        ensure!(
            shell.success
                && text.contains(&manager.binary().display().to_string())
                && text.contains(target),
            "终端未使用目标版本 {text}"
        );
        let h = manager.health("codex")?;
        assert_eq!(h.command, Some(manager.binary()));
        assert!(h.issues.is_empty());
        discovery::check_version(&manager.binary(), target)?;
    }
    assert!(!manager.root.join("versions").exists());

    // 模拟用户已经自行安装旧版，直接接入后原位更新并回退。
    let (_local_home, local) = fixture();
    let external = local.search[0].join(EXE);
    fs::create_dir_all(&local.search[0])?;
    fs::copy(manager.binary(), &external)?;
    let external = olem_proto::normalize_canon_path(&external);
    local.apply(
        &local.preview_host("codex", Some(Settings::default()))?,
        false,
    )?;
    let upgrade = local.preview_download(&second.version, |_| {})?;
    assert_eq!(upgrade.entry, external);
    assert!(!upgrade.update_path);
    discovery::check_version(&external, &first.version)?;
    local.apply(&upgrade, false)?;
    discovery::check_version(&external, &second.version)?;
    local.apply(&local.preview_rollback(|_| {})?, false)?;
    discovery::check_version(&external, &first.version)?;
    assert_eq!(local.health("codex")?.command, Some(external));
    assert!(!local.binary().exists());
    assert!(!local.root.join("versions").exists());
    Ok(())
}

fn cli_path(test_exe: &Path) -> PathBuf {
    // Cargo 1.96 将测试放在 deps 下，1.100 则放在 build/<包名>/<哈希>/out 下。
    let profile = test_exe
        .ancestors()
        .find(|dir| dir.ends_with("deps") || dir.ends_with("build"))
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("无法从测试程序路径确定构建目录：{}", test_exe.display()));
    profile.join(EXE)
}

#[test]
fn cli_path_uses_the_same_profile_in_both_cargo_layouts() {
    let profile = Path::new("target/aarch64-apple-darwin/debug");
    for test in [
        "deps/olem_desktop-abc",
        "build/olem-desktop/abc/out/olem_desktop-abc",
    ] {
        assert_eq!(cli_path(&profile.join(test)), profile.join(EXE));
    }
}

#[test]
#[ignore = "requires the current CLI and OLEM_TEST_LEGACY_CLI pointing at the CLI built from tag v0.1.1"]
fn real_legacy_cli_keeps_compatible_hosts() -> Result<()> {
    let (_tmp, manager) = fixture();
    let current = discovery::program(&cli_path(&std::env::current_exe()?))?;
    let legacy = discovery::program(&PathBuf::from(
        std::env::var_os("OLEM_TEST_LEGACY_CLI").context("需要指定早期版本路径")?,
    ))?;
    manager.apply(&manager.preview_use(&current.path)?, false)?;
    for id in ["codex", "pi"] {
        manager.apply(
            &manager.preview_host(
                id,
                Some(Settings {
                    mode: OlemMode::Lite,
                    rules: RulePolicy::Strict,
                    rewrite: id == "pi",
                }),
            )?,
            false,
        )?;
    }
    let before = fs::read(manager.paths.pi_agent_dir.join("extensions/olem.ts"))?;
    let preview = manager.preview_use(&legacy.path)?;
    assert_eq!(
        preview
            .changes
            .iter()
            .filter(|c| c.settings.is_none())
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        ["pi"]
    );
    assert!(manager.apply(&preview, false).is_err());
    assert_eq!(
        before,
        fs::read(manager.paths.pi_agent_dir.join("extensions/olem.ts"))?
    );
    manager.apply(&preview, true)?;
    assert!(!manager.health("pi")?.configured);
    let codex = manager.health("codex")?;
    assert!(codex.configured);
    assert_eq!(codex.settings.mode, OlemMode::Lite);
    discovery::check_version(&manager.state()?.binary, &legacy.version)?;
    manager.apply(&manager.preview_rollback(|_| {})?, false)?;
    discovery::check_version(&manager.state()?.binary, &current.version)?;
    assert!(!manager.binary().exists());
    Ok(())
}

#[test]
#[ignore = "requires cargo build -p olem-cli --bin olem"]
fn real_cli_import_and_all_global_hosts() {
    let (_tmp, manager) = fixture();
    let binary = cli_path(&std::env::current_exe().unwrap());
    assert!(
        binary.is_file(),
        "build the CLI before this test: {}",
        binary.display()
    );
    let external = manager.search[0].join(EXE);
    fs::create_dir_all(&manager.search[0]).unwrap();
    fs::copy(&binary, &external).unwrap();
    let launcher = manager.search[0].join("node_modules/@olemer/cli/bin/olem.cjs");
    let vendor = manager.search[0]
        .join("node_modules/@olemer/cli/vendor")
        .join(EXE);
    write(&launcher, "#!/usr/bin/env node\n");
    fs::create_dir_all(vendor.parent().unwrap()).unwrap();
    fs::copy(&binary, &vendor).unwrap();
    let detected = manager.state().unwrap();
    assert_eq!(detected.binary, olem_proto::normalize_canon_path(&external));
    assert_eq!(
        detected.active.as_deref(),
        Some(discovery::probe(&binary).unwrap().as_str())
    );
    assert!(!manager.root.exists());
    let direct = manager
        .preview_host("codex", Some(Settings::default()))
        .unwrap();
    assert_eq!(direct.entry, detected.binary);
    manager.apply(&direct, false).unwrap();
    assert_eq!(
        manager.health("codex").unwrap().command,
        Some(detected.binary)
    );
    assert!(!manager.binary().exists());
    assert!(!manager.root.join("versions").exists());
    assert!(!manager.root.join("selection.json").exists());
    manager
        .apply(&manager.preview_host("codex", None).unwrap(), true)
        .unwrap();
    let local = detected.local;
    assert_eq!(local.len(), 2);
    assert_eq!(local[1].source, "npm");
    let installed = discovery::program(&launcher).unwrap();
    assert_eq!(
        fs::read(&installed.path).unwrap(),
        fs::read(&vendor).unwrap()
    );
    let config = manager.paths.codex_dir.join("config.toml");
    write(
        &config,
        "[mcp_servers.olem]\ncommand='olem'\nargs=['mcp','--global','--host','codex','--mode','lite']\n[mcp_servers.extra]\ncommand='another'\n",
    );
    let switch = manager.preview_use(&launcher).unwrap();
    assert_eq!(switch.changes.len(), 1);
    manager.apply(&switch, false).unwrap();
    assert_eq!(
        manager.health("codex").unwrap().settings.mode,
        OlemMode::Lite
    );
    for id in ["agy", "claude", "codex", "dsh", "pi"] {
        fs::create_dir_all(manager.paths.config_dir(id)).unwrap();
        let plan = manager.preview_host(id, Some(Settings::default())).unwrap();
        assert_eq!(plan.changes.len(), 1);
        assert_eq!(plan.changes[0].id, id);
        manager.apply(&plan, false).unwrap();
    }
    let all = manager.state().unwrap();
    assert_eq!(all.hosts.iter().filter(|h| h.connected()).count(), 5);
    for id in ["agy", "claude", "codex", "dsh", "pi"] {
        let options = Settings {
            mode: OlemMode::Lite,
            rules: RulePolicy::Off,
            rewrite: matches!(id, "claude" | "pi"),
        };
        manager
            .apply(&manager.preview_host(id, Some(options)).unwrap(), false)
            .unwrap();
        let host = manager.health(id).unwrap();
        assert!(host.issues.is_empty());
        assert_eq!(host.settings, options);
        assert_eq!(host.command, Some(installed.path.clone()));
        assert!(!manager.binary().exists());
        assert!(!manager.root.join("versions").exists());
        manager
            .apply(&manager.preview_host(id, None).unwrap(), true)
            .unwrap();
        assert!(!manager.health(id).unwrap().configured);
    }
    assert!(
        fs::read_to_string(config)
            .unwrap()
            .contains("mcp_servers.extra")
    );
    assert_eq!(fs::read(external).unwrap(), fs::read(binary).unwrap());
}
