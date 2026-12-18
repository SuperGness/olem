use super::*;
use tempfile::tempdir;

fn options(root: &Path) -> InstallOptions {
    InstallOptions {
        target_dir: root.to_path_buf(),
        olem_binary: root.join("unused-olem"),
        repo_root: root.to_path_buf(),
        mode: OlemMode::Full,
        policy: InstallPolicy::default(),
        dry_run: false,
    }
}

fn arrange(root: &Path, relative_path: &str, data: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(relative_path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, data).unwrap();
    path
}

#[test]
fn installer_transaction_claude_validates_local_settings_before_any_write() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mcp = arrange(root, ".mcp.json", "{}\n");
    let rules = arrange(root, "CLAUDE.md", "# User rules\n");
    let legacy = r#"{"permissions":{"allow":["mcp__olem__olem_apply"]}}"#;
    let shared = arrange(root, ".claude/settings.json", legacy);
    arrange(root, ".claude/settings.local.json", "{broken");

    let error = install_claude(&options(root)).unwrap_err();
    assert!(format!("{error:#}").contains("invalid JSON"));
    assert_eq!(fs::read_to_string(mcp).unwrap(), "{}\n");
    assert_eq!(fs::read_to_string(rules).unwrap(), "# User rules\n");
    assert_eq!(fs::read_to_string(shared).unwrap(), legacy);
    assert!(!root.join(".mcp.json.olem.bak").exists());
    assert!(!root.join(".claude/settings.json.olem.bak").exists());
}

#[test]
fn installer_transaction_codex_keeps_legacy_skills_when_hooks_are_invalid() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let config = arrange(root, ".codex/config.toml", "model = 'gpt-5'\n");
    let old_skill = skill_md(OlemMode::Lite, false);
    let skill = arrange(root, ".agents/skills/olem/SKILL.md", &old_skill);
    let user = arrange(root, ".agents/skills/olem/nested/SKILL.md", "user skill");
    let hooks = arrange(root, ".codex/hooks.json", r#"{"hooks":[]}"#);

    let error = install_codex(&options(root)).unwrap_err();
    assert!(format!("{error:#}").contains("must be a JSON object"));
    assert_eq!(fs::read_to_string(&config).unwrap(), "model = 'gpt-5'\n");
    assert_eq!(fs::read_to_string(&skill).unwrap(), old_skill);
    assert!(!root.join("AGENTS.md").exists());
    assert!(!root.join(".codex/config.toml.olem.bak").exists());

    fs::write(hooks, "{}").unwrap();
    let report = install_codex(&options(root)).unwrap();
    assert_eq!(report.actions[0].path, skill);
    assert!(report.actions[0].applied);
    assert!(!skill.exists());
    assert_eq!(fs::read_to_string(user).unwrap(), "user skill");
    assert!(codex_config_has_olem(&config));
    assert_eq!(
        fs::read_to_string(root.join(".codex/config.toml.olem.bak")).unwrap(),
        "model = 'gpt-5'\n"
    );
}

#[test]
fn installer_transaction_dsh_validates_profile_before_writing_workspace() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let home = root.join("dsh-home");
    let patch = home.join("profiles/desktop/cordis.patch.yml");
    fs::create_dir_all(&patch).unwrap();
    let rules = arrange(root, "AGENTS.md", "# Workspace rules\n");

    let error = install_dsh_with_profile(&options(root), &home, "desktop").unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("cordis.patch.yml") && message.contains("regular configuration file"));
    assert_eq!(fs::read_to_string(rules).unwrap(), "# Workspace rules\n");
    assert!(!root.join(".dsh").exists());

    fs::remove_dir(&patch).unwrap();
    fs::write(&patch, "# DSH rules\n[]\n").unwrap();
    let report = install_dsh_with_profile(&options(root), &home, "desktop").unwrap();
    assert_eq!(report.actions.last().unwrap().path, patch);
    assert!(fs::read_to_string(patch).unwrap().contains("# DSH rules"));
    assert!(root.join(".dsh/olem.patch.yml").is_file());
}

#[test]
fn installer_transaction_global_dsh_preserves_earlier_profile_on_late_read_error() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let paths = GlobalHostPaths::under_home(root);
    let desktop = arrange(root, ".dsh/profiles/desktop/cordis.patch.yml", "[]\n");
    arrange(root, ".dsh/profiles/web/cordis.patch.yml", [0xff]);

    let error = install_dsh_global(
        &paths,
        &options(root).olem_binary,
        OlemMode::Full,
        Default::default(),
        None,
        false,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("invalid UTF-8"));
    assert_eq!(fs::read_to_string(desktop).unwrap(), "[]\n");
    assert!(!paths.dsh_dir.join("AGENTS.md").exists());
    assert!(
        !paths
            .dsh_dir
            .join("profiles/desktop/cordis.patch.yml.olem.bak")
            .exists()
    );
}

#[test]
fn installer_transaction_antigravity_validates_rules_before_plugin_writes() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let plugin_dir = root.join(".agents/plugins/olem");
    let manifest = arrange(&plugin_dir, "plugin.json", "{}\n");
    arrange(&plugin_dir, "rules/AGENTS.md", [0xff]);

    let error = install_agy(&options(root)).unwrap_err();
    assert!(format!("{error:#}").contains("invalid UTF-8"));
    assert_eq!(fs::read_to_string(manifest).unwrap(), "{}\n");
    assert!(!plugin_dir.join("plugin.json.olem.bak").exists());
    assert!(!plugin_dir.join("assets").exists());
    assert!(!plugin_dir.join("mcp_config.json").exists());
}

#[cfg(unix)]
#[test]
fn installer_transaction_keeps_private_file_permissions_on_config_and_backup() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let config = arrange(dir.path(), "config.toml", "original");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let mut transaction = ConfigTransaction::default();
    transaction
        .write(ConfigFile::read(config.clone()).unwrap(), "updated")
        .unwrap();
    transaction.commit(false).unwrap();
    for (path, text) in [
        (config, "updated"),
        (dir.path().join("config.toml.olem.bak"), "original"),
    ] {
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(path).unwrap(), text);
    }
}

#[cfg(unix)]
#[test]
fn installer_transaction_rolls_back_after_actual_replacement_failure() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let original = arrange(root, "existing", "original");
    let previous_backup = arrange(root, "existing.olem.bak", "previous backup");
    let created = root.join("new/subdirectory/created");
    // The trailing slash requires a directory as the rename source on Unix.
    let rejected = root.join("rejected/");
    let mut transaction = ConfigTransaction::default();
    transaction
        .write(ConfigFile::read(original.clone()).unwrap(), "new content")
        .unwrap();
    transaction
        .write(
            ConfigFile::read(created.clone()).unwrap(),
            "created content",
        )
        .unwrap();
    transaction
        .write(
            ConfigFile::read(rejected.clone()).unwrap(),
            "try to replace",
        )
        .unwrap();

    let error = transaction.commit(false).unwrap_err();

    let message = format!("{error:#}");
    assert!(message.contains("failed to replace"), "{message}");
    assert!(message.contains("changes rolled back"), "{message}");
    assert_eq!(fs::read_to_string(original).unwrap(), "original");
    assert_eq!(
        fs::read_to_string(previous_backup).unwrap(),
        "previous backup"
    );
    assert!(!root.join("new").exists());
    assert!(!rejected.exists());
}

#[test]
fn installer_transaction_detects_changed_content_before_replacement() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let first = arrange(root, "first", "first original");
    let second = arrange(root, "second", "second original");
    let mut transaction = ConfigTransaction::default();
    transaction
        .write(ConfigFile::read(first.clone()).unwrap(), "first installed")
        .unwrap();
    transaction
        .write(
            ConfigFile::read(second.clone()).unwrap(),
            "second installed",
        )
        .unwrap();
    fs::write(&second, "second edited").unwrap();

    let error = transaction.commit(false).unwrap_err();
    assert!(format!("{error:#}").contains("changed during installation"));
    assert_eq!(fs::read_to_string(first).unwrap(), "first original");
    assert_eq!(fs::read_to_string(second).unwrap(), "second edited");
    assert!(!root.join("first.olem.bak").exists());
    assert!(!root.join("second.olem.bak").exists());
}

#[test]
fn installer_transaction_preserves_concurrent_changes_during_rollback() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let first = arrange(root, "first", "original");
    let created = root.join("created");
    let mut transaction = ConfigTransaction::default();
    transaction
        .write(ConfigFile::read(first.clone()).unwrap(), "installed")
        .unwrap();
    transaction
        .write(ConfigFile::read(created.clone()).unwrap(), "installed")
        .unwrap();

    let error = transaction
        .commit_then::<()>(|| {
            fs::write(&created, "changed by another process")?;
            anyhow::bail!("installation failed after the concurrent edit")
        })
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("installation failed after the concurrent edit"));
    assert!(message.contains("rollback incomplete") && message.contains("changed before rollback"));
    assert_eq!(fs::read_to_string(first).unwrap(), "original");
    assert_eq!(
        fs::read_to_string(created).unwrap(),
        "changed by another process"
    );
}

#[cfg(unix)]
#[test]
fn installer_transaction_restores_a_replaced_config_symlink() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let real_file = arrange(root, "real", "original");
    let symlink = root.join("symlink");
    std::os::unix::fs::symlink(Path::new("real"), &symlink).unwrap();
    let mut transaction = ConfigTransaction::default();
    transaction
        .write(ConfigFile::read(symlink.clone()).unwrap(), "installed")
        .unwrap();

    transaction
        .commit_then::<()>(|| {
            assert_eq!(fs::read_to_string(&symlink).unwrap(), "installed");
            anyhow::bail!("forced failure after installation")
        })
        .unwrap_err();
    assert_eq!(fs::read_link(symlink).unwrap(), Path::new("real"));
    assert_eq!(fs::read_to_string(real_file).unwrap(), "original");
}

#[test]
fn installer_transaction_dry_run_changes_no_config_or_backup() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mcp = arrange(root, ".mcp.json", "{}\n");
    let agents = arrange(root, "AGENTS.md", "# User rules\n");
    let legacy_skill = arrange(root, ".agents/skills/olem/SKILL.md", "# Legacy skill\n");
    let home = root.join("dsh-home");
    let mut opts = options(root);
    opts.dry_run = true;

    for report in [
        install_claude(&opts).unwrap(),
        install_codex(&opts).unwrap(),
        install_dsh_with_profile(&opts, &home, "desktop").unwrap(),
        install_agy(&opts).unwrap(),
    ] {
        assert!(report.dry_run);
        assert!(!report.actions.is_empty());
        assert!(report.actions.iter().all(|action| !action.applied));
    }
    assert_eq!(fs::read_to_string(mcp).unwrap(), "{}\n");
    assert_eq!(fs::read_to_string(agents).unwrap(), "# User rules\n");
    assert!(legacy_skill.is_file());
    for path in [
        ".mcp.json.olem.bak",
        "AGENTS.md.olem.bak",
        ".claude",
        "CLAUDE.md",
        ".codex",
        ".dsh",
        ".agents/plugins",
        "dsh-home",
    ] {
        assert!(!root.join(path).exists(), "dry run touched {path}");
    }
}
