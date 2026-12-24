use super::*;
use std::fs;

fn file(home: &Path, path: &str) -> Result<()> {
    let path = home.join(path);
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(path, "{}")?;
    Ok(())
}

#[test]
fn one_common_configuration_per_product() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let home = temp.path();
    let all = catalog_with(home, &|key| match key {
        "KIMI_CODE_HOME" => Some(home.join("my-kimi")),
        "CODEBUDDY_CONFIG_DIR" | "QODER_CONFIG_DIR" => Some(home.join("cli-only")),
        _ => None,
    })?;
    assert_eq!(all.iter().map(|c| c.product).collect::<Vec<_>>(), PRODUCTS);
    for (spec, (name, root, mcp, hooks)) in all.iter().zip([
        ("CodeBuddy", ".codebuddy", "mcp.json", "settings.json"),
        ("Kimi Code", "my-kimi", "mcp.json", "config.toml"),
        ("Qoder", ".qoder", "settings.json", "settings.json"),
    ]) {
        let root = home.join(root);
        assert_eq!(spec.name, name);
        assert_eq!(spec.mcp, Some(root.join(mcp)));
        assert_eq!(spec.hooks, Some(root.join(hooks)));
        assert_eq!(spec.skill, Some(root.join("skills/olem/SKILL.md")));
        assert!(!root.exists());
    }
    let all = catalog_with(home, &|key| {
        (key == "KIMI_CODE_HOME").then(|| PathBuf::from("relative"))
    })?;
    let kimi = &all[1];
    assert!(kimi.mcp.is_none() && kimi.hooks.is_none() && kimi.skill.is_none());
    assert!(kimi.note.as_deref().unwrap().contains("绝对路径"));
    Ok(())
}

#[test]
fn only_supported_installations_contribute_to_detection() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let home = temp.path();
    #[cfg(target_os = "macos")]
    let jb = "Library/Application Support/JetBrains";
    #[cfg(windows)]
    let jb = "AppData/Roaming/JetBrains";
    #[cfg(not(any(windows, target_os = "macos")))]
    let jb = ".local/share/JetBrains";
    let plugin = |name| format!("{jb}/IdeaIC2026.1/plugins/{name}/lib/plugin.jar");
    file(home, &plugin("qoder-jetbrains"))?;
    for path in [
        ".codebuddy/.mcp.json",
        ".codebuddy.json",
        ".qoder/shared_client/mcp.json",
        ".kimi-code/mcp.json",
    ] {
        file(home, path)?;
    }
    let cli = |name: &str| -> Result<()> {
        let path = if cfg!(windows) {
            format!("bin/{name}.cmd")
        } else {
            format!("bin/{name}")
        };
        file(home, &path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home.join(&path), fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    };
    let list = || catalog_with(home, &|key| (key == "PATH").then(|| home.join("bin")));
    cli("codebuddy")?;
    assert!(list()?.iter().all(|c| !c.detected()));
    file(home, &plugin("coding-copilot-jetbrains"))?;
    assert!(list()?[0].detected());
    file(
        home,
        ".vscode/extensions/tencent-cloud.coding-copilot-1.0/package.json",
    )?;
    file(
        home,
        ".vscode/extensions/moonshot-ai.kimi-code-0.11.4/package.json",
    )?;
    cli("kimi")?;
    cli("qodercli")?;
    #[cfg(target_os = "macos")]
    for app in ["CodeBuddy", "Qoder"] {
        file(home, &format!("Applications/{app}.app/Contents/Info.plist"))?;
    }
    #[cfg(windows)]
    for app in ["CodeBuddy", "Qoder"] {
        file(home, &format!("AppData/Local/Programs/{app}/{app}.exe"))?;
    }
    let all = list()?;
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(ClientSpec::detected));
    assert!(all[0].installations.cli.is_none());
    assert_eq!(
        all[0].installations.jetbrains_jars,
        [home.join(plugin("coding-copilot-jetbrains"))]
    );
    assert_eq!(all[0].installations.vscode_manifests.len(), 1);
    assert_eq!(all[1].installations.vscode_manifests.len(), 1);
    assert!(all[1].installations.cli.is_some());
    assert!(all[2].installations.cli.is_some());
    assert!(all[2].installations.jetbrains_jars.is_empty());
    Ok(())
}
