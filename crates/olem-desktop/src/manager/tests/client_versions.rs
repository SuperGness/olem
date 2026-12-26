use super::*;
use std::io::Write;

fn assert_installed(state: &State, product: &str, path: &Path, version: &str) {
    let status = state.clients.iter().find(|s| s.id == product).unwrap();
    assert!(status.detected && status.target.is_none());
    let installation = &state.client_installations[product];
    assert_eq!(installation.path, path);
    assert_eq!(installation.version.as_deref().unwrap(), version);
}

fn executable(bin: &Path, name: &str, output: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = bin.join(name);
        write(
            &path,
            format!("#!/bin/sh\n[ \"$1\" = --version ] || exit 1\necho '{output}'\n"),
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = bin.join(format!("{name}.cmd"));
        write(
            &path,
            format!("@if not \"%~1\"==\"--version\" exit /b 1\r\n@echo {output}\r\n"),
        );
        path
    }
}

#[test]
fn cli_versions_follow_refresh_without_starting_excluded_launchers() -> Result<()> {
    let (_tmp, manager) = fixture();
    let bin = &manager.search[0];
    let kimi = executable(bin, "kimi", "Kimi Code CLI, version 1.16.0");
    let qoder = executable(bin, "qodercli", "Qoder CLI v0.7.2-beta.1");
    executable(bin, "codebuddy", "CodeBuddy CLI 5.0.0");
    write(
        &manager
            .paths
            .home_dir
            .join(".vscode/extensions/moonshot-ai.kimi-code-2.0.1/package.json"),
        r#"{"version":"2.0.1"}"#,
    );
    let state = manager.state()?;
    assert_installed(&state, "kimi", &kimi, "1.16.0");
    assert_installed(&state, "qoder", &qoder, "0.7.2-beta.1");
    assert!(!state.client_installations.contains_key("codebuddy"));
    assert!(
        !state
            .clients
            .iter()
            .find(|s| s.id == "codebuddy")
            .unwrap()
            .detected
    );
    fs::remove_file(qoder)?;
    let alias = executable(bin, "qoder", "qoder 0.8.1");
    executable(bin, "kimi", "invalid");
    let state = manager.state()?;
    assert_installed(&state, "qoder", &alias, "0.8.1");
    assert!(state.client_installations["kimi"].version.is_err());
    assert!(
        state
            .clients
            .iter()
            .find(|s| s.id == "kimi")
            .unwrap()
            .detected
    );
    fs::remove_file(alias)?;
    fs::remove_file(kimi)?;
    let state = manager.state()?;
    assert!(!state.client_installations.contains_key("qoder"));
    assert!(
        !state
            .clients
            .iter()
            .find(|s| s.id == "qoder")
            .unwrap()
            .detected
    );
    assert_eq!(
        state.client_installations["kimi"]
            .version
            .as_deref()
            .unwrap(),
        "2.0.1"
    );
    Ok(())
}

#[test]
fn plugins_report_manifest_versions_and_ignore_qoder_jetbrains() -> Result<()> {
    let (_tmp, manager) = fixture();
    let home = &manager.paths.home_dir;
    let old = home.join(".vscode/extensions/tencent-cloud.coding-copilot-1.9.9/package.json");
    let current =
        home.join(".vscode-insiders/extensions/tencent-cloud.coding-copilot-1.10.0/package.json");
    let kimi = home.join(".vscode/extensions/moonshot-ai.kimi-code/package.json");
    write(&old, r#"{"version":"1.9.9"}"#);
    write(&current, r#"{"version":"1.10.0"}"#);
    write(&kimi, r#"{"version":"0.11.4"}"#);
    #[cfg(target_os = "macos")]
    let jb = "Library/Application Support/JetBrains";
    #[cfg(windows)]
    let jb = "AppData/Roaming/JetBrains";
    #[cfg(not(any(windows, target_os = "macos")))]
    let jb = ".local/share/JetBrains";
    let plugins = home.join(jb).join("IdeaIC2026.1/plugins");
    let lib = plugins.join("coding-copilot-jetbrains/lib");
    fs::create_dir_all(&lib)?;
    let jar = lib.join("codebuddy.jar");
    let mut writer = zip::ZipWriter::new(File::create(&jar)?);
    writer.start_file(
        "META-INF/plugin.xml",
        zip::write::SimpleFileOptions::default(),
    )?;
    writer.write_all(br#"<idea-plugin><id>coding-copilot-jetbrains</id><version>3.1.0.42</version></idea-plugin>"#)?;
    writer.finish()?;
    zip::ZipWriter::new(File::create(lib.join("library.jar"))?).finish()?;
    let qoder = plugins.join("qoder-jetbrains/lib/plugin.jar");
    fs::create_dir_all(qoder.parent().unwrap())?;
    fs::copy(&jar, qoder)?;
    let state = manager.state()?;
    assert_installed(&state, "codebuddy", &current, "1.10.0");
    assert_installed(&state, "kimi", &kimi, "0.11.4");
    assert!(!state.client_installations.contains_key("qoder"));
    fs::remove_file(old)?;
    fs::remove_file(current)?;
    write(&kimi, r#"{"version":"not-a-version"}"#);
    let state = manager.state()?;
    assert_installed(&state, "codebuddy", &jar, "3.1.0.42");
    assert!(state.client_installations["kimi"].version.is_err());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_applications_take_priority_over_commands_and_plugins() -> Result<()> {
    let (_tmp, manager) = fixture();
    let home = &manager.paths.home_dir;
    executable(&manager.search[0], "qodercli", "0.1.2");
    write(
        &home.join(".vscode/extensions/tencent-cloud.coding-copilot-2.1.1/package.json"),
        r#"{"version":"2.1.1"}"#,
    );
    let cases = [
        ("codebuddy", "CodeBuddy", "4.1.2"),
        ("qoder", "Qoder", "0.6.11"),
    ];
    for (_, name, version) in cases {
        write(
            &home.join(format!("Applications/{name}.app/Contents/Info.plist")),
            format!(
                r#"<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"#
            ),
        );
    }
    let state = manager.state()?;
    for (product, name, version) in cases {
        assert_installed(
            &state,
            product,
            &home.join(format!("Applications/{name}.app")),
            version,
        );
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_uses_product_versions_without_launching_the_ide() -> Result<()> {
    let (_tmp, manager) = fixture();
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
    let root = manager.paths.home_dir.join("AppData/Local/Programs");
    for name in ["CodeBuddy", "Qoder", "Antigravity IDE", "DeepSeek Harness"] {
        fs::create_dir_all(root.join(name))?;
        fs::copy(&system, root.join(name).join(format!("{name}.exe")))?;
    }
    let state = manager.state()?;
    for (id, name) in [("agy", "Antigravity IDE"), ("dsh", "DeepSeek Harness")] {
        let host = state.hosts.iter().find(|host| host.id == id).unwrap();
        assert!(host.detected && !host.configured);
        let installed = host.installation.as_ref().unwrap();
        assert_eq!(installed.path, root.join(name).join(format!("{name}.exe")));
        assert!(installed.version.as_deref().unwrap().starts_with("10."));
    }
    for (product, name) in [("codebuddy", "CodeBuddy"), ("qoder", "Qoder")] {
        let installed = &state.client_installations[product];
        assert_eq!(installed.path, root.join(name).join(format!("{name}.exe")));
        assert!(installed.version.as_deref().unwrap().starts_with("10."));
    }
    Ok(())
}
