//! Run with a freshly built CLI. The child test process has a private home, PATH,
//! cache, host configuration and project list. Never point it at the real user.
use anyhow::{Context, Result, ensure};
use olem_desktop::engine::{BINARY, Change, HOSTS};
use olem_desktop::service::{Action, Outcome, Service};
use olem_proto::{HostKind, discover_repo, normalize_canon_path};
use olem_store::projects::Registry;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[test]
#[ignore = "build olem-cli first and pass OLEM_TEST_CLI"]
fn installed_cli_round_trip() -> Result<()> {
    let source = std::env::var_os("OLEM_TEST_CLI").context("set OLEM_TEST_CLI to a built CLI")?;
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    fs::create_dir_all(&base)?;
    let dir = tempfile::tempdir_in(&base)?;
    let home = normalize_canon_path(dir.path()).join("Olem 测试用户");
    let bin = home.join("bin");
    let data = home.join("data");
    fs::create_dir_all(&bin)?;
    // Stop repository discovery at the isolated test root, even under a Cargo target directory.
    fs::create_dir_all(home.join(".git"))?;
    fs::copy(source, bin.join(BINARY))?;
    let mut child = Command::new(std::env::current_exe()?);
    // Keep platform runtime variables, but never inherit any host directory override.
    for (name, _) in std::env::vars_os() {
        let key = name.to_string_lossy().to_ascii_uppercase();
        if [
            "OLEM_",
            "CLAUDE_",
            "CODEX_",
            "DSH_",
            "GEMINI_",
            "PI_",
            "GIT_",
            "XDG_",
            "ANTIGRAVITY_",
        ]
        .iter()
        .any(|prefix| key.starts_with(prefix))
        {
            child.env_remove(name);
        }
    }
    let mut paths = vec![bin.clone()];
    #[cfg(unix)]
    paths.extend([
        PathBuf::from("/bin"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/sbin"),
    ]);
    #[cfg(windows)]
    paths.push(PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32"));
    child
        .args(["--exact", "isolated_child", "--nocapture", "--ignored"])
        .current_dir(&home)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("OLEM_INSTALL_DIR", &bin)
        .env("OLEM_DESKTOP_DIR", &data)
        .env("OLEM_NO_PATH_UPDATE", "1")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("OLEM_TEST_PRIVATE_HOME", &home)
        .env("PATH", std::env::join_paths(paths)?);
    let status = child.status()?;
    ensure!(status.success(), "isolated desktop checks failed");
    Ok(())
}

#[test]
#[ignore = "only run inside installed_cli_round_trip"]
fn isolated_child() -> Result<()> {
    let Some(root) = std::env::var_os("OLEM_TEST_PRIVATE_HOME") else {
        return Ok(());
    };
    let home = PathBuf::from(root);
    ensure!(home.ends_with("Olem 测试用户") && home.join(".git").is_dir());
    let data = home.join("data");
    let binary = home.join("bin").join(BINARY);
    assert_eq!(olem_proto::user_home_dir().as_deref(), Some(home.as_path()));
    assert_eq!(olem_store::projects::data_dir()?, data);
    let a = home.join("项目 A");
    let b = home.join("项目 B");
    for path in [&a, &b] {
        fs::create_dir_all(path.join(".git"))?;
        fs::create_dir_all(path.join("src"))?;
        fs::write(path.join("src/demo.rs"), "pub fn project_needle() {}\n")?;
    }
    let run = |cwd: &Path, args: &[&str], input: Option<&str>| -> Result<Vec<u8>> {
        let out = olem_proto::proc_exec::run_bounded(
            Command::new(&binary).current_dir(cwd).args(args),
            Duration::from_secs(30),
            4 * 1024 * 1024,
            input.map(|v| v.as_bytes().to_vec()),
        )?;
        ensure!(
            out.success,
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(out.stdout)
    };
    let exec = if cfg!(windows) {
        &["exec", "--", "cmd.exe", "/C", "echo", "ok"][..]
    } else {
        &["exec", "--", "/bin/echo", "ok"][..]
    };
    run(&a, exec, None)?;
    assert!(
        !data.exists(),
        "CLI alone must never initialize desktop state"
    );
    fs::create_dir_all(&data)?;
    fs::write(data.join("engine.json"), b"{")?;
    let mut app = Service::open(&data)?;
    app.run(Action::Refresh)?;
    assert!(app.state.engine.is_none() && app.state.preference_issue.is_some());
    app.run(Action::Choose(binary.clone()))?;
    assert!(app.state.preference_issue.is_none());
    app.run(Action::Refresh)?;
    assert!(app.state.doctor.as_ref().unwrap().supports_project_registry);
    assert_eq!(app.state.configured(), 0);
    run(&a, &["doctor", "--json"], None)?;
    run(&a, &["gain", "--json"], None)?;
    run(&a, &["prewarm"], None)?;
    assert!(Registry::open(&data)?.list()?.is_empty());
    let codex = home.join(".codex/config.toml");
    fs::create_dir_all(codex.parent().unwrap())?;
    fs::write(&codex, "model = \"custom-model\"\n")?;
    run(
        &a,
        &["install", "--host", "codex", "--target-dir", "."],
        None,
    )?;
    let local = a.join(".codex/config.toml");
    let original = fs::read(&local)?;
    let preview = |app: &mut Service, host: HostKind, change: Change| {
        let Outcome::Preview(plan) = app.run(Action::Preview(host, change)).unwrap() else {
            panic!("no preview")
        };
        assert_eq!(plan.report.scope, "global");
        assert!(
            plan.report.reports[0]
                .actions
                .iter()
                .all(|item| !item.applied
                    && item.path.starts_with(&home)
                    && !item.path.starts_with(&a))
        );
        plan
    };
    for host in HOSTS {
        let plan = preview(&mut app, host, Change::Setup);
        let doctor = app.state.engine.as_ref().unwrap().doctor(&data, &data)?;
        assert!(!doctor.host(host).unwrap().global_configured);
        app.run(Action::Apply(plan, None))?;
        let again = preview(&mut app, host, Change::Setup);
        app.run(Action::Apply(again, None))?;
        assert!(
            app.state
                .doctor
                .as_ref()
                .unwrap()
                .host(host)
                .unwrap()
                .global_configured
        );
    }
    assert_eq!(app.state.configured(), 5);
    assert_eq!(
        fs::read_to_string(&codex)?
            .matches("[mcp_servers.olem]")
            .count(),
        1
    );
    assert!(Registry::open(&data)?.list()?.is_empty());
    drop(app);
    run(&a.join("src"), exec, None)?;
    run(&a, exec, None)?;
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"olem_explore","arguments":{"queries":[{"kind":"lexical","pattern":"project_needle"}]}}}"#,
        "\n"
    );
    let response = run(&b, &["mcp", "--direct", "--root", "."], Some(input))?;
    assert!(
        String::from_utf8_lossy(&response).contains("project_needle"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    let repo = discover_repo(&a);
    let a_id = repo.worktree_id.clone();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let store = olem_store::StoreHandle::open(repo.db_path())?;
            store
                .record_telemetry(&a_id, "explore", 101, 2_500_001, 100_000, 1, "")
                .await?;
            store.shutdown().await;
            Ok::<(), anyhow::Error>(())
        })?;
    let mut app = Service::open(&data)?;
    app.run(Action::Refresh)?;
    let dashboard = app.state.dashboard.as_ref().unwrap();
    assert_eq!(dashboard.rows.len(), 2);
    let measured = dashboard.row(&a_id).unwrap().gain().unwrap();
    let cli: serde_json::Value = serde_json::from_slice(&run(&a, &["gain", "--json"], None)?)?;
    assert_eq!(cli["local_olem"], serde_json::to_value(measured)?);
    assert_eq!(cli["estimated"], serde_json::to_value(measured.estimate())?);
    app.run(Action::Usage)?;
    assert!(app.state.usage.is_some());
    assert_eq!(Registry::open(&data)?.list()?.len(), 2);

    let mut daemon = Command::new(&binary)
        .current_dir(&a)
        .arg("daemon")
        .spawn()?;
    let check = (|| -> Result<()> {
        let start = Instant::now();
        while repo.read_any_live_daemon_discovery().is_none() {
            ensure!(
                daemon.try_wait()?.is_none(),
                "test daemon exited before publishing discovery"
            );
            ensure!(
                start.elapsed() < Duration::from_secs(12),
                "no discovery file"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        app.probe();
        ensure!(app.state.processes.as_ref().unwrap().running.len() == 1);
        app.run(Action::Inspect(a_id.clone()))?;
        let info = app.state.inspection.as_ref().unwrap();
        let status = info
            .status
            .as_ref()
            .with_context(|| format!("no live status: {:?}", info.issue))?;
        ensure!(status.pid == daemon.id() && status.repo_id == repo.repo_id);
        Ok(())
    })();
    let _ = run(&a, &["stop"], None);
    if daemon.try_wait()?.is_none() {
        let _ = daemon.kill();
    }
    daemon.wait()?;
    check?;
    app.probe();
    assert!(app.state.processes.as_ref().unwrap().running.is_empty());
    app.run(Action::Inspect(a_id.clone()))?;
    assert!(app.state.inspection.as_ref().unwrap().status.is_none());
    assert!(
        app.state
            .inspection
            .as_ref()
            .unwrap()
            .doctor
            .host(HostKind::Codex)
            .unwrap()
            .workspace_configured
    );
    for host in HOSTS {
        let plan = preview(&mut app, host, Change::Remove);
        assert!(
            app.state
                .engine
                .as_ref()
                .unwrap()
                .doctor(&data, &data)?
                .host(host)
                .unwrap()
                .global_configured
        );
        let outcome = app.run(Action::Apply(plan, Some(a_id.clone())))?;
        if host == HostKind::Codex {
            assert!(matches!(outcome, Outcome::Success(ref s) if s.contains("当前项目")));
        }
    }
    assert_eq!(app.state.configured(), 0);
    assert_eq!(fs::read(&local)?, original);
    assert!(fs::read_to_string(&codex)?.contains("custom-model"));
    app.run(Action::Exclude(a_id.clone(), true))?;
    run(&a, exec, None)?;
    app.run(Action::Projects)?;
    assert_eq!(app.state.dashboard.as_ref().unwrap().rows.len(), 1);
    app.run(Action::Exclude(a_id.clone(), false))?;
    app.run(Action::Remove(a_id))?;
    run(&a, exec, None)?;
    app.run(Action::Projects)?;
    assert_eq!(app.state.dashboard.as_ref().unwrap().rows.len(), 2);
    app.run(Action::Check(env!("CARGO_PKG_VERSION").into()))?;
    assert_eq!(app.state.update.as_ref().unwrap().status, "up_to_date");
    assert!(app.run(Action::Check("--force".into())).is_err());
    assert!(app.state.update.is_none());
    app.run(Action::Check("1.2.3".into()))?;
    assert!(
        app.state
            .update
            .as_ref()
            .unwrap()
            .can_replace(app.state.engine.as_ref().unwrap())
    );
    let managed = home.join("node_modules/@olemer/cli/vendor").join(BINARY);
    fs::create_dir_all(managed.parent().unwrap())?;
    fs::copy(&binary, &managed)?;
    app.run(Action::Choose(managed))?;
    assert!(app.state.update.is_none());
    app.run(Action::Check("1.2.3".into()))?;
    let checked = app.state.update.as_ref().unwrap().clone();
    assert_eq!(checked.install_origin, "npm");
    assert!(!checked.can_replace(app.state.engine.as_ref().unwrap()));
    assert!(app.run(Action::Update(checked)).is_err());
    #[cfg(target_os = "macos")]
    {
        check_homebrew_choice(&home, &binary)?;
        check_local_updates(&mut app, &home, &binary)?;
    }
    assert_eq!(fs::read(&local)?, original);
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_homebrew_choice(home: &Path, binary: &Path) -> Result<()> {
    use olem_proto::installation::InstallOrigin;
    use std::os::unix::fs::symlink;

    // Both installations report the same version. The stable link, not its
    // versioned Cellar target, must survive a restart as the user's choice.
    let target = home.join("Cellar/olem/1/bin/olem");
    let link = home.join(".local/bin/olem");
    fs::create_dir_all(target.parent().unwrap())?;
    fs::create_dir_all(link.parent().unwrap())?;
    fs::copy(binary, &target)?;
    symlink(&target, &link)?;
    let dir = home.join("second-desktop");
    let mut service = Service::open(&dir)?;
    service.run(Action::Refresh)?;
    assert!(service.state.installations.engines.len() >= 2);
    assert!(service.state.engine.is_none() && service.state.bundle.is_none());
    service.run(Action::Choose(link.clone()))?;
    drop(service);
    let mut service = Service::open(&dir)?;
    service.run(Action::Refresh)?;
    let engine = service.state.engine.as_ref().unwrap();
    assert_eq!(engine.path, link);
    assert_eq!(engine.origin, InstallOrigin::Homebrew);
    service.run(Action::Check("1.2.3".into()))?;
    let checked = service.state.update.as_ref().unwrap().clone();
    assert_eq!(checked.install_origin, "homebrew");
    assert!(service.run(Action::Update(checked)).is_err());
    assert_eq!(fs::read_link(&link)?, target);
    fs::remove_file(link)?;
    service.run(Action::Refresh)?;
    assert!(service.state.engine.is_none());
    assert!(service.state.update.is_none());
    assert!(!service.state.installations.engines.is_empty());
    Ok(())
}

/// Run the real updater against a local release fixture. Never download an engine
/// or rely on GitHub being reachable in CI.
#[cfg(target_os = "macos")]
fn check_local_updates(app: &mut Service, home: &Path, binary: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    let fixture = home.join("fixture");
    fs::create_dir_all(&fixture)?;
    let executable = |path: &Path, data: &str| -> Result<()> {
        fs::write(path, data)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    };
    executable(
        &home.join("bin/curl"),
        r#"#!/bin/sh
set -eu
dest=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; dest="$1" ;;
    https://*/releases/download/*/*.tar.gz) cp "$HOME/fixture/archive" "$dest"; exit 0 ;;
    https://*/releases/download/*/*.sha256) cp "$HOME/fixture/checksum" "$dest"; exit 0 ;;
  esac
  shift
done
echo offline >&2
exit 1
"#,
    )?;
    executable(
        &fixture.join("olem"),
        r#"#!/bin/sh
case "$1" in
  --version) echo "olem 1.2.3" ;;
  doctor) echo '{"version":"1.2.3","healthy":false,"hosts":[],"repository":{"daemon_running":false,"daemon_up_to_date":true}}' ;;
  setup) echo "fixture host refresh failed" >&2; exit 1 ;;
  *) exit 2 ;;
esac
"#,
    )?;
    ensure!(
        Command::new("/usr/bin/tar")
            .current_dir(&fixture)
            .args(["-czf", "archive", "olem"])
            .status()?
            .success()
    );
    let hash = Command::new("/usr/bin/shasum")
        .current_dir(&fixture)
        .args(["-a", "256", "archive"])
        .output()?;
    ensure!(hash.status.success());

    app.run(Action::Choose(binary.to_owned()))?;
    let Outcome::Preview(preview) = app.run(Action::Preview(HostKind::Codex, Change::Setup))?
    else {
        anyhow::bail!("missing Codex preview");
    };
    app.run(Action::Apply(preview, None))?;
    assert!(app.run(Action::Check(String::new())).is_err());
    assert!(app.state.update.is_none());
    fs::write(fixture.join("checksum"), "0".repeat(64))?;
    app.run(Action::Check("1.2.3".into()))?;
    let checked = app.state.update.as_ref().unwrap().clone();
    let original = fs::metadata(binary)?.ino();
    let failure = app.run(Action::Update(checked)).unwrap_err();
    ensure!(format!("{failure:#}").contains("SHA-256"), "{failure:#}");
    assert_eq!(fs::metadata(binary)?.ino(), original);
    assert_eq!(app.state.configured(), 1);
    fs::write(fixture.join("checksum"), hash.stdout)?;
    app.run(Action::Check("1.2.3".into()))?;
    let checked = app.state.update.as_ref().unwrap().clone();
    assert!(matches!(
        app.run(Action::Update(checked))?,
        Outcome::Warning(_)
    ));
    let report = app.state.update.as_ref().unwrap();
    assert!(report.replaced() && report.partial_failure());
    assert_eq!(report.refreshed_hosts.len(), 1);
    assert_eq!(report.refreshed_hosts[0].host, "codex");
    assert_eq!(app.state.engine.as_ref().unwrap().version, "1.2.3");
    assert!(!app.state.doctor.as_ref().unwrap().supports_project_registry);
    Ok(())
}
