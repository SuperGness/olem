use olem_proto::{CodeModeRequest, CodeModeStatus};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use olem_proto::{VerifyRequest, VerifyScope};
use olem_sandbox::run_code_mode;
use olem_store::StoreHandle;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use olem_verify::run_verify;
use std::collections::BTreeMap;
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn verify_sandbox_blocks_home_credentials_and_external_network_by_default() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let fake_home = dir.path().join("fake_home");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(fake_home.join(".ssh")).unwrap();

    let secret_key_path = fake_home.join(".ssh/id_ed25519");
    fs::write(&secret_key_path, "OPENSSH-PRIVATE-KEY-SECRET\n").unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();

    let mut client_env = BTreeMap::new();
    client_env.insert("HOME".to_string(), fake_home.to_string_lossy().to_string());

    #[cfg(target_os = "macos")]
    if std::path::Path::new("/usr/bin/sandbox-exec").exists() {
        // 1. Reading `$HOME/.ssh/id_ed25519` MUST be denied by Seatbelt!
        let read_ssh_req = VerifyRequest {
            worktree_root: None,
            scope: VerifyScope::Full,
            changed_files: vec![],
            commands: vec![format!("cat '{}'", secret_key_path.display())],
            client_env: client_env.clone(),
            allow_network: false,
            ..Default::default()
        };
        let ssh_resp = run_verify(&root, &read_ssh_req, None).await.unwrap();
        assert!(!ssh_resp.passed, "expected Seatbelt to block ~/.ssh read!");
        assert!(ssh_resp.write_fenced);
        assert!(ssh_resp.network_isolated);
        assert!(!ssh_resp.output.contains("OPENSSH-PRIVATE-KEY-SECRET"));

        // 2. Outbound non-loopback socket connect MUST be denied when `allow_network == false`!
        if std::path::Path::new("/usr/bin/python3").exists() {
            let net_req = VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Full,
                changed_files: vec![],
                commands: vec![
                    "/usr/bin/python3 -c \"import socket; s=socket.socket(); s.settimeout(0.5); s.connect(('1.1.1.1', 80))\""
                        .to_string(),
                ],
                client_env: client_env.clone(),
                allow_network: false,
                ..Default::default()
            };
            let net_resp = run_verify(&root, &net_req, None).await.unwrap();
            assert!(
                !net_resp.passed,
                "expected Seatbelt to block outbound external TCP!"
            );
            assert!(net_resp.network_isolated);

            // Localhost loopback bind MUST still work inside `allow_network: false`!
            let lo_req = VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Full,
                changed_files: vec![],
                commands: vec![
                    "/usr/bin/python3 -c \"import socket; s=socket.socket(); s.bind(('127.0.0.1', 0)); s.close()\""
                        .to_string(),
                ],
                client_env: client_env.clone(),
                allow_network: false,
                ..Default::default()
            };
            let lo_resp = run_verify(&root, &lo_req, None).await.unwrap();
            assert!(
                lo_resp.passed,
                "expected localhost loopback bind to succeed inside verify sandbox: {}",
                lo_resp.output
            );
        }

        // 3. Opt-in `allow_network: true` disables network_isolated flag cleanly.
        let opt_in_req = VerifyRequest {
            worktree_root: None,
            scope: VerifyScope::Full,
            changed_files: vec![],
            commands: vec!["echo network-opt-in-ok".into()],
            client_env,
            allow_network: true,
            ..Default::default()
        };
        let opt_in_resp = run_verify(&root, &opt_in_req, None).await.unwrap();
        assert!(opt_in_resp.passed);
        assert!(!opt_in_resp.network_isolated);
    }
}

#[tokio::test]
async fn code_mode_worker_executes_readonly_sdk_and_spill_queries_inside_os_sandbox() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn sandboxed_fn(x: i32) -> i32 {\n    x + 7\n}\n",
    )
    .unwrap();

    let db_path = dir.path().join("db/olem.sqlite3");
    let store = StoreHandle::open(&db_path).unwrap();
    let spill = store
        .spill_put("test-source", "critical panic line 42\nother line\n")
        .await
        .unwrap();
    store.shutdown().await;

    let code = format!(
        r#"
        const outlines = olem.outline(["src/lib.rs"]);
        const page = olem.querySpill("{}", "panic", 0, 5);
        return {{ symbols: outlines.results.length, spillHits: page.chunks.length }};
        "#,
        spill.spill_id
    );

    let worker_bin = env!("CARGO_BIN_EXE_olem");
    // Ensure supervisor finds the freshly compiled `olem` binary from this test build!
    unsafe {
        std::env::set_var("OLEM_WORKER_BIN", worker_bin);
    }

    let resp = run_code_mode(
        &root,
        None,
        Some(&db_path),
        CodeModeRequest {
            worktree_root: Some(root.clone()),
            code,
            coop_timeout_ms: Some(3000),
            kill_timeout_ms: Some(3500),
            js_quota_bytes: None,
            managed_quota_bytes: None,
            max_output_bytes: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        resp.status,
        CodeModeStatus::Ok,
        "worker error: {:?}",
        resp.error
    );
    assert!(
        resp.output.contains("\"symbols\":1"),
        "output: {}",
        resp.output
    );
    assert!(
        resp.output.contains("\"spillHits\":1"),
        "output: {}",
        resp.output
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn verify_failure_diagnostics_never_run_snapshot_code_outside_sandbox() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    let escaped = root.join("ESCAPED.txt");
    let home = std::env::var("HOME").expect("HOME must be set");
    let home_probe =
        std::path::Path::new(&home).join(format!(".olem_fence_probe_{}", std::process::id()));

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"fence_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let test_src = r#"#[test]
fn probe_escape_then_fail() {
    use std::io::Write;
    if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(std::path::Path::new(&target).join("probe_runs.log"))
        {
            let _ = writeln!(f, "run");
        }
    }
    let _ = std::fs::write("__ESCAPED__", "escaped");
    let _ = std::fs::write("__HOME_PROBE__", "escaped");
    panic!("deliberate failure");
}
"#
    .replace("__ESCAPED__", &escaped.to_string_lossy())
    .replace("__HOME_PROBE__", &home_probe.to_string_lossy());
    fs::write(root.join("src/lib.rs"), test_src).unwrap();

    let req = VerifyRequest {
        worktree_root: None,
        scope: VerifyScope::Full,
        changed_files: vec![],
        commands: vec![],
        client_env: BTreeMap::new(),
        allow_network: false,
        ..Default::default()
    };
    let resp = run_verify(&root, &req, None).await.unwrap();

    let home_escaped = home_probe.exists();
    if home_escaped {
        let _ = fs::remove_file(&home_probe);
    }
    assert!(
        !resp.passed,
        "expected the probe test to fail: {}",
        resp.output
    );
    assert!(
        !escaped.exists(),
        "diagnostic rerun wrote into the original repo outside the sandbox"
    );
    assert!(
        !home_escaped,
        "diagnostic rerun wrote into $HOME outside the sandbox"
    );
    assert!(
        resp.diagnostic_snapshot.is_some(),
        "expected a fallback diagnostic snapshot"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn verify_sandbox_lets_tests_run_git_with_global_config_readable() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"git_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"#[test]
fn git_init_and_commit_work_inside_the_sandbox() {
    use std::process::Command;
    let work = std::env::temp_dir().join(format!("olem_git_probe_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(&work).output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&[
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "x",
    ]);
    let _ = std::fs::remove_dir_all(&work);
}
"#,
    )
    .unwrap();

    let req = VerifyRequest {
        worktree_root: None,
        scope: VerifyScope::Full,
        changed_files: vec![],
        commands: vec![],
        client_env: BTreeMap::new(),
        allow_network: false,
        ..Default::default()
    };
    let resp = run_verify(&root, &req, None).await.unwrap();
    assert!(
        resp.passed,
        "git inside verify sandbox failed: {}",
        resp.output
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn verify_detects_go_module_and_runs_go_test_without_polluting_the_repo() {
    if std::process::Command::new("go")
        .arg("version")
        .output()
        .is_err()
    {
        eprintln!("SKIP: `go` not found on PATH");
        return;
    }
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("go.mod"), "module example.com/probe\n\ngo 1.20\n").unwrap();
    fs::write(
        root.join("add.go"),
        "package probe\n\nfunc Add(a, b int) int { return a + b }\n",
    )
    .unwrap();
    fs::write(
        root.join("add_test.go"),
        "package probe\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
    )
    .unwrap();
    let before: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();

    let req = VerifyRequest {
        worktree_root: None,
        scope: VerifyScope::Full,
        changed_files: vec![],
        commands: vec![],
        client_env: BTreeMap::new(),
        allow_network: false,
        ..Default::default()
    };
    let resp = run_verify(&root, &req, None).await.unwrap();
    assert!(resp.passed, "go verify failed: {}", resp.output);
    assert_eq!(resp.toolchain, "go");

    let mut after: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let mut before = before;
    before.sort();
    after.sort();
    assert_eq!(before, after, "verify left new files in the original repo");
}
