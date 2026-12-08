use olem_firewall::redact_secrets;
use olem_host::{OlemEngine, OlemMcpServer};
use olem_proto::{
    CodeModeRequest, CodeModeStatus, ExploreQuery, ExploreRequest, ExploreResultItem, ImpactRequest,
};
use olem_sandbox::run_code_mode;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn init_git_repo_with_commit(root: &Path) {
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "RecheckAudit"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "recheck@olem.local"])
        .current_dir(root)
        .status()
        .unwrap();
}

#[tokio::test]
async fn git_firewall_blocks_blob_sha_show_scrubs_raw_stage_hashes_and_redacts_prefixed_passwords()
{
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo_with_commit(root);

    fs::write(
        root.join(".env.production"),
        "DB_PASSWORD=super_secret_prod_pw_998877\nSESSION_SALT=my_ultra_secret_salt_value_12345\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/config.rs"),
        "pub struct AuthCfg {\n    pub password: String,\n}\npub fn load() {\n    let db_password = \"inline_db_pw_secret_55667788\";\n    let _ = db_password;\n}\n",
    )
    .unwrap();

    Command::new("git")
        .args(["add", "-f", ".env.production", "src/config.rs"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "seed secrets"])
        .current_dir(root)
        .status()
        .unwrap();

    // Obtain the actual git blob SHA of `.env.production`
    let rev_out = Command::new("git")
        .args(["rev-parse", "HEAD:.env.production"])
        .current_dir(root)
        .output()
        .unwrap();
    let env_blob_sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();
    assert!(
        env_blob_sha.len() >= 40,
        "expected valid blob SHA, got {env_blob_sha}"
    );

    let engine = OlemEngine::open(root).unwrap();

    // 1. `ls-files -s` and `log --raw -n 1` MUST scrub `.env.production` AND its blob SHA!
    let stage_and_raw = engine
        .explore(ExploreRequest {
            queries: vec![
                ExploreQuery::Git {
                    args: "ls-files -s".into(),
                },
                ExploreQuery::Git {
                    args: "log --raw -n 1".into(),
                },
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    let serialized_git = serde_json::to_string(&stage_and_raw).unwrap();
    assert!(
        !serialized_git.contains(&env_blob_sha),
        "sensitive blob SHA must never leak in ls-files -s or log --raw: {serialized_git}"
    );
    assert!(
        stage_and_raw
            .redacted_paths
            .iter()
            .any(|p| p.contains(".env.production")),
        "expected .env.production in redacted_paths: {:?}",
        stage_and_raw.redacted_paths
    );

    // 2. Direct `git show <blob_sha>` MUST be blocked by `cat-file -t` blob verification!
    // 3. `--color=always`, `--line-prefix=zz`, `-S...`, `-G...` MUST all be rejected!
    let bypass_attempts = engine
        .explore(ExploreRequest {
            queries: vec![
                ExploreQuery::Git {
                    args: format!("show {env_blob_sha}"),
                },
                ExploreQuery::Git {
                    args: "log -p --color=always -n 1".into(),
                },
                ExploreQuery::Git {
                    args: "log -p --line-prefix=zz -n 1".into(),
                },
                ExploreQuery::Git {
                    args: "log -Ssuper_secret_prod_pw -n 1".into(),
                },
                ExploreQuery::Git {
                    args: "log -Gsuper_secret_prod_pw -n 1".into(),
                },
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    for (i, item) in bypass_attempts.results.iter().enumerate() {
        assert!(
            matches!(item, ExploreResultItem::Error { .. }),
            "bypass query #{i} should have returned Error, got: {item:?}"
        );
    }
    let bypass_json = serde_json::to_string(&bypass_attempts).unwrap();
    assert!(!bypass_json.contains("super_secret_prod_pw_998877"));

    // 4. Prefixed/suffixed secrets (`db_password = "..."`, `DB_PASSWORD=...`, `SESSION_SALT=...`)
    //    are redacted across `git log -p`, `lexical`, AND `read_files`, while type annotation
    //    `pub password: String` is NOT falsely redacted!
    let (redacted_env, count_env) = redact_secrets(
        "DB_PASSWORD=super_secret_prod_pw_998877\nSESSION_SALT=my_ultra_secret_salt_value_12345\npub password: String,\n",
    );
    assert!(count_env >= 2);
    assert!(!redacted_env.contains("super_secret_prod_pw_998877"));
    assert!(!redacted_env.contains("my_ultra_secret_salt_value_12345"));
    assert!(
        redacted_env.contains("pub password: String"),
        "Rust type annotation must not be false-positively redacted: {redacted_env}"
    );

    let code_probe = engine
        .explore(ExploreRequest {
            queries: vec![
                ExploreQuery::Lexical {
                    pattern: "db_password".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                },
                ExploreQuery::Git {
                    args: "log -p -n 1".into(),
                },
            ],
            read_files: vec!["src/config.rs".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let probe_json = serde_json::to_string(&code_probe).unwrap();
    assert!(
        !probe_json.contains("inline_db_pw_secret_55667788"),
        "db_password literal must be redacted across lexical, git log -p, and read_files: {probe_json}"
    );
    assert!(probe_json.contains("pub password: String"));

    // 5. Standalone CodeMode worker (daemon_socket = None) MUST also redact secrets identically!
    unsafe {
        std::env::set_var("OLEM_WORKER_BIN", env!("CARGO_BIN_EXE_olem"));
    }
    let cm_resp = run_code_mode(
        root,
        None,
        Some(engine.store.db_path()),
        CodeModeRequest {
            worktree_root: Some(root.to_path_buf()),
            code:
                "return olem.explore({ queries: [{ kind: 'lexical', pattern: 'db_password' }] });"
                    .into(),
            coop_timeout_ms: Some(3000),
            kill_timeout_ms: Some(3500),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(cm_resp.status, CodeModeStatus::Ok);
    let cm_json = serde_json::to_string(&cm_resp.output).unwrap();
    assert!(
        !cm_json.contains("inline_db_pw_secret_55667788"),
        "standalone CodeMode worker must redact secrets: {cm_json}"
    );

    engine.shutdown().await;
}

#[test]
fn installer_falls_back_to_absolute_binary_with_warning_and_writes_explicit_root_arg() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("target_repo");
    fs::create_dir_all(&repo).unwrap();
    let empty_path_dir = dir.path().join("empty_path");
    fs::create_dir_all(&empty_path_dir).unwrap();

    // Invoke real `olem install` subprocess with isolated `PATH` (where `olem` does not exist)
    // so process-global env is never mutated AND CLI stderr warning emission is verified end-to-end!
    let olem_bin = env!("CARGO_BIN_EXE_olem");
    let claude_out = Command::new(olem_bin)
        .args([
            "install",
            "--host",
            "claude",
            "--target-dir",
            &repo.to_string_lossy(),
            "--mode",
            "full",
        ])
        .env("PATH", &empty_path_dir)
        .output()
        .unwrap();
    assert!(
        claude_out.status.success(),
        "olem install claude failed: {}",
        String::from_utf8_lossy(&claude_out.stderr)
    );
    let stderr_s = String::from_utf8_lossy(&claude_out.stderr);
    assert!(
        stderr_s.contains("[olem install warning]") && stderr_s.contains("was not found in PATH"),
        "expected PATH fallback warning on stderr, got: {stderr_s}"
    );

    let codex_out = Command::new(olem_bin)
        .args([
            "install",
            "--host",
            "codex",
            "--target-dir",
            &repo.to_string_lossy(),
            "--mode",
            "full",
        ])
        .env("PATH", &empty_path_dir)
        .output()
        .unwrap();
    assert!(codex_out.status.success());

    let mcp_raw = fs::read_to_string(repo.join(".mcp.json")).unwrap();
    let mcp_json: serde_json::Value = serde_json::from_str(&mcp_raw).unwrap();
    let cmd = mcp_json["mcpServers"]["olem"]["command"].as_str().unwrap();
    assert!(
        Path::new(cmd).is_absolute(),
        "expected absolute binary fallback command, got: {cmd}"
    );
    let args: Vec<&str> = mcp_json["mcpServers"]["olem"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        args.windows(2).any(|w| w == ["--root", "."]),
        "expected explicit `--root .` in .mcp.json args, got: {args:?}"
    );
}

#[tokio::test]
async fn mcp_rejects_unknown_parameters_with_did_you_mean_suggestion() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn demo() -> i32 { 1 }\n").unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let mcp = OlemMcpServer::direct(engine.clone());

    // Unambiguous alias `files` -> `paths` normalizes cleanly with a note
    let norm = mcp
        .invoke_tool_json("olem_impact", json!({ "files": ["src/lib.rs"] }))
        .await
        .expect("unambiguous alias `files` on olem_impact should normalize to `paths`");
    assert!(
        norm.starts_with("[olem note] normalized: files→paths"),
        "expected normalization note, got: {norm}"
    );

    // Conflicting alias when canonical key is already present MUST fail with did-you-mean
    let err2 = mcp
        .invoke_tool_json(
            "olem_impact",
            json!({ "paths": ["src/lib.rs"], "path": ["src/lib.rs"] }),
        )
        .await
        .expect_err("conflicting `path` alongside `paths` must fail loudly");
    assert!(
        err2.to_string().contains("did you mean 'paths'"),
        "expected suggestion for `paths`, got: {err2}"
    );

    // Truly unknown parameter MUST fail loudly
    let err = mcp
        .invoke_tool_json("olem_impact", json!({ "bogus_param": ["src/lib.rs"] }))
        .await
        .expect_err("unknown parameter `bogus_param` on olem_impact must fail loudly");
    assert!(
        err.to_string().contains("unknown parameter 'bogus_param'"),
        "unexpected error message: {err}"
    );

    engine.shutdown().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_seatbelt_blocks_home_directory_writes_and_gh_git_credentials_reads() {
    if !Path::new("/usr/bin/sandbox-exec").exists() {
        return;
    }
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let fake_home = dir.path().join("fake_home");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(fake_home.join(".config/gh")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    fs::write(
        fake_home.join(".config/gh/hosts.yml"),
        "oauth_token: gho_SECRET_GH_CLI_TOKEN_123456789\n",
    )
    .unwrap();
    fs::write(
        fake_home.join(".git-credentials"),
        "https://user:glpat-SECRETGITCRED@gitlab.example.com\n",
    )
    .unwrap();

    let mut client_env = std::collections::BTreeMap::new();
    client_env.insert("HOME".to_string(), fake_home.to_string_lossy().to_string());

    // 1. Writing directly into `$HOME` (`touch "$HOME/pwned_by_test"`) MUST be kernel-blocked!
    let pwn_home_file = fake_home.join("pwned_by_test");
    let write_home_resp = olem_verify::run_verify(
        &root,
        &olem_proto::VerifyRequest {
            scope: olem_proto::VerifyScope::Full,
            commands: vec![format!("touch '{}'", pwn_home_file.display())],
            client_env: client_env.clone(),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(
        !write_home_resp.passed && !pwn_home_file.exists(),
        "Seatbelt strict write allowlist must block writes to $HOME!"
    );

    // 2. Reading `~/.config/gh/hosts.yml` and `~/.git-credentials` MUST be kernel-blocked!
    for sens in [
        fake_home.join(".config/gh/hosts.yml"),
        fake_home.join(".git-credentials"),
    ] {
        let read_resp = olem_verify::run_verify(
            &root,
            &olem_proto::VerifyRequest {
                scope: olem_proto::VerifyScope::Full,
                commands: vec![format!("cat '{}'", sens.display())],
                client_env: client_env.clone(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !read_resp.passed,
            "Seatbelt must block reading sensitive credential {}",
            sens.display()
        );
    }
}

#[tokio::test]
async fn workspace_discover_repo_impact_recalls_cli_bins_submodules_and_integration_tests() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let snap = olem_graph::index_rust_worktree_with_ra_bin(
        workspace_root,
        "olem-self-recall-check",
        Some("__nonexistent_ra_for_deterministic_tier3_test__"),
    )
    .unwrap();
    let resp = olem_graph::analyze_impact(olem_graph::ImpactInput {
        worktree_root: workspace_root,
        snapshots: &[snap],
        prev_exports: &[],
        symbols: &["discover_repo".to_string()],
        paths: &["crates/olem-proto/src/git.rs".to_string()],
        line: None,
        var: None,
    })
    .unwrap();

    let caller_files: BTreeSet<String> = resp
        .exact_edges
        .iter()
        .chain(resp.inferred_edges.iter())
        .filter(|e| e.to_symbol == "discover_repo")
        .map(|e| e.from_file.clone())
        .collect();

    assert!(
        caller_files.len() >= 15,
        "expected >= 15 distinct caller files for discover_repo across workspace, got {}: {caller_files:?}",
        caller_files.len()
    );
    assert!(
        caller_files.contains("crates/olem-cli/src/main.rs"),
        "explicit [[bin]] target crates/olem-cli/src/main.rs must be recalled: {caller_files:?}"
    );
    assert!(
        caller_files.contains("crates/olem-host/src/engine/impact_verify.rs"),
        "child submodule using `use super::*;` must be recalled: {caller_files:?}"
    );
}

#[tokio::test]
async fn incremental_delta_impact_updates_sqlite_per_file_and_tracks_signature_diffs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo_with_commit(root);

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"inc_delta_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub fn entry() -> i32 { a::compute_val(3) + b::wrap_val(4) }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/a.rs"),
        "pub fn compute_val(v: i32) -> i32 { v * 2 }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/b.rs"),
        "use crate::a::compute_val;\npub fn wrap_val(v: i32) -> i32 { compute_val(v) + 1 }\n",
    )
    .unwrap();

    // Disable auto-RA so deterministic Tier 3 incremental delta path is exercised directly
    let engine = OlemEngine::open(root).unwrap();
    let imp1 = engine
        .impact(ImpactRequest {
            worktree_root: Some(root.to_path_buf()),
            symbols: vec!["compute_val".into()],
            paths: vec!["src/a.rs".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let callers1: BTreeSet<String> = imp1
        .exact_edges
        .iter()
        .chain(imp1.inferred_edges.iter())
        .map(|e| e.from_file.clone())
        .collect();
    assert!(callers1.contains("src/b.rs") && callers1.contains("src/lib.rs"));

    // Modify ONLY `src/a.rs` signature -> incremental delta updates SQLite & reports signature diff!
    fs::write(
        root.join("src/a.rs"),
        "pub fn compute_val(v: i32, scale: i32) -> i32 { v * scale }\n",
    )
    .unwrap();
    olem_graph::invalidate_walk_cache_for_root(root);

    let imp2 = engine
        .impact(ImpactRequest {
            worktree_root: Some(root.to_path_buf()),
            symbols: vec!["compute_val".into()],
            paths: vec!["src/a.rs".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        imp2.signature_changes
            .iter()
            .any(|s| s.contains("src/a.rs:compute_val")),
        "incremental delta must report signature change, got: {:?}",
        imp2.signature_changes
    );
    let callers2: BTreeSet<String> = imp2
        .exact_edges
        .iter()
        .chain(imp2.inferred_edges.iter())
        .map(|e| e.from_file.clone())
        .collect();
    assert!(callers2.contains("src/b.rs") && callers2.contains("src/lib.rs"));

    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_spawn_and_shutdown_reaps_child_with_zero_defunct_zombies() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo_with_commit(root);
    fs::write(root.join("README.md"), "# zombie test\n").unwrap();

    let olem_bin = Path::new(env!("CARGO_BIN_EXE_olem"));
    let repo = olem_proto::discover_repo(root);
    let sock = repo.default_ipc_endpoint();

    olem_host::DaemonClient::ensure_running(olem_bin, &repo.worktree_root, &sock)
        .await
        .unwrap();
    let active_sock = repo.socket_path();
    olem_host::DaemonClient::shutdown_if_running(&active_sock).await;

    // Give the background `olem-daemon-reaper` thread a brief moment to `wait()` the exited child
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    let my_pid = std::process::id().to_string();
    let ps_out = Command::new("ps")
        .args(["-o", "pid=,ppid=,stat=,comm=", "-ax"])
        .output()
        .unwrap();
    let ps_text = String::from_utf8_lossy(&ps_out.stdout);
    let zombies: Vec<&str> = ps_text
        .lines()
        .filter(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts.len() >= 4
                && parts[1] == my_pid
                && (parts[2].starts_with('Z') || line.contains("defunct"))
        })
        .collect();
    assert!(
        zombies.is_empty(),
        "expected 0 <defunct> zombie children after daemon shutdown, found: {zombies:?}"
    );
}

#[tokio::test]
async fn round3_git_stage_graph_color_words_json_token_url_and_nested_mcp_validation() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo_with_commit(root);

    fs::write(
        root.join("secrets.yaml"),
        "nested:\n  token: CorrectHorseBatteryStapleYaml\nGITHUB_TOKEN: plain_gh_token_xyz_12345\n",
    )
    .unwrap();
    fs::write(
        root.join("credentials.json"),
        r#"{"client_secret":"json_csec_999","apiKey": "camel_key_888","password":"json_pw_777"}"#,
    )
    .unwrap();
    fs::write(
        root.join("src_cfg.rs"),
        "// db = postgres://admin:密码123@db.internal:5432/prod\npub fn ok() -> usize { 1 }\n",
    )
    .unwrap();
    Command::new("git")
        .args(["add", "."])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "add sensitive yaml and json"])
        .current_dir(root)
        .status()
        .unwrap();

    let engine = OlemEngine::open(root).unwrap();

    // 1. `git show :0:secrets.yaml`, `git show :0:credentials.json`, `git log -p --graph`, `git diff --color-words`
    let git_resp = engine
        .explore(ExploreRequest {
            worktree_root: Some(root.to_path_buf()),
            queries: vec![
                ExploreQuery::Git {
                    args: "show :0:secrets.yaml".into(),
                },
                ExploreQuery::Git {
                    args: "show :0:credentials.json".into(),
                },
                ExploreQuery::Git {
                    args: "log -p --graph".into(),
                },
                ExploreQuery::Git {
                    args: "diff HEAD~1 --color-words".into(),
                },
            ],
            read_files: vec!["src_cfg.rs".into()],
            ..Default::default()
        })
        .await
        .unwrap();

    for qi in 0..4 {
        assert!(
            matches!(&git_resp.results[qi], ExploreResultItem::Error { .. }),
            "expected git bypass #{qi} to be rejected, got: {:?}",
            git_resp.results[qi]
        );
    }
    let rendered = serde_json::to_string(&git_resp).unwrap();
    assert!(!rendered.contains("CorrectHorseBatteryStapleYaml"));
    assert!(!rendered.contains("json_csec_999"));
    assert!(
        !rendered.contains("密码123"),
        "URL embedded UTF-8 password must be redacted in read_files: {rendered}"
    );

    // 2. MCP rejects `allow_network: true` on `olem_verify` AND rejects nested `paths` typo inside `queries[0]`!
    let mcp = OlemMcpServer::direct(engine.clone());
    let net_err = mcp
        .invoke_tool_json("olem_verify", serde_json::json!({ "allow_network": true }))
        .await
        .expect_err("MCP olem_verify must reject allow_network parameter");
    assert!(
        net_err.to_string().contains("disallowed in MCP"),
        "unexpected error: {net_err}"
    );

    let nested_ok = mcp
        .invoke_tool_json(
            "olem_explore",
            serde_json::json!({
                "queries": [{ "kind": "lexical", "pattern": "ok", "paths": "src" }]
            }),
        )
        .await
        .expect("unambiguous nested alias 'paths' should normalize to 'path'");
    assert!(
        nested_ok.starts_with("[olem note] normalized: queries[0].paths→path"),
        "expected nested alias note, got: {nested_ok}"
    );

    let nested_err = mcp
        .invoke_tool_json(
            "olem_explore",
            serde_json::json!({
                "queries": [{ "kind": "lexical", "pattern": "ok", "path": "src", "paths": "src" }]
            }),
        )
        .await
        .expect_err("conflicting nested field 'paths' when 'path' exists must be rejected");
    let nested_msg = nested_err.to_string();
    assert!(
        nested_msg.contains("paths") && nested_msg.contains("did you mean 'path'"),
        "expected suggestion for nested 'paths', got: {nested_msg}"
    );

    engine.shutdown().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn round3_macos_seatbelt_default_denies_unlisted_home_file_reads() {
    if !Path::new("/usr/bin/sandbox-exec").exists() {
        return;
    }
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let fake_home = dir.path().join("fake_home");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(fake_home.join("Documents")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let personal_doc = fake_home.join("Documents/private_diary.txt");
    fs::write(&personal_doc, "TOP_SECRET_PERSONAL_DIARY_98765\n").unwrap();

    let mut client_env = std::collections::BTreeMap::new();
    client_env.insert("HOME".to_string(), fake_home.to_string_lossy().to_string());

    let read_resp = olem_verify::run_verify(
        &root,
        &olem_proto::VerifyRequest {
            scope: olem_proto::VerifyScope::Full,
            commands: vec![format!("cat '{}'", personal_doc.display())],
            client_env,
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(
        !read_resp.passed && !read_resp.output.contains("TOP_SECRET_PERSONAL_DIARY_98765"),
        "Seatbelt strict $HOME read allowlist must block unlisted $HOME files!"
    );
}

#[tokio::test]
async fn git_allowlist_rejects_confirmed_bypasses_and_never_leaks_marker_content() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo_with_commit(root);
    fs::write(root.join("README.md"), "readme one\nreadme two\n").unwrap();
    fs::write(root.join(".env"), "SECRET_A=LEAKMARK01xyz\n").unwrap();
    fs::write(root.join("secrets.yaml"), "key: LEAKMARK02\n").unwrap();
    fs::write(root.join("notes.txt"), "token: LEAKMARK03value\n").unwrap();
    Command::new("git")
        .args(["add", "-f", "."])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "first"])
        .current_dir(root)
        .status()
        .unwrap();
    fs::write(root.join("README.md"), "readme one\nreadme 2\n").unwrap();
    fs::write(root.join(".env"), "SECRET_A=LEAKMARK01NEW\n").unwrap();
    fs::write(root.join("secrets.yaml"), "key: LEAKMARK02NEW\n").unwrap();
    fs::write(root.join("notes.txt"), "token: LEAKMARK03NEW\n").unwrap();
    Command::new("git")
        .args(["add", "-f", "."])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "second"])
        .current_dir(root)
        .status()
        .unwrap();

    let engine = OlemEngine::open(root).unwrap();

    let bypass_args = [
        "blame --content=README.md README.md",
        "blame --ignore-revs-file=.env README.md",
        "diff --src-prefix x --dst-prefix x",
        "diff --word-diff",
    ];
    let bypass_resp = engine
        .explore(ExploreRequest {
            queries: bypass_args
                .iter()
                .map(|a| ExploreQuery::Git {
                    args: (*a).to_string(),
                })
                .collect(),
            ..Default::default()
        })
        .await
        .unwrap();
    for (i, item) in bypass_resp.results.iter().enumerate() {
        match item {
            ExploreResultItem::Error { message, .. } => assert!(
                message.starts_with("disallowed git option"),
                "bypass #{i} `{}` rejected for the wrong reason: {message}",
                bypass_args[i]
            ),
            other => panic!(
                "bypass #{i} `{}` was not rejected: {other:?}",
                bypass_args[i]
            ),
        }
    }

    let leak_args = [
        "log -p",
        "log -p -m",
        "show HEAD",
        "show -m HEAD",
        "diff HEAD~1",
        "diff HEAD~1 --stat --patch",
        "log -p --format=%s",
    ];
    let leak_resp = engine
        .explore(ExploreRequest {
            queries: leak_args
                .iter()
                .map(|a| ExploreQuery::Git {
                    args: (*a).to_string(),
                })
                .collect(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rendered = serde_json::to_string(&leak_resp).unwrap();
    for marker in ["LEAKMARK01", "LEAKMARK02", "LEAKMARK03"] {
        assert!(!rendered.contains(marker), "{marker} leaked: {rendered}");
    }
    assert!(
        leak_resp.results.iter().any(
            |r| matches!(r, ExploreResultItem::Git { output, .. } if output.contains("README.md"))
        ),
        "expected at least one successful git result: {rendered}"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn mcp_read_files_and_lexical_redact_pem_bodies_and_yaml_block_scalars_in_plain_files() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("deploy")).unwrap();
    let notes = [
        "# deploy notes",
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEAxQUJDREVGR0hJSktMTU5PUFFSU1RVV",
        "QUJDLEAKPEMBODY50REVGR0hJSktMTU5PUFFSU1RVVldYWVow",
        "NDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5",
        "NDU2Nzg5MDEyMzQ1Njc4OTA=",
        "-----END RSA PRIVATE KEY-----",
        "after pem line",
        "password: |",
        "  LEAKBLOCK51",
        "  second block line",
        "closing_line_marker",
    ]
    .join("\n")
        + "\n";
    fs::write(root.join("deploy/notes.txt"), &notes).unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let srv = OlemMcpServer::direct(engine.clone());

    let whole = srv
        .invoke_tool_json(
            "olem_explore",
            json!({ "read_files": ["deploy/notes.txt?fresh"] }),
        )
        .await
        .unwrap();
    for marker in ["LEAKPEMBODY50", "LEAKBLOCK51"] {
        assert!(
            !whole.contains(marker),
            "{marker} leaked in whole read: {whole}"
        );
    }
    assert!(whole.contains("   8 | after pem line"), "{whole}");
    assert!(whole.contains("  12 | closing_line_marker"), "{whole}");

    let sub = srv
        .invoke_tool_json(
            "olem_explore",
            json!({ "read_files": ["deploy/notes.txt:5-8?fresh"] }),
        )
        .await
        .unwrap();
    for marker in [
        "LEAKPEMBODY50",
        "LEAKBLOCK51",
        "NDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5",
    ] {
        assert!(
            !sub.contains(marker),
            "{marker} leaked in sub-range read: {sub}"
        );
    }
    assert!(sub.contains("   8 | after pem line"), "{sub}");

    let lexical = srv
        .invoke_tool_json(
            "olem_explore",
            json!({ "queries": [{ "kind": "lexical", "pattern": "LEAKPEMBODY50" }] }),
        )
        .await
        .unwrap();
    assert!(
        !lexical
            .lines()
            .filter(|l| !l.starts_with("=== Matches"))
            .any(|l| l.contains("LEAKPEMBODY50")),
        "lexical match text leaked: {lexical}"
    );
    assert!(lexical.contains("deploy/notes.txt:4:"), "{lexical}");

    engine.shutdown().await;
}

#[tokio::test]
async fn mcp_impact_slice_and_apply_failure_context_redact_secret_literals() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn connect() -> usize {\n    let api_key = \"LEAKSLICE52\";\n    let res = api_key.len();\n    res\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/conf.py"),
        "import os\nDEBUG = True\npassword = \"LEAKAPPLY53\"\nPORT = 8080\n",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let srv = OlemMcpServer::direct(engine.clone());

    let impact = srv
        .invoke_tool_json(
            "olem_impact",
            json!({ "paths": ["src/lib.rs"], "line": 4, "var": "res" }),
        )
        .await
        .unwrap();
    assert!(!impact.contains("LEAKSLICE52"), "impact leaked: {impact}");
    assert!(
        impact.contains("api_key"),
        "slice should include the api_key line: {impact}"
    );

    let apply = srv
        .invoke_tool_json(
            "olem_apply",
            json!({ "edits": [{
                "path": "src/conf.py",
                "target": "nonexistent target block",
                "replacement": "x",
                "start_line": 3,
                "end_line": 3
            }] }),
        )
        .await;
    let apply_text = match apply {
        Ok(t) => t,
        Err(e) => e.to_string(),
    };
    assert!(
        apply_text.contains("password") || apply_text.contains("not found"),
        "unexpected apply output: {apply_text}"
    );
    assert!(
        !apply_text.contains("LEAKAPPLY53"),
        "apply leaked: {apply_text}"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn match_lines_inside_yaml_multiline_secrets_are_redacted_in_mcp_and_code_mode() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("deploy")).unwrap();
    fs::write(
        root.join("deploy/values.yaml"),
        "service:\n  password: |\n    LEAKBLOCK70\n  db_passwords:\n    - LEAKITEM71\n    - \"LEAKITEM72\"\n  port: 8080\n",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let srv = OlemMcpServer::direct(engine.clone());
    let markers = ["LEAKBLOCK70", "LEAKITEM71", "LEAKITEM72"];

    let queries = [
        json!({ "kind": "lexical", "pattern": "LEAKBLOCK70" }),
        json!({ "kind": "lexical", "pattern": "LEAKITEM71" }),
        json!({ "kind": "lexical", "pattern": "LEAKITEM72" }),
        json!({ "kind": "regex", "pattern": "LEAK(BLOCK|ITEM)7\\d" }),
    ];
    for q in queries {
        let out = srv
            .invoke_tool_json("olem_explore", json!({ "queries": [q.clone()] }))
            .await
            .unwrap();
        for line in out.lines().filter(|l| !l.starts_with("=== Matches")) {
            for marker in markers {
                assert!(!line.contains(marker), "{marker} leaked for {q}: {out}");
            }
        }
    }

    let port = srv
        .invoke_tool_json(
            "olem_explore",
            json!({ "queries": [{ "kind": "lexical", "pattern": "port: 8080" }] }),
        )
        .await
        .unwrap();
    assert!(port.contains("deploy/values.yaml:7:"), "{port}");
    assert!(port.contains("  port: 8080"), "{port}");
    assert!(!port.contains("<REDACTED_SECRET>"), "{port}");

    unsafe {
        std::env::set_var("OLEM_WORKER_BIN", env!("CARGO_BIN_EXE_olem"));
    }
    let cm_resp = run_code_mode(
        root,
        None,
        Some(engine.store.db_path()),
        CodeModeRequest {
            worktree_root: Some(root.to_path_buf()),
            code: "return olem.explore({ queries: [{ kind: 'regex', pattern: '(BLOCK|ITEM)7[0-9]' }] });".into(),
            coop_timeout_ms: Some(15000),
            kill_timeout_ms: Some(16000),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(cm_resp.status, CodeModeStatus::Ok);
    let cm_json = serde_json::to_string(&cm_resp.output).unwrap();
    for marker in markers {
        assert!(
            !cm_json.contains(marker),
            "Code Mode leaked {marker}: {cm_json}"
        );
    }
    assert!(
        cm_json.contains("deploy/values.yaml"),
        "expected matches: {cm_json}"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn mid_size_outline_and_lexical_results_are_never_rendered_as_empty() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut big = String::new();
    for i in 0..130 {
        big.push_str(&format!(
            "pub fn f{i:03}() -> usize {{\n    let a = 1;\n    let b = 2;\n    let c = a + b;\n    let d = c * 2;\n    d + {i}\n}}\n"
        ));
    }
    assert!(big.lines().count() >= 780);
    fs::write(root.join("src/big.rs"), &big).unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let srv = OlemMcpServer::direct(engine.clone());

    let outline = srv
        .invoke_tool_json("olem_explore", json!({ "outline_paths": ["src/big.rs"] }))
        .await
        .unwrap();
    assert!(!outline.contains("[No explore results]"), "{outline}");
    assert!(!outline.contains("[Spill"), "{outline}");
    assert!(outline.contains("f129"), "{outline}");

    for max_results in [40, 80, 120, 400] {
        let out = srv
            .invoke_tool_json(
                "olem_explore",
                json!({ "queries": [{ "kind": "lexical", "pattern": "fn ", "max_results": max_results }] }),
            )
            .await
            .unwrap();
        assert!(
            !out.contains("[No explore results]"),
            "max_results={max_results}: {out}"
        );
        assert!(
            out.contains("src/big.rs:") || out.contains("[Spill spill_id="),
            "max_results={max_results}: {out}"
        );
    }

    engine.shutdown().await;
}
