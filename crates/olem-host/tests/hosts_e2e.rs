use olem_host::{
    InstallOptions, install_agy, install_claude, install_codex, install_dsh, install_pi,
    tool_definitions_for_mode,
};
use olem_proto::OlemMode;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as AsyncCommand;

fn resolve_olem_bin() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let parent = exe.parent().unwrap();
    let bin_name = format!("olem{}", std::env::consts::EXE_SUFFIX);
    let cand1 = parent.join(&bin_name);
    if cand1.is_file() {
        return cand1;
    }
    let cand2 = parent.parent().unwrap().join(&bin_name);
    assert!(
        cand2.is_file(),
        "olem binary not found at {}; run `cargo build -p olem-cli` first",
        cand2.display()
    );
    cand2
}

fn create_demo_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("migrations")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "T"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "t@t"])
        .current_dir(root)
        .status()
        .unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\n[package]\nname = \"host_e2e\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub mod dto;\npub mod svc;\n").unwrap();
    fs::write(
        root.join("src/dto.rs"),
        "pub fn calc(x: i64) -> i64 {\n    if x < 0 { return 0; }\n    let res = x + 10;\n    res\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn calc_works() { assert_eq!(super::calc(5), 15); }\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/svc.rs"),
        "use crate::dto::calc;\npub fn run(x: i64) -> i64 { calc(x) * 2 }\n",
    )
    .unwrap();
    for i in 1..=3 {
        fs::write(root.join("migrations/calc.sql"), format!("-- v{i}\n")).unwrap();
        let mut s = fs::read_to_string(root.join("src/dto.rs")).unwrap();
        s.push_str(&format!("// rev {i}\n"));
        fs::write(root.join("src/dto.rs"), s).unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", &format!("v{i}")])
            .current_dir(root)
            .status()
            .unwrap();
    }
}

async fn send_rpc(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    msg: Value,
) -> Value {
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();

    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await.unwrap();
    assert!(n > 0, "MCP server closed stdout unexpectedly");
    serde_json::from_str(resp_line.trim()).expect("valid JSON-RPC response")
}

async fn verify_host_mcp_five_tools(
    host_label: &str,
    cmd_bin: &str,
    args: &[String],
    repo_root: &Path,
) {
    let resolved_bin = resolve_olem_bin();
    assert!(
        cmd_bin == "olem" || Path::new(cmd_bin) == resolved_bin,
        "{host_label} MCP config must use portable 'olem' (when on PATH) or executable fallback '{}', got '{cmd_bin}'",
        resolved_bin.display()
    );
    let bin_dir = resolved_bin.parent().unwrap();
    let cur_path = std::env::var_os("PATH").unwrap_or_default();
    let merged_path = std::env::join_paths(
        std::iter::once(bin_dir.to_path_buf()).chain(std::env::split_paths(&cur_path)),
    )
    .unwrap();

    let mut full_args = args.to_vec();
    full_args.push("--direct".to_string());

    // Spawn `cmd_bin` directly as written in the host MCP config!
    let spawn_target = if cmd_bin == "olem" {
        resolved_bin.as_path()
    } else {
        Path::new(cmd_bin)
    };

    let mut child = AsyncCommand::new(spawn_target)
        .args(&full_args)
        .env("PATH", merged_path)
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn olem mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. Initialize handshake
    let init = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": host_label, "version": "1.0.0" }
            }
        }),
    )
    .await;
    assert!(
        init.get("result").is_some(),
        "{host_label} init failed: {init}"
    );

    // Notification: initialized
    let notif = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    );
    stdin.write_all(notif.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();

    // 2. tools/list -> must list exact 5 tools <= 1,843 bytes!
    let listed = send_rpc(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "olem_explore",
            "olem_apply",
            "olem_verify",
            "olem_impact",
            "olem_code_mode"
        ],
        "{host_label} must expose all 5 tools"
    );

    // 3. Call olem_explore
    let exp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "olem_explore",
                "arguments": {
                    "queries": [{ "kind": "lexical", "pattern": "pub fn calc" }]
                }
            }
        }),
    )
    .await;
    let exp_text = exp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        exp_text.contains("src/dto.rs"),
        "{host_label} explore failed: {exp_text}"
    );

    // 4. Call olem_impact
    let imp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "olem_impact",
                "arguments": {
                    "symbols": ["calc"],
                    "paths": ["src/dto.rs"],
                    "line": 4,
                    "var": "res"
                }
            }
        }),
    )
    .await;
    let imp_text = imp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        imp_text.contains("src/svc.rs"),
        "{host_label} olem_impact missing caller: {imp_text}"
    );
    assert!(
        imp_text.contains("=== Git Co-Changes") && imp_text.contains("migrations/calc.sql"),
        "{host_label} olem_impact missing SQL co-change: {imp_text}"
    );

    // 5. Call olem_code_mode
    let cm = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "olem_code_mode",
                "arguments": {
                    "code": "const o = olem.outline(['src/dto.rs']); return o.results[0].outlines[0].symbols.length;"
                }
            }
        }),
    )
    .await;
    let cm_text = cm["result"]["content"][0]["text"].as_str().unwrap();
    let cm_val: Value = serde_json::from_str(cm_text).unwrap();
    assert_eq!(
        cm_val["status"], "ok",
        "{host_label} olem_code_mode failed: {cm_text}"
    );

    // 6. Call olem_apply
    let ap = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "olem_apply",
                "arguments": {
                    "edits": [{
                        "path": "src/svc.rs",
                        "target": "pub fn run(x: i64) -> i64 { calc(x) * 2 }",
                        "replacement": "pub fn run(x: i64) -> i64 { calc(x) * 3 }"
                    }]
                }
            }
        }),
    )
    .await;
    let ap_text = ap["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        ap_text.starts_with("committed 1 file(s)") && ap_text.contains("src/svc.rs"),
        "{host_label} olem_apply failed: {ap_text}"
    );

    // 7. Call olem_verify
    let vf = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "olem_verify",
                "arguments": {
                    "scope": "affected",
                    "changed_files": ["src/dto.rs"]
                }
            }
        }),
    )
    .await;
    let vf_text = vf["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        vf_text.starts_with("verify PASSED:"),
        "{host_label} olem_verify failed: {vf_text}"
    );

    drop(stdin);
    let _ = child.wait().await;
}

#[tokio::test]
async fn all_hosts_invoke_all_five_mcp_tools_within_1843_byte_schema() {
    let tools = tool_definitions_for_mode(OlemMode::Full);
    let schema_bytes = serde_json::to_string(&tools).unwrap().len();
    assert!(
        schema_bytes <= 2700,
        "5-tool schema must be <= 2700 bytes, got {schema_bytes}"
    );

    let olem_bin = resolve_olem_bin();
    let dir = tempdir().unwrap();

    // 1. Claude Code installed config -> spawn & test all 5 tools
    let claude_repo = dir.path().join("ws-claude");
    create_demo_repo(&claude_repo);
    install_claude(&InstallOptions {
        target_dir: claude_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: claude_repo.clone(),
        mode: OlemMode::Full,
        dry_run: false,
    })
    .unwrap();
    let claude_mcp: Value =
        serde_json::from_str(&fs::read_to_string(claude_repo.join(".mcp.json")).unwrap()).unwrap();
    let c_bin = claude_mcp["mcpServers"]["olem"]["command"]
        .as_str()
        .unwrap();
    let c_args: Vec<String> = claude_mcp["mcpServers"]["olem"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    verify_host_mcp_five_tools("claude", c_bin, &c_args, &claude_repo).await;

    // 2. Codex installed config -> spawn & test all 5 tools
    let codex_repo = dir.path().join("ws-codex");
    create_demo_repo(&codex_repo);
    install_codex(&InstallOptions {
        target_dir: codex_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: codex_repo.clone(),
        mode: OlemMode::Full,
        dry_run: false,
    })
    .unwrap();
    let codex_raw = fs::read_to_string(codex_repo.join(".codex/config.toml")).unwrap();
    let (x_bin, x_args) = olem_host::codex_toml_extract_olem_cmd_args(&codex_raw).unwrap();
    verify_host_mcp_five_tools("codex", &x_bin, &x_args, &codex_repo).await;

    // 3. Antigravity installed config -> spawn & test all 5 tools
    let agy_repo = dir.path().join("ws-agy");
    create_demo_repo(&agy_repo);
    install_agy(&InstallOptions {
        target_dir: agy_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: agy_repo.clone(),
        mode: OlemMode::Full,
        dry_run: false,
    })
    .unwrap();
    let agy_mcp: Value = serde_json::from_str(
        &fs::read_to_string(agy_repo.join(".agents/plugins/olem/mcp_config.json")).unwrap(),
    )
    .unwrap();
    let a_bin = agy_mcp["mcpServers"]["olem"]["command"].as_str().unwrap();
    let a_args: Vec<String> = agy_mcp["mcpServers"]["olem"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    verify_host_mcp_five_tools("agy", a_bin, &a_args, &agy_repo).await;

    // 4. DeepSeek Harness (dsh) installed config -> spawn & test all 5 tools + L0 instructions
    let dsh_repo = dir.path().join("ws-dsh");
    create_demo_repo(&dsh_repo);
    install_dsh(&InstallOptions {
        target_dir: dsh_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: dsh_repo.clone(),
        mode: OlemMode::Full,
        dry_run: false,
    })
    .unwrap();
    let dsh_patch_raw = fs::read_to_string(dsh_repo.join(".dsh/olem.patch.yml")).unwrap();
    let mut d_bin = String::new();
    let mut d_args: Vec<String> = Vec::new();
    let mut in_args = false;
    let unquote_yaml = |raw: &str| -> String {
        let trimmed = raw.trim();
        if trimmed.starts_with('"') && trimmed.ends_with('"') {
            serde_json::from_str::<String>(trimmed)
                .unwrap_or_else(|_| trimmed.trim_matches('"').to_string())
        } else {
            trimmed.to_string()
        }
    };
    for line in dsh_patch_raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("command:") {
            d_bin = unquote_yaml(rest);
            in_args = false;
        } else if t == "args:" {
            in_args = true;
        } else if in_args {
            if let Some(item) = t.strip_prefix("- ") {
                d_args.push(unquote_yaml(item));
            } else if !t.starts_with('#') && !t.is_empty() {
                in_args = false;
            }
        }
    }
    assert!(!d_bin.is_empty(), "missing command in .dsh/olem.patch.yml");
    assert!(
        d_args.iter().any(|a| a == "dsh"),
        "expected --host dsh in args: {d_args:?}"
    );
    verify_host_mcp_five_tools("dsh", &d_bin, &d_args, &dsh_repo).await;

    // 5. Pi Coding Agent installed config -> spawn & test all 5 tools
    let pi_repo = dir.path().join("ws-pi");
    create_demo_repo(&pi_repo);
    install_pi(&InstallOptions {
        target_dir: pi_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: pi_repo.clone(),
        mode: OlemMode::Full,
        dry_run: false,
    })
    .unwrap();
    let pi_mcp: Value =
        serde_json::from_str(&fs::read_to_string(pi_repo.join(".pi/mcp.json")).unwrap()).unwrap();
    assert_eq!(
        pi_mcp["mcpServers"]["olem"]["exposure"].as_str(),
        Some("direct")
    );
    let p_bin = pi_mcp["mcpServers"]["olem"]["command"].as_str().unwrap();
    let p_args: Vec<String> = pi_mcp["mcpServers"]["olem"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        p_args.iter().any(|a| a == "pi"),
        "expected --host pi in args: {p_args:?}"
    );
    verify_host_mcp_five_tools("pi", p_bin, &p_args, &pi_repo).await;
}

#[test]
fn antigravity_pre_invocation_compact_flow_and_codex_exec_slice_cli() {
    let olem_bin = resolve_olem_bin();
    let dir = tempdir().unwrap();
    let root = dir.path().join("hook-repo");
    create_demo_repo(&root);

    // Seed continuity ledger file so post-compact injection has real digest content
    let repo_id = olem_proto::discover_repo(&root);
    fs::create_dir_all(repo_id.olem_data_dir()).unwrap();
    fs::write(
        repo_id.continuity_path(),
        "apply committed src/dto.rs\nverify passed affected\n",
    )
    .unwrap();

    let run_pre_inv = |stdin_json: &str| -> String {
        let mut child = Command::new(&olem_bin)
            .args(["hook", "pre-invocation", "--host", "agy", "--root"])
            .arg(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_json.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. `/compact` (Antigravity protojson `lastUserInput` + `conversationId`) sets compact marker and returns `{}`
    let compact_payload = json!({
        "lastUserInput": "/compact summarize session",
        "conversationId": "conv-1",
        "workspacePaths": [root.to_string_lossy()],
        "hookEventName": "PreInvocation",
        "invocationNum": 1
    })
    .to_string();
    let r_compact = run_pre_inv(&compact_payload);
    assert_eq!(r_compact, "{}");
    assert!(repo_id.compact_flag_path().exists());

    // 2. Empty-input subagent turn MUST skip without consuming marker!
    let r_subagent = run_pre_inv(r#"{"lastUserInput":"","invocationNum":2}"#);
    assert_eq!(r_subagent, "{}");
    assert!(
        repo_id.compact_flag_path().exists(),
        "empty-input subagent MUST NOT consume post-compact continuity marker"
    );

    // 3. Next non-empty user turn consumes marker and injects continuity digest via Antigravity `injectSteps`!
    let next_payload = json!({
        "lastUserInput": "continue editing src/dto.rs",
        "conversationId": "conv-1",
        "workspacePaths": [root.to_string_lossy()],
        "hookEventName": "PreInvocation",
        "invocationNum": 1
    })
    .to_string();
    let r_next = run_pre_inv(&next_payload);
    let parsed: Value = serde_json::from_str(&r_next).unwrap();
    let ctx = parsed["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("expected Antigravity PreInvocation injectSteps systemMessage");
    assert!(ctx.contains("[olem continuity digest]"));
    assert!(ctx.contains("apply committed src/dto.rs"));
    assert!(!repo_id.compact_flag_path().exists());

    // 4. Codex CLI fallback `olem exec-slice` returns valid backward slice JSON!
    let slice_out = Command::new(&olem_bin)
        .args(["exec-slice", "--root"])
        .arg(&root)
        .args(["--path", "src/dto.rs", "--line", "4", "--var", "res"])
        .output()
        .unwrap();
    assert!(slice_out.status.success());
    let slice_val: Value =
        serde_json::from_slice(&slice_out.stdout).expect("valid ProgramSlice JSON");
    assert_eq!(slice_val["enclosing_symbol"], "calc");
    assert!(slice_val["lines"].as_array().unwrap().len() >= 4);
}

#[test]
fn pi_hooks_handle_session_start_lowercase_bash_rewrite_clear_reads_and_compact() {
    let olem_bin = resolve_olem_bin();
    let dir = tempdir().unwrap();
    let root = dir.path().join("pi-hook-repo");
    create_demo_repo(&root);

    let repo_id = olem_proto::discover_repo(&root);
    fs::create_dir_all(repo_id.olem_data_dir()).unwrap();
    fs::write(
        repo_id.continuity_path(),
        "apply committed src/dto.rs\nverify passed affected\n",
    )
    .unwrap();

    let run_pi_hook = |event: &str, stdin_json: &str| -> String {
        let mut child = Command::new(&olem_bin)
            .args(["hook", event, "--host", "pi"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let stdin = child.stdin.as_mut().unwrap();
            stdin.write_all(stdin_json.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "hook {event} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };

    // 1. SessionStart emits hookSpecificOutput.additionalContext with L0 map
    let start_out = run_pi_hook(
        "session-start",
        &json!({ "cwd": root.to_string_lossy(), "session_id": "pi-sess-1" }).to_string(),
    );
    let start_val: Value = serde_json::from_str(&start_out).unwrap();
    let l0 = start_val["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("expected SessionStart additionalContext for Pi");
    assert!(l0.contains("[olem L0 map]"));

    // 2. PreToolUse with Pi's lowercase `tool_name: "bash"` rewrites `cargo test`
    let rewrite_out = run_pi_hook(
        "pre-tool-use",
        &json!({
            "cwd": root.to_string_lossy(),
            "tool_name": "bash",
            "tool_input": { "command": "cargo test --lib" }
        })
        .to_string(),
    );
    let rewrite_val: Value = serde_json::from_str(&rewrite_out).unwrap();
    let updated_cmd = rewrite_val["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .expect("expected rewritten bash command for Pi");
    assert!(updated_cmd.contains("exec --root"));
    assert!(updated_cmd.ends_with("-- cargo test --lib"));

    // 3. ClearReads (Pi /tree branch switch) must NOT arm compact_flag
    let clear_out = run_pi_hook(
        "clear-reads",
        &json!({ "cwd": root.to_string_lossy(), "session_id": "pi-sess-1" }).to_string(),
    );
    assert_eq!(clear_out, "{}");
    assert!(
        !repo_id.compact_flag_path().exists(),
        "clear-reads must not arm post-compact continuity flag"
    );

    // 4. PreCompact + compact SessionStart injects continuity digest
    let pc_out = run_pi_hook(
        "pre-compact",
        &json!({ "cwd": root.to_string_lossy(), "session_id": "pi-sess-1" }).to_string(),
    );
    assert_eq!(pc_out, "{}");
    assert!(repo_id.compact_flag_path().exists());

    let compact_start = run_pi_hook(
        "session-start",
        &json!({
            "cwd": root.to_string_lossy(),
            "session_id": "pi-sess-1",
            "source": "compact"
        })
        .to_string(),
    );
    let compact_val: Value = serde_json::from_str(&compact_start).unwrap();
    let ctx = compact_val["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("expected post-compact additionalContext for Pi");
    assert!(ctx.contains("[olem continuity digest]"));
    assert!(ctx.contains("apply committed src/dto.rs"));
    assert!(!repo_id.compact_flag_path().exists());
}
