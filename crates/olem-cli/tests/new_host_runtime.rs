#[path = "../../test-support/cache.rs"]
mod test_cache;

use olem_host::{RulePolicy, installer::workflow, session::Session};
use olem_proto::OlemMode;
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdout};
use tokio::time::timeout;

fn command(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_olem"));
    cmd.current_dir(root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("OLEM_SESSION_ID", "A")
        .env_remove("ANTIGRAVITY_WORKSPACE_ROOT")
        .env_remove("CLAUDE_PROJECT_DIR")
        .env_remove("CODEX_WORKSPACE_ROOT");
    cmd
}

async fn request(child: &mut Child, reader: &mut BufReader<ChildStdout>, msg: Value) -> Value {
    let stdin = child.stdin.as_mut().unwrap();
    stdin
        .write_all(format!("{msg}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    timeout(Duration::from_secs(30), reader.read_line(&mut line))
        .await
        .expect("MCP response timed out")
        .unwrap();
    let response: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(response["id"], msg["id"], "{response}");
    assert!(response["result"].is_object(), "{response}");
    response["result"].clone()
}

#[tokio::test]
async fn global_clients_advertise_the_selected_tools_and_isolate_shared_reads() {
    for (host, mode, rules) in [
        ("codebuddy", "full", Some("strict")),
        ("kimi", "lite", Some("prefer")),
        ("kimi", "full", None),
        ("qoder", "lite", Some("off")),
        ("custom", "lite", None),
        ("custom", "full", None),
    ] {
        let dir = tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(dir.path());
        let source: String = (1..=40)
            .map(|n| format!("// shared connection must return this source line {n}\n"))
            .collect();
        std::fs::write(root.join("sample.rs"), source).unwrap();
        let mut cmd = tokio::process::Command::from(command(&root));
        cmd.args([
            "mcp", "--global", "--direct", "--host", host, "--mode", mode,
        ]);
        if let Some(policy) = rules {
            cmd.args(["--rules", policy]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let init = request(&mut child, &mut reader, json!({
            "jsonrpc":"2.0", "id":1, "method":"initialize",
            "params":{"protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":host,"version":"1"}}
        })).await;
        let text = init["instructions"].as_str().unwrap();
        assert_eq!(
            text.contains("Prefer Olem"),
            rules == Some("prefer"),
            "{text}"
        );
        assert_eq!(
            text.contains("Use Olem for all"),
            rules == Some("strict"),
            "{text}"
        );
        assert_eq!(text.contains("olem_code_mode"), mode == "full");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        let list = request(
            &mut child,
            &mut reader,
            json!({"jsonrpc":"2.0", "id":2, "method":"tools/list"}),
        )
        .await;
        let tools = list["tools"].as_array().unwrap();
        assert_eq!(tools.len(), if mode == "full" { 6 } else { 3 });
        for name in [
            "olem_explore",
            "olem_apply",
            "olem_verify",
            "olem_impact",
            "olem_code_mode",
            "olem_exec",
        ] {
            let expected =
                mode == "full" || !matches!(name, "olem_impact" | "olem_code_mode" | "olem_exec");
            assert_eq!(tools.iter().any(|tool| tool["name"] == name), expected);
        }
        for (id, session) in [(3, "A"), (4, "B"), (5, "B")] {
            let result = request(&mut child, &mut reader, json!({
                "jsonrpc":"2.0", "id":id, "method":"tools/call",
                "params":{"name":"olem_explore", "arguments":{"cwd":root, "read_files":["sample.rs:1-20"]},
                    "_meta":{"session_id":session,"threadId":session}}
            })).await;
            assert_eq!(result["isError"], false, "{result}");
            let text = result["content"][0]["text"].as_str().unwrap();
            assert!(
                text.contains("source line 20") && !text.contains("[Cache Hit]"),
                "{host}: {text}"
            );
        }
        drop(child.stdin.take());
        assert!(
            timeout(Duration::from_secs(10), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}

fn hook(root: &Path, host: &str, event: &str, args: &[&str], payload: Value) -> Value {
    let mut child = command(root)
        .args(["hook", event, "--host", host])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{payload}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn hooks_use_the_payload_workspace_without_recovering_private_progress() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("sample.rs"), "fn example() {}\n").unwrap();
    let mut repo = olem_proto::discover_repo_fast(&root);
    repo.ensure_olem_data_dir_in_place().unwrap();
    // Keep the real map scan synchronous without starting a detached prewarm process.
    std::fs::write(repo.prewarm_lock_path(), []).unwrap();
    for (host, source_field, source, args, expected) in [
        ("codebuddy", "source", "resume", &[][..], "Prefer Olem"),
        (
            "kimi",
            "source",
            "resume",
            &["--mode", "lite", "--rules", "strict"],
            "Use Olem for all",
        ),
        ("qoder", "source", "compact", &["--rules", "off"], ""),
        (
            "qoder",
            "type",
            "startup",
            &["--rules", "prefer"],
            "Prefer Olem",
        ),
    ] {
        let session = Session::new(&repo, host, "A");
        let epoch = session.epoch().unwrap();
        session
            .record(epoch, None, "unrelated private progress")
            .unwrap();
        let start = hook(
            dir.path(),
            host,
            "session-start",
            args,
            json!({
                "hook_event_name":"SessionStart", "session_id":"A", "cwd":root, (source_field):source
            }),
        );
        let output = &start["hookSpecificOutput"];
        if host != "kimi" {
            assert_eq!(output["hookEventName"], "SessionStart");
        }
        let text = output["additionalContext"].as_str().unwrap();
        assert!(
            text.starts_with("[olem L0 map]") && text.contains("  sample.rs "),
            "{text}"
        );
        assert!(
            text.contains(expected) && !text.contains("unrelated private progress"),
            "{text}"
        );
        assert_eq!(text.contains("`olem_verify`"), !expected.is_empty());
        assert_eq!(
            text.contains("`olem_impact`"),
            !expected.is_empty() && host != "kimi"
        );
        let compact = hook(
            dir.path(),
            host,
            "pre-compact",
            &[],
            json!({
                "hook_event_name":"PreCompact", "session_id":"A", "cwd":root, "trigger":"auto"
            }),
        );
        assert_eq!(compact, json!({}));
        assert_eq!(session.epoch().unwrap(), epoch);
    }
}

#[test]
fn unsupported_host_options_are_rejected_before_serving() {
    let dir = tempdir().unwrap();
    for host in ["codebuddy", "kimi", "qoder", "custom"] {
        let output = command(dir.path())
            .args(["mcp", "--direct", "--host", host])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--global"));
    }
    for args in [
        &["hook", "session-start", "--host", "custom"][..],
        &["hook", "pre-tool-use", "--host", "kimi"],
        &["hook", "pre-compact", "--host", "qoder", "--mode", "full"],
        &[
            "hook",
            "session-start",
            "--host",
            "claude",
            "--rules",
            "off",
        ],
        &["mcp", "--global", "--host", "custom", "--rules", "strict"],
        &["mcp", "--global", "--host", "auto", "--rules", "off"],
    ] {
        let output = command(dir.path()).args(args).output().unwrap();
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{args:?}"
        );
    }
}

#[test]
fn generic_guidance_uses_only_advertised_tool_names() {
    for host in ["codebuddy", "kimi", "qoder", "custom"] {
        for mode in [OlemMode::Lite, OlemMode::Full] {
            assert!(workflow(host, mode, RulePolicy::Off, true).is_empty());
            for policy in [RulePolicy::Strict, RulePolicy::Prefer] {
                let text = workflow(host, mode, policy, true);
                for name in [
                    "`cwd`",
                    "`olem_explore`",
                    "`olem_apply`",
                    "`olem_verify`",
                    "rules:true",
                ] {
                    assert!(text.contains(name), "{text}");
                }
                assert_eq!(text.contains("`olem_code_mode`"), mode == OlemMode::Full);
                assert_eq!(text.contains("`olem_impact`"), mode == OlemMode::Full);
                assert_eq!(text.contains("`olem_exec`"), mode == OlemMode::Full);
                for name in ["mcp__", "load_tools", "ToolSearch", "tool_search"] {
                    assert!(!text.contains(name), "{text}");
                }
            }
        }
    }
}
