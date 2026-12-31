#[path = "../../test-support/cache.rs"]
mod test_cache;
#[path = "../../test-support/git.rs"]
mod test_git;

use olem_host::{
    InstallOptions, install_agy, install_claude, install_codex, install_dsh, install_pi,
    tool_definitions_for_mode,
};
use olem_proto::OlemMode;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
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
    assert!(test_git::run(root, &["init", "-q"]).success());
    assert!(test_git::run(root, &["config", "user.name", "T"]).success());
    assert!(test_git::run(root, &["config", "user.email", "t@t"]).success());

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
        assert!(test_git::run(root, &["add", "."]).success());
        assert!(test_git::run(root, &["commit", "-q", "-m", &format!("v{i}")]).success());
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

fn isolated_command(root: &Path) -> Command {
    let mut cmd = Command::new(resolve_olem_bin());
    for name in [
        "OLEM_SESSION_ID",
        "PI_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_SESSION_ID",
        "CODEX_THREAD_ID",
        "CODEX_SESSION_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
    ] {
        cmd.env_remove(name);
    }
    let home = root.join(".test-home");
    cmd.current_dir(root)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
        .env("CODEX_HOME", home.join(".codex"))
        .env("OLEM_CACHE_DIR", home.join("cache"));
    cmd
}

fn hook(root: &Path, host: &str, event: &str, payload: Value) -> (Value, String) {
    let mut child = isolated_command(root)
        .args(["hook", event, "--host", host, "--root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "hook {event}: {out:?}");
    (
        serde_json::from_slice(&out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

struct McpProbe {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    reader: BufReader<tokio::process::ChildStdout>,
}

impl McpProbe {
    async fn start(
        root: &Path,
        host: &str,
        env: &[(&str, &str)],
        global: bool,
        direct: bool,
    ) -> Self {
        Self::start_mode(root, host, env, global, direct, "lite").await
    }

    async fn start_mode(
        root: &Path,
        host: &str,
        env: &[(&str, &str)],
        global: bool,
        direct: bool,
        mode: &str,
    ) -> Self {
        let mut cmd = AsyncCommand::from(isolated_command(root));
        cmd.args(["mcp", "--host", host, "--mode", mode]);
        if direct {
            cmd.arg("--direct");
        }
        if global {
            cmd.arg("--global");
        } else {
            cmd.arg("--root").arg(root);
        }
        let mut child = cmd
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let init = send_rpc(&mut stdin, &mut reader, json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":host,"version":"test"}}
        })).await;
        assert!(init["result"].is_object(), "{init}");
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        Self {
            child,
            stdin,
            reader,
        }
    }

    async fn call_value(&mut self, name: &str, args: Value, meta: &Value) -> Value {
        let response = send_rpc(
            &mut self.stdin,
            &mut self.reader,
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":name,"arguments":args,"_meta":meta}
            }),
        )
        .await;
        assert!(response["result"].is_object(), "{response}");
        response
    }

    async fn call(&mut self, name: &str, args: Value, meta: &Value) -> String {
        let response = self.call_value(name, args, meta).await;
        assert_eq!(response["result"]["isError"], false, "{response}");
        response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn read(&mut self, cwd: Option<&Path>, meta: &Value, range: &str, hit: bool) -> String {
        let mut args = json!({"read_files":[format!("sample.rs:{range}")]});
        if let Some(cwd) = cwd {
            args["cwd"] = json!(cwd);
        }
        let text = self.call("olem_explore", args, meta).await;
        assert_eq!(text.contains("[Cache Hit]"), hit, "{range} {meta} {text}");
        assert_eq!(text.contains("session body long enough"), !hit, "{text}");
        text
    }

    async fn close(mut self) {
        drop(self.stdin);
        assert!(self.child.wait().await.unwrap().success());
    }
}

fn nested_sandbox_denied(text: &str) -> bool {
    text.contains("sandbox_init: Operation not permitted")
        || text.contains("sandbox_apply: Operation not permitted")
        || (text.starts_with("exec FAILED")
            && text.contains("[olem_exec] failed to spawn command")
            && (text.contains("Operation not permitted") || text.contains("Permission denied")))
}

async fn stop_daemon(mut cmd: Command) {
    cmd.arg("stop");
    let mut async_cmd = AsyncCommand::from(cmd);
    async_cmd.kill_on_drop(true);
    match tokio::time::timeout(std::time::Duration::from_secs(15), async_cmd.output()).await {
        Ok(Ok(out)) => assert!(
            out.status.success(),
            "olem stop failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Ok(Err(err)) => panic!("failed to spawn olem stop: {err}"),
        Err(_) => panic!("olem stop timed out after 15s"),
    }
}

async fn wait_for_mcp_exit(child: &mut tokio::process::Child) {
    if tokio::time::timeout(std::time::Duration::from_secs(15), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
    }
}

fn exec_text(response: &Value) -> Option<&str> {
    response["result"]["content"][0]["text"].as_str()
}

fn require_system_sandbox() -> bool {
    std::env::var("OLEM_REQUIRE_SYSTEM_SANDBOX")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

async fn call_exec_or_skip(probe: &mut McpProbe, args: Value) -> Option<String> {
    let response = probe.call_value("olem_exec", args, &Value::Null).await;
    let text = exec_text(&response).unwrap_or_default();
    if response["result"]["isError"] != true && nested_sandbox_denied(text) {
        if require_system_sandbox() {
            panic!("OLEM_REQUIRE_SYSTEM_SANDBOX is set, but system sandbox failed: {text}");
        }
        return None;
    }
    assert_eq!(response["result"]["isError"], false, "{response}");
    Some(text.to_owned())
}

fn sample_repo(root: &Path) {
    assert!(test_git::run(root, &["init", "-q"]).success());
    let source: String = (1..=100)
        .map(|i| format!("// session body long enough for read deduplication {i}\n"))
        .collect();
    fs::write(root.join("sample.rs"), source).unwrap();
}

#[test]
fn session_start_includes_only_the_short_query_hint() {
    let dir = tempdir().unwrap();
    sample_repo(dir.path());
    for host in ["codex", "claude", "agy", "pi"] {
        let (response, _) = hook(dir.path(), host, "session-start", json!({}));
        let context = if host == "agy" {
            &response["injectSteps"][0]["systemMessage"]["systemMessage"]
        } else {
            &response["hookSpecificOutput"]["additionalContext"]
        };
        let text = context.as_str().unwrap();
        assert!(!text.contains("lexical|regex pattern"), "{host}: {text}");
        assert_eq!(
            text.matches(olem_host::mcp::EXPLORE_QUERY_HINT).count(),
            1,
            "{host}: {text}"
        );
    }
}

fn check_mapping(text: &str, native: &str, tool: &str, arg: &str) {
    assert!(
        text.lines()
            .any(|line| line.contains(native) && line.contains(tool) && line.contains(arg)),
        "{native} -> {tool} ({arg}) missing in {text}"
    );
}

fn check_shell_searches(text: &str, tool: &str) {
    assert!(text.contains("after shell"), "{text}");
    for (native, field) in [
        ("`rg`", "queries"),
        ("`rg`", r#"kind:"lexical""#),
        ("`rg`", r#"kind:"regex""#),
        ("`rg --files`", r#"kind:"files""#),
        ("`Get-Content`", "read_files"),
    ] {
        check_mapping(text, native, tool, field);
    }
}

#[test]
fn codex_maps_native_operations_to_enabled_tools_at_session_start() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let start = |config: &str, mode: &str, rules: &str| {
        let config = root.join(config);
        fs::create_dir_all(&config).unwrap();
        fs::write(
            config.join("olem-install.json"),
            json!({
                "version":env!("CARGO_PKG_VERSION"),"mode":mode,"rules":rules,"rewrite":false
            })
            .to_string(),
        )
        .unwrap();
        let (response, _) = hook(root, "codex", "session-start", json!({"source":"startup"}));
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for (config, global) in [(".test-home/.codex", true), (".codex", false)] {
        for mode in ["lite", "full"] {
            let prefer = start(config, mode, "prefer");
            let strict = start(config, mode, "strict");
            let expected_tools: &[&str] = if mode == "full" {
                &[
                    "olem_explore",
                    "olem_apply",
                    "olem_verify",
                    "olem_impact",
                    "olem_code_mode",
                    "olem_exec",
                ]
            } else {
                &["olem_explore", "olem_apply", "olem_verify"]
            };
            for text in [&prefer, &strict] {
                check_shell_searches(text, "olem_explore");
                assert_eq!(text.contains("olem_impact"), mode == "full");
                assert_eq!(text.contains("olem_code_mode"), mode == "full");
                assert_eq!(text.contains("`cwd`"), global);
                assert_eq!(text.contains("absolute"), global);
                assert!(
                    text.contains("Do not repeat rule commands in `commands`"),
                    "{text}"
                );
                for tool in expected_tools {
                    let full_name = format!("tools.mcp__olem__{tool}");
                    assert!(text.contains(&full_name), "missing {full_name}: {text}");
                }
                assert!(
                    !text.contains("Use olem_exec."),
                    "short exec hint leaked: {text}"
                );
            }
            for (native, tool, arg) in [
                ("exec_command", "olem_explore", "queries"),
                ("`cat`", "olem_explore", "read_files"),
                ("git diff", "olem_explore", r#"kind:"git""#),
                ("apply_patch", "olem_apply", "edits"),
                ("cargo test", "olem_verify", "commands"),
            ] {
                check_mapping(&prefer, native, tool, arg);
            }
            assert!(prefer.contains("Prefer Olem") && prefer.contains("independent checks"));
            assert!(prefer.contains("directly") && prefer.contains("tool search"));
            assert_eq!(strict.contains(r#"cwd:"<workspace_root>""#), global);
        }
    }
    let off = start(".codex", "full", "off");
    assert!(off.contains("[olem L0 map]"));
    assert!(!off.contains("Prefer Olem") && !off.contains("olem_apply"));
    assert!(!off.contains("rg --files") && !off.contains("Get-Content"));
}

#[test]
fn claude_session_start_guides_reads_edits_and_deferred_tool_loading() {
    use olem_host::{InstallPolicy, RulePolicy};

    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    for mode in [OlemMode::Full, OlemMode::Lite] {
        for rules in [RulePolicy::Prefer, RulePolicy::Strict, RulePolicy::Off] {
            install_claude(&InstallOptions {
                target_dir: root.to_owned(),
                repo_root: root.to_owned(),
                olem_binary: resolve_olem_bin(),
                mode,
                policy: InstallPolicy {
                    rules,
                    rewrite: false,
                },
                dry_run: false,
            })
            .unwrap();
            let (response, _) = hook(root, "claude", "session-start", json!({"source":"startup"}));
            let text = response["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap();
            if rules == RulePolicy::Off {
                assert!(!text.contains("ToolSearch") && !text.contains("mcp__olem__"));
                continue;
            }
            assert!(text.contains("directly when their schemas are available"));
            assert!(
                text.contains("deferred") && text.contains("ToolSearch"),
                "{text}"
            );
            assert!(text.contains("select:mcp__olem__olem_explore"), "{text}");
            assert!(!text.contains("preloaded") && !text.contains("never `ToolSearch`"));
            check_shell_searches(text, "mcp__olem__olem_explore");
            for (native, tool, arg) in [
                ("`Read`", "olem_explore", "read_files"),
                ("`Grep`", "olem_explore", r#"kind:"regex""#),
                ("`Glob`", "olem_explore", r#"kind:"files""#),
                ("git diff", "olem_explore", r#"kind:"git""#),
                ("`Edit`", "olem_apply", "edits"),
                ("`Write`", "olem_apply", "{path,create}"),
                ("`Bash`", "olem_verify", "pytest"),
            ] {
                check_mapping(text, native, &format!("mcp__olem__{tool}"), arg);
            }
            assert!(text.contains("outline_paths"));
            for tool in ["mcp__olem__olem_impact", "mcp__olem__olem_code_mode"] {
                assert_eq!(text.contains(tool), mode == OlemMode::Full, "{text}");
            }
            assert_eq!(
                text.contains("independent checks"),
                rules == RulePolicy::Prefer
            );
            assert!(
                text.contains("Do not repeat rule commands in `commands`"),
                "{text}"
            );
        }
    }
}

#[tokio::test]
async fn pi_reads_follow_only_the_bound_session_in_direct_and_global_modes() {
    let dir = tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    sample_repo(&root);
    for (global, bound) in [(false, true), (true, true), (false, false), (true, false)] {
        let env: &[(&str, &str)] = if bound {
            &[("OLEM_SESSION_ID", "A")]
        } else {
            &[]
        };
        let mut mcp = McpProbe::start(&root, "pi", env, global, true).await;
        for (owner, range, hit) in [
            (None, "1-20", false),
            (Some("B"), "1-20", bound),
            (None, "21-40", false),
            (Some("A"), "21-40", false),
        ] {
            if let Some(owner) = owner {
                hook(&root, "pi", "clear-reads", json!({"session_id":owner}));
            }
            mcp.read(global.then_some(root.as_path()), &Value::Null, range, hit)
                .await;
        }
        mcp.close().await;
    }
}

#[tokio::test]
async fn native_and_anonymous_stdio_reads_deduplicate_until_compaction() {
    for (host, key) in [
        ("claude", Some("CLAUDE_CODE_SESSION_ID")),
        ("claude", Some("CLAUDE_SESSION_ID")),
        ("codex", Some("CODEX_THREAD_ID")),
        ("agy", Some("ANTIGRAVITY_CONVERSATION_ID")),
        ("claude", None),
        ("codex", None),
        ("agy", None),
    ] {
        let dir = tempdir().unwrap();
        let root = dir.path();
        sample_repo(root);
        let env = key.map(|name| (name, "A")).into_iter().collect::<Vec<_>>();
        let mut mcp = McpProbe::start(root, host, &env, false, true).await;
        let compact = |id| {
            let (event, payload) = if host == "agy" {
                (
                    "pre-invocation",
                    json!({"conversationId":id, "lastUserInput":"/compact"}),
                )
            } else {
                ("pre-compact", json!({"session_id":id}))
            };
            assert_eq!(hook(root, host, event, payload).0, json!({}));
        };
        mcp.read(None, &Value::Null, "1-20", false).await;
        if key.is_some() {
            compact("other");
        }
        mcp.read(None, &Value::Null, "1-20", true).await;
        // An explicit repeat after a cache hit requests the full body.
        mcp.read(None, &Value::Null, "1-20", false).await;
        mcp.read(None, &Value::Null, "21-40", false).await;
        compact("A");
        mcp.read(None, &Value::Null, "21-40", false).await;
        mcp.read(None, &Value::Null, "21-40", true).await;
        mcp.close().await;
    }
}

#[tokio::test]
async fn anonymous_daemon_clients_share_resets_but_not_source_or_progress() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let mut a = McpProbe::start(root, "agy", &[], false, false).await;
    let mut b = McpProbe::start(root, "agy", &[], false, false).await;
    for client in [&mut a, &mut b] {
        client.read(None, &Value::Null, "1-20", false).await;
        client.read(None, &Value::Null, "1-20", true).await;
        client.read(None, &Value::Null, "21-40", false).await;
    }
    fs::write(root.join("anonymous.rs"), "fn old() {}\n").unwrap();
    a.call(
        "olem_apply",
        json!({
            "edits":[{"path":"anonymous.rs","target":"fn old() {}","replacement":"fn new() {}"}]
        }),
        &Value::Null,
    )
    .await;
    for prompt in ["/compact", "continue"] {
        let (out, warnings) = hook(
            root,
            "agy",
            "pre-invocation",
            json!({
                "conversationId":"conversation-only-known-to-hook","lastUserInput":prompt
            }),
        );
        assert_eq!(out, json!({}), "{warnings}");
    }
    for mut client in [a, b] {
        client.read(None, &Value::Null, "21-40", false).await;
        client.read(None, &Value::Null, "21-40", true).await;
        client.close().await;
    }
    stop_daemon(isolated_command(root)).await;
}

#[tokio::test]
async fn claude_clear_retires_the_original_stdio_identity() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let mut mcp = McpProbe::start(
        root,
        "claude",
        &[("CLAUDE_CODE_SESSION_ID", "old")],
        false,
        true,
    )
    .await;
    mcp.read(None, &Value::Null, "1-20", false).await;
    hook(
        root,
        "claude",
        "session-end",
        json!({"session_id":"old","reason":"clear"}),
    );
    hook(
        root,
        "claude",
        "session-start",
        json!({"session_id":"new","source":"clear"}),
    );
    mcp.read(None, &Value::Null, "1-20", false).await;
    mcp.read(None, &Value::Null, "1-20", true).await;
    mcp.read(None, &Value::Null, "21-40", false).await;
    hook(root, "claude", "pre-compact", json!({"session_id":"new"}));
    mcp.read(None, &Value::Null, "21-40", false).await;
    fs::write(root.join("new.rs"), "fn old() {}\n").unwrap();
    mcp.call(
        "olem_apply",
        json!({"edits":[{"path":"new.rs","target":"fn old() {}","replacement":"fn new() {}"}]}),
        &Value::Null,
    )
    .await;
    let (old, _) = hook(
        root,
        "claude",
        "session-start",
        json!({"session_id":"old","source":"resume"}),
    );
    assert!(
        !old["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("continuity digest")
    );
    mcp.close().await;
}

#[tokio::test]
async fn codex_call_metadata_owns_map_progress_and_read_window() {
    for direct in [true, false] {
        let dir = tempdir().unwrap();
        let root = dir.path();
        sample_repo(root);
        let (start, _) = hook(
            root,
            "codex",
            "session-start",
            json!({"session_id":"A","source":"startup"}),
        );
        assert!(
            start["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("[olem L0 map]")
        );
        let env: &[(&str, &str)] = if direct {
            &[]
        } else {
            &[("CODEX_THREAD_ID", "parent")]
        };
        let mut mcp = McpProbe::start(root, "codex", env, false, direct).await;
        let a = json!({"threadId":"A","sessionId":"A","windowId":"A:0"});
        let b = json!({"threadId":"B","sessionId":"A","windowId":"B:0"});
        let first = mcp.read(None, &a, "1-20", false).await;
        assert!(!first.contains("[olem L0 map]"), "{first}");
        hook(
            root,
            "codex",
            "pre-compact",
            json!({"session_id":"A","agent_id":"B"}),
        );
        mcp.read(None, &a, "1-20", true).await;
        mcp.read(None, &a, "21-40", false).await;
        let other = mcp.read(None, &b, "21-40", false).await;
        assert!(other.contains("[olem L0 map]"), "{other}");
        mcp.read(None, &b, "21-40", true).await;
        mcp.read(None, &b, "41-60", false).await;
        let next = json!({"threadId":"B","windowId":"B:1"});
        mcp.read(None, &next, "41-60", false).await;
        mcp.read(None, &next, "61-80", false).await;
        hook(
            root,
            "codex",
            "pre-compact",
            json!({"session_id":"A","agent_id":"B"}),
        );
        mcp.read(None, &next, "61-80", false).await;
        mcp.read(None, &next, "61-80", true).await;
        fs::write(root.join("b.rs"), "fn old() {}\n").unwrap();
        mcp.call(
            "olem_apply",
            json!({"edits":[{"path":"b.rs","target":"fn old() {}","replacement":"fn new() {}"}]}),
            &next,
        )
        .await;
        for id in ["A", "B", "parent"] {
            let (out, _) = hook(
                root,
                "codex",
                "session-start",
                json!({"session_id":id, "source":"compact"}),
            );
            let body = out["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap();
            assert_eq!(body.contains("files=[b.rs"), id == "B", "{id}: {body}");
        }
        mcp.close().await;
        if !direct {
            stop_daemon(isolated_command(root)).await;
        }
    }
}

#[tokio::test]
async fn linked_worktrees_follow_the_same_session_reset_in_global_stdio() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("main");
    let linked = dir.path().join("linked");
    fs::create_dir(&root).unwrap();
    sample_repo(&root);
    for args in [
        vec!["add", "sample.rs"],
        vec![
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "base",
        ],
        vec![
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    ] {
        assert!(test_git::run(&root, &args).success());
    }
    for direct in [true, false] {
        let mut mcp = McpProbe::start(&root, "pi", &[("OLEM_SESSION_ID", "A")], true, direct).await;
        for wt in [&root, &linked] {
            mcp.read(Some(wt), &Value::Null, "1-20", false).await;
        }
        hook(
            &root,
            "pi",
            "session-start",
            json!({"session_id":"A", "source":"compact"}),
        );
        for wt in [&linked, &root] {
            mcp.read(Some(wt), &Value::Null, "1-20", false).await;
            mcp.read(Some(wt), &Value::Null, "1-20", true).await;
        }
        mcp.read(Some(&root), &Value::Null, "41-60", false).await;
        hook(
            &linked,
            "pi",
            "session-start",
            json!({"session_id":"A", "source":"tree"}),
        );
        mcp.read(Some(&root), &Value::Null, "41-60", false).await;
        mcp.read(Some(&root), &Value::Null, "41-60", true).await;
        mcp.close().await;
        if !direct {
            stop_daemon(isolated_command(&root)).await;
        }
    }
}

#[tokio::test]
async fn damaged_or_locked_progress_never_suppresses_hook_output_or_read_reset() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let repo = olem_proto::discover_repo_fast(root);
    let cfg = root.join(".claude");
    fs::create_dir(&cfg).unwrap();
    fs::write(
        cfg.join("olem-install.json"),
        json!({
            "version":env!("CARGO_PKG_VERSION"),"mode":"full","rules":"prefer","rewrite":false
        })
        .to_string(),
    )
    .unwrap();
    let owner = json!({"session_id":"A"});
    let start = || {
        let (response, warnings) = hook(root, "claude", "session-start", owner.clone());
        let body = response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(
            body.contains("[olem L0 map]") && body.contains("Prefer Olem"),
            "{body}"
        );
        assert!(!body.contains("continuity digest"));
        warnings
    };
    start();
    let sessions = repo.olem_data_dir().join("sessions");
    let path = fs::read_dir(&sessions)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|ext| ext == "json"))
        .unwrap();
    fs::write(&path, "").unwrap();
    assert!(start().contains("invalid session file"));
    let repaired: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(repaired["map_delivered"].is_number());
    let mut mcp = McpProbe::start(
        root,
        "claude",
        &[("CLAUDE_CODE_SESSION_ID", "A")],
        false,
        true,
    )
    .await;
    mcp.read(None, &Value::Null, "1-20", false).await;
    fs::write(&path, "{").unwrap();
    let (out, warnings) = hook(root, "claude", "pre-compact", owner.clone());
    assert_eq!(out, json!({}));
    assert!(warnings.contains("invalid session file"));
    let repaired: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(repaired["epoch"], 1);
    mcp.read(None, &Value::Null, "1-20", false).await;
    mcp.read(None, &Value::Null, "1-20", true).await;
    mcp.read(None, &Value::Null, "21-40", false).await;
    let lock = olem_proto::TxLock::acquire(
        sessions.join("write.lock"),
        std::time::Duration::from_secs(2),
    )
    .unwrap();
    assert!(start().contains("timed out acquiring transaction lock"));
    let (tree, warnings) = hook(
        root,
        "pi",
        "session-start",
        json!({"session_id":"A","source":"tree"}),
    );
    assert!(warnings.contains("timed out acquiring transaction lock"));
    assert!(
        tree["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("[olem L0 map]")
    );
    assert!(tree["hookSpecificOutput"].get("restartMcp").is_none());
    let (out, warnings) = hook(root, "claude", "pre-compact", owner.clone());
    assert_eq!(out, json!({}));
    assert!(
        warnings.contains("timed out acquiring transaction lock"),
        "{warnings}"
    );
    mcp.read(None, &Value::Null, "21-40", false).await;
    mcp.read(None, &Value::Null, "21-40", true).await;
    drop(lock);
    mcp.read(None, &Value::Null, "41-60", false).await;
    let backup = sessions.with_file_name("offline");
    fs::rename(&sessions, &backup).unwrap();
    fs::write(&sessions, b"blocked").unwrap();
    assert!(start().contains("session storage failed"));
    mcp.read(None, &Value::Null, "41-60", false).await;
    fs::remove_file(&sessions).unwrap();
    fs::rename(&backup, &sessions).unwrap();
    mcp.read(None, &Value::Null, "41-60", false).await;
    mcp.read(None, &Value::Null, "41-60", true).await;
    mcp.close().await;
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(start().contains("session storage failed"));
    assert_eq!(hook(root, "claude", "pre-compact", owner).0, json!({}));
}

#[test]
fn corrupt_preferences_are_diagnosed_and_can_be_repaired_without_enabling_rewrites() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let install = || {
        let out = isolated_command(root)
            .args(["install", "--host", "claude", "--target-dir"])
            .arg(root)
            .arg("--binary")
            .arg(resolve_olem_bin())
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    install();
    let settings = root.join(".claude/olem-install.json");
    fs::write(&settings, r#"{"version":"bad"}"#).unwrap();
    let (pre, err) = hook(
        root,
        "claude",
        "pre-tool-use",
        json!({
            "tool_name":"Bash", "tool_input":{"command":"cargo test"}
        }),
    );
    assert_eq!(pre, json!({}));
    assert!(err.contains("olem-install.json"));
    let (start, err) = hook(root, "claude", "session-start", json!({"session_id":"A"}));
    assert!(
        start["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("[olem L0 map]")
    );
    assert!(err.contains("olem-install.json"));
    let doctor = isolated_command(root)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doctor.status.success(), "{doctor:?}");
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(report["healthy"], false);
    let hosts = report["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 5);
    let claude = hosts.iter().find(|h| h["host"] == "claude").unwrap();
    assert!(
        claude["advisories"]
            .to_string()
            .contains("olem-install.json")
    );
    assert!(report["repository"].is_object());
    install();
    let repaired: Value = serde_json::from_slice(&fs::read(settings).unwrap()).unwrap();
    assert_eq!(repaired["rewrite"], false);
    assert_eq!(repaired["rules"], "prefer");
}

#[cfg(unix)]
#[tokio::test]
async fn precompact_resets_active_reads_when_the_sessions_directory_becomes_read_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let repo = olem_proto::discover_repo_fast(root);
    let sessions = repo.olem_data_dir().join("sessions");
    let mut mcp = McpProbe::start(
        root,
        "claude",
        &[("CLAUDE_CODE_SESSION_ID", "A")],
        false,
        true,
    )
    .await;
    mcp.read(None, &Value::Null, "1-20", false).await;
    let original = fs::metadata(&sessions).unwrap().permissions();
    fs::set_permissions(&sessions, fs::Permissions::from_mode(0o555)).unwrap();
    let (out, _) = hook(root, "claude", "pre-compact", json!({"session_id":"A"}));
    assert_eq!(out, json!({}));
    mcp.read(None, &Value::Null, "1-20", false).await;
    fs::set_permissions(&sessions, original).unwrap();
    mcp.read(None, &Value::Null, "1-20", true).await;
    mcp.close().await;
}

#[test]
fn gc_manual_limit_trims_incremental_cache_even_after_recent_maintenance() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let cache = root.join(".test-home/cache");
    let debug = cache.join("verify/demo/debug");
    let unit = debug.join("incremental/lib");
    let deps = debug.join("deps");
    for path in [&unit, &deps] {
        fs::create_dir_all(path).unwrap();
        fs::File::create(path.join("artifact"))
            .unwrap()
            .set_len(600 * 1024)
            .unwrap();
    }
    fs::write(cache.join("last-verify-gc"), []).unwrap();
    let out = isolated_command(root)
        .args(["gc", "--max-cache-mb", "1"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let verify = &report["verify_cache"];
    assert_eq!(verify["removed_incremental_dirs"], 1, "{verify}");
    assert_eq!(verify["removed_dirs"], 0);
    assert_eq!(verify["remaining_bytes"], 600 * 1024);
    assert!(!unit.exists());
    assert!(deps.join("artifact").is_file());
}

#[test]
fn gc_preserves_successful_results_when_session_storage_is_unavailable() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    sample_repo(root);
    let repo = olem_proto::discover_repo_fast(root);
    fs::create_dir_all(repo.olem_data_dir()).unwrap();
    fs::write(repo.olem_data_dir().join("sessions"), "blocked").unwrap();
    let out = isolated_command(root).arg("gc").output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["verify_cache"].is_object());
    assert!(report.get("store").is_some());
    assert!(
        report["sessions_error"]
            .as_str()
            .unwrap()
            .contains("sessions"),
        "{report}"
    );
    assert!(report.get("sessions_removed").is_none());
}

#[cfg(unix)]
#[test]
fn global_setup_preserves_a_stable_symlink_only_for_the_selected_binary() {
    let dir = tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir_all(root.join("Cellar/olem/1/bin")).unwrap();
    fs::create_dir(root.join("bin")).unwrap();
    let versioned = "Cellar/olem/1/bin/olem";
    fs::write(root.join(versioned), b"selected").unwrap();
    fs::write(root.join("custom-olem"), b"custom").unwrap();
    std::os::unix::fs::symlink(root.join(versioned), root.join("bin/olem")).unwrap();
    for (selected, expected) in [(versioned, "bin/olem"), ("custom-olem", "custom-olem")] {
        let out = isolated_command(&root)
            .env("PATH", "bin:/usr/bin:/bin")
            .args(["setup", "--host", "codex", "--binary", selected])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let cfg = root.join(".test-home/.codex");
        let toml = fs::read_to_string(cfg.join("config.toml")).unwrap();
        let (command, _) = olem_host::installer::codex_toml_extract_olem_cmd_args(&toml).unwrap();
        assert_eq!(Path::new(&command), root.join(expected));
        let hooks = fs::read_to_string(cfg.join("hooks.json")).unwrap();
        assert!(hooks.contains(&command), "{hooks}");
    }
}

async fn verify_host_mcp_six_tools(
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

    let instructions = init["result"]["instructions"].as_str().unwrap();
    assert!(
        instructions.contains(olem_host::mcp::EXPLORE_QUERY_HINT),
        "{host_label}"
    );

    // Notification: initialized
    let notif = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    );
    stdin.write_all(notif.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();

    // 2. Check the actual tool definitions returned before the first call.
    let listed = send_rpc(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let bytes = serde_json::to_vec(tools).unwrap().len();
    assert!(bytes <= 3000, "{host_label} returned {bytes} bytes");
    let description = tools[0]["description"].as_str().unwrap();
    assert_eq!(description, "Batch read/search/outline/spill queries");
    assert!(!instructions.contains(description), "{host_label}");
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "olem_explore",
            "olem_apply",
            "olem_verify",
            "olem_impact",
            "olem_code_mode",
            "olem_exec"
        ],
        "{host_label} must expose all 6 tools"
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
    if cm_val["status"] == "runtime_error"
        && nested_sandbox_denied(cm_text)
        && !require_system_sandbox()
    {
        eprintln!("{host_label}: skipping remaining sandbox-backed calls because nested sandbox is unavailable");
        drop(stdin);
        wait_for_mcp_exit(&mut child).await;
        return;
    }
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // 8. Call olem_exec
        let ex = send_rpc(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "olem_exec",
                    "arguments": { "command": ["printf", "six-tools-ok"] }
                }
            }),
        )
        .await;
        let ex_text = exec_text(&ex).unwrap_or_default();
        if nested_sandbox_denied(ex_text) {
            if require_system_sandbox() {
                panic!("{host_label} olem_exec system sandbox failed: {ex_text}");
            }
        } else {
            assert_eq!(ex["result"]["isError"], false, "{ex}");
            assert!(
                ex_text.starts_with("exec PASSED") && ex_text.contains("six-tools-ok"),
                "{host_label} olem_exec failed: {ex_text}"
            );
        }
    }

    drop(stdin);
    wait_for_mcp_exit(&mut child).await;
}

#[tokio::test]
async fn managed_apply_lost_reply_replays_implicit_receipt_across_clients() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    create_demo_repo(root);
    let path = root.join("note.txt");
    fs::write(&path, "x\n").unwrap();
    let args = json!({"edits":[{"path":"note.txt","target":"x","replacement":"x ok"}]});
    let mut first = McpProbe::start(root, "codex", &[], false, false).await;
    assert!(root.join(".git/olem/daemon.json").is_file());
    let request = json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"olem_apply","arguments":args}});
    first.stdin.write_all(format!("{request}\n").as_bytes()).await.unwrap();
    // Disconnect after the rename, without reading the generated operation ID.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while fs::read_to_string(&path).unwrap() != "x ok\n" {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }).await.unwrap();
    first.child.kill().await.unwrap();
    let mut second = McpProbe::start(root, "codex", &[], false, false).await;
    let receipt = second.call("olem_apply", args.clone(), &Value::Null).await;
    let mut blank = args.clone();
    blank["op_id"] = json!("  ");
    let replay = second.call("olem_apply", blank, &Value::Null).await;
    let after_retry = fs::read_to_string(&path).unwrap();
    let mut explicit = args;
    explicit["op_id"] = json!("intentional-repeat");
    second.call("olem_apply", explicit, &Value::Null).await;
    second.close().await;
    stop_daemon(isolated_command(root)).await;
    assert_eq!(after_retry, "x ok\n");
    assert_eq!(receipt, replay);
    assert_eq!(fs::read_to_string(path).unwrap(), "x ok ok\n");
}

#[tokio::test]
async fn mcp_apply_replaying_same_op_id_returns_same_receipt_without_second_write() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    create_demo_repo(root);
    let mut mcp = McpProbe::start(root, "codex", &[], false, true).await;
    let args = json!({
        "op_id": "mcp-e2e-replay",
        "edits": [{
            "path": "src/svc.rs",
            "target": "pub fn run(x: i64) -> i64 { calc(x) * 2 }",
            "replacement": "pub fn run(x: i64) -> i64 { calc(x) * 3 }"
        }]
    });

    let first = mcp.call("olem_apply", args.clone(), &Value::Null).await;
    assert!(first.contains("committed 1 file(s)") && first.contains("op=mcp-e2e-replay"), "{first}");
    let after_first = fs::metadata(root.join("src/svc.rs"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(
        fs::read_to_string(root.join("src/svc.rs"))
            .unwrap()
            .contains("calc(x) * 3")
    );

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let second = mcp.call("olem_apply", args, &Value::Null).await;
    assert_eq!(second, first, "same op_id must replay the same MCP receipt");
    let after_second = fs::metadata(root.join("src/svc.rs"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(after_second, after_first, "replay must not write the file again");
    mcp.close().await;
}

#[tokio::test]
async fn all_hosts_invoke_all_six_mcp_tools_within_3000_byte_schema() {
    let tools = tool_definitions_for_mode(OlemMode::Full);
    let schema_bytes = serde_json::to_string(&tools).unwrap().len();
    assert!(
        schema_bytes <= 3000,
        "6-tool schema must be <= 3000 bytes, got {schema_bytes}"
    );

    let olem_bin = resolve_olem_bin();
    let dir = tempdir().unwrap();

    // 1. Claude Code installed config -> spawn & test all 6 tools
    let claude_repo = dir.path().join("ws-claude");
    create_demo_repo(&claude_repo);
    install_claude(&InstallOptions {
        target_dir: claude_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: claude_repo.clone(),
        mode: OlemMode::Full,
        policy: Default::default(),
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
    verify_host_mcp_six_tools("claude", c_bin, &c_args, &claude_repo).await;

    // 2. Codex installed config -> spawn & test all 6 tools
    let codex_repo = dir.path().join("ws-codex");
    create_demo_repo(&codex_repo);
    install_codex(&InstallOptions {
        target_dir: codex_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: codex_repo.clone(),
        mode: OlemMode::Full,
        policy: Default::default(),
        dry_run: false,
    })
    .unwrap();
    let codex_raw = fs::read_to_string(codex_repo.join(".codex/config.toml")).unwrap();
    let (x_bin, x_args) = olem_host::codex_toml_extract_olem_cmd_args(&codex_raw).unwrap();
    verify_host_mcp_six_tools("codex", &x_bin, &x_args, &codex_repo).await;

    // 3. Antigravity installed config -> spawn & test all 6 tools
    let agy_repo = dir.path().join("ws-agy");
    create_demo_repo(&agy_repo);
    install_agy(&InstallOptions {
        target_dir: agy_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: agy_repo.clone(),
        mode: OlemMode::Full,
        policy: Default::default(),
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
    verify_host_mcp_six_tools("agy", a_bin, &a_args, &agy_repo).await;

    // 4. DeepSeek Harness (dsh) installed config -> spawn & test all 6 tools + L0 instructions
    let dsh_repo = dir.path().join("ws-dsh");
    create_demo_repo(&dsh_repo);
    install_dsh(&InstallOptions {
        target_dir: dsh_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: dsh_repo.clone(),
        mode: OlemMode::Full,
        policy: Default::default(),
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
    verify_host_mcp_six_tools("dsh", &d_bin, &d_args, &dsh_repo).await;

    // 5. Pi Coding Agent installed config -> spawn & test all 6 tools
    let pi_repo = dir.path().join("ws-pi");
    create_demo_repo(&pi_repo);
    install_pi(&InstallOptions {
        target_dir: pi_repo.clone(),
        olem_binary: olem_bin.clone(),
        repo_root: pi_repo.clone(),
        mode: OlemMode::Full,
        policy: Default::default(),
        dry_run: false,
    })
    .unwrap();
    let extension = fs::read_to_string(pi_repo.join(".pi/extensions/olem.ts")).unwrap();
    let config: Value = serde_json::from_str(
        extension
            .lines()
            .nth(1)
            .unwrap()
            .strip_prefix("const CONFIG = ")
            .unwrap()
            .trim_end_matches(';'),
    )
    .unwrap();
    let server = &config["server"];
    assert_eq!(server["exposure"].as_str(), Some("direct"));
    let p_bin = server["command"].as_str().unwrap();
    let p_args: Vec<String> = server["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        p_args.iter().any(|a| a == "pi"),
        "expected --host pi in args: {p_args:?}"
    );
    verify_host_mcp_six_tools("pi", p_bin, &p_args, &pi_repo).await;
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
    let session = olem_host::session::Session::new(&repo_id, "agy", "conv-1");
    session
        .record(0, None, "apply committed src/dto.rs")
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
    assert_eq!(session.epoch().unwrap(), 1);

    // 2. Empty-input subagent turn MUST skip without consuming marker!
    let r_subagent = run_pre_inv(r#"{"lastUserInput":"","invocationNum":2}"#);
    assert_eq!(r_subagent, "{}");
    assert_eq!(
        run_pre_inv(r#"{"lastUserInput":"normal","conversationId":"conv-2"}"#),
        "{}"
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
    assert_eq!(run_pre_inv(&next_payload), "{}");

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
    let session = olem_host::session::Session::new(&repo_id, "pi", "pi-sess-1");
    session
        .record(0, None, "apply committed src/dto.rs")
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
    assert_eq!(session.epoch().unwrap(), 1);
    assert_eq!(
        session
            .start(olem_host::session::StartKind::Restore)
            .unwrap(),
        ""
    );
    session
        .record(2, None, "apply committed src/dto.rs")
        .unwrap();

    // A cancelled Pi compaction has no persistent effects.
    let pc_out = run_pi_hook(
        "pre-compact",
        &json!({ "cwd": root.to_string_lossy(), "session_id": "pi-sess-1" }).to_string(),
    );
    assert_eq!(pc_out, "{}");
    assert_eq!(session.epoch().unwrap(), 2);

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
    assert_eq!(session.epoch().unwrap(), 3);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_sandbox_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/sandbox-exec").is_file()
            && Command::new("/usr/bin/sandbox-exec")
                .args(["-p", "(version 1) (allow default)", "/usr/bin/true"])
                .status()
                .is_ok_and(|status| status.success())
    }
    #[cfg(target_os = "linux")]
    {
        olem_proto::landlock::abi_version() >= 1
    }
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_full_mode_runs_argv_workdir_and_keeps_snapshot_writes_off_workspace() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let cache = dir.path().join("cache");
    create_demo_repo(&root);
    write_executable(
        &root.join("src/argv-probe"),
        "#!/bin/sh\nprintf 'cwd=%s arg1=%s arg2=%s\\n' \"$PWD\" \"$1\" \"$2\"\nexit 7\n",
    );

    let cache_env = [("OLEM_CACHE_DIR", cache.to_str().unwrap())];
    let mut mcp = McpProbe::start_mode(&root, "codex", &cache_env, false, true, "full").await;
    let listed = send_rpc(
        &mut mcp.stdin,
        &mut mcp.reader,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}),
    )
    .await;
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"olem_exec"),
        "Full MCP tools/list: {listed}"
    );

    let Some(argv_failure) = call_exec_or_skip(
        &mut mcp,
        json!({"command": ["./argv-probe", "left", "right"], "workdir": "src"}),
    )
    .await
    else {
        eprintln!("nested system sandbox unavailable, skipping exec isolation assertions");
        mcp.close().await;
        return;
    };
    assert!(argv_failure.starts_with("exec FAILED"), "{argv_failure}");
    assert!(
        argv_failure.contains("arg1=left") && argv_failure.contains("arg2=right"),
        "{argv_failure}"
    );
    assert!(
        argv_failure.contains("cwd=") && argv_failure.contains("/src"),
        "workdir was not applied: {argv_failure}"
    );
    assert!(argv_failure.contains("exit=7"), "{argv_failure}");

    let missing_program = call_exec_or_skip(
        &mut mcp,
        json!({"command": ["./no-such-exec-program-xyz"], "workdir": "src"}),
    )
    .await;
    if let Some(text) = missing_program {
        assert!(text.starts_with("exec FAILED"), "{text}");
        assert!(!text.contains("exec PASSED"), "{text}");
    }

    let marker = root.join("src/mcp-exec-snapshot-marker");
    let Some(snapshot_write) = call_exec_or_skip(
        &mut mcp,
        json!({"command": ["touch", "mcp-exec-snapshot-marker"], "workdir": "src"}),
    )
    .await else {
        mcp.close().await;
        return;
    };
    assert!(snapshot_write.starts_with("exec PASSED"), "{snapshot_write}");
    assert!(!marker.exists(), "olem_exec wrote into the active workspace");
    assert!(snapshot_write.contains("isolated snapshot"), "{snapshot_write}");
    if system_sandbox_available() || require_system_sandbox() {
        assert!(snapshot_write.contains("write-fenced"), "system sandbox required or available but report was not fenced: {snapshot_write}");
    } else {
        eprintln!("system sandbox unavailable; asserting snapshot isolation only");
    }
    mcp.close().await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_redacts_and_spills_large_output_with_a_bounded_result() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let cache = dir.path().join("cache");
    create_demo_repo(&root);
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";
    let payload = format!("Authorization: Bearer {secret}\n{}", "x".repeat(20_000));
    fs::write(root.join("secret-output.txt"), payload).unwrap();

    let cache_env = [("OLEM_CACHE_DIR", cache.to_str().unwrap())];
    let mut mcp = McpProbe::start_mode(&root, "dsh", &cache_env, false, true, "full").await;
    let Some(text) =
        call_exec_or_skip(&mut mcp, json!({"command": ["cat", "secret-output.txt"]})).await
    else {
        mcp.close().await;
        return;
    };
    assert!(text.starts_with("exec PASSED"), "{text}");
    assert!(!text.contains(secret), "exec output leaked a secret: {text}");
    assert!(text.contains("<REDACTED_SECRET>"), "redaction marker missing: {text}");
    assert!(text.contains("spill_id="), "large output did not expose a spill id: {text}");
    assert!(text.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES, "MCP result exceeded host cap: {}", text.len());
    mcp.close().await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn check_exec_preview_recovery(
    host: &str,
    direct: bool,
    exit: i32,
    rows: usize,
    marker: &str,
) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let cache = dir.path().join("cache");
    create_demo_repo(&root);
    // Unique 96-byte lines avoid both folding and long-line clipping.
    let prefix = "data ".repeat(17);
    let mut log = String::new();
    for row in 0..rows {
        log.push_str(&format!("{prefix} record{row:03}\n"));
    }
    assert!(log.len() < olem_proto::FIREWALL_SPILL_THRESHOLD_BYTES);
    fs::write(root.join("output.txt"), log).unwrap();
    write_executable(
        &root.join("log-probe"),
        &format!("#!/bin/sh\ncat output.txt\nexit {exit}\n"),
    );
    let cache_env = [("OLEM_CACHE_DIR", cache.to_str().unwrap())];
    let mut mcp = McpProbe::start_mode(&root, host, &cache_env, false, direct, "full").await;
    let close = async |mcp: McpProbe| {
        mcp.close().await;
        if !direct {
            let mut stop = isolated_command(&root);
            stop.envs(cache_env);
            stop_daemon(stop).await;
        }
    };
    let Some(text) = call_exec_or_skip(&mut mcp, json!({"command": ["./log-probe"]})).await else {
        close(mcp).await;
        return;
    };
    let header = text.lines().next().unwrap();
    let status = if exit == 0 { "PASSED" } else { "FAILED" };
    assert!(header.starts_with(&format!("exec {status}")), "{header}");
    assert!(header.contains(&format!("exit={exit}")), "{header}");
    if host == "dsh" {
        assert!(text.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
    }
    assert!(!text.contains(marker), "expected {marker} to be omitted");
    let id = text
        .split_whitespace()
        .find_map(|word| word.strip_prefix("spill_id="))
        .unwrap_or_else(|| panic!("missing spill_id for {header} ({} bytes)", text.len()));
    let page = mcp
        .call(
            "olem_explore",
            json!({"queries": [{"kind": "spill", "spill_id": id, "query": marker}]}),
            &Value::Null,
        )
        .await;
    close(mcp).await;
    let expected = format!("{prefix} {marker}");
    assert!(page.lines().any(|line| line == expected), "{page}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_recovers_details_omitted_by_failure_preview() {
    check_exec_preview_recovery("codex", true, 7, 50, "record025").await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_recovers_success_log_when_header_pushes_result_over_host_cap() {
    check_exec_preview_recovery("dsh", false, 0, 80, "record079").await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_does_not_create_or_resolve_test_failure_history() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let cache = dir.path().join("cache");
    create_demo_repo(&root);
    fs::create_dir(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/run.rs"),
        "#[test]\nfn run() { assert_eq!(host_e2e::svc::run(5), 30); }\n",
    )
    .unwrap();
    write_executable(
        &root.join("check"),
        "#!/bin/sh\nprintf 'test %s ... FAILED\\n' \"$1\"\nexit 7\n",
    );
    let cache_env = [("OLEM_CACHE_DIR", cache.to_str().unwrap())];
    let mut mcp = McpProbe::start_mode(&root, "codex", &cache_env, false, true, "full").await;
    let Some(failed) = call_exec_or_skip(&mut mcp, json!({"command": ["./check", "calc"]})).await
    else {
        mcp.close().await;
        return;
    };
    assert!(failed.contains("test calc ... FAILED"), "{failed}");
    let verification = mcp
        .call_value(
            "olem_verify",
            json!({"commands": ["./check run"], "mutate": false}),
            &Value::Null,
        )
        .await;
    assert_eq!(verification["result"]["isError"], true, "{verification}");
    assert!(
        exec_text(&verification)
            .unwrap()
            .contains("test run ... FAILED"),
        "{verification}"
    );
    let unrelated = mcp
        .call("olem_exec", json!({"command": ["pwd"]}), &Value::Null)
        .await;
    assert!(unrelated.starts_with("exec PASSED"), "{unrelated}");
    let query = json!({"symbols": ["calc", "run"]});
    let before = mcp.call("olem_impact", query.clone(), &Value::Null).await;
    assert!(!before.contains("Historical Fix Hints"), "{before}");
    mcp.call(
        "olem_verify",
        json!({"commands": ["printf verified"], "mutate": false}),
        &Value::Null,
    )
    .await;
    let unchecked = mcp.call("olem_impact", query.clone(), &Value::Null).await;
    assert!(!unchecked.contains("Historical Fix Hints"), "{unchecked}");
    let verified = mcp
        .call(
            "olem_verify",
            json!({"scope": "full", "mutate": false}),
            &Value::Null,
        )
        .await;
    assert!(verified.starts_with("verify PASSED:"), "{verified}");
    let after = mcp.call("olem_impact", query, &Value::Null).await;
    mcp.close().await;
    assert!(after.contains("[run] run failed"), "{after}");
    assert!(after.contains("passing cargo test"), "{after}");
    assert!(!after.contains("[calc] calc failed"), "{after}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_allows_empty_args_null_workdir_and_zero_test_like_output() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let cache = dir.path().join("cache");
    create_demo_repo(&root);

    let cache_env = [("OLEM_CACHE_DIR", cache.to_str().unwrap())];
    let mut mcp = McpProbe::start_mode(&root, "codex", &cache_env, false, true, "full").await;
    let Some(empty_arg) = call_exec_or_skip(
        &mut mcp,
        json!({"command": ["printf", "%s", ""], "workdir": null}),
    )
    .await
    else {
        mcp.close().await;
        return;
    };
    assert!(empty_arg.starts_with("exec PASSED"), "{empty_arg}");

    let Some(zero_test_text) = call_exec_or_skip(
        &mut mcp,
        json!({"command": ["printf", "%s\n", "cargo\ntest result: ok. 0 passed; 0 failed;"]}),
    )
    .await
    else {
        mcp.close().await;
        return;
    };
    assert!(zero_test_text.starts_with("exec PASSED"), "{zero_test_text}");
    assert!(
        zero_test_text.contains("test result: ok. 0 passed; 0 failed;"),
        "{zero_test_text}"
    );
    mcp.close().await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn mcp_exec_timeout_is_structured_and_does_not_retry_the_command() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let cache = dir.path().join("cache");
    create_demo_repo(&root);
    write_executable(
        &root.join("src/timeout-probe"),
        "#!/bin/sh\nprintf 'attempt\\n'\nsleep 30\n",
    );

    let cache_env = [
        ("OLEM_VERIFY_TIMEOUT_SECS", "1"),
        ("OLEM_CACHE_DIR", cache.to_str().unwrap()),
    ];
    let mut mcp = McpProbe::start_mode(
        &root,
        "codex",
        &cache_env,
        false,
        true,
        "full",
    )
    .await;
    let Some(text) = call_exec_or_skip(
        &mut mcp,
        json!({"command": ["./timeout-probe"], "workdir": "src"}),
    )
    .await
    else {
        eprintln!("nested system sandbox unavailable, skipping timeout execution assertion");
        mcp.close().await;
        return;
    };
    assert!(text.starts_with("exec FAILED"), "{text}");
    assert!(text.lines().next().unwrap().contains("exit=124"), "{text}");
    assert_eq!(text.matches("attempt").count(), 1, "{text}");
    mcp.close().await;
}
