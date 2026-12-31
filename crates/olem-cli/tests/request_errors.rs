#[path = "../../test-support/cache.rs"]
mod test_cache;

use serde_json::{Value, json};
use std::{fs, process::Command};

#[tokio::test]
async fn disconnected_response_pipe_does_not_wait_for_an_open_request_pipe() {
    use std::{process::Stdio, time::Duration};
    use tokio::io::AsyncWriteExt;

    let root = tempfile::tempdir().unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["mcp", "--mode", "lite", "--direct", "--root"])
        .arg(root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    drop(child.stdout.take());
    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n")
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .expect("MCP still blocked on stdin after losing stdout")
        .unwrap();
    drop(input);
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("stage=stdio_write"), "{error}");
}

#[path = "../../test-support/git.rs"]
mod test_git;

#[test]
fn spill_pagination_requires_an_id_and_a_bounded_page_size() {
    for args in [
        vec!["--files", "*", "--spill-offset", "1"],
        vec!["--spill-id", "s", "--spill-limit", "0"],
        vec!["--spill-id", "s", "--spill-limit", "51"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_olem"))
            .arg("explore")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
}

#[test]
fn explore_reads_a_git_ref_and_signals_missing_slices() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let git = |args: &[&str]| assert!(test_git::run(root, args).success());
    git(&["init", "-q"]);
    fs::write(root.join("lib.rs"), "pub fn old_name() {}\n").unwrap();
    git(&["add", "lib.rs"]);
    git(&[
        "-c",
        "user.name=Olem",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "original",
    ]);
    fs::write(root.join("lib.rs"), "pub fn dirty_name() {}\n").unwrap();
    let run = |read: &str| {
        Command::new(env!("CARGO_BIN_EXE_olem"))
            .args(["explore", "--root"])
            .arg(root)
            .args(["--git-ref", "HEAD", "--files", "*.rs", "--read", read])
            .output()
            .unwrap()
    };
    let ok = run("lib.rs#old_name");
    assert!(ok.status.success(), "{ok:?}");
    let reply: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(reply["git_commit"].is_string());
    assert_eq!(reply["results"][0]["files"], json!(["lib.rs"]));
    assert_eq!(
        reply["results"][1]["slices"][0]["content"],
        "1|pub fn old_name() {}"
    );
    let missing = run("missing.rs");
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8(missing.stdout)
            .unwrap()
            .contains("[Error]")
    );
}

#[test]
fn incomplete_outlines_keep_valid_results_and_signal_failure() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a.rs"), "pub fn example() {}\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args(["explore", "--root"])
        .arg(root.path())
        .args(["--outline", "a.rs", "--outline", "missing.rs"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["unavailable_outlines"], 1);
    assert_eq!(reply["results"][0]["outlines"][0]["path"], "a.rs");
    assert!(
        reply["results"][1]["text"]
            .as_str()
            .unwrap()
            .contains("missing.rs")
    );
}

#[test]
fn rejected_requests_leave_disk_unchanged_and_do_not_signal_success_to_scripts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir(&root).unwrap();
    let file = root.join("a.rs");
    let original = "pub fn old() {}\n";
    fs::write(&file, original).unwrap();
    let request = temp.path().join("request.json");
    let apply = |input: Value| {
        fs::write(&request, input.to_string()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_olem"))
            .arg("apply")
            .arg("--root")
            .arg(&root)
            .arg("--request-json")
            .arg(&request)
            .output()
            .unwrap()
    };
    let edit =
        json!({"path":"a.rs","target":"pub fn old() {}","replacement":"pub fn changed() {}"});
    let typo = apply(json!({"edits":[edit],"verfiy":"full"}));
    assert!(!typo.status.success());
    let error = String::from_utf8(typo.stderr).unwrap();
    assert!(
        error.contains("verfiy") && error.contains("verify"),
        "{error}"
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    let ok = apply(json!({"edits":[edit]}));
    assert!(ok.status.success(), "{ok:?}");
    let replay = apply(json!({"edits":[edit]}));
    assert!(
        replay.status.success() && replay.stdout == ok.stdout,
        "{replay:?}"
    );
    let stale = apply(
        json!({"edits":[{"path":"a.rs","target":"pub fn old() {}","replacement":"pub fn stale() {}"}]}),
    );
    assert!(!stale.status.success(), "{stale:?}");
    let receipt: Value = serde_json::from_slice(&stale.stdout).unwrap();
    assert_eq!(receipt["edit_status"], "aborted_conflict", "{receipt}");
    assert_eq!(fs::read_to_string(file).unwrap(), "pub fn changed() {}\n");
}

#[test]
fn hook_flags_do_not_bypass_the_selected_workspaces_no_rewrite_policy() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("chosen");
    let other = dir.path().join("other");
    for (root, rewrite) in [(&target, false), (&other, true)] {
        fs::create_dir_all(root.join(".claude")).unwrap();
        fs::write(
            root.join(".claude/olem-install.json"),
            json!({"version":"0.1.12","mode":"full","rules":"prefer","rewrite":rewrite})
                .to_string(),
        )
        .unwrap();
    }
    let input = json!({"cwd": other, "tool_name": "Bash", "tool_input": {"command": "cargo test"}});
    for args in [
        vec!["pre-tool-use", "--host=claude", "--root=chosen"],
        vec!["PreToolUse", "--host=claude", "--root", "chosen"],
        vec!["pre-tool-use", "--host", "claude", "--root=chosen"],
        vec!["--root", "chosen", "pre-tool-use"],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_olem"))
            .current_dir(dir.path())
            .arg("hook")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let reply = child.wait_with_output().unwrap();
        assert!(reply.status.success(), "{args:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.stdout).unwrap(),
            json!({}),
            "{args:?}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn worker_does_not_run_code_if_the_os_rejects_its_sandbox() {
    use std::{io::Write, process::Stdio};
    // macOS rejects a second sandbox_init in an already sandboxed process.
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-p",
            "(version 1) (allow default)",
            env!("CARGO_BIN_EXE_olem"),
            "__code-mode-worker",
        ])
        .env_remove("OLEM_DISABLE_WORKER_SANDBOX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let request = json!({"worktree_root":root.path(), "request":{"code":"return 42;"}});
    writeln!(input, "{request}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(response["status"], "runtime_error", "{response}");
    assert_eq!(response["output"], "");
    assert!(
        response["error"]
            .as_str()
            .unwrap()
            .contains("stage=worker_sandbox")
    );
}

#[test]
fn rejected_mcp_edits_log_the_field_and_request_without_logging_source() {
    use std::{io::Write, process::Stdio};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir(&root).unwrap();
    let path = root.join("note.txt");
    fs::write(&path, "ping original-source-marker\n").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_olem"))
        .args([
            "mcp", "--mode", "full", "--direct", "--host", "claude", "--root",
        ])
        .arg(&root)
        .env("OLEM_CACHE_DIR", temp.path().join("cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for (id, name, arguments) in [
        (
            21,
            "olem_apply",
            json!({"edits":[{
            "path":"note.txt", "target":"original-source-marker", "replacement":"private-source-marker",
            "replacemnt":"private-field-value"}]}),
        ),
        (
            22,
            "olem_explore",
            json!({"queries":[{"pattern":"first-secret-term","query":"second-secret-term"}]}),
        ),
        (
            23,
            "olem_apply",
            json!({"cwd":"/private/project-a","root":"/private/project-b","edits":[
            {"path":"note.txt", "target":"ping","replacement":"pong"}]}),
        ),
        (24, "olem_explore", json!({"queries":[{"query":"ping"}]})),
    ] {
        writeln!(
            input,
            "{}",
            json!({"id":id,"jsonrpc":"2.0","method":"tools/call",
            "params":{"name":name,"arguments":arguments}})
        )
        .unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        "ping original-source-marker\n"
    );
    let mut responses: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    responses.sort_by_key(|r| r["id"].as_u64().unwrap());
    assert_eq!(responses.len(), 4);
    let text = |i: usize| {
        responses[i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
    };
    assert!(text(0).contains("replacemnt") && text(0).contains("replacement"));
    assert!(
        text(1).contains("conflicting fields 'pattern' and 'query'")
            && text(1).contains("queries[0]")
    );
    assert!(
        text(2).contains("conflicting fields 'cwd' and 'root'")
            && text(2).contains("worktree_root")
    );
    for response in &responses[..3] {
        assert_eq!(response["result"]["isError"], true, "{response}");
    }
    assert_eq!(responses[3]["result"]["isError"], false);
    assert!(text(3).contains("total=1"), "{}", text(3));
    let log = String::from_utf8(output.stderr).unwrap();
    for (id, field) in [(21, "replacemnt"), (22, "pattern"), (23, "cwd")] {
        assert!(
            log.lines()
                .any(|entry| entry.contains("mcp_request_rejected")
                    && entry.contains(&format!("stage=validate req_id={id} "))
                    && entry.contains(&format!("field={field}"))
                    && entry.contains("worktree=")),
            "{log}"
        );
    }
    for marker in [
        "source-marker",
        "secret-term",
        "private-field-value",
        "/private/project-",
    ] {
        assert!(!log.contains(marker), "leaked {marker}");
    }
}
