#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::tempdir;

fn pre_tool_use(root: &Path, cwd: &Path, command: &str) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_olem"))
        .env_clear()
        .env("HOME", root)
        .current_dir(cwd)
        .args(["hook", "PreToolUse", "--host=claude", "--root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(
        child.stdin.take().unwrap(),
        &json!({"cwd": cwd, "tool_name": "Bash", "tool_input": {"command": command}}),
    )
    .unwrap();
    let reply = child.wait_with_output().unwrap();
    assert!(reply.status.success(), "{command}: {reply:?}");
    serde_json::from_slice(&reply.stdout).unwrap()
}

#[test]
fn rewritten_bash_preserves_argv_working_directory_and_failure_status() {
    let dir = tempdir().unwrap();
    let root = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("repo '$HOME' \"`pwd`\" \\");
    let cwd = root.join("nested dir");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir(root.join(".git")).unwrap();
    for name in ["first.py", "second case.py"] {
        fs::write(cwd.join(name), "").unwrap();
    }

    // Keep argument boundaries (including empty arguments) outside Olem's output filters.
    let stub = r#"#!/bin/sh
printf '%s\0' "$(pwd -P)" "$0" "$@" > "$TRACE"
exit 37
"#;
    for name in ["cargo", "pytest", "gradlew"] {
        let path = cwd.join(name);
        fs::write(&path, stub).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |command: &str| {
        let trace = dir.path().join("trace");
        let output = Command::new("/bin/bash")
            .env_clear()
            .env("HOME", &root)
            .env("PATH", &cwd)
            .env("TRACE", &trace)
            .current_dir(&cwd)
            .args(["--noprofile", "--norc", "-c", command])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(37), "{command}: {output:?}");
        let invocation = fs::read_to_string(&trace).unwrap();
        fs::remove_file(trace).unwrap();
        invocation
    };

    let log = olem_proto::discover_repo(&root)
        .tee_dir()
        .join("last-fail.log");
    for command in [
        r#"cargo test -p 'two words' -- --exact "cost \$5" '' --root other"#,
        r#"pytest -k "one or two" -- *.py '*.py' escaped\ space"#,
        r#"./gradlew test --tests 'Order.*' "it's a test""#,
        r"pytest -- name\ ",
    ] {
        let reply = pre_tool_use(&root, &cwd, command);
        let rewritten = reply["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap_or_else(|| panic!("expected a rewrite for {command}: {reply}"));
        assert_ne!(rewritten, command);
        let original = run(command);
        assert_eq!(run(rewritten), original, "{rewritten}");
        // A failure log in this workspace also verifies the shell passed --root intact.
        fs::remove_file(&log).unwrap();
    }
}

#[test]
fn rewritten_bash_preserves_startup_failures_and_signal_status_without_echoing_arguments() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join(".git")).unwrap();
    let run = |cmd: &str| {
        // Force Bash to observe the child's status even when it dies from a signal.
        Command::new("/bin/bash")
            .env_clear()
            .env("HOME", root)
            .env("PATH", root)
            .current_dir(root)
            .args(["--noprofile", "--norc", "-c", &format!("{cmd}; exit $?")])
            .output()
            .unwrap()
    };
    let check = |cmd: &str, expected| {
        let reply = pre_tool_use(root, root, cmd);
        let rewritten = reply["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap();
        let reference = run(cmd);
        let result = run(rewritten);
        assert_eq!(reference.status.code(), Some(expected), "{reference:?}");
        assert_eq!(reference.status.code(), result.status.code(), "{result:?}");
        assert!(!String::from_utf8_lossy(&result.stderr).contains("private_argument"));
    };
    check("pytest -k private_argument", 127);
    let script = root.join("gradlew");
    fs::write(&script, "#!/bin/sh\nkill -TERM $$\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
    check("./gradlew test private_argument", 126);
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    check("./gradlew test", 128 + libc::SIGTERM);
}

#[test]
fn pre_tool_use_leaves_compound_bash_commands_unchanged() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join(".git")).unwrap();
    for command in ["cargo test && echo done", "pytest | head -n 5"] {
        assert_eq!(pre_tool_use(root, root, command), json!({}), "{command}");
    }
}
