#[path = "../../test-support/cache.rs"]
mod test_cache;

use olem_proto::{discover_repo, normalize_canon_path};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn test_caches_override_user_paths_and_are_removed_at_exit() {
    const PROBE: &str = "OLEM_TEST_CACHE_PROBE";
    if let Some(dir) = std::env::var_os(PROBE) {
        let dir = PathBuf::from(dir);
        let cache = olem_proto::olem_cache_root();
        assert_ne!(cache, dir.join("user-cache"));
        assert_eq!(
            olem_proto::non_git_workspaces_root(),
            cache.join("workspaces")
        );
        let repo = dir.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let git = discover_repo(&repo);
        git.remember_project();
        let index = cache.join(format!("projects/{}.json", git.worktree_id));
        assert!(index.is_file());

        let cli = env!("CARGO_BIN_EXE_olem");
        let output = Command::new(cli)
            .args(["exec", "--root"])
            .arg(&dir)
            .args(["--", cli, "--version"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let workspace = discover_repo(&dir).common_dir;
        assert!(workspace.starts_with(cache.join("workspaces")));
        assert!(workspace.join("workspace.json").is_file());
        fs::write(dir.join("cache-path"), cache.to_str().unwrap()).unwrap();
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "test_caches_override_user_paths_and_are_removed_at_exit",
        ])
        .env(PROBE, dir)
        .env("OLEM_CACHE_DIR", dir.join("user-cache"))
        .env("OLEM_WORKSPACE_DATA_DIR", dir.join("user-workspaces"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let cache = fs::read_to_string(dir.join("cache-path")).unwrap();
    assert!(!Path::new(&cache).exists());
    assert!(!dir.join("user-cache").exists());
    assert!(!dir.join("user-workspaces").exists());
}

fn command(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_olem"));
    cmd.current_dir(home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("OLEM_CACHE_DIR", home.join("cache"))
        .env("OLEM_WORKSPACE_DATA_DIR", home.join("non-git"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("CODEX_HOME", home.join("codex"))
        .env("PI_CODING_AGENT_DIR", home.join("pi"))
        .env("GEMINI_HOME", home.join("gemini"))
        .env("CLAUDE_CONFIG_DIR", home.join("claude"))
        .env("DSH_HOME", home.join("dsh"));
    cmd
}

fn global(home: &Path, action: &str, paths: &[&Path]) -> Value {
    let mut cmd = command(home);
    cmd.args([action, "--global", "--projects-stdin", "--json"]);
    if action == "gain" {
        cmd.arg("--discover");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(paths).unwrap())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    serde_json::from_slice(&result.stdout).unwrap()
}

fn row<'a>(report: &'a Value, path: &Path) -> &'a Value {
    report["overview"]["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["worktree_root"] == json!(normalize_canon_path(path)))
        .unwrap()
}

fn worktrees(home: &Path) -> (PathBuf, PathBuf) {
    let root = home.join("project with spaces");
    let linked = root.join("linked");
    fs::create_dir_all(root.join(".git/worktrees/linked")).unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir(&linked).unwrap();
    fs::write(linked.join(".git"), "gitdir: ../.git/worktrees/linked\n").unwrap();
    fs::write(root.join(".git/worktrees/linked/commondir"), "../..\n").unwrap();
    (root, linked)
}

#[tokio::test]
async fn global_gain_sums_each_worktree_once_and_scans_a_multi_project_session_once() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (root, linked) = worktrees(home);
    let main = discover_repo(&root);
    let second = discover_repo(&linked);
    assert_eq!(main.db_path(), second.db_path());
    let store = olem_store::StoreHandle::open(main.db_path()).unwrap();
    for (id, bytes) in [(&main.worktree_id, 5), (&second.worktree_id, 1)] {
        store
            .record_telemetry(id, "explore", bytes, 0, 0, 0, "")
            .await
            .unwrap();
    }
    store
        .record_telemetry("unrelated", "explore", 1000, 0, 0, 0, "")
        .await
        .unwrap();
    store.shutdown().await;
    let pi = home.join("pi/sessions");
    fs::create_dir_all(&pi).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let header = json!({"type":"session", "cwd":main.worktree_root});
    let turn = json!({"type":"message", "message": {
        "role":"assistant", "timestamp":now,
        "usage":{"input":123, "cacheRead":4, "cacheWrite":2, "output":32},
        "content":[
            {"type":"toolCall", "id":"r", "name":"read", "arguments":{"path":"not_persisted.rs"}},
            {"type":"toolCall", "id":"r2", "name":"read", "arguments":{}},
            {"type":"toolCall", "id":"a", "name":"olem_explore", "arguments":{}},
            {"type":"toolCall", "id":"b", "name":"mcp__magpie__olem__olem_verify", "arguments":{"cwd":second.worktree_root}},
            {"type":"toolCall", "id":"b", "name":"olem_verify", "arguments":{"cwd":second.worktree_root}},
            {"type":"toolCall", "id":"other", "name":"olem_explore", "arguments":{"cwd":normalize_canon_path(home)}}
        ]
    }});
    fs::write(pi.join("session.jsonl"), format!("{header}\n{turn}\n")).unwrap();
    let list: &[&Path] = &[&root, &root.join("src"), &linked, &linked];
    let report = global(home, "gain", list);
    assert!(report.get("worktree_root").is_none());
    assert_eq!(report["overview"]["projects"].as_array().unwrap().len(), 2);
    assert_eq!(report["local_olem"]["event_count"], 2);
    assert_eq!(report["local_olem"]["net_saved_bytes"], 6);
    assert_eq!(report["estimated"]["net_saved_tokens"], 2);
    assert_eq!(row(&report, &root)["net_saved_tokens"], 2);
    assert_eq!(row(&report, &linked)["net_saved_tokens"], 1);
    assert_eq!(report["measured"][0]["input_tokens"], 123);
    let host = &report["discovery"]["hosts"]["pi"];
    assert_eq!(host["session_files"], 1);
    assert_eq!(host["unmatched_workspace"], 1);
    assert_eq!(host["direct_olem_calls"], 2);
    assert_eq!(host["direct_use_ratio"], 0.5);
    assert_eq!(
        row(&report, &root)["coverage"]["pi"]["direct_use_ratio"],
        1.0 / 3.0
    );
    assert_eq!(
        row(&report, &linked)["coverage"]["pi"]["direct_use_ratio"],
        1.0
    );
    assert!(!report.to_string().contains("not_persisted"));
    let cached = global(home, "gain", &[&linked, &root]);
    assert_eq!(
        cached["discovery"]["hosts"]["pi"]["cached_session_files"],
        1
    );
    assert_eq!(
        row(&cached, &linked)["coverage"]["pi"]["direct_olem_calls"],
        1
    );
    assert_eq!(cached["tools"], report["tools"]);
    assert_eq!(cached["tools"][0]["name"], "olem_explore");
    assert_eq!(cached["tools"][0]["net_saved_bytes"], 6);
    assert_eq!(cached["tools"][0]["by_host"], json!({"pi": 1}));
    let linked_tools = &row(&cached, &linked)["tools"];
    assert_eq!(linked_tools[0]["name"], "olem_verify");
    assert_eq!(linked_tools[0]["calls"], 1);
    assert!(linked_tools[0]["net_saved_tokens"].is_null());
    assert_eq!(linked_tools[1]["name"], "olem_explore");
    assert_eq!(linked_tools[1]["calls"], 0);
    assert_eq!(linked_tools[1]["net_saved_bytes"], 1);
    let parent_only = global(home, "gain", &[&root]);
    assert_eq!(
        parent_only["discovery"]["hosts"]["pi"]["cached_session_files"],
        0
    );
    assert_eq!(
        parent_only["discovery"]["hosts"]["pi"]["direct_olem_calls"],
        1
    );
    assert_eq!(parent_only["measured"], report["measured"]);
    assert_eq!(parent_only["local_olem"]["net_saved_bytes"], 5);
    assert!(!home.join("cache/projects").exists());
}

#[test]
fn codex_completed_calls_survive_archiving_and_share_ids_with_function_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (root, linked) = worktrees(home);
    let sessions = home.join("codex/sessions");
    let archive = home.join("codex/archived_sessions");
    fs::create_dir_all(&sessions).unwrap();
    fs::create_dir_all(&archive).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let path = sessions.join("rollout-test.jsonl");
    let mut file = fs::File::create(&path).unwrap();
    let header = json!({"type":"session_meta", "payload":{"cwd":root}});
    writeln!(file, "{header}").unwrap();
    for i in 0..33 {
        let event = json!({"timestamp":now, "type":"event_msg", "payload":{
            "type":"item_completed", "item":{"type":"McpToolCall", "id":format!("call_{i}"),
            "server":"olem", "tool":"olem_explore", "arguments":{"cwd":linked},
            "status":"completed", "result":{"content":"not_for_metrics"}}
        }});
        writeln!(file, "{event}").unwrap();
    }
    drop(file);
    let report = global(home, "gain", &[&root, &linked]);
    let calls = |report: &Value| report["discovery"]["hosts"]["codex"]["direct_olem_calls"].clone();
    assert_eq!(calls(&report), 33);
    assert_eq!(
        row(&report, &linked)["coverage"]["codex"]["direct_olem_calls"],
        33
    );
    assert!(!report.to_string().contains("not_for_metrics"));

    let direct = json!({"timestamp":now, "type":"response_item", "payload":{
        "type":"function_call", "namespace":"mcp__olem", "name":"olem_explore",
        "call_id":"call_0", "arguments":json!({"cwd":linked}).to_string()
    }});
    let mixed = format!("{direct}\n{}", fs::read_to_string(&path).unwrap());
    fs::write(&path, mixed).unwrap();
    assert_eq!(calls(&global(home, "gain", &[&root, &linked])), 33);
    fs::copy(&path, archive.join("rollout-test.jsonl")).unwrap();
    assert_eq!(calls(&global(home, "gain", &[&root, &linked])), 33);
    // 同一会话在两个目录都有副本时，短副本不应遮住后续调用。
    fs::write(&path, format!("{direct}\n")).unwrap();
    assert_eq!(calls(&global(home, "gain", &[&root, &linked])), 33);
    let scoped = command(home)
        .args(["gain", "--discover", "--json", "--root"])
        .arg(&linked)
        .arg("--codex-dir")
        .arg(&sessions)
        .output()
        .unwrap();
    assert!(scoped.status.success(), "{scoped:?}");
    assert_eq!(calls(&serde_json::from_slice(&scoped.stdout).unwrap()), 1);
    fs::remove_file(&path).unwrap();
    fs::write(
        sessions.join("rollout-another.jsonl"),
        format!("{direct}\n"),
    )
    .unwrap();
    let report = global(home, "gain", &[&root, &linked]);
    assert_eq!(calls(&report), 34);
    assert_eq!(report["discovery"]["hosts"]["codex"]["session_files"], 2);
}

#[tokio::test]
async fn discovery_reads_dsh_frames_and_recomputes_antigravity_calls_after_rewind() {
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (root, linked) = worktrees(home);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let sessions = home.join("dsh/sessions");
    let logs = home.join("gemini/antigravity/brain/test/.system_generated/logs");
    fs::create_dir_all(&sessions).unwrap();
    fs::create_dir_all(&logs).unwrap();
    let dsh = sessions.join("session.v4.jsonl.zstd");
    let transcript = logs.join("transcript.jsonl");
    let call = json!({"type":"tool/call", "time":now, "data":{
        "name":"mcp__olem__olem_explore", "callId":"private-id", "arguments":"{}"
    }});
    let events = [
        json!({"type":"session", "cwd":root}),
        call.clone(),
        call,
        json!({"type":"tool/result", "time":now, "data":{"name":"olem_verify"}}),
        json!({"type":"tool/call", "time":now, "data":{"name":"bash",
            "arguments":json!({"command":"Get-Content private-source"}).to_string()}}),
        json!({"type":"tool/call", "time":now, "data":{"name":"glob", "arguments":{"cwd":linked}}}),
        json!({"type":"tool/call", "time":1, "data":{"name":"olem_verify"}}),
    ];
    let raw = events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let compressed: Vec<u8> = raw
        .as_bytes()
        .chunks(71)
        .flat_map(|chunk| compress_to_vec(chunk, CompressionLevel::Uncompressed))
        .collect();
    fs::write(&dsh, &compressed).unwrap();
    fs::write(
        sessions.join("broken.jsonl.zstd"),
        &compressed[..compressed.len() - 3],
    )
    .unwrap();

    let direct = json!({"name":"mcp_olem_olem_olem_explore", "id":"private-id",
        "args":{"cwd":json!(root).to_string(), "read_files":["private-source"]}});
    let mut steps = vec![
        json!({"source":"USER", "step_index":0, "created_at":now, "tool_calls":[direct]}),
        json!({"source":"MODEL", "step_index":1, "created_at":now, "cache_read_tokens":3,
            "input_tokens":20, "tool_calls":[direct,direct,
                {"name":"run_command", "args":{"Cwd":root, "CommandLine":"rg.exe --files"}}]}),
        json!({"source":"MODEL", "step_index":2, "created_at":now, "tool_calls":[
            {"name":"call_mcp_tool", "args":{"ServerName":"olem", "ToolName":"olem_verify", "Arguments":"{"}},
            {"name":"mcp_olem_grep", "args":{"cwd":root}},
            {"name":"call_mcp_tool", "args":{"ServerName":"\"olem_olem\"", "ToolName":"\"olem_apply\"",
                "Arguments":json!({"cwd":linked}).to_string()}},
            {"name":"call_mcp_tool", "args":{"ServerName":"other", "ToolName":"olem_verify"}},
            {"name":"read_file", "args":{}}]}),
        json!({"source":"MODEL", "step_index":3, "created_at":now, "type":"CHECKPOINT",
            "tool_calls":[{"name":"olem_verify", "args":{"cwd":root}}]}),
        json!({"source":"MODEL", "step_index":4, "created_at":now, "type":"checkpoint",
            "tool_calls":[{"name":"olem_verify", "args":{"cwd":root}}]}),
    ];
    let write = |steps: &[Value]| {
        let data = steps
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&transcript, data).unwrap();
    };
    write(&steps);
    let plain = command(home)
        .args(["gain", "--global", "--json"])
        .output()
        .unwrap();
    assert!(plain.status.success());
    let plain: Value = serde_json::from_slice(&plain.stdout).unwrap();
    assert!(plain.get("discovery").is_none());
    let run = || global(home, "gain", &[&root, &linked]);
    for cached in [0, 1] {
        let report = run();
        assert_eq!(report["measured"], plain["measured"]);
        assert!(!report.to_string().contains("private-"));
        for host in ["agy", "dsh"] {
            let data = &report["discovery"]["hosts"][host];
            assert_eq!(data["session_files"], 1, "{data}");
            assert_eq!(data["cached_session_files"], cached, "{data}");
            assert_eq!(data["native_candidates"]["search"], 1);
            assert_eq!(
                row(&report, &root)["coverage"][host]["direct_use_ratio"],
                0.5
            );
        }
        let hosts = &report["discovery"]["hosts"];
        assert_eq!(hosts["agy"]["missing_workspace"], 1);
        assert_eq!(hosts["agy"]["direct_use_ratio"], 2.0 / 3.0);
        assert_eq!(hosts["dsh"]["direct_use_ratio"], 1.0 / 3.0);
        assert_eq!(hosts["dsh"]["native_candidates"]["read"], 1);
        let linked_hosts = &row(&report, &linked)["coverage"];
        assert_eq!(linked_hosts["agy"]["direct_use_ratio"], 1.0);
        assert_eq!(linked_hosts["dsh"]["direct_use_ratio"], 0.0);
    }
    let cache = olem_store::StoreHandle::open(home.join("cache/overview/usage.db")).unwrap();
    for (prefix, path) in [("gain-agy-l1-v2", &transcript), ("gain-dsh-calls", &dsh)] {
        let key = format!("{prefix}:{}", normalize_canon_path(path).display());
        let mark = cache.load_log_watermark(key).await.unwrap().unwrap();
        assert!(!mark.state_json.contains("private-"));
    }
    cache.shutdown().await;
    steps.push(json!({"source":"MODEL", "step_index":1, "created_at":now, "tool_calls":[
        {"name":"run_command", "id":"private-id", "args":{"Cwd":linked, "CommandLine":"Get-Content app.ts"}}
    ]}));
    write(&steps);
    let after = run();
    let agy = &after["discovery"]["hosts"]["agy"];
    assert_eq!(agy["direct_olem_calls"], 0);
    assert_eq!(agy["native_candidates"], json!({"read":1}));
    assert_eq!(agy["missing_workspace"], 0);
    assert!(row(&after, &root)["coverage"].get("agy").is_none());
    assert_eq!(
        after["discovery"]["hosts"]["dsh"]["cached_session_files"],
        1
    );
}

#[test]
fn a_global_query_is_read_only_for_projects_and_reports_partial_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (root, linked) = worktrees(home);
    let broken = home.join("broken");
    fs::create_dir_all(broken.join(".git/olem")).unwrap();
    let db = broken.join(".git/olem/olem.db");
    fs::write(&db, "corrupt").unwrap();
    let missing = home.join("gone");
    let paths: &[&Path] = &[&root, &linked, &missing, &broken];
    let report = global(home, "gain", paths);
    assert_eq!(report["overview"]["issues"].as_array().unwrap().len(), 2);
    assert!(row(&report, &broken)["net_saved_tokens"].is_null());
    assert_eq!(row(&report, &root)["net_saved_tokens"], 0);
    fs::create_dir(home.join(".codex")).unwrap();
    fs::write(
        home.join(".codex/config.toml"),
        "[mcp_servers.olem]\ncommand = 'olem'\n",
    )
    .unwrap();
    let health = global(home, "doctor", paths);
    assert_eq!(health["overview"]["projects"].as_array().unwrap().len(), 3);
    assert_eq!(health["overview"]["running_daemons"], 0);
    assert_eq!(health["overview"]["issues"][0]["kind"], "directory");
    assert!(health.get("repository").is_none());
    assert!(
        health["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["workspace_configured"] == false)
    );
    assert!(!root.join(".git/olem").exists());
    assert_eq!(fs::read_to_string(db).unwrap(), "corrupt");
    assert!(!home.join("cache/projects").exists());
    for action in ["doctor", "gain"] {
        let empty = global(home, action, &[]);
        assert_eq!(empty["overview"]["projects"], json!([]));
        assert!(
            !command(home)
                .args([action, "--root", ".", "--global"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            !command(home)
                .args([action, "--projects-stdin"])
                .output()
                .unwrap()
                .status
                .success()
        );
        let invalid = command(home)
            .args([action, "--global", "--projects-stdin"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!invalid.status.success());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("JSON array"));
    }
}

#[tokio::test]
async fn previously_used_non_git_projects_are_visible_without_a_library_or_a_new_index() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let root = home.join("older project");
    fs::create_dir(&root).unwrap();
    let identity = discover_repo(&root);
    let dir = home.join("non-git").join(&identity.repo_id[..16]);
    let meta = dir.join("workspace.json");
    let original = json!({"worktree_root":identity.worktree_root, "repo_id":identity.repo_id, "last_used_epoch_secs":1});
    olem_proto::write_json_atomic(&meta, &original).unwrap();
    let store = olem_store::StoreHandle::open(dir.join("olem/olem.db")).unwrap();
    store
        .record_telemetry(&identity.worktree_id, "exec", 0, 3, 10, 0, "")
        .await
        .unwrap();
    store.shutdown().await;
    let health = global(home, "doctor", &[]);
    assert_eq!(row(&health, &root)["is_git_repo"], false);
    let report = global(home, "gain", &[]);
    assert_eq!(row(&report, &root)["net_saved_tokens"], -2);
    assert_eq!(report["local_olem"]["net_saved_bytes"], -7);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(meta).unwrap()).unwrap(),
        original
    );
    assert!(!home.join("cache/projects").exists());
}

#[tokio::test]
async fn each_worktree_has_its_own_event_window_in_global_and_project_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (root, linked) = worktrees(home);
    let repo = discover_repo(&root);
    let other = discover_repo(&linked);
    let store = olem_store::StoreHandle::open(repo.db_path()).unwrap();
    store.shutdown().await;
    let db = rusqlite::Connection::open(repo.db_path()).unwrap();
    db.execute("INSERT INTO telemetry_events(ts_ms, worktree_id, tool, saved_read_bytes) VALUES (0, ?1, 'explore', 4)", [&other.worktree_id]).unwrap();
    db.execute(
        "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<50001)
                INSERT INTO telemetry_events(ts_ms, worktree_id, tool, saved_read_bytes)
                SELECT n, ?1, 'explore', CASE WHEN n = 1 THEN 10000 ELSE 1 END FROM seq",
        [&repo.worktree_id],
    )
    .unwrap();
    drop(db);
    let report = global(home, "gain", &[&root, &linked]);
    assert_eq!(report["local_olem"]["event_count"], 50_001);
    assert_eq!(report["local_olem"]["net_saved_bytes"], 50_004);
    assert_eq!(row(&report, &root)["net_saved_tokens"], 12_500);
    assert_eq!(row(&report, &linked)["net_saved_tokens"], 1);
    let selected = command(home)
        .args(["gain", "--json", "--root"])
        .arg(root.join("src"))
        .output()
        .unwrap();
    assert!(selected.status.success(), "{selected:?}");
    let selected: Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert_eq!(selected["estimated"]["net_saved_tokens"], 12_500);
    assert!(selected.get("overview").is_none());
    let registered = global(home, "doctor", &[]);
    assert_eq!(
        registered["overview"]["projects"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        row(&registered, &root)["worktree_root"],
        json!(repo.worktree_root)
    );
}
