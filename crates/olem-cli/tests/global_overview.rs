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
