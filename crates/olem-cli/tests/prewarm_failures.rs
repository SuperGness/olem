#[path = "../../test-support/cache.rs"]
mod test_cache;
#[path = "../../test-support/git.rs"]
mod test_git;

use olem_host::DaemonClient;
use olem_proto::{DaemonRequest, DaemonResponse, RepoIdentity, discover_repo};
use rusqlite::Connection;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn olem(command: &str, root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_olem"));
    cmd.args([command, "--root"]).arg(root);
    cmd
}

fn make_git_rust_repo(root: &Path) -> RepoIdentity {
    fs::create_dir_all(root.join("src")).unwrap();
    let st = test_git::run(root, &["init", "-q"]);
    assert!(st.success(), "git init failed");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"pa\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn f(x: u64) -> u64 { x + 1 }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/extra.rs"),
        "pub fn g(y: u64) -> u64 { y * 2 }\n",
    )
    .unwrap();

    // Initialize olem.db without populating ast_blobs (cold AST table, just like issue #3).
    let out = olem("explore", root)
        .args(["--lexical", "__no_match_init_db__"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "initial explore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let repo = discover_repo(root);
    assert_eq!(
        ast_blob_count(&repo.db_path()),
        0,
        "test fixture should start with an empty ast_blobs table"
    );
    assert_eq!(
        repo.prewarm_lock_path(),
        repo.olem_data_dir()
            .join(format!("prewarm-{}.lock", &repo.worktree_id[..8]))
    );
    repo
}

fn ast_blob_count(db_path: &Path) -> i64 {
    let conn = Connection::open(db_path).unwrap();
    conn.query_row("SELECT COUNT(*) FROM ast_blobs", [], |r| r.get(0))
        .unwrap()
}

fn hold_sqlite_write_lock(db_path: &Path) -> Connection {
    let conn = Connection::open(db_path).unwrap();
    conn.busy_timeout(Duration::from_secs(5)).unwrap();
    conn.execute_batch(
        "BEGIN IMMEDIATE; INSERT OR REPLACE INTO kv_store(key, value, updated_at) VALUES('locktest', '1', 1);",
    )
    .unwrap();
    conn
}

#[test]
fn prewarm_standalone_fails_loudly_when_db_write_lock_held_and_recovers_on_retry() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("pa-standalone");
    let repo = make_git_rust_repo(&root);
    let db_path = repo.db_path();
    let wt_lock = repo.prewarm_lock_path();
    let legacy_lock = repo.olem_data_dir().join("prewarm.lock");
    fs::write(&legacy_lock, "").unwrap();

    // Hold SQLite write lock across the entire `olem prewarm` run.
    let lock_conn = hold_sqlite_write_lock(&db_path);
    let out = olem("prewarm", &root).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "prewarm must exit non-zero when DB write lock is held"
    );
    assert!(
        stderr.to_ascii_lowercase().contains("database is locked"),
        "stderr must report database lock failure, got:\n{stderr}"
    );
    assert!(
        wt_lock.exists(),
        "failed prewarm must preserve wt_lock for hook backoff"
    );
    assert!(
        legacy_lock.exists(),
        "failed prewarm must not delete legacy prewarm.lock"
    );
    let lock_body = fs::read_to_string(&wt_lock).unwrap();
    assert!(
        lock_body.starts_with("failed attempts=1 ts=")
            && lock_body
                .to_ascii_lowercase()
                .contains("database is locked"),
        "unexpected lock file body after failure: {lock_body}"
    );
    assert!(!repo.l0_cache_path().exists());

    // Release SQLite write lock and verify AST table is still empty.
    lock_conn.execute_batch("ROLLBACK;").unwrap();
    drop(lock_conn);
    assert_eq!(ast_blob_count(&db_path), 0);

    // Immediate manual rerun must succeed, populate AST blobs + L0 cache, and clean up locks.
    let retry = olem("prewarm", &root).output().unwrap();
    assert!(
        retry.status.success(),
        "manual prewarm retry after lock release failed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert!(ast_blob_count(&db_path) > 0);
    assert!(repo.l0_cache_path().exists());
    assert!(!wt_lock.exists(), "successful prewarm must remove wt_lock");
    assert!(
        !legacy_lock.exists(),
        "successful prewarm must remove legacy prewarm.lock"
    );
}

#[tokio::test]
async fn prewarm_via_daemon_propagates_error_when_db_write_lock_held() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("pa-daemon");
    let repo = make_git_rust_repo(&root);
    let sock = repo.socket_path();
    let db_path = repo.db_path();
    let wt_lock = repo.prewarm_lock_path();

    let mut daemon = tokio::process::Command::from(olem("daemon", &root))
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait until daemon socket responds to Ping.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok(),
        "daemon failed to become ready"
    );

    // Hold SQLite write lock while running `olem prewarm` through daemon.
    let lock_conn = hold_sqlite_write_lock(&db_path);
    let out = tokio::process::Command::from(olem("prewarm", &root))
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "daemon-backed prewarm must exit non-zero on DaemonResponse::Error"
    );
    assert!(
        stderr.to_ascii_lowercase().contains("database is locked"),
        "stderr must include daemon error message, got:\n{stderr}"
    );
    assert!(wt_lock.exists(), "failed daemon prewarm must keep wt_lock");
    let daemon_log = fs::read_to_string(repo.olem_data_dir().join("daemon.jsonl")).unwrap();
    assert!(
        daemon_log.contains("\"tool\":\"index_worktree\"")
            && daemon_log.contains("\"error_code\":\"database is locked\""),
        "daemon.jsonl missing concise index_worktree error_code: {daemon_log}"
    );

    lock_conn.execute_batch("ROLLBACK;").unwrap();
    drop(lock_conn);
    assert_eq!(ast_blob_count(&db_path), 0);

    // Retry succeeds via daemon and cleans up wt_lock.
    let retry = tokio::process::Command::from(olem("prewarm", &root))
        .output()
        .await
        .unwrap();
    assert!(
        retry.status.success(),
        "daemon prewarm retry failed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert!(ast_blob_count(&db_path) > 0);
    assert!(!wt_lock.exists());

    let ack = DaemonClient::send(&sock, &DaemonRequest::Shutdown)
        .await
        .unwrap();
    assert!(matches!(ack, DaemonResponse::ShutdownAck), "{ack:?}");
    let status = tokio::time::timeout(Duration::from_secs(10), daemon.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "daemon failed during shutdown: {status}");
}

#[cfg(unix)]
fn set_sqlite_files_mode(db_path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let p = std::path::PathBuf::from(format!("{}{suffix}", db_path.display()));
        if p.exists() {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn prewarm_readonly_db_exits_nonzero_logs_ast_maintain_warning_and_recovers_when_writable() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path().join("pa-readonly");
    let repo = make_git_rust_repo(&root);
    let db_path = repo.db_path();
    let wt_lock = repo.prewarm_lock_path();

    // Case C: cold readonly DB fails loudly during AST/overlay write.
    let orig_mode = fs::metadata(&db_path).unwrap().permissions().mode();
    set_sqlite_files_mode(&db_path, 0o444);

    let out = olem("prewarm", &root).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "prewarm must fail non-zero on readonly DB"
    );
    assert!(
        stderr.to_ascii_lowercase().contains("readonly"),
        "stderr must mention readonly database, got:\n{stderr}"
    );
    assert!(wt_lock.exists(), "failed prewarm must keep wt_lock");
    assert_eq!(ast_blob_count(&db_path), 0);

    // Restore write permission -> succeeds and removes wt_lock.
    set_sqlite_files_mode(&db_path, orig_mode);
    let ok_out = olem("prewarm", &root).output().unwrap();
    assert!(
        ok_out.status.success(),
        "prewarm recovery failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(ast_blob_count(&db_path) > 0);
    assert!(!wt_lock.exists());

    // Now test the ast_maintain warning + manifest failure path: AST + overlay are already up-to-date,
    // remove the L0 cache so manifest refresh runs, clear the ast_maintenance timestamp so ast_maintain
    // executes a write, then make DB read-only.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "DELETE FROM kv_store WHERE key = '__olem:ast_maintenance:v1'",
            [],
        )
        .unwrap();
    }
    let _ = fs::remove_file(repo.l0_cache_path());
    set_sqlite_files_mode(&db_path, orig_mode & !0o222);

    let warn_out = olem("prewarm", &root).output().unwrap();
    set_sqlite_files_mode(&db_path, orig_mode);

    let warn_stderr = String::from_utf8_lossy(&warn_out.stderr);
    assert!(
        !warn_out.status.success(),
        "prewarm must also fail when manifest persistence fails on readonly DB"
    );
    assert!(
        warn_stderr.contains("index_worktree_ast_maintain_failed"),
        "ast_maintain failure must emit structured warning, got:\n{warn_stderr}"
    );
    assert!(
        warn_stderr.to_ascii_lowercase().contains("readonly"),
        "stderr must include readonly cause, got:\n{warn_stderr}"
    );
}

#[test]
fn prewarm_manual_skips_when_lock_already_held_or_fresh_lock_exists() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("pa-locked");
    let repo = make_git_rust_repo(&root);
    let db_path = repo.db_path();
    let wt_lock = repo.prewarm_lock_path();

    // 1. Active OS exclusive lock held on prewarm-<wt8>.lock -> manual prewarm skips with rc=0
    //    and neither indexes nor deletes the lock file.
    {
        let mut held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&wt_lock)
            .unwrap();
        held.try_lock().unwrap();
        use std::io::Write;
        writeln!(held, "running pid=99999").unwrap();
        held.flush().unwrap();

        let out = olem("prewarm", &root).output().unwrap();
        assert!(
            out.status.success(),
            "manual prewarm must skip cleanly with rc=0 when locked: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            ast_blob_count(&db_path),
            0,
            "skipped prewarm must not index"
        );
        assert!(wt_lock.exists(), "skipped prewarm must not delete lock");
    }

    // 2. Fresh empty prewarm-<wt8>.lock (e.g. `touch`) -> manual prewarm also skips cleanly
    //    without deleting the lock file.
    fs::write(&wt_lock, "").unwrap();
    let out = olem("prewarm", &root).output().unwrap();
    assert!(
        out.status.success(),
        "manual prewarm must skip cleanly on fresh lock file: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(ast_blob_count(&db_path), 0);
    assert!(
        wt_lock.exists(),
        "skipped prewarm must not delete fresh lock"
    );
}
