#[path = "../../test-support/cache.rs"]
mod test_cache;

#[path = "../../test-support/process.rs"]
mod isolated;
use isolated::rerun_with_env;

mod common;

use common::{callers_of, rust_project, wait_for_warmup};
use olem_host::OlemEngine;
use tempfile::tempdir;

#[tokio::test]
async fn unreadable_previous_exports_preserve_the_revision_until_recovery() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let db = root.join("history.db");
    let source = root.join("api.go");
    std::fs::write(&source, "package api\nfunc Exported() {}\n").unwrap();
    let open = || OlemEngine::open_with_db(root, &db).unwrap();
    let engine = open();
    let id = engine.repo.worktree_id.clone();
    engine.ensure_semantic_snapshots(root).await.unwrap();
    let published = engine
        .store
        .semantic_snapshot_headers(&id)
        .await
        .unwrap()
        .remove("go");
    assert!(published.is_some());
    engine.shutdown().await;

    let conn = rusqlite::Connection::open(&db).unwrap();
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT segment_blob FROM semantic_csr_segments WHERE lang='go'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let replace = |bytes: &[u8]| {
        assert_eq!(
            conn.execute(
                "UPDATE semantic_csr_segments SET segment_blob=?1 WHERE lang='go'",
                [bytes],
            )
            .unwrap(),
            1
        );
    };
    replace(b"invalid segment");
    let engine = open();
    std::fs::write(&source, "package api\nfunc Renamed() {}\n").unwrap();
    for stage in ["previous_exports", "previous_exports_before_clear"] {
        if stage == "previous_exports_before_clear" {
            std::fs::remove_file(&source).unwrap();
        }
        olem_graph::invalidate_walk_cache_for_root(root);
        let error = engine.ensure_semantic_snapshots(root).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("stage={stage} lang=go worktree={id}")),
            "{error:#}"
        );
        assert_eq!(
            engine
                .store
                .semantic_snapshot_headers(&id)
                .await
                .unwrap()
                .remove("go"),
            published
        );
    }
    replace(&blob);
    let (_, previous) = engine.ensure_semantic_snapshots(root).await.unwrap();
    assert!(previous.iter().any(|export| export.symbol == "Exported"));
    engine.shutdown().await;
}

#[tokio::test]
async fn corrupt_semantic_blob_is_rebuilt_instead_of_failing_every_impact_call() {
    if rerun_with_env(
        corrupt_semantic_blob_is_rebuilt_instead_of_failing_every_impact_call,
        &[("OLEM_DISABLE_RA", Some("1"))],
    )
    .await
    {
        return;
    }
    let dir = tempdir().unwrap();
    let root = rust_project(
        dir.path(),
        "heal_fix",
        &[
            ("src/lib.rs", "pub mod callee;\npub mod caller;\n"),
            ("src/callee.rs", "pub fn target_fn() -> i32 { 1 }\n"),
            (
                "src/caller.rs",
                "use crate::callee::target_fn;\n\npub fn run() -> i32 { target_fn() + 1 }\n",
            ),
        ],
    );

    let engine = OlemEngine::open(&root).unwrap();
    let mut before = callers_of(&engine, "target_fn", "src/callee.rs").await;
    before.sort();
    assert!(
        before
            .iter()
            .any(|(f, s)| f == "src/caller.rs" && s == "target_fn"),
        "caller edge missing before corruption: {before:?}"
    );
    wait_for_warmup(&engine).await;
    engine.shutdown().await;

    let db = root.join(".git/olem/olem.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    let mut blob: Vec<u8> = conn
        .query_row(
            "SELECT csr_blob FROM semantic_csr_snapshots WHERE lang = 'rust'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mid = blob.len() / 2;
    blob[mid] ^= 0xFF;
    conn.execute(
        "UPDATE semantic_csr_snapshots SET csr_blob = ?1 WHERE lang = 'rust'",
        [&blob],
    )
    .unwrap();
    assert!(olem_proto::CsrSemanticGraph::decode(&blob).is_err());
    drop(conn);

    let engine = OlemEngine::open(&root).unwrap();
    let mut after = callers_of(&engine, "target_fn", "src/callee.rs").await;
    after.sort();
    assert_eq!(after, before);
    wait_for_warmup(&engine).await;
    engine.shutdown().await;

    let conn = rusqlite::Connection::open(&db).unwrap();
    let healed: Vec<u8> = conn
        .query_row(
            "SELECT csr_blob FROM semantic_csr_snapshots WHERE lang = 'rust'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(olem_proto::CsrSemanticGraph::decode(&healed).is_ok());
}
