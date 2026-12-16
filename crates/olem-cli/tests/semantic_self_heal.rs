use olem_host::OlemEngine;
use olem_proto::ImpactRequest;
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::tempdir;

async fn wait_for_warmup(engine: &OlemEngine) {
    let deadline = Instant::now() + Duration::from_secs(60);
    tokio::time::sleep(Duration::from_millis(100)).await;
    while !engine.semantic_warmup_idle() {
        assert!(Instant::now() < deadline, "warm-up did not finish in time");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn callers_of(engine: &OlemEngine, symbol: &str, path: &str) -> Vec<(String, String)> {
    let resp = engine
        .impact(ImpactRequest {
            symbols: vec![symbol.to_string()],
            paths: vec![path.to_string()],
            ..Default::default()
        })
        .await
        .unwrap();
    resp.exact_edges
        .iter()
        .chain(resp.inferred_edges.iter())
        .map(|e| (e.from_file.clone(), e.to_symbol.clone()))
        .collect()
}

#[tokio::test]
async fn corrupt_semantic_blob_is_rebuilt_instead_of_failing_every_impact_call() {
    unsafe {
        std::env::set_var("OLEM_DISABLE_RA", "1");
    }
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"heal_fix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod callee;\npub mod caller;\n",
    )
    .unwrap();
    fs::write(
        root.join("src/callee.rs"),
        "pub fn target_fn() -> i32 { 1 }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/caller.rs"),
        "use crate::callee::target_fn;\n\npub fn run() -> i32 { target_fn() + 1 }\n",
    )
    .unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();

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
