use olem_host::{OlemEngine, OlemMcpServer};
use olem_proto::ImpactRequest;
use serde_json::json;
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
async fn post_apply_warmup_and_impact_use_delta_path_never_a_full_rust_index() {
    unsafe {
        std::env::set_var("OLEM_DISABLE_RA", "1");
        std::env::remove_var("OLEM_DISABLE_BG_WARMUP");
    }
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"inc_fix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub mod c;\npub mod d;\npub mod app;\n",
    )
    .unwrap();
    fs::write(root.join("src/a.rs"), "pub fn helper_a() -> i32 { 1 }\n").unwrap();
    fs::write(root.join("src/b.rs"), "pub fn helper_b() -> i32 { 2 }\n").unwrap();
    fs::write(root.join("src/c.rs"), "pub fn helper_c() -> i32 { 3 }\n").unwrap();
    fs::write(root.join("src/d.rs"), "pub fn helper_d() -> i32 { 4 }\n").unwrap();
    fs::write(
        root.join("src/app.rs"),
        "use crate::a::helper_a;\n\npub fn run() -> i32 { 1 }\n",
    )
    .unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let srv = OlemMcpServer::direct(engine.clone());

    let before = olem_graph::rust_full_index_run_count();
    callers_of(&engine, "helper_a", "src/a.rs").await;
    let after_first = olem_graph::rust_full_index_run_count();
    assert_eq!(after_first - before, 1, "first impact must build once");

    srv.invoke_tool_json(
        "olem_apply",
        json!({ "edits": [{
            "path": "src/app.rs",
            "target": "pub fn run() -> i32 { 1 }",
            "replacement": "pub fn run() -> i32 { helper_a() + 1 }"
        }] }),
    )
    .await
    .unwrap();
    wait_for_warmup(&engine).await;
    assert_eq!(
        olem_graph::rust_full_index_run_count(),
        after_first,
        "body-only apply warm-up must not run a full index"
    );
    let edges = callers_of(&engine, "helper_a", "src/a.rs").await;
    assert!(
        edges
            .iter()
            .any(|(f, s)| f == "src/app.rs" && s == "helper_a"),
        "edit-added call edge missing: {edges:?}"
    );
    assert_eq!(olem_graph::rust_full_index_run_count(), after_first);

    srv.invoke_tool_json(
        "olem_apply",
        json!({ "edits": [{
            "path": "src/a.rs",
            "target": "pub fn helper_a() -> i32 { 1 }",
            "replacement": "pub fn helper_a() -> i32 { 1 }\npub fn helper_new() -> i32 { 9 }"
        }] }),
    )
    .await
    .unwrap();
    wait_for_warmup(&engine).await;
    assert_eq!(
        olem_graph::rust_full_index_run_count(),
        after_first,
        "adding a pub fn must still avoid a full index"
    );
    callers_of(&engine, "helper_new", "src/a.rs").await;
    assert_eq!(olem_graph::rust_full_index_run_count(), after_first);

    engine.shutdown().await;
}
