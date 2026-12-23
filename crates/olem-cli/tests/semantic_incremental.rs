#[path = "../../test-support/cache.rs"]
mod test_cache;

#[path = "../../test-support/process.rs"]
mod isolated;
use isolated::rerun_with_env;

mod common;

use common::{callers_of, rust_project, wait_for_warmup};
use olem_host::{OlemEngine, OlemMcpServer};
use serde_json::json;
use tempfile::tempdir;

#[tokio::test]
async fn post_apply_warmup_and_impact_use_delta_path_never_a_full_rust_index() {
    if rerun_with_env(
        post_apply_warmup_and_impact_use_delta_path_never_a_full_rust_index,
        &[
            ("OLEM_DISABLE_RA", Some("1")),
            ("OLEM_DISABLE_BG_WARMUP", None),
        ],
    )
    .await
    {
        return;
    }
    let dir = tempdir().unwrap();
    let root = rust_project(
        dir.path(),
        "inc_fix",
        &[
            (
                "src/lib.rs",
                "pub mod a;\npub mod b;\npub mod c;\npub mod d;\npub mod app;\n",
            ),
            ("src/a.rs", "pub fn helper_a() -> i32 { 1 }\n"),
            ("src/b.rs", "pub fn helper_b() -> i32 { 2 }\n"),
            ("src/c.rs", "pub fn helper_c() -> i32 { 3 }\n"),
            ("src/d.rs", "pub fn helper_d() -> i32 { 4 }\n"),
            (
                "src/app.rs",
                "use crate::a::helper_a;\n\npub fn run() -> i32 { 1 }\n",
            ),
        ],
    );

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
