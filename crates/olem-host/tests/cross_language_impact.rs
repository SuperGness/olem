use olem_graph::{analyze_impact_shared, compute_all_semantic_stamps};
use olem_host::OlemEngine;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, ImpactRequest, SemanticEdge, SemanticIndexSnapshot,
};
use std::fs;
use std::sync::Arc;

fn call(from: &str, caller: &str, to: &str, target: &str, line: usize) -> SemanticEdge {
    SemanticEdge {
        from_file: from.into(),
        from_symbol: caller.into(),
        from_line: line,
        to_file: to.into(),
        to_symbol: target.into(),
        to_line: 1,
        kind: EdgeKind::Calls,
        source: EdgeSource::SyntaxInferred,
        detail: String::new(),
    }
}

#[tokio::test]
async fn cross_language_second_hops_survive_store_projection_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::write(root.join("api.rs"), "pub fn api() {}\n").unwrap();
    fs::write(
        root.join("bridge.rs"),
        "pub struct Mod;\nimpl Mod { pub fn bridge() { api() } }\n",
    )
    .unwrap();
    fs::write(
        root.join("unres_bridge.rs"),
        "fn unres_bridge() { api() }\n",
    )
    .unwrap();
    fs::write(
        root.join("app.ts"),
        "export function run() { bridge() }\nexport function run_unres() { unres_bridge() }\n",
    )
    .unwrap();
    let db = root.join("impact.sqlite");
    let engine = OlemEngine::open_with_db(&root, &db).unwrap();
    let stamps = compute_all_semantic_stamps(&root);
    let mut rust = SemanticIndexSnapshot {
        worktree_id: engine.repo.worktree_id.clone(),
        lang: "rust".into(),
        config_hash: stamps.rust.0,
        tree_stamp: stamps.rust.1,
        edges: Vec::with_capacity(200_005),
        exports: vec![ExportedSymbolSig {
            file: "api.rs".into(),
            symbol: "api".into(),
            kind: "fn".into(),
            signature: "pub fn api()".into(),
            sig_hash: "v1".into(),
            line: 1,
        }],
    };
    let mut ts = SemanticIndexSnapshot {
        worktree_id: engine.repo.worktree_id.clone(),
        lang: "typescript".into(),
        config_hash: stamps.ts.0,
        tree_stamp: stamps.ts.1,
        edges: Vec::with_capacity(200_005),
        exports: vec![],
    };
    // Exceed SEMANTIC_FULL_LOAD_MAX_ITEMS (200_000) in both snapshots so impact()
    // exercises store subgraph projection and cross-language 2-hop batch queries.
    rust.edges
        .push(call("bridge.rs", "crate::Mod::bridge", "api.rs", "api", 1));
    rust.edges
        .push(call("unres_bridge.rs", "unres_bridge", "", "api", 1));
    for line in 2..=200_002 {
        rust.edges.push(call(
            "unrelated_caller.rs",
            "unrelated",
            "unrelated_target.rs",
            "unrelated_fn",
            line,
        ));
    }
    ts.edges
        .push(call("app.ts", "run", "bridge.rs", "Mod::bridge", 1));
    ts.edges.push(call(
        "app.ts",
        "run_unres",
        "unres_bridge.rs",
        "unres_bridge",
        2,
    ));
    // A third hop must not change the two-hop result.
    ts.edges.push(call("main.ts", "entry", "app.ts", "run", 1));
    for line in 3..=200_003 {
        ts.edges.push(call(
            "unrelated_caller.ts",
            "unrelated",
            "unrelated_target.ts",
            "unrelated_fn",
            line,
        ));
    }
    let reference = [Arc::new(rust), Arc::new(ts.clone())];
    engine
        .store
        .save_semantic_index_shared(reference[0].clone())
        .await
        .unwrap();
    engine.store.save_semantic_index(ts).await.unwrap();
    engine.shutdown().await;
    let engine = OlemEngine::open_with_db(&root, &db).unwrap();
    for (symbols, paths) in [
        (vec!["api".to_string()], vec![]),
        (vec![], vec!["api.rs".to_string()]),
        (vec!["api".to_string()], vec!["api.rs".to_string()]),
    ] {
        let expected =
            analyze_impact_shared(&root, &reference, &[], &symbols, &paths, None, None).unwrap();
        let actual = engine
            .impact(ImpactRequest {
                symbols,
                paths,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(expected.inferred_edges.len(), 4);
        assert_eq!(actual.inferred_edges.len(), expected.inferred_edges.len());
        assert_eq!(actual.inferred_edges, expected.inferred_edges);
        assert_eq!(actual.exact_edges, expected.exact_edges);
        assert_eq!(actual.dynamic_candidates, expected.dynamic_candidates);
        assert_eq!(actual.affected_tests, expected.affected_tests);
    }
    engine.shutdown().await;
}
