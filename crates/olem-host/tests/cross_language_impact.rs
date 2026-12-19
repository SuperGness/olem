#[path = "../../test-support/project.rs"]
mod test_project;
use test_project::write_file;

use olem_graph::{analyze_impact_shared, compute_all_semantic_stamps};
use olem_host::OlemEngine;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, ImpactRequest, SemanticEdge, SemanticIndexSnapshot,
};
use std::fs;
use std::sync::Arc;

fn call(from: &str, caller: &str, to: &str, target: &str, line: usize) -> SemanticEdge {
    SemanticEdge::new(
        (from, caller, line),
        (to, target, 1),
        EdgeKind::Calls,
        EdgeSource::SyntaxInferred,
        "",
    )
}

#[tokio::test]
async fn equal_size_projections_keep_their_own_callers_without_duplicate_store_reads() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::write(root.join("api.rs"), "pub fn foo() {}\npub fn bar() {}\n").unwrap();
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let (config_hash, tree_stamp) = compute_all_semantic_stamps(&root).rust;
    engine
        .store
        .save_semantic_index(SemanticIndexSnapshot {
            worktree_id: engine.repo.worktree_id.clone(),
            lang: "rust".into(),
            config_hash,
            tree_stamp,
            edges: vec![
                call("a.rs", "left", "api.rs", "foo", 1),
                call("b.rs", "right", "api.rs", "bar", 2),
            ],
            exports: vec![],
        })
        .await
        .unwrap();

    engine.store.reset_performance_snapshot();
    for (symbol, caller) in [("foo", "left"), ("bar", "right")]
        .into_iter()
        .cycle()
        .take(32)
    {
        let response = engine
            .impact(ImpactRequest {
                symbols: vec![symbol.into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(response.inferred_edges.len(), 1, "{symbol}");
        assert_eq!(response.inferred_edges[0].from_symbol, caller);
    }
    let stats = engine.store.performance_snapshot();
    // One language needs only the initial projection, which contains both hops.
    assert!(
        stats.csr_cache_hits + stats.csr_cache_misses <= 32,
        "{stats:?}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn cross_language_second_hops_survive_store_projection_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(root.join("api.rs"), "pub fn api() {}\n");
    write_file(
        root.join("bridge.rs"),
        "pub struct Mod;\nimpl Mod { pub fn bridge() { api() } }\n",
    );
    write_file(
        root.join("unres_bridge.rs"),
        "fn unres_bridge() { api() }\n",
    );
    write_file(
        root.join("app.ts"),
        "export function run() { bridge() }\nexport function run_unres() { unres_bridge() }\n",
    );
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
    // Call paths must read forward from the source segments across languages.
    // A cached two-hop impact projection has neither the root nor the third hop.
    let path = engine
        .impact(ImpactRequest {
            symbols: vec!["entry".into()],
            calls: Some(olem_proto::CallQuery {
                direction: olem_proto::CallDirection::Callees,
                to: Some("api".into()),
                depth: 3,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let walk = path.traversal.unwrap();
    assert_eq!(walk.path_found, Some(true), "{:?}", path.analysis);
    assert_eq!(
        walk.edges
            .iter()
            .map(|s| s.edge.from_file.as_str())
            .collect::<Vec<_>>(),
        ["main.ts", "app.ts", "bridge.rs"]
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn gdscript_host_engine_impact_and_explore_work_end_to_end() {
    use olem_proto::{ExploreQuery, ExploreRequest};

    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("project.godot"),
        "[application]\nconfig/name=\"Arena\"\n\n[autoload]\nBus=\"*res://bus.gd\"\n",
    );
    write_file(
        root.join("bus.gd"),
        "extends Node\n\nfunc notify_hit(dmg: int) -> void:\n\tpass\n",
    );
    write_file(
        root.join("turret.gd"),
        "class_name Turret\nextends Node2D\n\nfunc _on_fire_pressed() -> void:\n\tBus.notify_hit(25)\n",
    );
    write_file(
        root.join("turret.tscn"),
        "[gd_scene load_steps=2 format=3]\n[ext_resource type=\"Script\" path=\"res://turret.gd\" id=\"1_t\"]\n[node name=\"Turret\" type=\"Node2D\"]\nscript = ExtResource(\"1_t\")\n[node name=\"FireBtn\" type=\"Button\" parent=\".\"]\n[connection signal=\"pressed\" from=\"FireBtn\" to=\".\" method=\"_on_fire_pressed\"]\n",
    );

    let db = root.join("gd_impact.sqlite");
    let engine = OlemEngine::open_with_db(&root, &db).unwrap();

    // 1. `engine.impact` traces `notify_hit` -> `turret.gd::_on_fire_pressed` -> `turret.tscn` (2-hop!)
    let impact = engine
        .impact(ImpactRequest {
            symbols: vec!["notify_hit".into()],
            paths: vec!["bus.gd".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        impact
            .inferred_edges
            .iter()
            .any(|e| e.from_file == "turret.gd" && e.to_file == "bus.gd"),
        "expected turret.gd -> bus.gd autoload call edge, got {:?}",
        impact.inferred_edges
    );
    assert!(
        impact
            .dynamic_candidates
            .iter()
            .any(|e| e.from_file == "turret.tscn" && e.to_file == "turret.gd"),
        "expected 2-hop turret.tscn -> turret.gd signal edge, got {:?}",
        impact.dynamic_candidates
    );

    // 2. `engine.explore` supports AST queries and `#Symbol` reads on `.gd` files
    let explore = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Ast {
                pattern: "Bus.notify_hit($DMG)".into(),
                lang: Some("gdscript".into()),
                path: None,
                glob: None,
                max_results: Some(10),
            }],
            read_files: vec!["turret.gd#_on_fire_pressed".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !explore.results.is_empty(),
        "expected AST search + symbol slice results"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn php_host_engine_impact_and_explore_work_end_to_end() {
    use olem_proto::{ExploreQuery, ExploreRequest};

    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("composer.json"),
        r#"{"name":"demo/shop","autoload":{"psr-4":{"App\\":"src/"}}}"#,
    );
    write_file(
        root.join("src/Repository/OrderRepository.php"),
        "<?php\nnamespace App\\Repository;\n\nclass OrderRepository {\n    public function save(int $orderId): bool {\n        return $orderId > 0;\n    }\n}\n",
    );
    write_file(
        root.join("src/Service/OrderService.php"),
        "<?php\nnamespace App\\Service;\n\nuse App\\Repository\\OrderRepository;\n\nclass OrderService {\n    public function __construct(private readonly OrderRepository $repo) {}\n\n    public function place(int $orderId): bool {\n        return $this->repo->save($orderId);\n    }\n}\n",
    );
    write_file(
        root.join("src/Controller/OrderController.php"),
        "<?php\nnamespace App\\Controller;\n\nuse App\\Service\\OrderService;\n\nclass OrderController {\n    public function __construct(private readonly OrderService $service) {}\n\n    public function store(int $orderId): bool {\n        return $this->service->place($orderId);\n    }\n}\n",
    );

    let db = root.join("php_impact.sqlite");
    let engine = OlemEngine::open_with_db(&root, &db).unwrap();

    // 1. `engine.impact` traces `OrderRepository::save` <- `OrderService::place` <- `OrderController::store` (2-hop!)
    let impact = engine
        .impact(ImpactRequest {
            symbols: vec!["OrderRepository::save".into()],
            paths: vec!["src/Repository/OrderRepository.php".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        impact.inferred_edges.iter().any(|e| {
            e.from_file == "src/Service/OrderService.php"
                && e.to_file == "src/Repository/OrderRepository.php"
        }),
        "expected 1-hop OrderService -> OrderRepository call edge, got {:?}",
        impact.inferred_edges
    );
    assert!(
        impact.inferred_edges.iter().any(|e| {
            e.from_file == "src/Controller/OrderController.php"
                && e.to_file == "src/Service/OrderService.php"
        }),
        "expected 2-hop OrderController -> OrderService call edge, got {:?}",
        impact.inferred_edges
    );

    // 2. `engine.explore` supports PHP AST queries and `#Class::method` reads on `.php` files
    let explore = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Ast {
                pattern: "$this->service->place($ID)".into(),
                lang: Some("php".into()),
                path: None,
                glob: None,
                max_results: Some(10),
            }],
            read_files: vec!["src/Service/OrderService.php#OrderService::place".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        explore.results.iter().any(|item| matches!(
            item,
            olem_proto::ExploreResultItem::Matches { matches, .. }
                if matches.iter().any(|m| m.path == "src/Controller/OrderController.php")
        )),
        "expected PHP AST match in OrderController.php, got {:?}",
        explore.results
    );
    assert!(
        explore.results.iter().any(|item| matches!(
            item,
            olem_proto::ExploreResultItem::Slices { slices }
                if slices.iter().any(|s| s.path == "src/Service/OrderService.php" && s.content.contains("public function place"))
        )),
        "expected PHP symbol slice for OrderService::place, got {:?}",
        explore.results
    );

    engine.shutdown().await;
}
