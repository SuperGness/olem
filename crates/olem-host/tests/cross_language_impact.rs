#[path = "../../test-support/cache.rs"]
mod test_cache;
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
async fn full_snapshots_with_parse_recovery_do_not_report_a_projection_hop_limit() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let mut rust = "pub fn api() {}\npub fn entry() { caller0(); }\n".to_owned();
    for id in 0..1026 {
        rust.push_str(&format!("pub fn caller{id}() {{ api(); }}\n"));
    }
    write_file(root.join("api.rs"), &rust);
    write_file(
        root.join("app.ts"),
        "export function bridge() { api(); }\nexport function broken( {\n",
    );
    let engine = OlemEngine::open_with_db(&root, root.join("impact.sqlite")).unwrap();
    let partial = olem_graph::index_typescript_worktree(&root, &engine.repo.worktree_id).unwrap();
    assert!(partial.parse_issue.is_some());
    let response = engine
        .impact(ImpactRequest {
            symbols: vec!["api".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let analysis = response.analysis.as_ref().unwrap();
    assert!(response.inferred_edges.len() > 1024);
    assert!(
        !analysis
            .unresolved_reasons
            .iter()
            .any(|r| r == "cross_language_hop_limit"),
        "{analysis:?}"
    );
    engine.shutdown().await;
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
            parse_issue: None,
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
async fn exact_id_keeps_same_file_scip_calls_after_reopening() {
    use olem_graph::scip_wire::{
        SCIP_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipOccurrence, encode_scip_index,
    };
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("api.py"),
        "def api(): return 42\n\ndef client():\n    return api()\n",
    );
    let occurrence = |range, symbol_roles| ScipOccurrence {
        range,
        symbol_roles,
        symbol: "scip-python python pkg 1 api/api().".into(),
    };
    let bytes = encode_scip_index(&ScipIndex {
        documents: vec![ScipDocument {
            relative_path: "api.py".into(),
            language: "python".into(),
            occurrences: vec![
                occurrence(vec![0, 4, 7], SCIP_ROLE_DEFINITION),
                occurrence(vec![3, 11, 14], 0),
            ],
            ..Default::default()
        }],
    });
    fs::write(root.join("index.scip"), bytes).unwrap();
    let engine = || OlemEngine::open_with_db(&root, root.join("impact.sqlite")).unwrap();
    let request = |name| ImpactRequest {
        symbols: vec![name],
        ..Default::default()
    };
    let initial = engine();
    let result = initial.impact(request("api".into())).await.unwrap();
    let id = result.analysis.unwrap().targets[0].candidates[0].id.clone();
    assert_eq!(result.exact_edges.len(), 1);
    initial.shutdown().await;
    let reopened = engine();
    let chosen = reopened.impact(request(id)).await.unwrap();
    assert_eq!(chosen.exact_edges, result.exact_edges);
    reopened.shutdown().await;
}

#[tokio::test]
async fn scip_relocates_a_stale_definition_on_each_edit_and_after_reopening() {
    use olem_graph::scip_wire::{
        SCIP_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipOccurrence, encode_scip_index,
    };
    use olem_proto::{CallDirection, CallQuery};
    use std::time::{Duration, SystemTime};

    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let document = |file: &str, range, symbol_roles| ScipDocument {
        relative_path: file.into(),
        language: "python".into(),
        occurrences: vec![ScipOccurrence {
            range,
            symbol_roles,
            symbol: "scip-python python pkg 1 api/charge().".into(),
        }],
        ..Default::default()
    };
    let index = encode_scip_index(&ScipIndex {
        documents: vec![
            document("api.py", vec![0, 4, 10], SCIP_ROLE_DEFINITION),
            document("cart.py", vec![1, 4, 10], 0),
        ],
    });
    write_file(root.join("cart.py"), "def checkout():\n    charge()\n");
    fs::write(root.join("index.scip"), index).unwrap();
    let indexed = SystemTime::now() - Duration::from_secs(3600);
    for (name, time) in [
        ("cart.py", indexed - Duration::from_secs(60)),
        ("index.scip", indexed),
    ] {
        fs::File::options()
            .write(true)
            .open(root.join(name))
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
    let open = || OlemEngine::open_with_db(&root, root.join("impact.sqlite")).unwrap();
    let request = || ImpactRequest {
        symbols: vec!["checkout".into()],
        calls: Some(CallQuery {
            direction: CallDirection::Callees,
            ..Default::default()
        }),
        ..Default::default()
    };
    let engine = open();
    let api = root.join("api.py");
    for line in [3, 6] {
        fs::write(
            &api,
            format!("{}def charge(): pass\n", "\n".repeat(line - 1)),
        )
        .unwrap();
        let result = engine.impact(request()).await.unwrap();
        let analysis = result.analysis.unwrap();
        let status = analysis.index_status.unwrap();
        assert_eq!(status.scip_stale_count, 1);
        assert_eq!(status.scip_stale_files, ["api.py"]);
        assert_eq!(status.scip_stale_elsewhere, 0);
        assert!(!analysis.scan_complete);
        assert!(
            analysis
                .unresolved_reasons
                .iter()
                .any(|r| r == "stale_scip")
        );
        let walk = result.traversal.unwrap();
        let exact: Vec<_> = walk
            .edges
            .iter()
            .filter(|s| s.edge.source == EdgeSource::Scip)
            .collect();
        assert_eq!(exact.len(), 1, "{walk:?}");
        assert_eq!(exact[0].edge.to_line, line);
    }
    engine.shutdown().await;
    fs::write(&api, "\n\n\n\n\ndef refund(): pass\n").unwrap();
    let reopened = open();
    let walk = reopened.impact(request()).await.unwrap().traversal.unwrap();
    assert!(
        walk.edges.iter().all(|s| s.edge.source != EdgeSource::Scip),
        "{walk:?}"
    );
    // A successful refresh with no edges replaces the old graph too.
    let (cfg, tree) = olem_graph::compute_scip_stamps(&root);
    assert_eq!(
        reopened
            .store
            .semantic_snapshot_headers(&reopened.repo.worktree_id)
            .await
            .unwrap()
            .remove("scip"),
        Some((cfg, tree, 0))
    );
    reopened.shutdown().await;
    let restored = open();
    let cached = restored.impact(request()).await.unwrap().traversal.unwrap();
    assert!(
        cached
            .edges
            .iter()
            .all(|s| s.edge.source != EdgeSource::Scip)
    );
    fs::write(&api, "\ndef charge(): pass\n").unwrap();
    let walk = restored.impact(request()).await.unwrap().traversal.unwrap();
    assert!(
        walk.edges
            .iter()
            .any(|s| s.edge.source == EdgeSource::Scip && s.edge.to_line == 2)
    );
    // A regenerated index supersedes the stale state even with the graph cached.
    fs::write(&api, "def charge(): pass\n").unwrap();
    fs::File::options()
        .write(true)
        .open(root.join("index.scip"))
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(60))
        .unwrap();
    let refreshed = restored.impact(request()).await.unwrap().analysis.unwrap();
    assert!(
        !refreshed
            .unresolved_reasons
            .iter()
            .any(|r| r == "stale_scip")
    );
    assert!(
        refreshed
            .index_status
            .is_none_or(|s| s.scip_stale_count + s.scip_stale_elsewhere == 0)
    );
    fs::remove_file(&api).unwrap();
    let missing = restored
        .impact(ImpactRequest {
            paths: vec!["api.py".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let status = missing.analysis.unwrap().index_status.unwrap();
    assert_eq!(status.scip_stale_files, ["api.py"]);
    restored.shutdown().await;
}

#[tokio::test]
async fn exact_id_keeps_callers_whose_snapshot_does_not_own_the_definition() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(root.join("api.rs"), "pub fn api() {}\n");
    write_file(root.join("app.ts"), "export function invoke() { api() }\n");
    write_file(root.join("client.py"), "def client(): api()\n");
    let engine = OlemEngine::open_with_db(&root, root.join("impact.sqlite")).unwrap();
    let stamps = compute_all_semantic_stamps(&root);
    let make = |lang: &str, (config_hash, tree_stamp): (String, String), exports, edges| {
        SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: engine.repo.worktree_id.clone(),
            lang: lang.into(),
            config_hash,
            tree_stamp,
            exports,
            edges,
        }
    };
    let rust = make(
        "rust",
        stamps.rust,
        vec![ExportedSymbolSig {
            file: "api.rs".into(),
            symbol: "api".into(),
            line: 1,
            kind: "fn".into(),
            signature: "pub fn api()".into(),
            sig_hash: "v1".into(),
        }],
        vec![],
    );
    let ts = make(
        "typescript",
        stamps.ts,
        vec![],
        vec![
            call("app.ts", "invoke", "api.rs", "api", 1),
            call("app.ts", "different", "other.rs", "api", 2),
            call("app.ts", "unknown", "", "api", 3),
        ],
    );
    let python = make(
        "python",
        stamps.python,
        vec![],
        vec![call("client.py", "client", "", "api", 1)],
    );
    engine.store.save_semantic_index(rust).await.unwrap();
    engine.store.save_semantic_index(ts).await.unwrap();
    engine.store.save_semantic_index(python).await.unwrap();
    for (symbol, expected) in [
        ("api.rs#api@1:v1", vec!["invoke", "unknown", "client"]),
        ("api.rs#api", vec!["invoke", "unknown", "client"]),
        ("api.rs#api@1:old", vec![]),
    ] {
        let response = engine
            .impact(ImpactRequest {
                symbols: vec![symbol.into()],
                ..Default::default()
            })
            .await
            .unwrap();
        let callers: Vec<_> = response
            .inferred_edges
            .iter()
            .map(|e| e.from_symbol.as_str())
            .collect();
        assert_eq!(callers, expected, "{symbol}");
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn projected_scip_calls_keep_overloads_declared_in_the_language_index() {
    use olem_graph::scip_wire::{ScipDocument, ScipIndex, encode_scip_index};
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let file = "Flow.java";
    write_file(
        root.join(file),
        "class Flow {\n  void checkout() { submit(42); }\n  void submit(int cents) {}\n  void submit(String name) { charge(); }\n  void charge() {}\n}\n",
    );
    fs::write(
        root.join("index.scip"),
        encode_scip_index(&ScipIndex {
            documents: vec![ScipDocument {
                relative_path: file.into(),
                language: "java".into(),
                ..Default::default()
            }],
        }),
    )
    .unwrap();
    let wt = olem_proto::discover_repo(&root).worktree_id;
    let mut java = olem_graph::index_java_worktree(&root, &wt).unwrap();
    assert_eq!(
        java.exports
            .iter()
            .filter(|e| e.symbol == "Flow::submit")
            .count(),
        2
    );
    // Model calls only resolved by the external compiler. The language
    // projection contains the overload declarations but no call sites.
    java.edges.clear();
    let java = Arc::new(java);
    let symbols = ["Flow::checkout".to_owned(), "Flow::charge".to_owned()];
    for (dest, extra_callers) in [(3, 0), (4, 0), (3, 1024)] {
        let db = root.join(format!("impact-{dest}-{extra_callers}.sqlite"));
        let engine = OlemEngine::open_with_db(&root, &db).unwrap();
        let mut scip = olem_graph::index_external_scip_worktree(&root, &wt)
            .unwrap()
            .unwrap();
        for (from, site, to, target) in [
            ("Flow::checkout", 2, "Flow::submit", dest),
            ("Flow::submit", 4, "Flow::charge", 5),
        ] {
            scip.edges.push(SemanticEdge::new(
                (file, from, site),
                (file, to, target),
                EdgeKind::Calls,
                EdgeSource::Scip,
                "",
            ));
        }
        scip.edges.extend((0..extra_callers).map(|id| {
            SemanticEdge::new(
                (file, format!("other{id}"), id + 10),
                (file, "Flow::charge", 5),
                EdgeKind::Calls,
                EdgeSource::Scip,
                "",
            )
        }));
        let snapshots = [java.clone(), Arc::new(scip)];
        let full =
            analyze_impact_shared(&root, &snapshots, &[], &symbols, &[], None, None).unwrap();
        assert_eq!(full.exact_edges.len(), 2 + extra_callers);
        assert_eq!(full.call_paths.len(), usize::from(dest == 4));
        for snapshot in snapshots {
            engine
                .store
                .save_semantic_index_shared(snapshot)
                .await
                .unwrap();
        }
        engine.shutdown().await;
        let reopened = OlemEngine::open_with_db(&root, &db).unwrap();
        let projected = reopened
            .impact(ImpactRequest {
                symbols: symbols.to_vec(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(projected.exact_edges, full.exact_edges);
        assert_eq!(
            projected.call_paths.len(),
            full.call_paths.len(),
            "{:?}",
            projected.call_paths
        );
        if extra_callers != 0 {
            let analysis = projected.analysis.as_ref().unwrap();
            assert!(
                analysis
                    .unresolved_reasons
                    .iter()
                    .any(|r| r == "cross_language_hop_limit")
            );
            assert!(!projected.test_search.as_ref().unwrap().complete(analysis));
        }
        reopened.shutdown().await;
    }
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
        parse_issue: None,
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
        parse_issue: None,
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
