#[path = "../../test-support/semantic.rs"]
mod test_semantic;

use olem_proto::{
    CsrSemanticGraph, EdgeKind, EdgeSource, ExportedSymbolSig, SemanticDeltaUpdate, SemanticEdge,
    SemanticIndexSnapshot,
};
use olem_store::StoreHandle;
use rusqlite::{Connection, params};

fn export(symbol: &str) -> ExportedSymbolSig {
    ExportedSymbolSig {
        file: "src/lib.rs".into(),
        symbol: symbol.into(),
        kind: "fn".into(),
        signature: format!("pub fn {symbol}()"),
        sig_hash: symbol.into(),
        line: 1,
    }
}

async fn seed(store: &StoreHandle) {
    store
        .save_semantic_index(SemanticIndexSnapshot {
            exports: vec![export("original")],
            ..test_semantic::rust_snapshot("base")
        })
        .await
        .unwrap();
}

fn delta(stamp: &str) -> SemanticDeltaUpdate {
    SemanticDeltaUpdate {
        dirty_files: vec!["src/lib.rs".into()],
        exports: vec![export(stamp)],
        ..test_semantic::rust_delta("base", stamp)
    }
}

async fn exports_at(store: &StoreHandle, stamp: &str) -> Option<Vec<ExportedSymbolSig>> {
    store
        .load_semantic_index("wt", "rust", "cfg", stamp)
        .await
        .unwrap()
        .map(|s| s.exports)
}

#[tokio::test]
async fn negative_manifest_counts_do_not_validate_an_existing_graph() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("manifest.sqlite");
    let store = StoreHandle::open(&path).unwrap();
    seed(&store).await;
    Connection::open(path)
        .unwrap()
        .execute("UPDATE semantic_csr_manifests SET edge_count = -1", [])
        .unwrap();
    assert!(store.semantic_snapshot_headers("wt").await.is_err());
    assert!(
        store
            .load_semantic_index("wt", "rust", "cfg", "base")
            .await
            .is_err()
    );
    store.shutdown().await;
}

#[tokio::test]
async fn failed_commit_never_exposes_the_delta_and_can_be_retried() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("store.sqlite");
    let store = StoreHandle::open(&db).unwrap();
    seed(&store).await;
    let conn = Connection::open(&db).unwrap();
    // The UPDATE succeeds. Only COMMIT rejects the deferred foreign key.
    conn.execute_batch(
        "CREATE TABLE parents (id INTEGER PRIMARY KEY);
         CREATE TABLE children (id INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_delta AFTER UPDATE ON semantic_csr_manifests
         BEGIN INSERT INTO children VALUES (1); END;",
    )
    .unwrap();
    store.reset_performance_snapshot();
    let err = store.apply_semantic_delta(delta("new")).await.unwrap_err();
    assert_eq!(
        err.downcast_ref::<rusqlite::Error>()
            .unwrap()
            .sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    assert_eq!(store.performance_snapshot().csr_segments_rewritten, 0);
    assert_eq!(store.performance_snapshot().csr_bytes_written, 0);
    assert_eq!(
        store
            .semantic_snapshot_headers("wt")
            .await
            .unwrap()
            .remove("rust"),
        Some(("cfg".into(), "base".into(), 1))
    );
    assert_eq!(exports_at(&store, "new").await, None);
    assert_eq!(
        exports_at(&store, "base").await,
        Some(vec![export("original")])
    );
    conn.execute_batch("DROP TRIGGER reject_delta;").unwrap();
    assert_eq!(
        store.apply_semantic_delta(delta("new")).await.unwrap(),
        Some(vec![export("original")])
    );
    assert_eq!(exports_at(&store, "new").await, Some(vec![export("new")]));
    store.shutdown().await;
}

#[tokio::test]
async fn competing_writers_publish_only_the_committed_version_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("store.sqlite");
    let a = StoreHandle::open(&db).unwrap();
    let b = StoreHandle::open(&db).unwrap();
    seed(&a).await;
    assert_eq!(exports_at(&b, "base").await, Some(vec![export("original")]));
    let (left, right) = tokio::join!(
        a.apply_semantic_delta(delta("left")),
        b.apply_semantic_delta(delta("right"))
    );
    let (winner, loser, previous) = match (left.unwrap(), right.unwrap()) {
        (Some(exports), None) => ("left", "right", exports),
        (None, Some(exports)) => ("right", "left", exports),
        outcomes => panic!("expected a single successful update, got {outcomes:?}"),
    };
    assert_eq!(previous, [export("original")]);
    for store in [&a, &b] {
        assert_eq!(exports_at(store, "base").await, None);
        assert_eq!(exports_at(store, loser).await, None);
        assert_eq!(exports_at(store, winner).await, Some(vec![export(winner)]));
        assert_eq!(
            store
                .load_latest_semantic_exports("wt", "rust")
                .await
                .unwrap(),
            [export(winner)]
        );
        store.shutdown().await;
    }
    let reopened = StoreHandle::open(&db).unwrap();
    assert_eq!(
        exports_at(&reopened, winner).await,
        Some(vec![export(winner)])
    );
    assert_eq!(exports_at(&reopened, loser).await, None);
    reopened.shutdown().await;
}

#[tokio::test]
async fn another_handles_full_save_invalidates_the_old_version() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("store.sqlite");
    let store = StoreHandle::open(&db).unwrap();
    let writer = StoreHandle::open(&db).unwrap();
    seed(&store).await;
    let mut replacement = exports_at(&store, "base").await.unwrap();
    replacement.push(export("other"));
    writer
        .save_semantic_index(SemanticIndexSnapshot {
            exports: replacement.clone(),
            ..test_semantic::rust_snapshot("replaced")
        })
        .await
        .unwrap();
    assert_eq!(exports_at(&store, "base").await, None);
    assert_eq!(exports_at(&store, "replaced").await, Some(replacement));
    assert_eq!(
        store.apply_semantic_delta(delta("lost")).await.unwrap(),
        None
    );
    writer.shutdown().await;
    store.shutdown().await;
}

fn export_in(file: &str, symbol: &str) -> ExportedSymbolSig {
    test_semantic::mk_export(file, symbol, 1)
}

fn edge_between(from_file: &str, from_sym: &str, to_file: &str, to_sym: &str) -> SemanticEdge {
    SemanticEdge::new(
        (from_file, from_sym, 2),
        (to_file, to_sym, 1),
        EdgeKind::Calls,
        EdgeSource::SyntaxInferred,
        "",
    )
}

#[tokio::test]
async fn second_hop_keeps_the_first_revision_across_a_concurrent_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("graph.sqlite");
    let reader = StoreHandle::open(&path).unwrap();
    let writer = StoreHandle::open(&path).unwrap();
    let graph = |version: &str| SemanticIndexSnapshot {
        edges: vec![edge_between("entry.rs", version, "bridge.rs", "bridge")],
        ..test_semantic::rust_snapshot(version)
    };
    writer.save_semantic_index(graph("before")).await.unwrap();
    let project = |stamp| {
        reader.query_semantic_impact_subgraph(
            "wt",
            "rust",
            ("cfg", stamp),
            vec!["foreign".into()],
            vec![],
            vec![],
        )
    };
    let (sub, pinned) = project("before").await.unwrap().unwrap();
    assert!(sub.edges.is_empty());
    writer.save_semantic_index(graph("after")).await.unwrap();
    assert!(project("before").await.unwrap().is_none());
    let (_, current) = project("after").await.unwrap().unwrap();
    let callers = [("bridge.rs".into(), "bridge".into())];
    for (graph, version) in [(pinned, "before"), (current, "after")] {
        let links = graph
            .query_second_hop_batch("wt", "rust", "cfg", version, &callers, false)
            .unwrap();
        assert_eq!(
            links.edges,
            [edge_between("entry.rs", version, "bridge.rs", "bridge")]
        );
    }
    writer.shutdown().await;
    reader.shutdown().await;
}

#[tokio::test]
async fn segmented_deltas_preserve_untouched_bytes_and_delete_removed_or_emptied_files() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("segments.sqlite");
    let store = StoreHandle::open(&db).unwrap();

    store
        .save_semantic_index(SemanticIndexSnapshot {
            edges: vec![
                edge_between("src/a.rs", "fa", "src/c.rs", "fc"),
                edge_between("src/b.rs", "fb", "src/c.rs", "fc"),
            ],
            exports: vec![
                export_in("src/a.rs", "fa"),
                export_in("src/b.rs", "fb"),
                export_in("src/c.rs", "fc"),
            ],
            ..test_semantic::rust_snapshot("t0")
        })
        .await
        .unwrap();

    let conn = Connection::open(&db).unwrap();
    let seg_snapshot = |file: &str| -> Option<(String, Vec<u8>)> {
        let mut stmt = conn
            .prepare(
                "SELECT segment_hash, segment_blob FROM semantic_csr_segments
                 WHERE worktree_id = 'wt' AND lang = 'rust' AND file_path = ?1",
            )
            .unwrap();
        let mut rows = stmt
            .query_map(params![file], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .unwrap();
        rows.next().transpose().unwrap()
    };

    let b_before = seg_snapshot("src/b.rs").unwrap();
    let c_before = seg_snapshot("src/c.rs").unwrap();

    // 1. Single-file edit on src/a.rs rewrites only src/a.rs; src/b.rs and src/c.rs stay byte-identical.
    store.reset_performance_snapshot();
    let prev = store
        .apply_semantic_delta(SemanticDeltaUpdate {
            dirty_files: vec!["src/a.rs".into()],
            edges: vec![edge_between("src/a.rs", "fa_v2", "src/c.rs", "fc")],
            exports: vec![export_in("src/a.rs", "fa_v2")],
            ..test_semantic::rust_delta("t0", "t1")
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(prev, vec![export_in("src/a.rs", "fa")]);
    assert_eq!(store.performance_snapshot().csr_segments_rewritten, 1);
    assert_eq!(seg_snapshot("src/b.rs").unwrap(), b_before);
    assert_eq!(seg_snapshot("src/c.rs").unwrap(), c_before);

    // 2. Multi-file edit: src/a.rs becomes empty (deleted), src/b.rs removed, src/d.rs added.
    store.reset_performance_snapshot();
    let prev2 = store
        .apply_semantic_delta(SemanticDeltaUpdate {
            dirty_files: vec!["src/a.rs".into(), "src/d.rs".into()],
            removed_files: vec!["src/b.rs".into()],
            edges: vec![edge_between("src/d.rs", "fd", "src/c.rs", "fc")],
            exports: vec![export_in("src/d.rs", "fd")],
            ..test_semantic::rust_delta("t1", "t2")
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        prev2,
        vec![export_in("src/b.rs", "fb"), export_in("src/a.rs", "fa_v2")]
    );
    let perf = store.performance_snapshot();
    assert_eq!(perf.csr_segments_rewritten, 1);
    assert_eq!(perf.csr_segments_deleted, 2);
    assert!(seg_snapshot("src/a.rs").is_none());
    assert!(seg_snapshot("src/b.rs").is_none());
    assert_eq!(seg_snapshot("src/c.rs").unwrap(), c_before);
    assert!(seg_snapshot("src/d.rs").is_some());
    drop(conn);
    store.shutdown().await;

    // 3. Reopen verifies persisted manifest + segments match cleanly.
    let reopened = StoreHandle::open(&db).unwrap();
    let (sub, _) = reopened
        .query_semantic_impact_subgraph(
            "wt",
            "rust",
            ("cfg", "t2"),
            vec!["fc".into()],
            vec!["src/c.rs".into()],
            vec![],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sub.edges.len(), 1);
    assert_eq!(sub.edges[0].from_file, "src/d.rs");
    reopened.shutdown().await;
}

#[tokio::test]
async fn legacy_monolithic_snapshot_reads_and_lazy_migrates_atomically_on_delta() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("legacy.sqlite");
    let store = StoreHandle::open(&db).unwrap();

    // Seed a genuine v5 monolithic CSR row directly in semantic_csr_snapshots (no manifest).
    let legacy_snap = SemanticIndexSnapshot {
        edges: vec![edge_between("src/caller.rs", "run", "src/core.rs", "api")],
        exports: vec![
            export_in("src/caller.rs", "run"),
            export_in("src/core.rs", "api"),
        ],
        ..test_semantic::rust_snapshot("legacy_t0")
    };
    let legacy_csr = CsrSemanticGraph::from_snapshots([&legacy_snap]);
    let legacy_blob = legacy_csr.encode();
    let conn = Connection::open(&db).unwrap();
    conn.execute(
        "INSERT INTO semantic_csr_snapshots(worktree_id, lang, config_hash, tree_stamp, edge_count, export_count, csr_blob, updated_at)
         VALUES ('wt', 'rust', 'cfg', 'legacy_t0', ?1, ?2, ?3, 1)",
        params![legacy_csr.edges.len() as i64, legacy_csr.exports.len() as i64, &legacy_blob],
    )
    .unwrap();

    // Reads work transparently via legacy fallback without modifying storage.
    assert_eq!(
        store
            .semantic_snapshot_headers("wt")
            .await
            .unwrap()
            .remove("rust"),
        Some(("cfg".into(), "legacy_t0".into(), 3))
    );
    let (sub, _) = store
        .query_semantic_impact_subgraph(
            "wt",
            "rust",
            ("cfg", "legacy_t0"),
            vec!["api".into()],
            vec![],
            vec![],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sub.edges.len(), 1);
    assert_eq!(store.performance_snapshot().csr_legacy_fallbacks, 1);

    // Abort migration commit via deferred FK trigger on semantic_csr_manifests -> legacy row stays intact!
    conn.execute_batch(
        "CREATE TABLE parents (id INTEGER PRIMARY KEY);
         CREATE TABLE children (id INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_migrate AFTER INSERT ON semantic_csr_manifests
         BEGIN INSERT INTO children VALUES (1); END;",
    )
    .unwrap();
    let delta_req = SemanticDeltaUpdate {
        dirty_files: vec!["src/caller.rs".into()],
        edges: vec![edge_between(
            "src/caller.rs",
            "run_v2",
            "src/core.rs",
            "api",
        )],
        ..test_semantic::rust_delta("legacy_t0", "seg_t1")
    };
    assert!(store.apply_semantic_delta(delta_req.clone()).await.is_err());
    let legacy_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM semantic_csr_snapshots WHERE worktree_id = 'wt' AND lang = 'rust'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(legacy_count, 1, "failed migration must preserve legacy row");
    assert_eq!(
        store
            .semantic_snapshot_headers("wt")
            .await
            .unwrap()
            .remove("rust"),
        Some(("cfg".into(), "legacy_t0".into(), 3))
    );

    // Drop trigger -> delta succeeds and atomically migrates to segmented tables.
    conn.execute_batch("DROP TRIGGER reject_migrate;").unwrap();
    let prev = store
        .apply_semantic_delta(delta_req)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(prev, vec![export_in("src/caller.rs", "run")]);
    assert_eq!(store.performance_snapshot().csr_lazy_migrations, 1);

    let legacy_after: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM semantic_csr_snapshots WHERE worktree_id = 'wt' AND lang = 'rust'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let seg_after: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM semantic_csr_segments WHERE worktree_id = 'wt' AND lang = 'rust'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(legacy_after, 0);
    assert_eq!(seg_after, 2);
    drop(conn);
    store.shutdown().await;

    let reopened = StoreHandle::open(&db).unwrap();
    let loaded = reopened
        .load_semantic_index("wt", "rust", "cfg", "seg_t1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.edges.len(), 1);
    assert_eq!(loaded.edges[0].from_symbol, "run_v2");
    assert_eq!(loaded.exports, vec![export_in("src/core.rs", "api")]);
    reopened.shutdown().await;
}
