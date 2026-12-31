use olem_graph::analyze_impact_shared;
use olem_proto::{EdgeKind, EdgeSource, SemanticEdge, SemanticIndexSnapshot};
use olem_store::StoreHandle;
use std::sync::Arc;

#[tokio::test]
async fn persisted_candidates_preserve_full_graph_results() {
    let root = tempfile::tempdir().unwrap();
    let store = StoreHandle::open(":memory:").unwrap();
    let edges = [
        ("mid.rs", "B::mid.", "src/a.rs", "A::run"),
        ("top.rs", "top", "mid.rs", "B::mid"),
        ("other.rs", "other", "other/mid.rs", "B::mid"),
        ("client.rs", "call", "", "A::run"),
        ("impl.rs", "Impl", "trait.rs", "A"),
        ("alt.rs", "alt", "src/a.rs", "A::stop"),
        ("entry.rs", "entry", "alt.rs", "alt."),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (ff, fs, tf, ts))| {
        SemanticEdge::new(
            (ff, fs, i + 1),
            (tf, ts, 1),
            if ff == "impl.rs" {
                EdgeKind::ImplementsTrait
            } else {
                EdgeKind::Calls
            },
            EdgeSource::SyntaxInferred,
            "",
        )
    })
    .collect();
    let full = Arc::new(SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: "wt".into(),
        lang: "rust".into(),
        config_hash: "cfg".into(),
        tree_stamp: "t".into(),
        edges,
        exports: vec![],
    });
    store
        .save_semantic_index_shared(full.clone())
        .await
        .unwrap();
    let mut differences = vec![];
    for (symbol, path, expected) in [
        ("A.run.", "", vec![1, 4, 2]),
        ("A::run", "src/", vec![1, 4, 2]),
        ("run", "", vec![1, 4, 2]),
        ("stop", "", vec![6, 7]),
    ] {
        let paths: Vec<String> = (!path.is_empty())
            .then(|| path.to_owned())
            .into_iter()
            .collect();
        let symbols = vec![symbol.to_owned()];
        let (sub, _) = store
            .query_semantic_impact_subgraph(
                "wt",
                "rust",
                ("cfg", "t"),
                symbols.clone(),
                paths.clone(),
                vec![],
            )
            .await
            .unwrap()
            .unwrap();
        if symbol == "A::run" && path == "src/" {
            assert!(
                !sub.edges
                    .iter()
                    .any(|e| e.to_symbol.contains("stop") || e.from_file == "entry.rs"),
                "directory-scoped symbol query must not expand unrelated directory symbols: {:?}",
                sub.edges
            );
        }
        let analyze = |snap| {
            let r = analyze_impact_shared(root.path(), &[snap], &[], &symbols, &paths, None, None)
                .unwrap();
            (
                r.inferred_edges
                    .into_iter()
                    .map(|e| e.from_line)
                    .collect::<Vec<_>>(),
                r.dynamic_candidates
                    .into_iter()
                    .map(|e| e.from_line)
                    .collect::<Vec<_>>(),
            )
        };
        let reference = analyze(full.clone());
        assert_eq!(reference.0, expected);
        assert_eq!(reference.1, [5]);
        let actual = analyze(Arc::new(sub));
        if actual != reference {
            differences.push((symbol, reference, actual));
        }
    }
    store.shutdown().await;
    assert!(
        differences.is_empty(),
        "(symbol, full, persisted): {differences:?}"
    );
}
