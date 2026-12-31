use olem_graph::analyze_impact_shared;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, ImpactResponse, SegmentedSemanticGraph, SemanticEdge,
    SemanticIndexSnapshot,
};
use std::sync::Arc;

fn def(file: &str, name: &str, line: usize) -> ExportedSymbolSig {
    ExportedSymbolSig {
        file: file.into(),
        symbol: name.into(),
        line,
        kind: "fn".into(),
        signature: format!("{name}()"),
        sig_hash: format!("sig{line}"),
    }
}
fn call(from: &str, line: usize, to: &str, dest: usize) -> SemanticEdge {
    SemanticEdge::new(
        ("flow.ts", from, line),
        ("flow.ts", to, dest),
        EdgeKind::Calls,
        EdgeSource::SyntaxInferred,
        "site",
    )
}
fn fixture() -> SemanticIndexSnapshot {
    SemanticIndexSnapshot {
        parse_issue: None,
        lang: "typescript".into(),
        worktree_id: "wt".into(),
        config_hash: "cfg".into(),
        tree_stamp: "tree".into(),
        exports: vec![
            def("flow.ts", "checkout", 1),
            def("flow.ts", "submit", 10),
            def("flow.ts", "charge", 30),
        ],
        edges: vec![
            call("checkout", 2, "submit", 10),
            call("submit", 12, "charge", 30),
        ],
    }
}
fn analyze(snapshot: &SemanticIndexSnapshot, names: &[&str], check: impl Fn(&ImpactResponse)) {
    let root = tempfile::tempdir().unwrap();
    let symbols = names.iter().copied().map(String::from).collect::<Vec<_>>();
    let graph = SegmentedSemanticGraph::build_and_encode_snapshot(snapshot).0;
    let projected =
        graph.query_impact_subgraph("wt", "typescript", "cfg", "tree", &symbols, &[], &[]);
    for input in [snapshot.clone(), projected] {
        let response = analyze_impact_shared(
            root.path(),
            &[Arc::new(input)],
            &[],
            &symbols,
            &[],
            None,
            None,
        )
        .unwrap();
        check(&response);
    }
}

#[test]
fn multi_symbol_paths_use_only_reported_calls_and_prefer_exact_evidence() {
    let mut snapshot = fixture();
    let mut direct = snapshot.edges[0].clone();
    direct.source = EdgeSource::Scip;
    snapshot.edges.extend([
        direct,
        call("checkout", 3, "submit", 10),
        call("submit", 13, "checkout", 1),
    ]);
    for selectors in [
        &["checkout", "charge"][..],
        &["checkout", "submit", "charge"][..],
    ] {
        analyze(&snapshot, selectors, |r| {
            let path = &r.call_paths[0];
            assert_eq!(
                path.iter()
                    .map(|s| (&*s.edge.to_symbol, s.hop))
                    .collect::<Vec<_>>(),
                [("submit", 1), ("charge", 2)]
            );
            assert_eq!(path[0].edge.source, EdgeSource::Scip);
            assert_eq!(path[0].edge.detail, "site");
            assert_eq!(
                r.call_paths
                    .iter()
                    .filter(|p| p[0].edge.from_symbol == "checkout")
                    .count(),
                1
            );
        });
    }
    analyze(&snapshot, &["charge"], |r| assert!(r.call_paths.is_empty()));
    analyze(&snapshot, &["charge", "flow.ts#charge"], |r| {
        assert!(r.call_paths.is_empty())
    });
}

#[test]
fn paths_do_not_join_ambiguous_names_unresolved_targets_or_non_calls() {
    for (kind, source) in [
        (EdgeKind::Calls, EdgeSource::DynamicCandidate),
        (EdgeKind::Calls, EdgeSource::GitCoChange),
        (EdgeKind::Calls, EdgeSource::SvnCoChange),
        (EdgeKind::References, EdgeSource::Scip),
        (EdgeKind::Imports, EdgeSource::SyntaxInferred),
    ] {
        let mut snapshot = fixture();
        snapshot.edges[0].source = source;
        snapshot.edges[0].kind = kind;
        analyze(&snapshot, &["checkout", "charge"], |r| {
            assert!(r.call_paths.is_empty())
        });
    }
    let mut snapshot = fixture();
    snapshot.exports.push(def("another.ts", "charge", 42));
    analyze(&snapshot, &["checkout", "charge"], |r| {
        assert!(r.call_paths.is_empty())
    });
    analyze(&snapshot, &["checkout", "flow.ts#charge"], |r| {
        assert_eq!(r.call_paths.len(), 1)
    });
    snapshot.edges[0].to_file = "unrelated.ts".into();
    analyze(&snapshot, &["checkout", "flow.ts#charge"], |r| {
        assert!(r.call_paths.is_empty())
    });
    snapshot.edges[0].to_file.clear();
    analyze(&snapshot, &["checkout", "flow.ts#charge"], |r| {
        assert!(r.call_paths.is_empty())
    });
}

#[test]
fn intermediate_overloads_remain_distinct_after_projection() {
    let mut snapshot = fixture();
    snapshot.exports.push(def("flow.ts", "submit", 20));
    snapshot.edges[1].from_line = 22;
    analyze(&snapshot, &["checkout", "charge"], |r| {
        assert!(r.call_paths.is_empty(), "{:?}", r.call_paths)
    });
    snapshot.edges[0].to_line = 20;
    analyze(&snapshot, &["checkout", "charge"], |r| {
        assert_eq!(r.call_paths.len(), 1)
    });
    snapshot.edges[0].to_line = 0;
    snapshot.edges[1].from_line = 0;
    analyze(&snapshot, &["checkout", "charge"], |r| {
        assert!(r.call_paths.is_empty())
    });
}

#[test]
fn paths_join_overlapping_neighborhoods_without_extending_the_impact_walk() {
    let mut snapshot = fixture();
    let names = [
        "start", "first", "second", "third", "fourth", "fifth", "sixth", "finish",
    ];
    snapshot.exports = names
        .iter()
        .enumerate()
        .map(|(i, name)| def("flow.ts", name, 1 + i * 10))
        .collect();
    snapshot.edges = names
        .windows(2)
        .enumerate()
        .map(|(i, n)| call(n[0], 2 + i * 10, n[1], 11 + i * 10))
        .collect();
    analyze(&snapshot, &["start", "finish"], |r| {
        assert!(r.call_paths.is_empty())
    });
    analyze(&snapshot, &["start", "second", "fourth", "sixth"], |r| {
        assert_eq!(r.call_paths.len(), 1);
        assert_eq!(r.call_paths[0].len(), 6);
        assert_eq!(r.call_paths[0][0].edge.from_symbol, "start");
        assert_eq!(r.call_paths[0][5].edge.to_symbol, "sixth");
    });
    analyze(&snapshot, &names, |r| {
        assert_eq!(r.call_paths.len(), 2);
        assert!(r.call_paths.iter().all(|p| p.len() == 6));
    });
    for &dest in &names[2..] {
        snapshot.edges.push(call("start", 3, dest, 0));
    }
    analyze(&snapshot, &names, |r| {
        assert_eq!(r.call_paths.len(), 3);
        assert!(r.call_paths.iter().all(|p| p.len() <= 6));
    });
}
