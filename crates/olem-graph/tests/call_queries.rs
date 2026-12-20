use olem_graph::calls::analyze_calls;
use olem_proto::{
    CallDirection, CallQuery, EdgeKind, EdgeSource, ExportedSymbolSig, ImpactRequest,
    ImpactResponse, SegmentedSemanticGraph, SemanticEdge, SemanticIndexSnapshot, SymbolStatus,
};
use std::sync::Arc;

fn edge(from: &str, line: usize, to: &str) -> SemanticEdge {
    SemanticEdge::new(
        ("flow.ts", from, line),
        ("flow.ts", to, 1),
        EdgeKind::Calls,
        EdgeSource::SyntaxInferred,
        "",
    )
}
fn def(name: &str, line: usize, signature: &str) -> ExportedSymbolSig {
    ExportedSymbolSig {
        file: "flow.ts".into(),
        symbol: name.into(),
        kind: "method".into(),
        signature: signature.into(),
        sig_hash: signature.into(),
        line,
    }
}
fn graph(edges: Vec<SemanticEdge>, exports: Vec<ExportedSymbolSig>) -> Arc<SegmentedSemanticGraph> {
    let snap = SemanticIndexSnapshot {
        worktree_id: "wt".into(),
        lang: "typescript".into(),
        config_hash: "cfg".into(),
        tree_stamp: "src".into(),
        edges,
        exports,
    };
    Arc::new(SegmentedSemanticGraph::build_and_encode_snapshot(&snap).0)
}
fn run(graph: &Arc<SegmentedSemanticGraph>, name: &str, q: CallQuery) -> ImpactResponse {
    let request = ImpactRequest {
        symbols: (!name.is_empty())
            .then(|| name.into())
            .into_iter()
            .collect(),
        calls: Some(q),
        ..Default::default()
    };
    analyze_calls(std::slice::from_ref(graph), &request).unwrap()
}

#[test]
fn private_method_accepts_plain_scoped_and_exact_names() {
    let g = graph(
        vec![edge("start", 3, "Service.#pay")],
        vec![def("Service.#pay", 1, "sig")],
    );
    for query in [
        "Service.#pay",
        "flow.ts#Service.#pay",
        "flow.ts#Service.#pay@1:sig",
    ] {
        let result = run(&g, query, CallQuery::default());
        assert_eq!(
            result.analysis.unwrap().targets[0].status,
            SymbolStatus::Found,
            "{query}"
        );
        assert_eq!(result.traversal.unwrap().edges.len(), 1, "{query}");
    }
}

#[test]
fn call_path_accepts_returned_definition_and_endpoint_ids_as_names() {
    let g = graph(
        vec![edge("start", 3, "private")],
        vec![def("start", 1, "start()")],
    );
    let id = |symbol| {
        run(&g, symbol, CallQuery::default())
            .analysis
            .unwrap()
            .targets[0]
            .candidates[0]
            .id
            .clone()
    };
    let start = id("start");
    let private = id("private");
    assert_eq!(private, "flow.ts#private@endpoint");
    let selected = run(&g, &private, CallQuery::default());
    assert_eq!(selected.traversal.unwrap().edges.len(), 1);
    let path = run(
        &g,
        &start,
        CallQuery {
            direction: CallDirection::Callees,
            to: Some(private),
            ..Default::default()
        },
    );
    assert_eq!(path.traversal.unwrap().path_found, Some(true));
}

#[test]
fn direct_and_dynamic_calls_on_one_line_preserve_both_kinds_of_evidence() {
    let direct = edge("A", 2, "B");
    let mut candidate = direct.clone();
    candidate.source = EdgeSource::DynamicCandidate;
    let g = graph(vec![direct, candidate], vec![def("B", 1, "fn B()")]);
    let result = run(&g, "B", CallQuery::default());
    let analysis = result.analysis.unwrap();
    assert_eq!(analysis.inferred_calls, 1);
    assert_eq!(analysis.unresolved_candidates, 1);
    assert!(!analysis.scan_complete);
    let walk = result.traversal.unwrap();
    assert_eq!(walk.edges.len(), 1);
    assert_eq!(walk.candidates.len(), 1);
}

#[test]
fn compact_budget_preserves_counts_and_keeps_references_out_of_the_walk() {
    let mut edges = (2..42).map(|line| edge("A", line, "B")).collect::<Vec<_>>();
    let mut reference = edge("A", 42, "C");
    reference.kind = EdgeKind::References;
    edges.extend([reference, edge("C", 43, "D")]);
    let g = graph(edges, vec![def("A", 1, "fn A()")]);
    let mut query = CallQuery {
        direction: CallDirection::Callees,
        depth: 3,
        include_references: true,
        compact: true,
        ..Default::default()
    };
    let mut report = run(&g, "A", query.clone());
    let full = report.call_json(usize::MAX, &CallQuery::default()).unwrap();
    let brief = report.call_json(usize::MAX, &query).unwrap();
    assert!(brief.len() < full.len());
    let data: serde_json::Value = serde_json::from_str(&brief).unwrap();
    assert_eq!(data["analysis"]["inferred_calls"], 40);
    assert_eq!(data["analysis"]["references"], 1);
    assert_eq!(data["references"][0]["to_symbol"], "C");
    assert_eq!(data["edges"].as_array().unwrap().len(), 40);
    query.max_tokens = Some(240);
    let capped = report.call_json(usize::MAX, &query).unwrap();
    assert!(capped.len() <= 960);
    let data: serde_json::Value = serde_json::from_str(&capped).unwrap();
    assert_eq!(data["analysis"]["inferred_calls"], 40);
    assert_eq!(data["analysis"]["truncated"], true);
    assert_eq!(data["analysis"]["unresolved_reasons"][0], "output_budget");
}

#[test]
fn recommendations_merge_evidence_and_count_hidden_tests_once() {
    let paths = ["z.test.ts", "b.test.ts", "c.test.ts", "a.test.ts"];
    let mut rows = Vec::new();
    for (source, kind, detail) in [
        (0, EdgeKind::Calls, "hop1"),
        (0, EdgeKind::Imports, "hop1"),
        (1, EdgeKind::Calls, "hop2"),
        (2, EdgeKind::Imports, ""),
    ] {
        let mut e = edge("case", 1, "B");
        e.from_file = paths[source].into();
        e.kind = kind;
        e.detail = detail.into();
        rows.push(e);
    }
    let response = ImpactResponse {
        affected_tests: paths.iter().map(|p| p.to_string()).collect(),
        inferred_edges: rows,
        co_changes: ["z.test.ts", "history.test.ts"]
            .into_iter()
            .map(|p| olem_proto::CoChangeMatch {
                target_file: "flow.ts".into(),
                co_file: p.into(),
                support: 3,
                total_target_commits: 4,
                confidence: 0.75,
                examples: vec![],
            })
            .collect(),
        ..Default::default()
    };
    let report = |expand| {
        serde_json::from_str::<serde_json::Value>(
            &olem_graph::related_tests(&response, expand, None).unwrap(),
        )
        .unwrap()
    };
    let summary = report(false);
    assert_eq!(summary["total"], 5);
    assert_eq!(summary["omitted"], 2);
    assert_eq!(
        summary["counts"],
        serde_json::json!({"direct":1,"indirect":1,"dependency":1,"co_change":1,"lexical":1})
    );
    assert_eq!(
        summary["tests"][0]["reasons"],
        serde_json::json!(["direct", "dependency", "co_change"])
    );
    let all = report(true);
    assert!(summary["tests"][0].get("evidence").is_none());
    assert_eq!(all["tests"][0]["evidence"][2]["confidence"], 0.75);
    assert_eq!(all["tests"][1]["evidence"][0]["reason"], "indirect");
    assert_eq!(all["tests"][3]["path"], "history.test.ts");
    assert_eq!(all["tests"][4]["path"], "a.test.ts");
}

#[test]
fn shortest_path_is_directed_and_ignores_imports_references_and_candidates() {
    let mut edges = vec![
        edge("A", 1, "B"),
        edge("B", 2, "C"),
        edge("C", 3, "D"),
        edge("A", 4, "X"),
        edge("X", 5, "D"),
        edge("C", 6, "A"),
    ];
    for kind in [
        EdgeKind::Imports,
        EdgeKind::References,
        EdgeKind::TypeRef,
        EdgeKind::ReExports,
    ] {
        let mut other = edge("A", 7, "D");
        other.kind = kind;
        edges.push(other);
    }
    let mut uncertain = edge("A", 8, "D");
    uncertain.source = EdgeSource::DynamicCandidate;
    edges.push(uncertain);
    let g = graph(edges, vec![]);
    let query = CallQuery {
        direction: CallDirection::Callees,
        depth: 8,
        to: Some("D".into()),
        ..Default::default()
    };
    let got = run(&g, "A", query.clone());
    let walk = got.traversal.unwrap();
    assert_eq!(walk.path_found, Some(true));
    assert_eq!(walk.candidates.len(), 1);
    assert_eq!(
        walk.edges
            .iter()
            .map(|s| (
                s.hop,
                s.edge.from_symbol.as_str(),
                s.edge.to_symbol.as_str()
            ))
            .collect::<Vec<_>>(),
        [(1, "A", "X"), (2, "X", "D")]
    );
    let limited = run(
        &g,
        "A",
        CallQuery {
            depth: 1,
            ..query.clone()
        },
    );
    assert_eq!(limited.traversal.unwrap().path_found, None);
    assert!(
        limited
            .analysis
            .unwrap()
            .unresolved_reasons
            .contains(&"depth_limit".to_owned())
    );
    let reversed = run(
        &g,
        "D",
        CallQuery {
            to: Some("A".into()),
            ..query
        },
    );
    assert_eq!(reversed.traversal.unwrap().path_found, Some(false));
}

#[test]
fn unknown_targets_are_candidates_even_when_the_definition_is_scoped() {
    let mut unresolved = edge("worker", 2, "send");
    unresolved.to_file.clear();
    unresolved.to_line = 0;
    let g = graph(
        vec![unresolved, edge("upstream", 3, "worker")],
        vec![def("send", 1, "send()")],
    );
    let response = run(
        &g,
        "send",
        CallQuery {
            depth: 3,
            ..Default::default()
        },
    );
    let analysis = response.analysis.unwrap();
    assert_eq!(analysis.unresolved_candidates, 1);
    assert!(!analysis.scan_complete);
    let traversal = response.traversal.unwrap();
    assert!(traversal.edges.is_empty());
    assert_eq!(traversal.candidates[0].from_symbol, "worker");
}

#[test]
fn both_directions_report_direct_sites_before_deeper_paths_even_in_cycles() {
    let g = graph(
        vec![
            edge("A", 1, "B"),
            edge("B", 2, "A"),
            edge("C", 3, "B"),
            edge("D", 4, "A"),
        ],
        vec![],
    );
    let q = CallQuery {
        direction: CallDirection::Both,
        depth: 3,
        ..Default::default()
    };
    let all = run(&g, "A", q.clone()).traversal.unwrap().edges;
    let sites = |steps: &[olem_proto::CallStep]| {
        steps
            .iter()
            .map(|s| (s.edge.from_line, s.hop))
            .collect::<Vec<_>>()
    };
    assert_eq!(sites(&all), [(2, 1), (4, 1), (1, 1), (3, 2)]);
    let capped = run(&g, "A", CallQuery { limit: 3, ..q });
    assert!(capped.analysis.unwrap().truncated);
    assert_eq!(
        sites(&capped.traversal.unwrap().edges),
        [(2, 1), (4, 1), (1, 1)]
    );
}

#[test]
fn both_directions_are_independent_and_cycles_are_bounded() {
    let g = graph(
        vec![
            edge("A", 1, "B"),
            edge("B", 2, "C"),
            edge("C", 3, "D"),
            edge("Z", 4, "C"),
            edge("D", 5, "C"),
        ],
        vec![],
    );
    let query = CallQuery {
        direction: CallDirection::Both,
        depth: 16,
        ..Default::default()
    };
    let report = run(&g, "B", query.clone());
    let mut lines = report
        .traversal
        .unwrap()
        .edges
        .into_iter()
        .map(|s| s.edge.from_line)
        .collect::<Vec<_>>();
    lines.sort();
    assert_eq!(lines, [1, 2, 3, 5]);
    let limited = run(&g, "B", CallQuery { limit: 1, ..query });
    assert_eq!(limited.traversal.unwrap().edges.len(), 1);
    let a = limited.analysis.unwrap();
    assert!(a.truncated && !a.scan_complete);
    assert!(a.unresolved_reasons.contains(&"result_limit".to_owned()));
}

#[test]
fn same_line_java_calls_keep_overloads_through_both_index_formats() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Demo.java"),
        r#"class Demo {
    public void act() { act(1); }
    public void act(int id) {}
    public void start() { act(); act(1); act(); }
}
"#,
    )
    .unwrap();
    let snap = olem_graph::index_java_worktree(dir.path(), "test").unwrap();
    let csr = olem_proto::CsrSemanticGraph::from_snapshots([&snap]);
    for g in [
        SegmentedSemanticGraph::from_legacy_csr(&csr),
        SegmentedSemanticGraph::build_and_encode_snapshot(&snap).0,
    ] {
        let g = Arc::new(g);
        let downstream = run(
            &g,
            "Demo.start",
            CallQuery {
                direction: CallDirection::Callees,
                ..Default::default()
            },
        );
        let lines: Vec<_> = downstream
            .traversal
            .unwrap()
            .edges
            .into_iter()
            .map(|step| step.edge.to_line)
            .collect();
        assert_eq!(lines, [2, 3]);
        let upstream = run(
            &g,
            "Demo.act",
            CallQuery {
                signature: Some("public void act(int id)".into()),
                ..Default::default()
            },
        );
        let lines: Vec<_> = upstream
            .traversal
            .unwrap()
            .edges
            .into_iter()
            .map(|step| step.edge.from_line)
            .collect();
        assert_eq!(lines, [2, 4]);
    }
}

#[test]
fn id_and_signature_select_one_overload_in_both_directions() {
    let mut incoming = edge("external", 1, "Thing.process");
    incoming.to_line = 10;
    let mut other = edge("different", 2, "Thing.process");
    other.to_line = 20;
    let g = graph(
        vec![
            incoming,
            other,
            edge("Thing.process", 11, "one"),
            edge("Thing.process", 21, "two"),
        ],
        vec![
            def("Thing.process", 10, "process(int)"),
            def("Thing.process", 20, "process(String)"),
        ],
    );
    let query = CallQuery {
        direction: CallDirection::Both,
        ..Default::default()
    };
    let got = run(&g, "process", query.clone());
    let a = got.analysis.unwrap();
    assert_eq!(a.targets[0].status, SymbolStatus::Ambiguous);
    assert!(got.traversal.unwrap().edges.is_empty());
    let id = a.targets[0].candidates[1].id.clone();
    let selected = run(
        &g,
        "",
        CallQuery {
            symbol_id: Some(id),
            ..query.clone()
        },
    );
    assert_eq!(
        selected
            .traversal
            .unwrap()
            .edges
            .iter()
            .map(|s| s.edge.from_line)
            .collect::<Vec<_>>(),
        [2, 21]
    );
    let selected = run(
        &g,
        "Thing::process",
        CallQuery {
            signature: Some("process(int)".into()),
            ..query
        },
    );
    assert_eq!(
        selected
            .traversal
            .unwrap()
            .edges
            .iter()
            .map(|s| s.edge.from_line)
            .collect::<Vec<_>>(),
        [1, 11]
    );
}

#[test]
fn traversal_filters_and_output_budget_are_explicit() {
    let mut edges = vec![];
    for (i, file) in [
        "src/a.ts",
        "src/b.ts",
        "src/a.test.ts",
        "src/generated/g.ts",
        "src/vendor/d.ts",
        "other/c.ts",
    ]
    .iter()
    .enumerate()
    {
        let mut e = edge("caller", i + 1, "target");
        e.from_file = file.to_string();
        edges.push(e);
    }
    let g = graph(edges, vec![def("target", 1, "target()")]);
    let mut got = run(
        &g,
        "target",
        CallQuery {
            include_tests: false,
            include_dependencies: false,
            include_generated: false,
            ..Default::default()
        },
    );
    assert_eq!(got.traversal.as_ref().unwrap().edges.len(), 3);
    assert!(got.analysis.as_ref().unwrap().scope_limited);
    let cap = got
        .call_json(usize::MAX, &CallQuery::default())
        .unwrap()
        .len()
        - 10;
    let text = got.call_json(cap, &CallQuery::default()).unwrap();
    let bounded: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(text.len() <= cap);
    assert_eq!(bounded["analysis"]["truncated"], true);
    let limited = run(
        &g,
        "target",
        CallQuery {
            scope: vec!["flow.ts".into(), "src/a.ts".into()],
            ..Default::default()
        },
    );
    assert_eq!(limited.traversal.unwrap().edges.len(), 1);
}
