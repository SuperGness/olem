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
        parse_issue: None,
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
fn scoped_private_endpoint_can_exist_only_in_another_files_calls() {
    let mut incoming = edge("client", 4, "Service.run");
    incoming.from_file = "client.ts".into();
    incoming.to_line = 12;
    let mut unrelated = edge("other", 5, "Service.run");
    unrelated.from_file = "client.ts".into();
    unrelated.to_file = "another.ts".into();
    let g = graph(vec![unrelated, incoming.clone()], vec![]);
    for query in ["flow.ts#run", "flow.ts#Service.run@endpoint"] {
        let result = run(&g, query, CallQuery::default());
        let target = &result.analysis.unwrap().targets[0];
        assert_eq!(target.status, SymbolStatus::Found);
        assert_eq!(target.candidates[0].line, 12);
        let walk = result.traversal.unwrap();
        assert_eq!(walk.edges.len(), 1);
        assert_eq!(walk.edges[0].edge, incoming);
    }
}

#[test]
fn path_scopes_keep_nested_endpoints_and_support_file_only_ids() {
    let mut group = edge("main", 1, "dispatch");
    group.to_file = "src".into();
    let mut nested = edge("main", 2, "dispatch");
    nested.to_file = "src/sub/jobs.ts".into();
    let g = graph(vec![group, nested], vec![]);
    let select = |path: &str| {
        let req = ImpactRequest {
            symbols: vec!["dispatch".into()],
            paths: vec![path.into()],
            calls: Some(CallQuery::default()),
            ..Default::default()
        };
        analyze_calls(std::slice::from_ref(&g), &req)
            .unwrap()
            .analysis
            .unwrap()
            .targets
            .remove(0)
    };
    for path in ["src", "src/"] {
        let matches = select(path);
        assert_eq!(matches.status, SymbolStatus::Ambiguous);
        assert_eq!(matches.candidates.len(), 2);
    }
    let one = select("src/sub/jobs.ts");
    assert_eq!(one.status, SymbolStatus::Found);
    let by_id = run(
        &g,
        "",
        CallQuery {
            symbol_id: Some(one.candidates[0].id.clone()),
            ..Default::default()
        },
    );
    assert_eq!(by_id.traversal.unwrap().edges[0].edge.from_line, 2);
}

#[test]
fn batching_charges_the_visit_budget_in_breadth_first_order() {
    let mut edges = vec![
        edge("start", 1, "first"),
        edge("start", 2, "busy"),
        edge("start", 3, "last"),
        edge("first", 4, "near"),
        edge("last", 5, "far"),
    ];
    edges.extend((6..=16_390).map(|line| edge("busy", line, "other")));
    let g = graph(edges, vec![]);
    let path = |to: &str| {
        run(
            &g,
            "start",
            CallQuery {
                direction: CallDirection::Callees,
                to: Some(to.into()),
                depth: 2,
                ..Default::default()
            },
        )
    };
    let near = path("near");
    assert!(near.analysis.unwrap().scan_complete);
    assert_eq!(near.traversal.unwrap().path_found, Some(true));
    let far = path("far");
    assert_eq!(far.analysis.unwrap().unresolved_reasons, ["visit_limit"]);
    assert_eq!(far.traversal.unwrap().path_found, None);
}

#[test]
fn qualified_sources_preserve_mixed_separators_and_disjoint_runs() {
    for batch in [false, true] {
        let mut edges = vec![edge("start", 1, "域.Service.run")];
        if batch {
            edges.push(edge("start", 2, "Also.run"));
        }
        edges.extend([
            edge(r"域\Service::run", 3, "first"),
            edge(r"域\Service::run", 4, "second"),
            edge("Other.Service.run", 5, "unrelated"),
            edge(r"域\Service::run", 6, "third"),
            edge("Also::run", 7, "fourth"),
        ]);
        let g = graph(edges, vec![def("start", 1, "start()")]);
        let result = run(
            &g,
            "start",
            CallQuery {
                direction: CallDirection::Callees,
                depth: 2,
                ..Default::default()
            },
        );
        let lines: Vec<_> = result
            .traversal
            .unwrap()
            .edges
            .into_iter()
            .map(|s| s.edge.from_line)
            .collect();
        assert_eq!(
            lines,
            if batch {
                vec![1, 2, 3, 4, 6, 7]
            } else {
                vec![1, 3, 4, 6]
            }
        );
    }
}

#[test]
fn same_file_frontier_preserves_overloads_evidence_and_shortest_path_order() {
    let mut first = edge("start", 2, "Api.run");
    first.to_line = 20;
    let mut second = edge("start", 3, "Api.run");
    second.to_line = 10;
    let mut precise = edge("Api::run", 23, "finish");
    precise.source = EdgeSource::Scip;
    let mut inferred = precise.clone();
    inferred.source = EdgeSource::SyntaxInferred;
    let mut dynamic = edge("Worker.run", 32, "finish");
    dynamic.source = EdgeSource::DynamicCandidate;
    let graphs = [
        graph(
            vec![
                first,
                second,
                edge("start", 4, "Worker.run"),
                edge("Api::run", 11, "finish"),
                edge("Other.run", 17, "ignored"),
                inferred,
                dynamic,
            ],
            vec![
                def("start", 1, "start()"),
                def("Api.run", 10, "run()"),
                def("Api.run", 20, "run(i)"),
                def("finish", 40, "finish()"),
            ],
        ),
        graph(vec![precise, edge("Worker::run", 33, "last")], vec![]),
    ];
    let query = |to, limit| {
        analyze_calls(
            &graphs,
            &ImpactRequest {
                symbols: vec!["start".into()],
                calls: Some(CallQuery {
                    direction: CallDirection::Callees,
                    depth: 2,
                    limit,
                    to,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let sites = |walk: &olem_proto::CallTraversal| {
        walk.edges
            .iter()
            .map(|step| step.edge.from_line)
            .collect::<Vec<_>>()
    };
    let complete = query(None, 64).traversal.unwrap();
    assert_eq!(sites(&complete), [2, 3, 4, 23, 11, 33]);
    assert_eq!(complete.edges[3].edge.source, EdgeSource::Scip);
    assert_eq!(complete.candidates.len(), 1);
    assert_eq!(complete.candidates[0].from_line, 32);
    let limited = query(None, 4);
    assert_eq!(sites(&limited.traversal.unwrap()), [2, 3, 4, 23]);
    assert_eq!(
        limited.analysis.unwrap().unresolved_reasons,
        ["result_limit"]
    );
    let path = query(Some("finish".into()), 64).traversal.unwrap();
    assert_eq!(path.path_found, Some(true));
    assert_eq!(sites(&path), [2, 23]);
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
fn path_budget_keeps_the_route_before_source_previews() {
    let names = [
        "checkout",
        "assemble",
        "allocate",
        "authorize",
        "persist",
        "submit",
        "charge",
    ];
    let g = graph(
        names
            .windows(2)
            .enumerate()
            .map(|(i, pair)| edge(pair[0], i + 1, pair[1]))
            .collect(),
        vec![
            def("checkout", 1, "checkout()"),
            def("charge", 7, "charge()"),
        ],
    );
    for compact in [false, true] {
        let query = CallQuery {
            direction: CallDirection::Callees,
            depth: 8,
            to: Some("charge".into()),
            compact,
            include_source: Some(true),
            max_tokens: Some(800),
            ..Default::default()
        };
        let mut report = run(&g, "checkout", query.clone());
        for step in &mut report.traversal.as_mut().unwrap().edges {
            step.source_line = Some("// 订单支付记录".repeat(32));
        }
        let text = report.call_json(usize::MAX, &query).unwrap();
        assert!(text.len() <= 3200);
        let data: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(data["path_found"], true);
        assert_eq!(data["analysis"]["truncated"], true);
        assert_eq!(data["analysis"]["inferred_calls"], 6);
        assert_eq!(
            data["analysis"]["unresolved_reasons"],
            serde_json::json!(["output_budget"])
        );
        let steps = data["edges"].as_array().unwrap();
        assert_eq!(steps.len(), 6);
        for (i, step) in steps.iter().enumerate() {
            assert_eq!(step["hop"], i + 1);
            let dest = if compact {
                &step["to"][0]
            } else {
                &step["to_symbol"]
            };
            assert_eq!(dest, names[i + 1]);
            assert_eq!(step["source"], "syntax_inferred");
        }
        assert!(steps[0]["source_line"].is_string());
        assert!(steps[5].get("source_line").is_none());

        // Set the transport cap to exactly what fits without optional details.
        let bytes_only = CallQuery {
            max_tokens: None,
            ..query.clone()
        };
        let with_previews = |n| {
            let mut answer = run(&g, "checkout", bytes_only.clone());
            for step in answer.traversal.as_mut().unwrap().edges.iter_mut().take(n) {
                step.source_line = Some("\tcall(\"支付\", path\\file);".repeat(10));
            }
            answer
        };
        let mut partial = with_previews(2);
        let analysis = partial.analysis.as_mut().unwrap();
        analysis.truncated = true;
        analysis.incomplete("output_budget");
        let expected = partial.call_json(usize::MAX, &bytes_only).unwrap();
        assert_eq!(
            with_previews(6)
                .call_json(expected.len(), &bytes_only)
                .unwrap(),
            expected
        );

        let mut minimal = run(&g, "checkout", bytes_only.clone());
        let analysis = minimal.analysis.as_mut().unwrap();
        analysis.truncated = true;
        analysis.incomplete("output_budget");
        for target in &mut analysis.targets {
            target.candidates.clear();
        }
        let required = minimal.call_json(usize::MAX, &bytes_only).unwrap();
        let capped = |cap| run(&g, "checkout", bytes_only.clone()).call_json(cap, &bytes_only);
        assert_eq!(capped(required.len()).unwrap(), required);
        let shorter: serde_json::Value =
            serde_json::from_str(&capped(required.len() - 1).unwrap()).unwrap();
        assert_eq!(shorter["edges"].as_array().unwrap().len(), 5);
        assert_eq!(shorter["edges"][4]["hop"], 5);
        assert_eq!(shorter["analysis"]["inferred_calls"], 6);
        assert!(capped(1).unwrap_err().to_string().contains("output budget"));
    }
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
        analysis: Some(olem_proto::CallAnalysis {
            scan_complete: true,
            ..Default::default()
        }),
        test_search: Some(olem_proto::TestSearch {
            max_caller_hops: 2,
            incomplete_files: 0,
            walk_failed: false,
            no_search_terms: false,
        }),
        affected_tests: paths.iter().map(|p| p.to_string()).collect(),
        inferred_edges: rows,
        co_changes: ["z.test.ts", "history.test.ts"]
            .into_iter()
            .map(|p| olem_proto::CoChangeMatch {
                source: olem_proto::EdgeSource::GitCoChange,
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
    let report = |expand, limit| {
        serde_json::from_str::<serde_json::Value>(
            &olem_graph::related_tests(&response, expand, limit).unwrap(),
        )
        .unwrap()
    };
    let summary = report(false, None);
    assert_eq!(summary["test_search"]["status"], "candidates_found");
    assert_eq!(summary["test_search"]["coverage_measured"], false);
    assert_eq!(summary["omitted_by_filter"], 2);
    assert_eq!(summary["omitted_by_limit"], 0);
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
    let limited = report(false, Some(1));
    assert_eq!(limited["omitted_by_filter"], 2);
    assert_eq!(limited["omitted_by_limit"], 2);
    assert_eq!(limited["omitted"], 4);
    let hidden = report(true, Some(0));
    assert_eq!(hidden["test_search"]["status"], "candidates_hidden");
    assert_eq!(hidden["omitted_by_filter"], 0);
    assert_eq!(hidden["omitted_by_limit"], 5);
    let all = report(true, None);
    assert!(summary["tests"][0].get("evidence").is_none());
    assert_eq!(all["tests"][0]["evidence"][2]["confidence"], 0.75);
    assert_eq!(all["tests"][1]["evidence"][0]["reason"], "indirect");
    assert_eq!(all["tests"][3]["path"], "history.test.ts");
    assert_eq!(all["tests"][4]["path"], "a.test.ts");
}

#[test]
fn test_discovery_distinguishes_empty_ambiguous_and_partially_parsed_results() {
    let report = |files: &[(&str, &[u8])], target: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("flow.ts"), "export function charge() {}\n").unwrap();
        for (name, data) in files {
            std::fs::write(dir.path().join(name), data).unwrap();
        }
        let snapshot = olem_graph::index_typescript_worktree(dir.path(), "wt").unwrap();
        let response = olem_graph::analyze_impact_shared(
            dir.path(),
            &[Arc::new(snapshot)],
            &[],
            &[target.into()],
            &[],
            None,
            None,
        )
        .unwrap();
        serde_json::from_str::<serde_json::Value>(
            &olem_graph::related_tests(&response, false, None).unwrap(),
        )
        .unwrap()
    };
    let clean = report(&[], "flow.ts#charge");
    let search = &clean["test_search"];
    assert_eq!(search["status"], "no_candidates_in_scope", "{clean}");
    assert_eq!(search["max_caller_hops"], 2);
    assert_eq!(search["scope_limited"], true);
    assert_eq!(search["complete"], true);
    let missing = report(&[], "absent");
    assert_eq!(missing["test_search"]["status"], "inconclusive");
    let ambiguous = report(&[("other.ts", b"export function charge() {}\n")], "charge");
    assert_eq!(ambiguous["test_search"]["status"], "inconclusive");
    let broken = report(
        &[("broken.test.ts", b"// charge\nfunction unclosed(\n")],
        "charge",
    );
    assert_eq!(broken["test_search"]["status"], "inconclusive", "{broken}");
    assert_eq!(broken["test_search"]["incomplete_files"], 1);
    let mixed = report(
        &[
            ("broken.test.ts", b"// charge\nfunction unclosed(\n"),
            (
                "good.test.ts",
                b"import {charge} from './flow';\nexport function check() { charge(); }\n",
            ),
        ],
        "charge",
    );
    assert_eq!(
        mixed["test_search"]["status"], "candidates_found",
        "{mixed}"
    );
    assert_eq!(mixed["test_search"]["complete"], false);
    assert_eq!(mixed["tests"][0]["path"], "good.test.ts");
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

#[path = "call_queries/deep.rs"]
mod deep;
#[path = "call_queries/pagination.rs"]
mod pagination;

#[test]
fn query_calls_validates_missing_query_and_degrades_deleted_source() {
    let dir = tempfile::tempdir().unwrap();
    let g = graph(
        vec![edge("caller", 1, "callee")],
        vec![def("callee", 1, "fn callee()")],
    );
    let freshness = olem_graph::IndexFreshness::default();
    let missing_calls = ImpactRequest {
        symbols: vec!["callee".into()],
        calls: None,
        ..Default::default()
    };
    assert!(
        olem_graph::calls::query_calls(
            dir.path(),
            vec![Arc::clone(&g)],
            &missing_calls,
            &freshness,
            |s| (s.to_owned(), 0),
        )
        .is_err()
    );

    let detailed = ImpactRequest {
        symbols: vec!["callee".into()],
        calls: Some(CallQuery {
            direction: CallDirection::Callers,
            depth: 1,
            include_source: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    let resp = olem_graph::calls::query_calls(dir.path(), vec![g], &detailed, &freshness, |s| {
        (s.to_owned(), 0)
    })
    .unwrap();
    let analysis = resp.analysis.unwrap();
    assert!(!analysis.scan_complete);
    assert!(
        analysis
            .unresolved_reasons
            .iter()
            .any(|r| r == "source_unavailable"),
        "{analysis:?}"
    );
}

#[test]
fn query_calls_degrades_non_regular_source_preview_instead_of_failing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("flow.ts")).unwrap();
    let g = graph(
        vec![edge("caller", 1, "callee")],
        vec![def("callee", 1, "fn callee()")],
    );
    let detailed = ImpactRequest {
        symbols: vec!["callee".into()],
        calls: Some(CallQuery {
            direction: CallDirection::Callers,
            depth: 1,
            include_source: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    let resp = olem_graph::calls::query_calls(
        dir.path(),
        vec![g],
        &detailed,
        &olem_graph::IndexFreshness::default(),
        |s| (s.to_owned(), 0),
    )
    .unwrap();
    let analysis = resp.analysis.unwrap();
    assert!(!analysis.scan_complete);
    assert!(
        analysis
            .unresolved_reasons
            .iter()
            .any(|r| r == "source_unavailable"),
        "{analysis:?}"
    );
}
