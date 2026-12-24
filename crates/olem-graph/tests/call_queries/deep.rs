use super::*;

fn layered_graphs(noise: usize) -> [Arc<SegmentedSemanticGraph>; 2] {
    let mut entry = edge("route", 2, "Api.域.run");
    entry.to_line = 10;
    let mut reference = edge(r"Api\域::run", 12, "reference");
    reference.kind = EdgeKind::References;
    let mut candidate = edge("Api.域.run", 13, "dynamic");
    candidate.source = EdgeSource::DynamicCandidate;
    let mut first = vec![
        edge("start", 1, "route"),
        entry,
        edge("Api::域::run", 14, "right"),
        // Same bucket as Api.域.run, but a single colon is not a namespace separator.
        edge("Api:域:run", 9, "finish"),
        reference,
        candidate,
        edge(r"Api\域::run", 11, "left"),
        edge("Api::域::run", 21, "finish"), // other overload
        edge("right", 31, "join"),
        edge("tail", 50, "finish"),
    ];
    let mut second = Vec::new();
    for i in 0..noise {
        let unrelated = edge(&format!("Other{i}.run"), i + 100, "ignored");
        first.push(unrelated.clone());
        second.push(unrelated);
    }
    let mut precise = edge(r"Api\域::run", 11, "left");
    precise.source = EdgeSource::Scip;
    second.extend([
        precise,
        edge("left", 30, "join"),
        edge("join", 40, "tail"),
        edge("join", 41, "start"),
    ]);
    let exports = vec![
        def("start", 1, "start()"),
        def("Api.域.run", 10, "run()"),
        def("Api.域.run", 20, "run(i)"),
        def("finish", 60, "finish()"),
    ];
    [graph(first, exports), graph(second, vec![])]
}

#[test]
fn deep_lookup_preserves_aliases_overloads_and_the_first_shortest_path_across_graphs() {
    let query = |noise| {
        analyze_calls(
            &layered_graphs(noise),
            &ImpactRequest {
                symbols: vec!["start".into()],
                calls: Some(CallQuery {
                    direction: CallDirection::Callees,
                    depth: 16,
                    include_references: true,
                    to: Some("finish".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let small = query(0);
    let large = query(256);
    let walk = large.traversal.as_ref().unwrap();
    assert_eq!(walk.path_found, Some(true));
    assert_eq!(
        walk.edges
            .iter()
            .map(|s| s.edge.from_line)
            .collect::<Vec<_>>(),
        [1, 2, 11, 30, 40, 50]
    );
    assert_eq!(walk.edges[2].edge.source, EdgeSource::Scip);
    assert_eq!(walk.references[0].edge.from_line, 12);
    assert_eq!(walk.candidates[0].from_line, 13);
    assert_eq!(
        serde_json::to_value((&small.analysis, &small.traversal)).unwrap(),
        serde_json::to_value((&large.analysis, &large.traversal)).unwrap()
    );
}

#[test]
fn alternating_rust_segments_resume_over_sixteen_hops_without_duplicates() {
    let file = |i: usize| format!("src/layer_{}.rs", i % 2);
    let mut edges = Vec::new();
    for i in 0..16 {
        edges.push(SemanticEdge::new(
            (file(i), format!("crate::Service{i}::run"), i + 1),
            (file(i + 1), format!("Service{}.run", i + 1), i + 2),
            EdgeKind::Calls,
            EdgeSource::SyntaxInferred,
            "",
        ));
    }
    for i in 0..256 {
        edges.push(SemanticEdge::new(
            (file(i), format!("crate::Other{i}::run"), 100 + i),
            (file(i), "other", 1),
            EdgeKind::Calls,
            EdgeSource::SyntaxInferred,
            "",
        ));
    }
    let mut start = def("crate::Service0::run", 1, "run()");
    start.file = file(0);
    let g = graph(edges, vec![start]);
    let mut q = CallQuery {
        direction: CallDirection::Callees,
        depth: 16,
        limit: 3,
        include_total: true,
        ..Default::default()
    };
    let mut sites = Vec::new();
    for _ in 0..6 {
        let walk = run(&g, "Service0.run", q.clone()).traversal.unwrap();
        assert_eq!(walk.page.as_ref().unwrap().total, Some(16));
        sites.extend(walk.edges.iter().map(|s| (s.hop, s.edge.from_line)));
        q.cursor = walk.next_cursor();
        if q.cursor.is_none() {
            break;
        }
    }
    assert!(q.cursor.is_none());
    assert!(sites.into_iter().eq((1..=16).map(|i| (i, i))));
}

#[test]
fn plain_rust_names_match_the_crate_root_but_not_methods_with_the_same_tail() {
    let mut def = def("run", 1, "fn run()");
    def.file = "src/lib.rs".into();
    let edges = ["crate::A::run", "crate::run", "B.run", "run", r"C\run"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| {
            SemanticEdge::new(
                ("src/lib.rs", name, i + 1),
                ("src/lib.rs", "sink", 10),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            )
        })
        .collect();
    let g = graph(edges, vec![def]);
    let q = CallQuery {
        direction: CallDirection::Callees,
        depth: 16,
        ..Default::default()
    };
    let walk = run(&g, "run", q).traversal.unwrap();
    assert_eq!(
        walk.edges
            .iter()
            .map(|s| s.edge.from_line)
            .collect::<Vec<_>>(),
        [2, 4]
    );
}

#[test]
fn disjoint_runs_spend_the_visit_budget_in_row_order_before_sorting() {
    let mut edges = vec![
        edge("start", 1, "route"),
        edge("route", 3, "Q.push"),
        edge("Q::push", 99, "early"),
    ];
    // Distinct sites survive the semantic index's duplicate-edge elimination.
    edges.extend((0..16_381).map(|i| edge("Q.push", 100 + i, "sink")));
    // This would sort first by line, but the visit budget has already run out.
    edges.push(edge("Q::push", 2, "late"));
    let g = graph(
        edges,
        vec![
            def("start", 1, "start()"),
            def("late", 1, "late()"),
            def("early", 1, "early()"),
        ],
    );
    for (target, found) in [("early", Some(true)), ("late", None)] {
        let result = run(
            &g,
            "start",
            CallQuery {
                direction: CallDirection::Callees,
                depth: 16,
                to: Some(target.into()),
                ..Default::default()
            },
        );
        assert_eq!(result.analysis.unwrap().unresolved_reasons, ["visit_limit"]);
        assert_eq!(result.traversal.unwrap().path_found, found);
    }
}
