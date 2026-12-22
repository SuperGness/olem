use super::*;
use serde_json::Value;

fn render(g: &Arc<SegmentedSemanticGraph>, q: &CallQuery, cap: usize) -> Value {
    let mut response = run(g, "target", q.clone());
    let json = response.call_json(cap, q).unwrap();
    assert!(json.len() <= cap);
    let page: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(page["returned"], page["edges"].as_array().unwrap().len());
    assert_eq!(page["has_more"], page.get("next_cursor").is_some());
    assert!(page.get("page").is_none());
    page
}

#[test]
fn callers_resume_beyond_512_with_different_page_sizes_and_optional_totals() {
    let mut edges = (1..=608)
        .rev()
        .map(|n| edge("caller", n, "target"))
        .collect::<Vec<_>>();
    let mut test = edge("test", 8, "target");
    test.from_file = "tests/spec.ts".into();
    edges.push(test);
    let g = graph(edges, vec![def("target", 1, "target()")]);
    let mut q = CallQuery {
        limit: 512,
        include_tests: false,
        ..Default::default()
    };
    let mut lines = vec![];
    for (i, limit) in [512, 64, 32].into_iter().enumerate() {
        q.limit = limit;
        q.include_total = i == 1;
        q.compact = i != 0;
        let page = render(&g, &q, usize::MAX);
        assert_eq!(page["returned"], limit);
        assert_eq!(page["has_more"], i < 2);
        assert_eq!(page["total"].as_u64(), q.include_total.then_some(608));
        assert_eq!(page["analysis"]["truncated"], i < 2);
        for item in page["edges"].as_array().unwrap() {
            let line = if q.compact {
                &item["from"][2]
            } else {
                &item["from_line"]
            };
            lines.push(line.as_u64().unwrap());
        }
        if i == 1 {
            assert_eq!(page, render(&g, &q, usize::MAX));
        }
        q.cursor = page["next_cursor"].as_str().map(str::to_owned);
    }
    assert!(lines.into_iter().eq(1..=608));
}

#[test]
fn changing_total_and_budget_keeps_late_references_in_order() {
    let mut edges = (1..=600)
        .map(|n| edge("caller", n, "target"))
        .collect::<Vec<_>>();
    for line in 601..=603 {
        let mut reference = edge("caller", line, "target");
        reference.kind = EdgeKind::References;
        edges.push(reference);
    }
    let g = graph(edges, vec![def("target", 1, "target()")]);
    let mut q = CallQuery {
        limit: 1,
        include_total: true,
        include_references: true,
        ..Default::default()
    };
    let mut calls = Vec::new();
    let mut references = Vec::new();
    for (i, limit) in [1, 50, 512, 512].into_iter().enumerate() {
        q.limit = limit;
        q.include_total = i == 0;
        let page = render(&g, &q, usize::MAX);
        assert_eq!(page["has_more"], i < 3);
        calls.extend(
            page["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["from_line"].as_u64().unwrap()),
        );
        if let Some(rows) = page["references"].as_array() {
            references.extend(rows.iter().map(|e| e["from_line"].as_u64().unwrap()));
        }
        q.cursor = page["next_cursor"].as_str().map(str::to_owned);
    }
    assert!(calls.into_iter().eq(1..=600));
    assert!(references.into_iter().eq(601..=603));
}

#[test]
fn concatenated_pages_preserve_bfs_cycles_ties_and_all_three_streams() {
    let mut edges = vec![
        edge("target", 1, "A"),
        edge("A", 2, "target"),
        edge("B", 2, "target"),
        edge("B", 3, "A"),
        edge("C", 4, "B"),
        edge("target", 5, "C"),
    ];
    for line in 6..20 {
        let mut item = edge("target", line, "A");
        match line % 3 {
            0 => item.kind = EdgeKind::References,
            1 => item.source = EdgeSource::DynamicCandidate,
            _ => {}
        }
        edges.push(item);
    }
    let g = graph(edges, vec![def("target", 1, "target()")]);
    for direction in [
        CallDirection::Callers,
        CallDirection::Callees,
        CallDirection::Both,
    ] {
        for (limit, cap, tokens) in [
            (1, usize::MAX, None),
            (64, 1100, None),
            (64, usize::MAX, Some(360)),
        ] {
            let mut q = CallQuery {
                direction,
                depth: 4,
                include_references: true,
                compact: tokens.is_some(),
                ..Default::default()
            };
            let all = render(&g, &q, usize::MAX);
            let fields = ["edges", "references", "candidates"];
            let mut joined = fields.map(|_| Vec::<Value>::new());
            q.max_tokens = tokens;
            q.limit = limit;
            for i in 0..=20 {
                let page = render(&g, &q, cap);
                for (field, rows) in fields.iter().zip(&mut joined) {
                    if let Some(items) = page[field].as_array() {
                        rows.extend_from_slice(items);
                    }
                }
                if page["has_more"] == false {
                    break;
                }
                assert!(i < 20, "cursor did not terminate");
                let cursor = page["next_cursor"].as_str().unwrap();
                assert_ne!(Some(cursor), q.cursor.as_deref());
                q.cursor = Some(cursor.into());
            }
            for (field, rows) in fields.iter().zip(joined) {
                assert_eq!(
                    rows,
                    all[field].as_array().cloned().unwrap_or_default(),
                    "{field} {direction:?}"
                );
            }
        }
    }
}

#[test]
fn cursor_rejects_another_query_an_edited_graph_and_malformed_positions() {
    let g = graph(vec![edge("a", 1, "target"), edge("b", 2, "target")], vec![]);
    let mut q = CallQuery {
        limit: 1,
        ..Default::default()
    };
    let first = render(&g, &q, usize::MAX);
    let token = first["next_cursor"].as_str().unwrap();
    q.cursor = Some(token.into());
    let rejects = |g: &Arc<SegmentedSemanticGraph>, name: &str, query: CallQuery| {
        let req = ImpactRequest {
            symbols: vec![name.into()],
            calls: Some(query),
            ..Default::default()
        };
        let err = analyze_calls(std::slice::from_ref(g), &req).unwrap_err();
        assert!(err.to_string().contains("cursor"), "{err}");
    };
    rejects(&g, "a", q.clone());
    rejects(
        &g,
        "target",
        CallQuery {
            depth: 2,
            ..q.clone()
        },
    );
    rejects(
        &g,
        "target",
        CallQuery {
            include_tests: false,
            ..q.clone()
        },
    );
    rejects(
        &g,
        "target",
        CallQuery {
            direction: CallDirection::Callees,
            to: Some("a".into()),
            ..q.clone()
        },
    );
    for bad in [
        "".to_owned(),
        "bad".to_owned(),
        format!("{token}0"),
        token.replacen('1', "2", 1),
    ] {
        rejects(
            &g,
            "target",
            CallQuery {
                cursor: Some(bad),
                ..q.clone()
            },
        );
    }
    let edited = graph(vec![edge("x", 1, "target"), edge("b", 2, "target")], vec![]);
    rejects(&edited, "target", q.clone());
    assert_eq!(render(&g, &q, usize::MAX)["edges"][0]["from_symbol"], "b");
}

#[test]
fn visit_budget_does_not_invent_a_total_or_an_unusable_cursor() {
    let g = graph(
        (1..=16_385).map(|n| edge("caller", n, "target")).collect(),
        vec![],
    );
    let mut q = CallQuery {
        limit: 512,
        include_total: true,
        ..Default::default()
    };
    for i in 0..32 {
        let report = run(&g, "target", q.clone());
        let walk = report.traversal.unwrap();
        assert!(
            report
                .analysis
                .unwrap()
                .unresolved_reasons
                .iter()
                .any(|r| r == "visit_limit")
        );
        assert!(walk.page.as_ref().unwrap().total.is_none());
        assert_eq!(walk.edges.len(), 512);
        q.cursor = walk.next_cursor();
        assert_eq!(q.cursor.is_some(), i != 31);
    }
}

#[test]
fn budget_too_small_for_one_site_cannot_repeat_a_cursor() {
    let g = graph(vec![edge("a", 1, "target"), edge("b", 2, "target")], vec![]);
    let q = CallQuery {
        limit: 1,
        ..Default::default()
    };
    let mut r = run(&g, "target", q.clone());
    let size = r.call_json(usize::MAX, &q).unwrap().len();
    assert!(
        r.call_json(size - 1, &q)
            .unwrap_err()
            .to_string()
            .contains("output budget")
    );
}
