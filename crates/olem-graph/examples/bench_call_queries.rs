//! Run with `cargo run --release --locked -p olem-graph --example bench_call_queries`.
//! Pass a TypeScript checkout after `--` to benchmark its busiest callers.
//! Build once and measure only queries on the same immutable graph.
use olem_graph::calls::analyze_calls;
use olem_proto::{
    CallDirection, CallQuery, EdgeKind, EdgeSource, ExportedSymbolSig, ImpactRequest,
    SegmentedSemanticGraph, SemanticEdge, SemanticIndexSnapshot,
};
use std::sync::Arc;
use std::time::Instant;

fn benchmark(width: usize, unrelated: usize, split: bool) {
    let file = "src/router.rs";
    let mut snapshot = SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: "bench".into(),
        lang: "rust".into(),
        config_hash: String::new(),
        tree_stamp: String::new(),
        exports: ["start", "finish"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| ExportedSymbolSig {
                file: file.into(),
                symbol: name.into(),
                line: i + 1,
                kind: "fn".into(),
                signature: format!("fn {name}()"),
                sig_hash: name.into(),
            })
            .collect(),
        edges: Vec::new(),
    };
    // Only the last branch reaches finish. Every branch has the same method name.
    for i in 0..width + unrelated {
        let owner = if split {
            format!("src/s{i}.rs")
        } else {
            file.into()
        };
        let method = format!("crate::Service{i}::run");
        let line = width + i + 3;
        if i < width {
            snapshot.edges.push(SemanticEdge::new(
                (file, "start", i + 3),
                (&owner, &method, line),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            ));
        }
        let target = if i + 1 == width { "finish" } else { "other" };
        snapshot.edges.push(SemanticEdge::new(
            (&owner, method, line),
            (file, target, 2),
            EdgeKind::Calls,
            EdgeSource::SyntaxInferred,
            "",
        ));
    }
    let graphs = [Arc::new(
        SegmentedSemanticGraph::build_and_encode_snapshot(&snapshot).0,
    )];
    for (depth, to) in [(1, None), (2, Some("finish".into()))] {
        let request = ImpactRequest {
            symbols: vec!["start".into()],
            calls: Some(CallQuery {
                direction: CallDirection::Callees,
                depth,
                limit: 512,
                to,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut samples = Vec::new();
        for run in 0..=31 {
            let start = Instant::now();
            let response = analyze_calls(&graphs, &request).unwrap();
            let elapsed = start.elapsed();
            assert!(response.analysis.unwrap().scan_complete);
            let walk = response.traversal.unwrap();
            if depth == 1 {
                assert!(walk.edges.iter().map(|s| s.edge.from_line).eq(3..width + 3));
            } else {
                assert_eq!(walk.path_found, Some(true));
                assert_eq!(walk.edges.len(), 2);
                assert_eq!(walk.edges[0].edge.from_line, width + 2);
                assert_eq!(walk.edges[1].edge.to_symbol, "finish");
            }
            if run > 0 {
                samples.push(elapsed);
            }
        }
        samples.sort_unstable();
        println!(
            "width={width} unrelated={unrelated} split={split} depth={depth} n=31 median_us={:.3} p95_us={:.3}",
            samples[15].as_secs_f64() * 1e6,
            samples[29].as_secs_f64() * 1e6
        );
    }
}

fn typescript(root: &std::path::Path) {
    let snapshot = olem_graph::index_typescript_worktree(root, "bench").unwrap();
    let mut degrees = std::collections::BTreeMap::new();
    for e in &snapshot.edges {
        if e.kind == EdgeKind::Calls
            && e.source != EdgeSource::DynamicCandidate
            && !e.to_file.is_empty()
        {
            *degrees
                .entry((&e.from_file, &e.from_symbol))
                .or_insert(0usize) += 1;
        }
    }
    let mut sorted: Vec<_> = degrees.into_iter().collect();
    sorted.sort_by_key(|(_, degree)| std::cmp::Reverse(*degree));
    let requests: Vec<_> = sorted
        .into_iter()
        .take(100)
        .map(|((file, name), _)| ImpactRequest {
            symbols: vec![name.clone()],
            paths: vec![file.clone()],
            calls: Some(CallQuery {
                direction: CallDirection::Callees,
                depth: 4,
                ..Default::default()
            }),
            ..Default::default()
        })
        .collect();
    assert!(!requests.is_empty(), "no indexed TypeScript calls");
    let graphs = [Arc::new(
        SegmentedSemanticGraph::build_and_encode_snapshot(&snapshot).0,
    )];
    let mut samples = Vec::new();
    let mut expected = Vec::new();
    for run in 0..=11 {
        let start = Instant::now();
        let mut results: Vec<_> = requests
            .iter()
            .map(|r| analyze_calls(&graphs, r).unwrap())
            .collect();
        let elapsed = start.elapsed();
        // Check the whole ordered response outside the timer, excluding duration.
        for (i, response) in results.iter_mut().enumerate() {
            let json = response
                .call_json(usize::MAX, requests[i].calls.as_ref().unwrap())
                .unwrap();
            if run == 0 {
                expected.push(json);
            } else {
                assert_eq!(json, expected[i]);
            }
        }
        if run > 0 {
            samples.push(elapsed);
        }
    }
    samples.sort_unstable();
    println!(
        "typescript edges={} requests={} depth=4 n=11 median_ms={:.3}",
        snapshot.edges.len(),
        requests.len(),
        samples[5].as_secs_f64() * 1000.0
    );
}

fn paginated_callers() {
    let file = "src/router.rs";
    let width = 8_192;
    let snapshot = SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: "bench".into(),
        lang: "rust".into(),
        config_hash: String::new(),
        tree_stamp: String::new(),
        exports: vec![],
        edges: (1..=width)
            .map(|line| {
                SemanticEdge::new(
                    (file, format!("caller{line}"), line),
                    (file, "target", 1),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    "",
                )
            })
            .collect(),
    };
    let graphs = [Arc::new(
        SegmentedSemanticGraph::build_and_encode_snapshot(&snapshot).0,
    )];
    for limit in [64, 512] {
        let mut req = ImpactRequest {
            symbols: vec!["target".into()],
            calls: Some(CallQuery {
                limit,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut times = Vec::new();
        let mut seen = 0;
        loop {
            let start = Instant::now();
            let walk = analyze_calls(&graphs, &req).unwrap().traversal.unwrap();
            let cursor = walk.next_cursor();
            times.push(start.elapsed());
            for step in walk.edges {
                seen += 1;
                assert_eq!(step.edge.from_line, seen);
            }
            if cursor.is_none() {
                break;
            }
            req.calls.as_mut().unwrap().cursor = cursor;
        }
        assert_eq!(seen, width);
        assert_eq!(times.len(), width.div_ceil(limit));
        let first = times[0];
        let total: std::time::Duration = times.iter().sum();
        times[1..].sort_unstable();
        println!(
            "callers={seen} limit={limit} pages={} first_ms={:.3} next_median_us={:.3} total_ms={:.3}",
            times.len(),
            first.as_secs_f64() * 1000.0,
            times[times.len() / 2].as_secs_f64() * 1e6,
            total.as_secs_f64() * 1000.0
        );
    }
}

fn main() {
    if let Some(root) = std::env::args_os().nth(1) {
        return typescript(std::path::Path::new(&root));
    }
    benchmark(1, 0, false);
    benchmark(1, 4096, false);
    benchmark(128, 4096, false);
    benchmark(512, 0, false);
    benchmark(128, 0, true);
    paginated_callers();
}
