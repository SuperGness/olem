//! Run with `cargo run --locked --release -p olem-graph --example bench_deep_calls`.
//! Path requests always traverse the graph, independently of pagination state.
use olem_graph::calls::analyze_calls;
use olem_proto::{
    CallDirection, CallQuery, EdgeKind, EdgeSource, ExportedSymbolSig, ImpactRequest,
    SegmentedSemanticGraph, SemanticEdge, SemanticIndexSnapshot,
};
use std::sync::Arc;
use std::time::Instant;

const HOPS: usize = 16;

fn benchmark(layout: &str, unrelated: usize, width: usize, depths: &[usize]) {
    let file = |level: usize| match layout {
        "split" => format!("src/layer_{level}.rs"),
        "alternating" => format!("src/layer_{}.rs", level % 2),
        _ => "src/chain.rs".to_owned(),
    };
    let name = |level: usize, lane: usize| match layout {
        "plain" | "early-plain" => format!("step_{level}_{lane}"),
        "mixed" if level < 4 => format!("step_{level}_{lane}"),
        _ => format!("crate::Service{level}_{lane}::run"),
    };
    let mut snapshot = SemanticIndexSnapshot {
        parse_issue: None,
        worktree_id: "bench".into(),
        lang: "rust".into(),
        config_hash: String::new(),
        tree_stamp: String::new(),
        edges: Vec::new(),
        exports: Vec::new(),
    };
    for level in 0..=HOPS {
        let source = file(level);
        let symbol = name(level, 0);
        snapshot.exports.push(ExportedSymbolSig {
            file: source.clone(),
            symbol: symbol.clone(),
            line: level + 1,
            kind: "fn".into(),
            signature: format!("fn {symbol}()"),
            sig_hash: symbol,
        });
        if level == HOPS {
            break;
        }
        for lane in 0..width {
            snapshot.edges.push(SemanticEdge::new(
                (
                    &source,
                    name(level, if level == 0 { 0 } else { lane }),
                    level * width + lane + 1,
                ),
                (file(level + 1), name(level + 1, lane), level + 2),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            ));
        }
    }
    for i in 0..unrelated {
        let source = file(i % HOPS);
        let symbol = match layout {
            "plain" | "early-plain" => format!("unrelated_{i}"),
            "runs" => format!("crate::Service{}::run", i / 32),
            _ => format!("crate::Service{i}::run"),
        };
        snapshot.edges.push(SemanticEdge::new(
            (&source, symbol, 1000 + i),
            (&source, "other", 1),
            EdgeKind::Calls,
            EdgeSource::SyntaxInferred,
            "",
        ));
    }
    let graphs = [Arc::new(
        SegmentedSemanticGraph::build_and_encode_snapshot(&snapshot).0,
    )];
    for &depth in depths {
        let request = ImpactRequest {
            symbols: vec![name(0, 0)],
            calls: Some(CallQuery {
                direction: CallDirection::Callees,
                to: Some(name(depth, 0)),
                depth: if layout.starts_with("early") {
                    HOPS
                } else {
                    depth
                },
                limit: HOPS,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut times = Vec::new();
        for run in 0..=21 {
            let start = Instant::now();
            let response = analyze_calls(&graphs, &request).unwrap();
            let elapsed = start.elapsed();
            assert!(response.analysis.unwrap().scan_complete);
            let walk = response.traversal.unwrap();
            assert_eq!(walk.path_found, Some(true));
            assert_eq!(walk.edges.len(), depth);
            for (i, step) in walk.edges.iter().enumerate() {
                assert_eq!((step.hop, step.edge.from_line), (i + 1, i * width + 1));
                assert_eq!(step.edge.to_symbol, name(i + 1, 0));
            }
            if run > 0 {
                times.push(elapsed);
            }
        }
        times.sort_unstable();
        println!(
            "layout={layout} unrelated={unrelated} width={width} depth={depth} n=21 median_us={:.3} p95_us={:.3}",
            times[10].as_secs_f64() * 1e6,
            times[19].as_secs_f64() * 1e6
        );
    }
}

fn main() {
    benchmark("same", 0, 1, &[1, 4, 16]);
    benchmark("same", 64, 1, &[4, 16]);
    benchmark("same", 4096, 1, &[1, 2, 3, 4, 8, 16]);
    benchmark("early", 4096, 1, &[1, 2, 3, 4]);
    benchmark("early-plain", 4096, 1, &[1, 2, 3, 4]);
    benchmark("same", 4096, 16, &[4, 16]);
    benchmark("plain", 4096, 1, &[4, 6, 8, 16]);
    benchmark("mixed", 4096, 1, &[5, 8, 16]);
    benchmark("runs", 4096, 1, &[4, 16]);
    benchmark("alternating", 4096, 1, &[4, 16]);
    benchmark("split", 4096, 1, &[4, 16]);
}
