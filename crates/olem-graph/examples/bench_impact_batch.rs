use olem_graph::{ImpactInput, analyze_impact};
use olem_proto::{EdgeKind, EdgeSource, SemanticEdge, SemanticIndexSnapshot};
use std::time::Instant;

fn main() {
    let root = tempfile::tempdir().unwrap();
    // Generated services often expose the same method on many different types.
    // Keep distinct names and small batches as controls for that workload.
    for (edges, targets, path_count) in [
        (512, 1, 1),
        (512, 1, 512),
        (512, 512, 1),
        (512, 128, 128),
        (512, 512, 512),
        (64, 1, 0),
        (4096, 1, 0),
        (4096, 512, 0),
    ] {
        let qualified = path_count == 0;
        let name = |i| {
            if qualified {
                format!("Service{i}::run")
            } else {
                format!("action{i}")
            }
        };
        let path = |i| format!("src/module{i}.rs");
        let paths: Vec<_> = (0..path_count).map(path).collect();
        let symbols: Vec<_> = (0..targets).map(name).collect();
        let expected = if qualified {
            targets
        } else {
            targets.min(path_count)
        };
        let snapshot = SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: "bench".into(),
            lang: "rust".into(),
            config_hash: String::new(),
            tree_stamp: String::new(),
            exports: vec![],
            edges: (0..edges)
                // Keep this benchmark buildable with the pre-refactor public API.
                .map(|i| SemanticEdge {
                    from_file: "src/client.rs".into(),
                    from_symbol: format!("caller{i}"),
                    from_line: i + 1,
                    to_file: if qualified {
                        "src/services.rs".into()
                    } else {
                        path(i)
                    },
                    to_line: i + 1,
                    to_symbol: if qualified {
                        format!("services::{}", name(i))
                    } else {
                        name(i)
                    },
                    kind: EdgeKind::References,
                    source: EdgeSource::SyntaxInferred,
                    detail: String::new(),
                })
                .collect(),
        };
        // Build the graph in each call. Check every caller outside the timer.
        let mut samples = Vec::new();
        for run in 0..=31 {
            let start = Instant::now();
            let result = analyze_impact(ImpactInput {
                worktree_root: root.path(),
                snapshots: std::slice::from_ref(&snapshot),
                prev_exports: &[],
                symbols: &symbols,
                paths: &paths,
                line: None,
                var: None,
            })
            .unwrap();
            let elapsed = start.elapsed();
            assert!(
                result
                    .inferred_edges
                    .iter()
                    .map(|e| e.from_line)
                    .eq(1..=expected)
            );
            assert!(result.exact_edges.is_empty() && result.dynamic_candidates.is_empty());
            if run > 0 {
                samples.push(elapsed);
            }
        }
        samples.sort_unstable();
        let shape = if qualified { "qualified" } else { "distinct" };
        println!(
            "{shape} edges={edges} targets={targets} paths={path_count} n=31 median_us={:.3} p95_us={:.3}",
            samples[15].as_secs_f64() * 1e6,
            samples[29].as_secs_f64() * 1e6
        );
    }
}
