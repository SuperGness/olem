use olem_graph::{ImpactInput, analyze_impact};
use olem_proto::{EdgeKind, EdgeSource, SemanticEdge, SemanticIndexSnapshot};
use std::time::Instant;

fn main() {
    let root = tempfile::tempdir().unwrap();
    for (p, s) in [(1, 1), (512, 1), (1, 512), (128, 128), (512, 512)] {
        let paths: Vec<_> = (0..p).map(|i| format!("src/module{i}.rs")).collect();
        let symbols: Vec<_> = (0..s).map(|i| format!("action{i}")).collect();
        let snapshot = SemanticIndexSnapshot {
            worktree_id: "bench".into(),
            lang: "rust".into(),
            config_hash: String::new(),
            tree_stamp: String::new(),
            exports: vec![],
            edges: (0..512)
                .map(|i| SemanticEdge {
                    from_file: "src/client.rs".into(),
                    from_symbol: format!("caller{i}"),
                    from_line: i + 1,
                    to_file: format!("src/module{i}.rs"),
                    to_line: 1,
                    to_symbol: format!("action{i}"),
                    kind: EdgeKind::References,
                    source: EdgeSource::SyntaxInferred,
                    detail: String::new(),
                })
                .collect(),
        };
        let mut samples = Vec::new();
        for run in 0..10 {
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
                    .eq(1..=p.min(s))
            );
            if run > 0 {
                samples.push(elapsed);
            }
        }
        samples.sort();
        println!("{p}x{s} median {:?}", samples[4]);
    }
}
