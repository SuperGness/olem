//! Exercise the real Engine → Store → Graph path on a sparse, multi-language call graph.
//! Run with cargo run --release --locked -p olem-host --example bench_semantic_impact
use olem_graph::compute_all_semantic_stamps;
use olem_host::OlemEngine;
use olem_proto::{EdgeKind, EdgeSource, ImpactRequest, SemanticEdge, SemanticIndexSnapshot};
use std::fs;
use std::time::Instant;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = fs::canonicalize(dir.path())?;
    fs::write(root.join("lib.rs"), "pub fn api() {}\n")?;
    fs::write(root.join("app.ts"), "export function run() {}\n")?;
    let db = root.join("bench.sqlite");
    let engine = OlemEngine::open_with_db(&root, &db)?;
    let stamps = compute_all_semantic_stamps(&root);
    for (lang, (config_hash, tree_stamp), file) in [
        ("rust", stamps.rust, "lib.rs"),
        ("typescript", stamps.ts, "app.ts"),
    ] {
        let edges = (0..25_000)
            .map(|i| {
                SemanticEdge::new(
                    (file, format!("caller{i}"), i + 2),
                    (
                        file,
                        if i == 0 {
                            "api".into()
                        } else {
                            format!("item{i}")
                        },
                        1,
                    ),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    "",
                )
            })
            .collect();
        engine
            .store
            .save_semantic_index(SemanticIndexSnapshot {
                parse_issue: None,
                worktree_id: engine.repo.worktree_id.clone(),
                lang: lang.into(),
                config_hash,
                tree_stamp,
                edges,
                exports: vec![],
            })
            .await?;
    }
    engine.shutdown().await;
    let engine = OlemEngine::open_with_db(&root, &db)?;
    let mut times = Vec::new();
    for n in 0..11 {
        let req = ImpactRequest {
            symbols: vec!["api".into()],
            paths: vec!["lib.rs".into()],
            ..Default::default()
        };
        let start = Instant::now();
        let result = engine.impact(req).await?;
        let elapsed = start.elapsed();
        assert_eq!(result.inferred_edges.len(), 1);
        assert_eq!(result.inferred_edges[0].from_file, "lib.rs");
        assert_eq!(result.inferred_edges[0].from_symbol, "caller0");
        if n == 0 {
            println!("reopen_first_us={:.1}", elapsed.as_secs_f64() * 1e6);
        } else if n >= 2 {
            times.push(elapsed);
        }
    }
    times.sort_unstable();
    println!("impact_50000_us={:.1}", times[4].as_secs_f64() * 1e6);
    engine.shutdown().await;
    Ok(())
}
