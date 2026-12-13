//! cargo run --release --locked -p olem-graph --example bench_first_search
use olem_graph::execute_explore;
use olem_proto::{ExploreQuery, ExploreRequest, ExploreResultItem};
use std::fs;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let request = ExploreRequest {
        queries: vec![ExploreQuery::Lexical {
            pattern: "mcp_probe_marker".into(),
            path: None,
            glob: None,
            case_sensitive: None,
            word: None,
            output_mode: None,
            max_results: None,
        }],
        ..Default::default()
    };
    let mut samples = Vec::new();
    for round in 0..6 {
        let dir = tempfile::tempdir()?;
        fs::create_dir(dir.path().join("src"))?;
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn mcp_probe_marker() {}\n",
        )?;
        let start = Instant::now();
        let response = execute_explore(dir.path(), &request)?;
        let elapsed = start.elapsed();
        assert!(matches!(
            response.results.as_slice(),
            [ExploreResultItem::Matches {
                total_matches: 1,
                ..
            }]
        ));
        if round > 0 {
            samples.push(elapsed);
        }
        println!("round={round} first_search={elapsed:?}");
    }
    samples.sort_unstable();
    println!("median={:?}", samples[2]);
    Ok(())
}
