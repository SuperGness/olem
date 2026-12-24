//! Run with `cargo run --release --locked -p olem-graph --example bench_ast_batch`.
//! Use a sub-512 file set so a trigram index cannot mask per-file prefilter costs.
use std::time::Instant;

use olem_graph::execute_explore;
use olem_proto::{ExploreQuery, ExploreRequest, ExploreResultItem};

fn main() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let body = "// ordinary source text with identifiers and method calls\n".repeat(1150);
    for i in 0..96 {
        std::fs::write(root.join(format!("module_{i}.rs")), &body)?;
    }
    let source = (0..16)
        .map(|i| format!("service_dispatch(value, action_{i:02}); handler_{i:02}(value);\n"))
        .collect::<String>();
    std::fs::write(
        root.join("target.rs"),
        format!("fn main() {{\n{source}}}\n"),
    )?;

    for (name, count) in [
        ("single", 1),
        ("distinct", 16),
        ("shared", 16),
        ("shared-present", 16),
    ] {
        if name == "shared-present" {
            let with_name = format!("// service_dispatch\n{body}");
            for i in 0..96 {
                std::fs::write(root.join(format!("module_{i}.rs")), &with_name)?;
            }
        }
        let request = ExploreRequest {
            queries: (0..count)
                .map(|i| ExploreQuery::Ast {
                    pattern: if name.starts_with("shared") {
                        format!("service_dispatch($VALUE, action_{i:02})")
                    } else {
                        format!("handler_{i:02}($VALUE)")
                    },
                    lang: Some("rust".into()),
                    path: None,
                    glob: None,
                    max_results: Some(5),
                })
                .collect(),
            ..Default::default()
        };
        let mut times = Vec::new();
        for round in 0..=21 {
            let start = Instant::now();
            let response = execute_explore(root, &request)?;
            let elapsed = start.elapsed();
            assert_eq!(response.results.len(), count);
            for (index, item) in response.results.iter().enumerate() {
                let ExploreResultItem::Matches {
                    query_index,
                    total_matches,
                    matches,
                    ..
                } = item
                else {
                    panic!("{item:?}");
                };
                assert_eq!((*query_index, *total_matches), (index, 1));
                assert_eq!(matches[0].path, "target.rs");
                assert_eq!(matches[0].line, index + 2);
            }
            if round != 0 {
                times.push(elapsed);
            }
        }
        times.sort_unstable();
        println!(
            "{name} queries={count} n=21 median_us={:.2} p95_us={:.2}",
            times[10].as_secs_f64() * 1e6,
            times[19].as_secs_f64() * 1e6
        );
    }
    Ok(())
}
