//! Compare count-only queries at different match densities, checking every line count.
use olem_graph::execute_explore;
use olem_proto::{ExploreQuery, ExploreRequest, ExploreResultItem, SearchOutputMode};
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let sparse = "pub fn request() {}\n".repeat(250_000);
    for (name, body, pattern, regex, expected) in [
        ("short-every", "x\n".repeat(300_000), "x", false, 300_000),
        (
            "token-every",
            "fn handle_request() {}\n".repeat(220_000),
            "handle_request",
            false,
            220_000,
        ),
        ("short-rare", format!("{sparse}x\n"), "x", false, 1),
        (
            "rare",
            format!("{sparse}handle_request\n"),
            "handle_request",
            false,
            1,
        ),
        ("dense-one-line", "x".repeat(1_500_000), "x", false, 1),
        (
            "many-tokens",
            ("handle_request()".repeat(145) + "\n").repeat(2_000),
            "handle_request",
            false,
            2_000,
        ),
        (
            "regex-every",
            "fn handle_request() {}\n".repeat(220_000),
            r"handle_\w+",
            true,
            220_000,
        ),
        (
            "regex-sparse",
            format!("{sparse}handle_request\n"),
            r"handle_\w+",
            true,
            1,
        ),
        (
            "regex-edges",
            "fn handle_request() {}\n".repeat(220_000),
            r"^fn\b",
            true,
            220_000,
        ),
    ] {
        let path = format!("{name}.txt");
        std::fs::write(root.path().join(&path), body)?;
        let query: ExploreQuery = serde_json::from_value(serde_json::json!({
            "kind": if regex { "regex" } else { "lexical" },
            "pattern": pattern, "path": path, "case_sensitive": true,
            "word": false, "output_mode": SearchOutputMode::Count, "max_results": 10
        }))?;
        let req = ExploreRequest {
            queries: vec![query],
            ..Default::default()
        };
        let mut samples = Vec::new();
        for round in 0..=13 {
            let start = Instant::now();
            let response = execute_explore(root.path(), &req)?;
            let elapsed = start.elapsed();
            let [
                ExploreResultItem::Matches {
                    total_matches,
                    count_truncated,
                    ..
                },
            ] = response.results.as_slice()
            else {
                panic!("{name} unexpected result {response:?}");
            };
            assert_eq!(
                (*total_matches, *count_truncated),
                (expected, false),
                "{name}"
            );
            if round > 0 {
                samples.push(elapsed);
            }
        }
        samples.sort_unstable();
        println!(
            "{name} n=13 median_us={:.2}",
            samples[6].as_secs_f64() * 1e6
        );
    }
    Ok(())
}
