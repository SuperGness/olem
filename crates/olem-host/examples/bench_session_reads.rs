//! Measures the direct engine and the MCP text renderer together.
//! Every scenario checks the returned source and the reported byte savings.
use anyhow::{Result, ensure};
use olem_host::{OlemEngine, mcp::render_explore_mcp_text};
use olem_proto::{ExploreRequest, ExploreResultItem};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const WARMUP: usize = 5;
const RUNS: usize = 100;

struct Sample {
    text: String,
    saved: usize,
    elapsed: Duration,
}

async fn read(engine: &OlemEngine, sid: &str, spec: &str, cap: usize) -> Result<Sample> {
    let request = ExploreRequest {
        read_files: vec![spec.to_string()],
        max_inline_bytes: Some(cap),
        economic_budget: true,
        ..Default::default()
    };
    let start = Instant::now();
    let response = engine.explore_with_session(request, Some(sid)).await?;
    let text = render_explore_mcp_text(&response);
    let elapsed = start.elapsed();
    let mut saved = 0;
    for item in &response.results {
        if let ExploreResultItem::Slices { slices } = item {
            for s in slices {
                ensure!(
                    s.rev.is_some() && s.cache_hit == (s.saved_bytes > 0),
                    "{s:?}"
                );
                saved += s.saved_bytes;
            }
        }
    }
    ensure!(text.len() <= cap, "{spec} exceeded {cap} B");
    Ok(Sample {
        text,
        saved,
        elapsed,
    })
}

#[derive(Default)]
struct Measurements {
    times: Vec<Duration>,
    baseline: usize,
    actual: usize,
}

impl Measurements {
    fn record(&mut self, round: usize, sample: &Sample, baseline: &Sample) -> Result<()> {
        ensure!(
            sample.text.len() + sample.saved == baseline.text.len(),
            "inaccurate savings"
        );
        if round >= WARMUP {
            self.times.push(sample.elapsed);
            self.baseline += baseline.text.len();
            self.actual += sample.text.len();
        }
        Ok(())
    }

    fn report(&mut self, name: &str) {
        self.times.sort_unstable();
        let pct = 100.0 * (self.baseline - self.actual) as f64 / self.baseline as f64;
        println!(
            "{name:16} {:>9} {:>9} {pct:>7.2}% {:>8} {:>8}",
            self.baseline / RUNS,
            self.actual / RUNS,
            self.times[RUNS / 2 - 1].as_micros(),
            self.times[RUNS * 95 / 100 - 1].as_micros()
        );
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sample.rs");
    std::fs::write(dir.path().join("tiny.txt"), "x\n")?;
    let engine = OlemEngine::open(dir.path())?;
    let mut measurements: BTreeMap<&str, Measurements> = BTreeMap::new();
    let mut source = String::from("fn calculate() {\n");
    for i in 2..=200 {
        source.push_str(&format!(
            "    let total_{i:03} = {i} + 2; // stable source line {i:03}\n"
        ));
    }
    source.push_str("}\n");
    let cap = 32 * 1024;
    let spec = "sample.rs:51-150";
    for round in 0..WARMUP + RUNS {
        engine.clear_session_reads(None);
        std::fs::write(&path, &source)?;
        let first = read(&engine, "same", spec, cap).await?;
        ensure!(first.text.contains("51|") && first.text.contains("150|") && first.saved == 0);
        let hit = read(&engine, "same", spec, cap).await?;
        ensure!(hit.saved > 0 && hit.text.contains("[Cache Hit]"));
        let fresh = read(&engine, "same", "sample.rs:51-150?fresh", cap).await?;
        ensure!(first.text == fresh.text);
        measurements
            .entry("session-first")
            .or_default()
            .record(round, &first, &first)?;
        measurements
            .entry("same-revision")
            .or_default()
            .record(round, &hit, &first)?;
        measurements
            .entry("fresh")
            .or_default()
            .record(round, &fresh, &first)?;
        let tiny = read(&engine, "tiny", "tiny.txt", cap).await?;
        let tiny2 = read(&engine, "tiny", "tiny.txt", cap).await?;
        ensure!(tiny2.text == tiny.text && tiny2.text.contains("1|x") && tiny2.saved == 0);
        measurements
            .entry("tiny-repeat")
            .or_default()
            .record(round, &tiny2, &tiny)?;
        read(&engine, "overlap", "sample.rs:76-125", cap).await?;
        let overlap = read(&engine, "overlap", spec, cap).await?;
        ensure!(overlap.saved > 0 && overlap.text.contains("75|") && overlap.text.contains("126|"));
        measurements
            .entry("overlap")
            .or_default()
            .record(round, &overlap, &first)?;
        let head = read(&engine, "trim", spec, 2048).await?;
        ensure!(head.text.contains("truncated") && !head.text.contains("150|"));
        let tail = read(&engine, "trim", "sample.rs:135-150", cap).await?;
        ensure!(tail.saved == 0 && tail.text.contains("150|"));

        read(&engine, "edit", spec, cap).await?;
        std::fs::write(&path, format!("// heading {round:03}\n{source}"))?;
        let shifted = read(&engine, "same", "sample.rs:52-151", cap).await?;
        let control = read(&engine, "control", "sample.rs:52-151?fresh", cap).await?;
        ensure!(
            shifted.saved > 0
                && shifted.text.contains("L52-L151")
                && shifted.text.contains("L51-L150")
        );
        measurements
            .entry("insert-at-top")
            .or_default()
            .record(round, &shifted, &control)?;
        // A different, equally long comment outside the query forces the same
        // decoding and outline work without a warm AST from the preceding read.
        std::fs::write(&path, format!("// control {round:03}\n{source}"))?;
        let new_file = read(&engine, "control", "sample.rs:52-151?fresh", cap).await?;
        measurements
            .entry("insert-fresh")
            .or_default()
            .record(round, &new_file, &control)?;
        let edited = source.replace(
            "let total_101 = 101 + 2;",
            &format!("let revised = {round:03};"),
        );
        std::fs::write(&path, &edited)?;
        let changed = read(&engine, "edit", spec, cap).await?;
        let control = read(&engine, "control", "sample.rs:51-150?fresh", cap).await?;
        ensure!(changed.text.matches("[Cache Hit]").count() == 2);
        ensure!(
            changed
                .text
                .contains(&format!("101|    let revised = {round:03};"))
        );
        measurements
            .entry("edit-middle")
            .or_default()
            .record(round, &changed, &control)?;
        std::fs::write(
            &path,
            edited.replace("stable source line 002", "sample source line 002"),
        )?;
        let new_file = read(&engine, "control", "sample.rs:51-150?fresh", cap).await?;
        measurements
            .entry("edit-fresh")
            .or_default()
            .record(round, &new_file, &control)?;
    }
    println!(
        "{RUNS} runs after {WARMUP} warmups. Mean MCP text bytes and latency in microseconds."
    );
    println!(
        "{:16} {:>9} {:>9} {:>8} {:>8} {:>8}",
        "scenario", "fresh_B", "shown_B", "saved", "p50_us", "p95_us"
    );
    for (name, mut row) in measurements {
        row.report(name);
    }
    let stats = engine.explore_io_parse_stats();
    println!(
        "Document cache: {} digest entries, {} digest bytes; {} stamp entries, {} stamp bytes. Reads: {}, decodes: {}.",
        stats.doc_cache_entries,
        stats.doc_cache_bytes,
        stats.stamp_cache_entries,
        stats.stamp_cache_bytes,
        stats.files_read,
        stats.files_decoded
    );
    ensure!(
        stats.doc_cache_entries <= 128
            && stats.doc_cache_bytes <= 16 * 1024 * 1024
            && stats.stamp_cache_entries <= 128
            && stats.stamp_cache_bytes <= 16 * 1024 * 1024
    );
    engine.shutdown().await;
    Ok(())
}
