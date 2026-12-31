//! Run with `cargo run --release --locked -p olem-graph --example bench_scip`.
//! Measure extraction from decoded SCIP documents, including source parsing.
use olem_graph::scip_wire::{
    SCIP_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipOccurrence, extract_edges_from_scip,
};
use olem_proto::{EdgeKind, EdgeSource};
use std::fs;
use std::time::{Duration, Instant, SystemTime};

fn rust_doc(path: &str) -> ScipDocument {
    ScipDocument {
        relative_path: path.into(),
        language: "rust".into(),
        ..Default::default()
    }
}

fn benchmark(count: usize, stale: bool, calls: usize) {
    let dir = tempfile::tempdir().unwrap();
    let mut defs = rust_doc("defs.rs");
    let mut refs = rust_doc("uses.rs");
    let mut declarations = if stale {
        "\n\n".to_owned()
    } else {
        String::new()
    };
    let mut callers = String::new();
    for i in 0..count {
        let name = format!("d{i}");
        let symbol = format!("rust-analyzer cargo demo 1.0.0 {name}().");
        declarations.push_str(&format!("pub fn {name}() {{}}\n"));
        defs.occurrences.push(ScipOccurrence {
            range: vec![i as i32, 7, 7 + name.len() as i32],
            symbol: symbol.clone(),
            symbol_roles: SCIP_ROLE_DEFINITION,
        });
        let mut line = format!("fn caller{i}() {{ ");
        for _ in 0..calls {
            let col = line.len() as i32;
            refs.occurrences.push(ScipOccurrence {
                range: vec![i as i32, col, col + name.len() as i32],
                symbol: symbol.clone(),
                symbol_roles: 0,
            });
            line.push_str(&format!("{name}(); "));
        }
        callers.push_str(&line);
        callers.push_str("}\n");
    }
    let stamp = SystemTime::now() - Duration::from_secs(3600);
    for (doc, text, changed) in [(&defs, declarations, stale), (&refs, callers, false)] {
        let path = dir.path().join(&doc.relative_path);
        fs::write(&path, text).unwrap();
        if !changed {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(stamp - Duration::from_secs(30))
                .unwrap();
        }
    }
    let index = ScipIndex {
        documents: vec![defs, refs],
    };
    let mut samples = Vec::new();
    for run in 0..=5 {
        let start = Instant::now();
        let edges =
            extract_edges_from_scip(dir.path(), &index, "rust", EdgeSource::Scip, Some(stamp))
                .unwrap()
                .expect("SCIP documents should be present");
        let elapsed = start.elapsed();
        assert_eq!(edges.len(), count);
        for (i, edge) in edges.iter().enumerate() {
            assert_eq!(edge.kind, EdgeKind::Calls);
            assert_eq!(edge.from_line, i + 1);
            assert_eq!(edge.from_symbol, format!("caller{i}"));
            assert_eq!(edge.to_symbol, format!("d{i}"));
            assert_eq!(edge.to_line, i + 1 + if stale { 2 } else { 0 });
        }
        if run > 0 {
            samples.push(elapsed);
        }
    }
    samples.sort_unstable();
    println!(
        "definitions={count} stale={stale} calls_per_line={calls} n=5 median_ms={:.3}",
        samples[2].as_secs_f64() * 1000.0
    );
}

fn main() {
    benchmark(16, false, 1);
    benchmark(16, true, 1);
    benchmark(1024, true, 1);
    benchmark(4096, true, 1);
    benchmark(8192, false, 1);
    benchmark(8192, false, 4);
}
