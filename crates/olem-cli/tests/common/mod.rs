#[path = "../../../test-support/git.rs"]
mod test_git;

use olem_host::OlemEngine;
use olem_proto::ImpactRequest;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub fn rust_project(dir: &Path, name: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = fs::canonicalize(dir).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    )
    .unwrap();
    for &(path, contents) in files {
        fs::write(root.join(path), contents).unwrap();
    }
    assert!(test_git::run(&root, &["init", "-q"]).success());
    root
}

pub async fn wait_for_warmup(engine: &OlemEngine) {
    let deadline = Instant::now() + Duration::from_secs(60);
    tokio::time::sleep(Duration::from_millis(100)).await;
    while !engine.semantic_warmup_idle() {
        assert!(Instant::now() < deadline, "warm-up did not finish in time");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn callers_of(engine: &OlemEngine, symbol: &str, path: &str) -> Vec<(String, String)> {
    let resp = engine
        .impact(ImpactRequest {
            symbols: vec![symbol.to_string()],
            paths: vec![path.to_string()],
            ..Default::default()
        })
        .await
        .unwrap();
    resp.exact_edges
        .iter()
        .chain(resp.inferred_edges.iter())
        .map(|e| (e.from_file.clone(), e.to_symbol.clone()))
        .collect()
}
