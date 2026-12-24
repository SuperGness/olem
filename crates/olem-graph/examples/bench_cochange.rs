//! Run with `cargo run --locked --release -p olem-graph --example bench_cochange`.
//! Each sample starts a new process so setup and previous queries cannot inflate its RSS.
#[path = "../../test-support/git.rs"]
mod git;

use anyhow::{Result, ensure};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

fn sample(root: &Path, shared: bool) -> Result<()> {
    let targets = if shared {
        vec!["target.rs".to_owned(), "u.rs".to_owned(), "v.rs".to_owned()]
    } else {
        vec!["target.rs".to_owned()]
    };
    let start = Instant::now();
    let pairs = olem_graph::compute_cochanges(root, &targets)?;
    let elapsed = start.elapsed().as_micros();
    let peak = olem_proto::current_peak_rss_bytes();
    ensure!(pairs.len() == targets.len() * targets.len());
    let oversized = std::fs::metadata(root.join("peer.txt"))?.len() > 256 * 1024;
    for (pair, target) in pairs.iter().zip(&targets) {
        ensure!(pair.co_file == "peer.txt" && &pair.target_file == target);
        ensure!(pair.support == 3 && pair.total_target_commits == 3);
        if oversized {
            ensure!(pair.examples.is_empty());
        } else {
            ensure!(pair.examples.len() == 2 && pair.examples[0].subject == "version 3");
            ensure!(pair.examples[1].subject == "version 2");
        }
    }
    println!("{elapsed} {peak}");
    Ok(())
}

fn main() -> Result<()> {
    if let Some(root) = std::env::args_os().nth(1) {
        return sample(
            Path::new(&root),
            std::env::args_os().nth(2).as_deref() == Some("--shared".as_ref()),
        );
    }
    let executable = std::env::current_exe()?;
    for (size, shared) in [(64, false), (240 * 1024, true), (8 * 1024 * 1024, false)] {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let run = |args: &[&str]| -> Result<()> {
            ensure!(git::run(root, args).success(), "git {args:?} failed");
            Ok(())
        };
        run(&["init", "-q"])?;
        run(&["config", "user.name", "Benchmark"])?;
        run(&["config", "user.email", "bench@example.invalid"])?;
        for version in 1..=3 {
            let peer = if shared {
                for name in ["u.rs", "v.rs"] {
                    std::fs::write(root.join(name), format!("// {version}\n"))?;
                }
                let mut text = (0..12000)
                    .map(|i| format!("fn line_{i:05}() {{}}\n"))
                    .collect::<String>()
                    .into_bytes();
                text.resize(size - 2, b' ');
                text.extend_from_slice(&[b'0' + version, b'\n']);
                text
            } else {
                vec![b'0' + version; size]
            };
            std::fs::write(root.join("target.rs"), format!("// {version}\n"))?;
            std::fs::write(root.join("peer.txt"), peer)?;
            run(&["add", "--", "."])?;
            run(&["commit", "-qm", &format!("version {version}")])?;
        }
        let mut times = Vec::new();
        let mut peaks = Vec::new();
        for i in 0..=9 {
            let mut command = Command::new(&executable);
            command.arg(root);
            if shared {
                command.arg("--shared");
            }
            let out = command.output()?;
            ensure!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = std::str::from_utf8(&out.stdout)?;
            let (time, rss) = stdout.trim().split_once(' ').unwrap();
            if i != 0 {
                times.push(time.parse::<u64>()?);
                peaks.push(rss.parse::<u64>()?);
            }
        }
        times.sort_unstable();
        peaks.sort_unstable();
        println!(
            "peer_bytes={size} shared={shared} median_us={} median_peak_rss_bytes={}",
            times[4], peaks[4]
        );
    }
    Ok(())
}
