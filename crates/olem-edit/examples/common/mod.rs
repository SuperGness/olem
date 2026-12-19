use olem_edit::{commit_prepared_edits_with_hooks, prepare_edits};
use olem_proto::{ApplyRequest, ApplyResponse, EditStatus, GrammarId};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

pub const PATH: &str = "bench.rs";
pub const IMPORTS: &str = "use std::cell::RefCell;\nuse std::collections::HashMap;\nuse std::fmt::Write as _;\nuse std::sync::Arc;";
/// Lines before the first unit: doc, inner attr, blank, 4 `use`, blank.
pub const HEADER_LINES: usize = 8;
/// Lines per generated unit (struct + documented, attributed function + blank separators).
pub const UNIT_LINES: usize = 20;

pub fn rust_source(units: usize, multiplier: impl Fn(usize) -> u32) -> String {
    let mut text = String::with_capacity(units * 720 + 256);
    text.push_str("//! Generated benchmark module.\n#![allow(dead_code, unused_imports)]\n\n");
    text.push_str(IMPORTS);
    text.push_str("\n\n");
    for k in 0..units {
        let mul = multiplier(k);
        text.push_str(&format!(
                "/// Record type {k:05}.\n#[derive(Debug, Clone, Copy, Default)]\npub struct Rec{k:05} {{\n    pub a: u64,\n    pub b: [u32; 4],\n}}\n\n/// Computes value for item {k:05}.\n#[inline]\n{}\n\n",
                fn_decl(k, mul)
            ));
    }
    text
}

pub fn fn_decl(k: usize, mul: u32) -> String {
    format!(
        "pub fn fn_{k:05}(x: u64, m: &HashMap<u64, u64>) -> u64 {{\n{}\n{}\n    let v = vec![(base, 1u64), (base ^ 0x5, tag.len() as u64)];\n    let s: u64 = v.iter().map(|(p, q)| p.wrapping_add(*q)).sum();\n    match m.get(&s) {{\n        Some(y) => (s ^ y).wrapping_add(Rec{k:05} {{ a: 1, b: [0; 4] }}.a),\n        None => s,\n    }}\n}}",
        tag_stmt(k),
        base_stmt(mul)
    )
}

pub fn tag_stmt(k: usize) -> String {
    format!("    let tag = \"tag_{k:05}\";")
}

pub fn base_stmt(mul: u32) -> String {
    format!("    let base = x.wrapping_mul({mul}).rotate_left(3);")
}

pub fn run_once(
    root: &Path,
    path: &str,
    source: &[u8],
    req: &ApplyRequest,
) -> anyhow::Result<(Duration, Duration, ApplyResponse)> {
    fs::write(root.join(path), source)?;
    let start = Instant::now();
    let staged = prepare_edits(root, req)?;
    let prepare = start.elapsed();
    let outcome = commit_prepared_edits_with_hooks(staged, None, None, None, None)?;
    let total = start.elapsed();
    Ok((prepare, total, outcome.response))
}

fn first_diff(a: &str, b: &str) -> String {
    let idx = a
        .bytes()
        .zip(b.bytes())
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    let line = a.as_bytes()[..idx].iter().filter(|&&c| c == b'\n').count() + 1;
    let ctx = |s: &str| {
        let lo = s[..s.floor_char_boundary(idx)]
            .rfind('\n')
            .map_or(0, |p| p + 1);
        s[lo..].lines().take(3).collect::<Vec<_>>().join("\\n")
    };
    format!(
        "first difference at byte {idx} (L{line}): got {:?} expected {:?}",
        ctx(a),
        ctx(b)
    )
}

/// Reparse independently of the trees used during the edit.
pub fn check_rust(name: &str, stage: &str, text: &str) -> anyhow::Result<()> {
    let tree = olem_graph::parse_tree(GrammarId::Rust, text).expect("Rust grammar is built in");
    if !tree.root_node().has_error() {
        return Ok(());
    }
    let mut cursor = tree.walk();
    let (mut count, mut first) = (0usize, None);
    loop {
        let node = cursor.node();
        let bad = node.is_error() || node.is_missing();
        if bad {
            count += 1;
            if first.is_none() {
                let p = node.start_position();
                first = Some((p.row + 1, p.column + 1, node.kind().to_owned()));
            }
        }
        if !bad && node.has_error() && cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                anyhow::bail!("{name}: {stage} has {count} syntax error node(s), first {first:?}");
            }
        }
    }
}

fn max_rss_mib() -> f64 {
    #[cfg(unix)]
    {
        // SAFETY: getrusage only writes into the zero-initialised struct we pass.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
            return f64::NAN;
        }
        let raw = usage.ru_maxrss as f64;
        if cfg!(target_os = "macos") {
            raw / (1024.0 * 1024.0)
        } else {
            raw / 1024.0
        }
    }
    #[cfg(not(unix))]
    {
        f64::NAN
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

pub struct Benchmark<'a> {
    pub name: &'a str,
    pub path: &'a str,
    pub source: &'a str,
    pub expected: &'a str,
    pub request: &'a ApplyRequest,
}

impl Benchmark<'_> {
    pub fn check(&self, root: &Path) -> anyhow::Result<()> {
        let name = self.name;
        if self.path == PATH {
            check_rust(name, "generated source", self.source)?;
        }
        let (_, _, resp) = run_once(root, self.path, self.source.as_bytes(), self.request)?;
        anyhow::ensure!(
            resp.edit_status == EditStatus::Committed,
            "{name}: expected Committed, got {:?}: {:?} {:?}",
            resp.edit_status,
            resp.error,
            resp.failed_files
        );
        let after = fs::read_to_string(root.join(self.path))?;
        anyhow::ensure!(
            after == self.expected,
            "{name}: output mismatch, {}",
            first_diff(&after, self.expected)
        );
        if self.path == PATH {
            check_rust(name, "committed text", &after)?;
        }
        Ok(())
    }

    pub fn measure(&self, root: &Path, label: &str) -> anyhow::Result<()> {
        let run = || run_once(root, self.path, self.source.as_bytes(), self.request);
        let (warm_prepare, warm_total, resp) = run()?;
        anyhow::ensure!(
            resp.edit_status == EditStatus::Committed,
            "{}: warmup not committed",
            self.name
        );
        let runs = if warm_total > Duration::from_secs(5) {
            3
        } else if warm_total > Duration::from_millis(200) {
            5
        } else {
            9
        };
        let (mut prepare, mut total) = (Vec::with_capacity(runs), Vec::with_capacity(runs));
        for _ in 0..runs {
            let (p, t, resp) = run()?;
            anyhow::ensure!(
                resp.edit_status == EditStatus::Committed,
                "{}: timed run not committed",
                self.name
            );
            anyhow::ensure!(
                fs::read(root.join(self.path))? == self.expected.as_bytes(),
                "{}: timed run output drifted",
                self.name
            );
            prepare.push(p);
            total.push(t);
        }
        prepare.sort_unstable();
        total.sort_unstable();
        let mid = runs / 2;
        println!(
            "{label} runs={} prepare_med={:.3}ms [{:.3}..{:.3}] total_med={:.3}ms [{:.3}..{:.3}] warmup={:.3}/{:.3}ms maxrss={:.1}MiB",
            runs,
            ms(prepare[mid]),
            ms(prepare[0]),
            ms(prepare[runs - 1]),
            ms(total[mid]),
            ms(total[0]),
            ms(total[runs - 1]),
            ms(warm_prepare),
            ms(warm_total),
            max_rss_mib(),
        );
        Ok(())
    }
}
