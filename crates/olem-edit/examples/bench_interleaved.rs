//! Interleaved multi-edit benchmark: many edits of mixed kinds inside ONE `ApplyRequest`.
//!
//! ```sh
//! cargo build --release --locked -p olem-edit --example bench_interleaved
//! target/release/examples/bench_interleaved                    # checks + every case
//! target/release/examples/bench_interleaved interleaved        # substring filter
//! target/release/examples/bench_interleaved interleaved_100    # exact name wins over substring
//! /usr/bin/time -l target/release/examples/bench_interleaved interleaved_2500
//! ```
//!
//! Cases:
//! - `head_100k_x100_txt` / `head_100k_x100_rs`: 100 sequential single edits near the top of a
//!   100k-line file (alternating line-inserting `ReplaceBlocks` and original-line `ReplaceLines`),
//!   isolating per-edit line-offset maintenance and the tail string move.
//! - `interleaved_{100,1000,2500}`: N ascending steps over a 50k-line Rust file mixing
//!   `ReplaceBlocks` (line-inserting), `ReplaceLines` (original `rev` + original line numbers, each
//!   its own batch, after earlier steps inserted lines), `ReplaceSymbolBody` and
//!   `InsertBeforeSymbol` (10% symbol steps).
//! - `interleaved_nosym_2500`: same 2,500 steps with symbol steps swapped for `ReplaceBlocks`,
//!   isolating position mapping + line-offset maintenance from symbol collection.
//!
//! Timed runs: 1 warmup + 9 (warmup <= 200 ms), 5 (<= 5 s) or 3 (> 5 s).
//!
//! The expected output of every case is computed by an independent line-vector simulation that
//! also asserts each step's precomputed current/original line coordinates. Untimed `check_*` cases
//! cover original-line landing after multi-line inserts, `AbortedConflict` on re-editing replaced
//! or deleted ranges, and Unicode + CRLF + no-trailing-LF byte fidelity.
//! Only public `olem_edit` / `olem_graph` / `olem_proto` APIs are used.
use olem_edit::{commit_prepared_edits_with_hooks, prepare_edits};
use olem_proto::{ApplyRequest, ApplyResponse, EditStatus, FileEdit, GrammarId, TextBlock};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const RS: &str = "bench.rs";
const TXT: &str = "data.txt";
const HEADER_LINES: usize = 8;
const UNIT_LINES: usize = 20;

// ---------------------------------------------------------------------------------------------
// Generated Rust source (same unit shape as bench_ast_edits)
// ---------------------------------------------------------------------------------------------

fn rust_source(units: usize) -> String {
    let mut text = String::with_capacity(units * 720 + 256);
    text.push_str("//! Generated benchmark module.\n#![allow(dead_code, unused_imports)]\n\nuse std::cell::RefCell;\nuse std::collections::HashMap;\nuse std::fmt::Write as _;\nuse std::sync::Arc;\n\n");
    for k in 0..units {
        text.push_str(&format!(
            "/// Record type {k:05}.\n#[derive(Debug, Clone, Copy, Default)]\npub struct Rec{k:05} {{\n    pub a: u64,\n    pub b: [u32; 4],\n}}\n\n/// Computes value for item {k:05}.\n#[inline]\n{}\n\n",
            fn_decl(k)
        ));
    }
    text
}

fn fn_decl(k: usize) -> String {
    format!(
        "pub fn fn_{k:05}(x: u64, m: &HashMap<u64, u64>) -> u64 {{\n{}\n{}\n    let v = vec![(base, 1u64), (base ^ 0x5, tag.len() as u64)];\n    let s: u64 = v.iter().map(|(p, q)| p.wrapping_add(*q)).sum();\n    match m.get(&s) {{\n        Some(y) => (s ^ y).wrapping_add(Rec{k:05} {{ a: 1, b: [0; 4] }}.a),\n        None => s,\n    }}\n}}",
        tag_stmt(k),
        BASE_STMT
    )
}

const BASE_STMT: &str = "    let base = x.wrapping_mul(31).rotate_left(3);";

fn tag_stmt(k: usize) -> String {
    format!("    let tag = \"tag_{k:05}\";")
}

fn new_fn_decl(k: usize) -> String {
    format!(
        "pub fn fn_{k:05}(x: u64, m: &HashMap<u64, u64>) -> u64 {{\n    let acc = (0..4u64).fold(x, |a, i| a.rotate_left(i as u32) ^ (i * 7));\n    let pairs = [(acc, [1u8, 2]), (acc ^ 3, [3, 4])];\n    m.get(&acc).copied().unwrap_or(pairs[0].0).wrapping_add({k})\n}}"
    )
}

/// 1-based original line numbers inside unit `k`.
fn unit_doc_line(k: usize) -> usize {
    HEADER_LINES + k * UNIT_LINES + 8
}
fn unit_fn_line(k: usize) -> usize {
    unit_doc_line(k) + 2
}
fn unit_tag_line(k: usize) -> usize {
    unit_fn_line(k) + 1
}
fn unit_base_line(k: usize) -> usize {
    unit_fn_line(k) + 2
}
fn unit_fn_end_line(k: usize) -> usize {
    unit_fn_line(k) + 9
}

fn rev_of(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex()[..6].to_owned()
}

// ---------------------------------------------------------------------------------------------
// Plan builder: request edits + independent line-vector simulation
// ---------------------------------------------------------------------------------------------

struct Sim {
    /// Current (post-previous-steps) 1-based line where the replaced original range starts.
    cur_start: usize,
    old: Vec<String>,
    new: Vec<String>,
}

struct Plan {
    path: &'static str,
    source: String,
    rev: String,
    delta: isize,
    edits: Vec<FileEdit>,
    sims: Vec<Sim>,
}

fn split_lines(s: &str) -> Vec<String> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split('\n').map(str::to_owned).collect()
    }
}

impl Plan {
    fn new(path: &'static str, source: String) -> Self {
        let rev = rev_of(&source);
        Self {
            path,
            source,
            rev,
            delta: 0,
            edits: Vec::new(),
            sims: Vec::new(),
        }
    }

    /// Steps must be planned in ascending, non-overlapping original line order so that the
    /// current line of an untouched original line is simply `orig + delta`.
    fn cur(&self, orig: usize) -> usize {
        usize::try_from(orig as isize + self.delta).expect("line stays positive")
    }

    fn original(&self, a: usize, b: usize) -> Vec<String> {
        self.source
            .lines()
            .skip(a - 1)
            .take(b - a + 1)
            .map(str::to_owned)
            .collect()
    }

    fn push_sim(&mut self, a: usize, b: usize, new: Vec<String>) {
        let old = self.original(a, b);
        let cur_start = self.cur(a);
        self.delta += new.len() as isize - old.len() as isize;
        self.sims.push(Sim {
            cur_start,
            old,
            new,
        });
    }

    /// Single-site `ReplaceBlocks` scoped to the current line range of original lines `a..=b`.
    fn blocks(&mut self, a: usize, b: usize, target: &str, replacement: &str) {
        let old = self.original(a, b).join("\n");
        assert_eq!(
            old.matches(target).count(),
            1,
            "block target must be unique inside its scope"
        );
        self.edits.push(FileEdit::ReplaceBlocks {
            path: self.path.into(),
            blocks: vec![TextBlock {
                target: target.into(),
                replacement: replacement.into(),
                replace_all: false,
                start_line: Some(self.cur(a)),
                end_line: Some(self.cur(b)),
            }],
            rev: None,
        });
        self.push_sim(a, b, split_lines(&old.replacen(target, replacement, 1)));
    }

    /// `ReplaceLines` on ORIGINAL lines `a..=b` with the ORIGINAL rev.
    fn lines(&mut self, a: usize, b: usize, replacement: &str) {
        self.edits.push(FileEdit::ReplaceLines {
            path: self.path.into(),
            start_line: a,
            end_line: b,
            replacement: replacement.into(),
            rev: Some(self.rev.clone()),
        });
        self.push_sim(a, b, split_lines(replacement));
    }

    fn replace_symbol(&mut self, symbol: &str, a: usize, b: usize, decl: &str) {
        self.edits.push(FileEdit::ReplaceSymbolBody {
            path: self.path.into(),
            symbol: symbol.into(),
            replacement: decl.into(),
            rev: None,
        });
        self.push_sim(a, b, split_lines(decl));
    }

    /// Inserts `insert` (no trailing LF) before the doc/attribute block that starts at line `a`.
    fn insert_before(&mut self, symbol: &str, a: usize, insert: &str) {
        self.edits.push(FileEdit::InsertBeforeSymbol {
            path: self.path.into(),
            symbol: symbol.into(),
            insert: format!("{insert}\n"),
        });
        let mut new = split_lines(insert);
        new.extend(self.original(a, a));
        self.push_sim(a, a, new);
    }

    /// Independent expected text: replays every step on a line vector, asserting that each
    /// step's planned current coordinates still point at its original lines.
    fn simulate(&self) -> String {
        let mut lines: Vec<String> = self.source.lines().map(str::to_owned).collect();
        for (i, sim) in self.sims.iter().enumerate() {
            let at = sim.cur_start - 1;
            assert_eq!(
                &lines[at..at + sim.old.len()],
                &sim.old[..],
                "step {i}: planned coordinates drifted"
            );
            lines.splice(at..at + sim.old.len(), sim.new.iter().cloned());
        }
        let mut out = lines.join("\n");
        if self.source.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    fn request(&self) -> ApplyRequest {
        ApplyRequest {
            edits: self.edits.clone(),
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Benchmark cases
// ---------------------------------------------------------------------------------------------

fn plan_head_txt() -> Plan {
    let source: String = (1..=100_000)
        .map(|i| format!("row {i:06} alpha beta gamma\n"))
        .collect();
    let mut plan = Plan::new(TXT, source);
    for j in 0..50 {
        let a = 4 * j + 1;
        plan.blocks(
            a,
            a,
            &format!("row {a:06} alpha"),
            &format!("row {a:06} ALPHA\nrow {a:06} inserted"),
        );
        let l = 4 * j + 3;
        plan.lines(
            l,
            l,
            &format!("row {l:06} replaced by an original-line edit"),
        );
    }
    plan
}

fn plan_head_rs() -> Plan {
    let mut plan = Plan::new(RS, rust_source((100_000 - HEADER_LINES) / UNIT_LINES));
    for k in 0..50 {
        let t = unit_tag_line(k);
        plan.blocks(
            t,
            t,
            &tag_stmt(k),
            &format!("{}\n    let probe = (x, [1u8, 2], tag.len());", tag_stmt(k)),
        );
        let b = unit_base_line(k);
        plan.lines(b, b, "    let base = x.wrapping_mul(43).rotate_left(3);");
    }
    plan
}

const INTERLEAVED_UNITS: usize = 2_500;

/// `with_symbols = false` turns the symbol steps into extra `ReplaceBlocks` steps, isolating
/// position mapping / line-offset cost from symbol-collection cost.
fn plan_interleaved(steps: usize, with_symbols: bool) -> Plan {
    let units = INTERLEAVED_UNITS.max(steps);
    let mut plan = Plan::new(RS, rust_source(units));
    for s in 0..steps {
        let k = s * units / steps;
        match s % 10 {
            0 | 2 | 4 | 6 => blocks_step(&mut plan, k),
            8 if !with_symbols => blocks_step(&mut plan, k),
            8 if (s / 10).is_multiple_of(2) => {
                plan.replace_symbol(
                    &format!("fn_{k:05}"),
                    unit_fn_line(k),
                    unit_fn_end_line(k),
                    &new_fn_decl(k),
                );
            }
            8 => {
                plan.insert_before(
                    &format!("fn_{k:05}"),
                    unit_doc_line(k),
                    &format!("/// Inserted constant {k:05}.\npub const K_{k:05}: u64 = {k};"),
                );
            }
            _ => {
                let b = unit_base_line(k);
                plan.lines(b, b, "    let base = x.wrapping_mul(53).rotate_left(3);\n    let base = base ^ 0x11;");
            }
        }
    }
    plan
}

fn blocks_step(plan: &mut Plan, k: usize) {
    let t = unit_tag_line(k);
    plan.blocks(
        t,
        t,
        &tag_stmt(k),
        &format!("{}\n    let probe = (x, [1u8, 2], tag.len());", tag_stmt(k)),
    );
}

// ---------------------------------------------------------------------------------------------
// Runner, oracle, measurement
// ---------------------------------------------------------------------------------------------

fn run_once(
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
        let lo = s.as_bytes()[..idx.min(s.len())]
            .iter()
            .rposition(|&c| c == b'\n')
            .map_or(0, |p| p + 1);
        String::from_utf8_lossy(&s.as_bytes()[lo..(lo + 160).min(s.len())]).into_owned()
    };
    format!(
        "first difference at byte {idx} (L{line}): got {:?} expected {:?}",
        ctx(a),
        ctx(b)
    )
}

fn syntax_error_free(text: &str) -> bool {
    olem_graph::parse_tree(GrammarId::Rust, text).is_some_and(|tree| !tree.root_node().has_error())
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

fn measure(root: &Path, name: &str, plan: &Plan) -> anyhow::Result<()> {
    let expected = plan.simulate();
    let req = plan.request();
    let is_rust = plan.path == RS;
    anyhow::ensure!(
        !is_rust || syntax_error_free(&plan.source),
        "{name}: generated source must parse cleanly"
    );
    // Untimed oracle.
    let (_, _, resp) = run_once(root, plan.path, plan.source.as_bytes(), &req)?;
    anyhow::ensure!(
        resp.edit_status == EditStatus::Committed,
        "{name}: expected Committed, got {:?}: {:?} {:?}",
        resp.edit_status,
        resp.error,
        resp.failed_files
    );
    let after = fs::read_to_string(root.join(plan.path))?;
    anyhow::ensure!(
        after == expected,
        "{name}: output mismatch, {}",
        first_diff(&after, &expected)
    );
    anyhow::ensure!(
        !is_rust || syntax_error_free(&after),
        "{name}: committed Rust text has syntax errors"
    );
    // Timed.
    let (warm_prepare, warm_total, _) = run_once(root, plan.path, plan.source.as_bytes(), &req)?;
    let runs = if warm_total > Duration::from_secs(5) {
        3
    } else if warm_total > Duration::from_millis(200) {
        5
    } else {
        9
    };
    let (mut prepare, mut total) = (Vec::with_capacity(runs), Vec::with_capacity(runs));
    for _ in 0..runs {
        let (p, t, resp) = run_once(root, plan.path, plan.source.as_bytes(), &req)?;
        anyhow::ensure!(
            resp.edit_status == EditStatus::Committed,
            "{name}: timed run not committed"
        );
        anyhow::ensure!(
            fs::read(root.join(plan.path))? == expected.as_bytes(),
            "{name}: timed run output drifted"
        );
        prepare.push(p);
        total.push(t);
    }
    prepare.sort_unstable();
    total.sort_unstable();
    let mid = runs / 2;
    let count = |pred: fn(&FileEdit) -> bool| req.edits.iter().filter(|e| pred(e)).count();
    println!(
        "{:<20} lines={:<6} edits={:<4} (blocks={} lines={} symbol={} insert={}) runs={} prepare_med={:.3}ms [{:.3}..{:.3}] total_med={:.3}ms [{:.3}..{:.3}] warmup={:.3}/{:.3}ms maxrss={:.1}MiB",
        name,
        plan.source.lines().count(),
        req.edits.len(),
        count(|e| matches!(e, FileEdit::ReplaceBlocks { .. })),
        count(|e| matches!(e, FileEdit::ReplaceLines { .. })),
        count(|e| matches!(e, FileEdit::ReplaceSymbolBody { .. })),
        count(|e| matches!(e, FileEdit::InsertBeforeSymbol { .. })),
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

// ---------------------------------------------------------------------------------------------
// Untimed correctness checks
// ---------------------------------------------------------------------------------------------

fn tblock(path: &str, target: &str, replacement: &str) -> FileEdit {
    FileEdit::ReplaceBlocks {
        path: path.into(),
        blocks: vec![TextBlock {
            target: target.into(),
            replacement: replacement.into(),
            replace_all: false,
            start_line: None,
            end_line: None,
        }],
        rev: None,
    }
}

fn tlines(path: &str, rev: &str, a: usize, b: usize, replacement: &str) -> FileEdit {
    FileEdit::ReplaceLines {
        path: path.into(),
        start_line: a,
        end_line: b,
        replacement: replacement.into(),
        rev: Some(rev.into()),
    }
}

fn expect_committed(
    root: &Path,
    label: &str,
    path: &str,
    source: &[u8],
    edits: Vec<FileEdit>,
    expected: &[u8],
) -> anyhow::Result<()> {
    let req = ApplyRequest {
        edits,
        ..Default::default()
    };
    let (_, _, resp) = run_once(root, path, source, &req)?;
    anyhow::ensure!(
        resp.edit_status == EditStatus::Committed,
        "{label}: expected Committed, got {:?}: {:?}",
        resp.edit_status,
        resp.error
    );
    let after = fs::read(root.join(path))?;
    anyhow::ensure!(
        after == expected,
        "{label}: byte mismatch\n  got      {:?}\n  expected {:?}",
        String::from_utf8_lossy(&after),
        String::from_utf8_lossy(expected)
    );
    Ok(())
}

fn expect_conflict(
    root: &Path,
    label: &str,
    path: &str,
    source: &[u8],
    edits: Vec<FileEdit>,
) -> anyhow::Result<()> {
    let req = ApplyRequest {
        edits,
        ..Default::default()
    };
    let (_, _, resp) = run_once(root, path, source, &req)?;
    anyhow::ensure!(
        resp.edit_status == EditStatus::AbortedConflict,
        "{label}: expected AbortedConflict, got {:?}: {:?}",
        resp.edit_status,
        resp.error
    );
    anyhow::ensure!(
        fs::read(root.join(path))? == source,
        "{label}: rejected request modified the file"
    );
    Ok(())
}

fn twelve_lines() -> String {
    (1..=12).map(|i| format!("line{i:02}\n")).collect()
}

fn check_multiline_then_orig_lines(root: &Path) -> anyhow::Result<()> {
    let src = twelve_lines();
    let rev = rev_of(&src);
    let edits = vec![
        tblock(TXT, "line03", "line03\nins_a\nins_b"),
        tlines(TXT, &rev, 7, 7, "SEVEN"),
        tblock(TXT, "line09", "nine\n9b\n9c"),
        tlines(TXT, &rev, 10, 11, "TEN-ELEVEN"),
        tblock(TXT, "line01", "ONE\n1b"),
        tlines(TXT, &rev, 12, 12, ""),
        tlines(TXT, &rev, 2, 2, "TWO"),
    ];
    let expected = "ONE\n1b\nTWO\nline03\nins_a\nins_b\nline04\nline05\nline06\nSEVEN\nline08\nnine\n9b\n9c\nTEN-ELEVEN\n";
    expect_committed(
        root,
        "multiline_then_orig_lines/txt",
        TXT,
        src.as_bytes(),
        edits,
        expected.as_bytes(),
    )?;

    // Rust: symbol-level multi-line insert, then an original-line edit further down.
    let src = rust_source(6);
    let rev = rev_of(&src);
    let insert =
        "/// Inserted A.\npub const A: u64 = 1;\n\n/// Inserted B.\npub const B: u64 = 2;\n";
    let new_tag = "    let tag = \"tag_00003_orig_line\";";
    let edits = vec![
        FileEdit::InsertBeforeSymbol {
            path: RS.into(),
            symbol: "fn_00001".into(),
            insert: insert.into(),
        },
        tlines(RS, &rev, unit_tag_line(3), unit_tag_line(3), new_tag),
        FileEdit::ReplaceSymbolBody {
            path: RS.into(),
            symbol: "fn_00004".into(),
            replacement: new_fn_decl(4),
            rev: None,
        },
        tlines(
            RS,
            &rev,
            unit_base_line(5),
            unit_base_line(5),
            "    let base = x.wrapping_mul(7).rotate_left(1);",
        ),
    ];
    let mut expected = src.replacen(
        "/// Computes value for item 00001.\n",
        &format!("{insert}/// Computes value for item 00001.\n"),
        1,
    );
    expected = expected.replacen(&tag_stmt(3), new_tag, 1);
    expected = expected.replacen(&fn_decl(4), &new_fn_decl(4), 1);
    let base5 = format!("{}\n{BASE_STMT}", tag_stmt(5));
    expected = expected.replacen(
        &base5,
        &format!(
            "{}\n    let base = x.wrapping_mul(7).rotate_left(1);",
            tag_stmt(5)
        ),
        1,
    );
    expect_committed(
        root,
        "multiline_then_orig_lines/rs",
        RS,
        src.as_bytes(),
        edits,
        expected.as_bytes(),
    )?;
    anyhow::ensure!(
        syntax_error_free(&expected),
        "multiline_then_orig_lines/rs: expected text must parse"
    );
    Ok(())
}

fn check_conflict_rejections(root: &Path) -> anyhow::Result<()> {
    let src = twelve_lines();
    let rev = rev_of(&src);
    let bytes = src.as_bytes();
    expect_conflict(
        root,
        "conflict/lines_over_replaced_block",
        TXT,
        bytes,
        vec![
            tblock(TXT, "line05", "L5\nextra"),
            tlines(TXT, &rev, 5, 5, "x"),
        ],
    )?;
    expect_conflict(
        root,
        "conflict/lines_over_replaced_lines",
        TXT,
        bytes,
        vec![
            tlines(TXT, &rev, 3, 4, "a"),
            tblock(TXT, "line08", "B"),
            tlines(TXT, &rev, 4, 4, "c"),
        ],
    )?;
    expect_conflict(
        root,
        "conflict/lines_inside_deleted_range",
        TXT,
        bytes,
        vec![
            tlines(TXT, &rev, 6, 7, ""),
            tblock(TXT, "line10", "TEN"),
            tlines(TXT, &rev, 7, 7, "z"),
        ],
    )?;
    expect_conflict(
        root,
        "conflict/lines_straddling_deleted_range",
        TXT,
        bytes,
        vec![
            tlines(TXT, &rev, 6, 7, ""),
            tblock(TXT, "line10", "TEN"),
            tlines(TXT, &rev, 5, 6, "z"),
        ],
    )?;
    expect_conflict(
        root,
        "conflict/lines_over_block_that_inserted_lines",
        TXT,
        bytes,
        vec![
            tblock(TXT, "line08\n", "line08\nNEW\n"),
            tblock(TXT, "line01", "ONE"),
            tlines(TXT, &rev, 8, 9, "z"),
        ],
    )?;
    // Positive control: ranges abutting (not overlapping) the deleted range are accepted.
    expect_committed(
        root,
        "conflict/abutting_control",
        TXT,
        bytes,
        vec![
            tlines(TXT, &rev, 6, 7, ""),
            tblock(TXT, "line10", "TEN"),
            tlines(TXT, &rev, 8, 8, "EIGHT"),
            tlines(TXT, &rev, 5, 5, "FIVE"),
        ],
        b"line01\nline02\nline03\nline04\nFIVE\nEIGHT\nline09\nTEN\nline11\nline12\n",
    )?;
    Ok(())
}

fn check_unicode_crlf_fidelity(root: &Path) -> anyhow::Result<()> {
    let src = "héllo wörld\r\n世界 🌍 end\r\nline3 ✓\r\nlast行";
    let rev = rev_of(src);
    expect_committed(
        root,
        "fidelity/crlf_unicode_no_trailing_lf",
        TXT,
        src.as_bytes(),
        vec![
            tblock(TXT, "世界", "世界🎉\n新行"),
            tlines(TXT, &rev, 3, 3, "LINE3 ✔"),
            tlines(TXT, &rev, 4, 4, "最后一行"),
        ],
        "héllo wörld\r\n世界🎉\r\n新行 🌍 end\r\nLINE3 ✔\r\n最后一行".as_bytes(),
    )?;

    let src = "α\nβγ\n😀 tail";
    let rev = rev_of(src);
    expect_committed(
        root,
        "fidelity/lf_emoji_no_trailing_lf",
        TXT,
        src.as_bytes(),
        vec![
            tblock(TXT, "β", "ββββ"),
            tlines(TXT, &rev, 3, 3, "😎 done"),
            tlines(TXT, &rev, 1, 1, "Ω"),
        ],
        "Ω\nββββγ\n😎 done".as_bytes(),
    )?;

    let src = "a\r\nb\r\nc\r\n";
    let rev = rev_of(src);
    expect_committed(
        root,
        "fidelity/crlf_multiline_replacement",
        TXT,
        src.as_bytes(),
        vec![tlines(TXT, &rev, 2, 2, "B1\r\nB2"), tblock(TXT, "c", "ç")],
        "a\r\nB1\r\nB2\r\nç\r\n".as_bytes(),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------

enum Entry {
    Check(fn(&Path) -> anyhow::Result<()>),
    Bench(fn() -> Plan),
}

fn main() -> anyhow::Result<()> {
    let filter = std::env::args().nth(1).unwrap_or_default();
    let entries: [(&str, Entry); 9] = [
        (
            "check_multiline_then_orig_lines",
            Entry::Check(check_multiline_then_orig_lines),
        ),
        (
            "check_conflict_rejections",
            Entry::Check(check_conflict_rejections),
        ),
        (
            "check_unicode_crlf_fidelity",
            Entry::Check(check_unicode_crlf_fidelity),
        ),
        ("head_100k_x100_txt", Entry::Bench(plan_head_txt)),
        ("head_100k_x100_rs", Entry::Bench(plan_head_rs)),
        (
            "interleaved_100",
            Entry::Bench(|| plan_interleaved(100, true)),
        ),
        (
            "interleaved_1000",
            Entry::Bench(|| plan_interleaved(1_000, true)),
        ),
        (
            "interleaved_2500",
            Entry::Bench(|| plan_interleaved(2_500, true)),
        ),
        (
            "interleaved_nosym_2500",
            Entry::Bench(|| plan_interleaved(2_500, false)),
        ),
    ];
    let exact = entries.iter().any(|(name, _)| *name == filter);
    let selected: Vec<_> = entries
        .iter()
        .filter(|(name, _)| {
            if exact {
                *name == filter
            } else {
                name.contains(filter.as_str())
            }
        })
        .collect();
    if selected.is_empty() {
        let names: Vec<_> = entries.iter().map(|(n, _)| *n).collect();
        anyhow::bail!(
            "no case matches filter {filter:?}; cases: {}",
            names.join(", ")
        );
    }
    let root = tempfile::tempdir()?;
    for (name, entry) in selected {
        match entry {
            Entry::Check(check) => {
                check(root.path())?;
                println!("{name:<32} ok");
            }
            Entry::Bench(build) => measure(root.path(), name, &build())?,
        }
    }
    Ok(())
}
