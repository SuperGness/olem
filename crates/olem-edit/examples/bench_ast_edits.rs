//! AST-aware edit benchmark on generated multi-function Rust files.
//!
//! ```sh
//! cargo build --release --locked -p olem-edit --example bench_ast_edits
//! target/release/examples/bench_ast_edits                 # every case
//! target/release/examples/bench_ast_edits 100k            # cases whose name contains "100k"
//! /usr/bin/time -l target/release/examples/bench_ast_edits 100k_full_replace   # isolated peak RSS
//! ```
//!
//! Every case first runs an untimed correctness oracle (commit, byte-exact comparison with an
//! independently computed expected text, from-scratch Tree-sitter reparse with zero ERROR/MISSING
//! nodes). The 50k case additionally asserts that broken edits are rejected with `AbortedAst`.
//! Then it reports the median `prepare_edits` latency and the median prepare+commit latency
//! (1 warmup + 9 timed runs; 5 when the warmup exceeds 200 ms, 3 above 5 s) and `ru_maxrss`.
//! Only public `olem_edit` / `olem_graph` / `olem_proto` APIs are used so the same file builds
//! against both the pre- and post-optimisation `olem-edit`.
use olem_edit::{commit_prepared_edits_with_hooks, prepare_edits};
use olem_proto::{ApplyRequest, EditStatus, FileEdit, GrammarId, TextBlock};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const PATH: &str = "bench.rs";
const IMPORTS: &str = "use std::cell::RefCell;\nuse std::collections::HashMap;\nuse std::fmt::Write as _;\nuse std::sync::Arc;";
const NEW_IMPORTS: &str = "use std::cell::RefCell;\nuse std::collections::{BTreeMap, HashMap};\nuse std::fmt::Write as _;\nuse std::rc::Rc;\nuse std::sync::Arc;";
/// Lines before the first unit: doc, inner attr, blank, 4 `use`, blank.
const HEADER_LINES: usize = 8;
/// Lines per generated unit (struct + documented, attributed function + blank separators).
const UNIT_LINES: usize = 20;

// ---------------------------------------------------------------------------------------------
// Generated source
// ---------------------------------------------------------------------------------------------

struct RustFile {
    text: String,
    units: usize,
    stride: usize,
}

impl RustFile {
    fn new(target_lines: usize) -> Self {
        let units = (target_lines - HEADER_LINES) / UNIT_LINES;
        let stride = (units / 100).max(1);
        let mut text = String::with_capacity(units * 720 + 256);
        text.push_str("//! Generated benchmark module.\n#![allow(dead_code, unused_imports)]\n\n");
        text.push_str(IMPORTS);
        text.push_str("\n\n");
        for k in 0..units {
            let mul = mul_for(k, stride);
            text.push_str(&format!(
                "/// Record type {k:05}.\n#[derive(Debug, Clone, Copy, Default)]\npub struct Rec{k:05} {{\n    pub a: u64,\n    pub b: [u32; 4],\n}}\n\n/// Computes value for item {k:05}.\n#[inline]\n{}\n\n",
                fn_decl(k, mul)
            ));
        }
        let file = Self {
            text,
            units,
            stride,
        };
        debug_assert_eq!(file.line_count(), HEADER_LINES + units * UNIT_LINES);
        file
    }

    fn line_count(&self) -> usize {
        self.text.bytes().filter(|&b| b == b'\n').count()
    }

    /// "Hot" units (exactly 100, or every unit for small files) use `wrapping_mul(37)`.
    fn mul(&self, k: usize) -> u32 {
        mul_for(k, self.stride)
    }

    /// 1-based line of `let tag = "tag_k";` in unit `k`.
    fn tag_line(&self, k: usize) -> usize {
        HEADER_LINES + k * UNIT_LINES + 11
    }

    fn rev(&self) -> String {
        blake3::hash(self.text.as_bytes()).to_hex()[..6].to_owned()
    }
}

fn mul_for(k: usize, stride: usize) -> u32 {
    if k.is_multiple_of(stride) && k / stride < 100 {
        37
    } else {
        31
    }
}

fn fn_decl(k: usize, mul: u32) -> String {
    format!(
        "pub fn fn_{k:05}(x: u64, m: &HashMap<u64, u64>) -> u64 {{\n{}\n{}\n    let v = vec![(base, 1u64), (base ^ 0x5, tag.len() as u64)];\n    let s: u64 = v.iter().map(|(p, q)| p.wrapping_add(*q)).sum();\n    match m.get(&s) {{\n        Some(y) => (s ^ y).wrapping_add(Rec{k:05} {{ a: 1, b: [0; 4] }}.a),\n        None => s,\n    }}\n}}",
        tag_stmt(k),
        base_stmt(mul)
    )
}

fn tag_stmt(k: usize) -> String {
    format!("    let tag = \"tag_{k:05}\";")
}

fn base_stmt(mul: u32) -> String {
    format!("    let base = x.wrapping_mul({mul}).rotate_left(3);")
}

fn new_fn_decl(k: usize) -> String {
    format!(
        "pub fn fn_{k:05}(x: u64, m: &HashMap<u64, u64>) -> u64 {{\n    let tag = \"tag_{k:05}_v2\";\n    let acc = (0..4u64).fold(x, |a, i| a.rotate_left(i as u32) ^ (i * 7));\n    let pairs = [(acc, [1u8, 2]), (acc ^ 3, [3, 4])];\n    m.get(&acc).copied().unwrap_or(pairs[0].0).wrapping_add(tag.len() as u64)\n}}"
    )
}

fn replace_once(haystack: &str, old: &str, new: &str) -> String {
    let hits = haystack.matches(old).count();
    assert_eq!(
        hits, 1,
        "oracle target must be unique, found {hits}: {old:?}"
    );
    haystack.replacen(old, new, 1)
}

fn block(
    target: impl Into<String>,
    replacement: impl Into<String>,
    replace_all: bool,
) -> TextBlock {
    TextBlock {
        target: target.into(),
        replacement: replacement.into(),
        replace_all,
        start_line: None,
        end_line: None,
    }
}

fn blocks_edit(blocks: Vec<TextBlock>) -> FileEdit {
    FileEdit::ReplaceBlocks {
        path: PATH.into(),
        blocks,
        rev: None,
    }
}

fn symbol_edit(symbol: impl Into<String>, replacement: impl Into<String>) -> FileEdit {
    FileEdit::ReplaceSymbolBody {
        path: PATH.into(),
        symbol: symbol.into(),
        replacement: replacement.into(),
        rev: None,
    }
}

fn request(edits: Vec<FileEdit>) -> ApplyRequest {
    ApplyRequest {
        edits,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------------------------

struct Case {
    name: &'static str,
    source: RustFile,
    request: ApplyRequest,
    expected: String,
    /// Run the AST-rejection oracle on this case's source.
    reject_check: bool,
}

fn case_1k_single_fn() -> Case {
    let f = RustFile::new(1_000);
    let k = f.units / 2;
    let expected = replace_once(&f.text, &fn_decl(k, f.mul(k)), &new_fn_decl(k));
    let request = request(vec![symbol_edit(format!("fn_{k:05}"), new_fn_decl(k))]);
    Case {
        name: "1k_single_fn",
        source: f,
        request,
        expected,
        reject_check: false,
    }
}

fn case_10k_imports_and_adj() -> Case {
    let f = RustFile::new(10_000);
    let k = f.units / 2;
    let target = format!("{}\n{}", tag_stmt(k), base_stmt(f.mul(k)));
    let replacement = format!(
        "{}\n    let base = x.wrapping_mul(41).rotate_left(3) ^ ((x >> 7) & 0xff);\n    let _probe = [(base, tag.len()), (base + 1, 0)];",
        tag_stmt(k)
    );
    let mut expected = replace_once(&f.text, IMPORTS, NEW_IMPORTS);
    expected = replace_once(&expected, &target, &replacement);
    expected = replace_once(
        &expected,
        &fn_decl(k + 1, f.mul(k + 1)),
        &new_fn_decl(k + 1),
    );
    let request = request(vec![
        symbol_edit("imports", format!("{NEW_IMPORTS}\n")),
        blocks_edit(vec![block(target, replacement, false)]),
        symbol_edit(format!("fn_{:05}", k + 1), new_fn_decl(k + 1)),
    ]);
    Case {
        name: "10k_imports_and_adj",
        source: f,
        request,
        expected,
        reject_check: false,
    }
}

fn scattered_units(f: &RustFile, n: usize, offset: usize) -> Vec<usize> {
    (0..n)
        .map(|i| (i * f.units / n + offset).min(f.units - 1))
        .collect()
}

fn case_50k_10_cross_fn() -> Case {
    let f = RustFile::new(50_000);
    let mut expected = f.text.clone();
    let mut blocks = Vec::new();
    for k in scattered_units(&f, 10, 3) {
        let target = format!("{}\n{}", tag_stmt(k), base_stmt(f.mul(k)));
        let replacement = format!(
            "{}\n    let base = x.wrapping_mul({}).rotate_left(3) ^ ((x >> 7) & 0xff);\n    let _probe = [(base, tag.len()), (base + 1, 0)];",
            tag_stmt(k),
            f.mul(k) + 2
        );
        expected = replace_once(&expected, &target, &replacement);
        blocks.push(block(target, replacement, false));
    }
    let request = request(vec![blocks_edit(blocks)]);
    Case {
        name: "50k_10_cross_fn",
        source: f,
        request,
        expected,
        reject_check: true,
    }
}

fn case_100k_scattered_replace_all() -> Case {
    let f = RustFile::new(100_000);
    let hits = f.text.matches("wrapping_mul(37)").count();
    assert_eq!(hits, 100, "hot-site generator must yield exactly 100 sites");
    let expected = f.text.replace("wrapping_mul(37)", "wrapping_mul(39)");
    let request = request(vec![blocks_edit(vec![block(
        "wrapping_mul(37)",
        "wrapping_mul(39)",
        true,
    )])]);
    Case {
        name: "100k_100_scattered_replace_all",
        source: f,
        request,
        expected,
        reject_check: false,
    }
}

fn case_100k_scattered_multi_block() -> Case {
    let f = RustFile::new(100_000);
    let mut expected = f.text.clone();
    let mut blocks = Vec::new();
    for k in scattered_units(&f, 100, 1) {
        let replacement = format!("    let tag = \"tag_{k:05}_mb\";");
        expected = replace_once(&expected, &tag_stmt(k), &replacement);
        blocks.push(block(tag_stmt(k), replacement, false));
    }
    let request = request(vec![blocks_edit(blocks)]);
    Case {
        name: "100k_100_scattered_multi_block",
        source: f,
        request,
        expected,
        reject_check: false,
    }
}

fn case_100k_scattered_lines() -> Case {
    let f = RustFile::new(100_000);
    let rev = f.rev();
    let mut expected = f.text.clone();
    let mut edits = Vec::new();
    for k in scattered_units(&f, 100, 2) {
        let line = f.tag_line(k);
        assert_eq!(
            f.text.lines().nth(line - 1),
            Some(tag_stmt(k).as_str()),
            "tag_line formula"
        );
        let replacement = format!("    let tag = \"tag_{k:05}_ln\";");
        expected = replace_once(
            &expected,
            &format!("{}\n", tag_stmt(k)),
            &format!("{replacement}\n"),
        );
        edits.push(FileEdit::ReplaceLines {
            path: PATH.into(),
            start_line: line,
            end_line: line,
            replacement,
            rev: Some(rev.clone()),
        });
    }
    Case {
        name: "100k_100_scattered_lines",
        source: f,
        request: request(edits),
        expected,
        reject_check: false,
    }
}

fn case_100k_full_replace() -> Case {
    let f = RustFile::new(100_000);
    let expected = f
        .text
        .replace("wrapping_mul(31)", "wrapping_mul(33)")
        .replace("rotate_left(3)", "rotate_left(5)");
    let request = request(vec![blocks_edit(vec![
        block("wrapping_mul(31)", "wrapping_mul(33)", true),
        block("rotate_left(3)", "rotate_left(5)", true),
    ])]);
    Case {
        name: "100k_full_replace",
        source: f,
        request,
        expected,
        reject_check: false,
    }
}

// ---------------------------------------------------------------------------------------------
// Oracle + measurement
// ---------------------------------------------------------------------------------------------

/// Counts ERROR / MISSING nodes of a fresh, from-scratch parse; returns the first site.
fn syntax_errors(text: &str) -> (usize, Option<(usize, usize, String)>) {
    let tree = olem_graph::parse_tree(GrammarId::Rust, text).expect("Rust grammar is built in");
    if !tree.root_node().has_error() {
        return (0, None);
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
                return (count, first);
            }
        }
    }
}

fn first_diff(a: &str, b: &str) -> String {
    let idx = a
        .bytes()
        .zip(b.bytes())
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    let line = a[..idx.min(a.len())]
        .bytes()
        .filter(|&c| c == b'\n')
        .count()
        + 1;
    let ctx = |s: &str| {
        let lo = s[..idx.min(s.len())].rfind('\n').map_or(0, |p| p + 1);
        s[lo..].lines().take(3).collect::<Vec<_>>().join("\\n")
    };
    format!(
        "first difference at byte {idx} (L{line}): got {:?} expected {:?}",
        ctx(a),
        ctx(b)
    )
}

fn run_once(
    root: &Path,
    source: &str,
    req: &ApplyRequest,
) -> anyhow::Result<(Duration, Duration, olem_proto::ApplyResponse)> {
    fs::write(root.join(PATH), source)?;
    let start = Instant::now();
    let staged = prepare_edits(root, req)?;
    let prepare = start.elapsed();
    let outcome = commit_prepared_edits_with_hooks(staged, None, None, None, None)?;
    let total = start.elapsed();
    Ok((prepare, total, outcome.response))
}

fn check_case(root: &Path, case: &Case) -> anyhow::Result<()> {
    let (src_errors, _) = syntax_errors(&case.source.text);
    anyhow::ensure!(
        src_errors == 0,
        "{}: generated source must parse cleanly",
        case.name
    );
    let (_, _, resp) = run_once(root, &case.source.text, &case.request)?;
    anyhow::ensure!(
        resp.edit_status == EditStatus::Committed,
        "{}: expected Committed, got {:?}: {:?} {:?}",
        case.name,
        resp.edit_status,
        resp.error,
        resp.failed_files
    );
    let after = fs::read_to_string(root.join(PATH))?;
    anyhow::ensure!(
        after == case.expected,
        "{}: output mismatch, {}",
        case.name,
        first_diff(&after, &case.expected)
    );
    let (errors, first) = syntax_errors(&after);
    anyhow::ensure!(
        errors == 0,
        "{}: committed text has {errors} syntax error node(s), first {first:?}",
        case.name
    );
    if case.reject_check {
        check_ast_rejections(root, case)?;
    }
    Ok(())
}

/// Appends intentionally broken edits to the (valid) case request; each must abort with
/// `AbortedAst` and leave the file untouched.
fn check_ast_rejections(root: &Path, case: &Case) -> anyhow::Result<()> {
    let f = &case.source;
    let k = f.units / 3 + 1;
    let broken: [(&str, FileEdit); 3] = [
        (
            "let_eq_semicolon",
            blocks_edit(vec![block(tag_stmt(k), "    let = ;", false)]),
        ),
        (
            "unclosed_brace",
            symbol_edit(
                format!("fn_{k:05}"),
                format!(
                    "pub fn fn_{k:05}(x: u64) -> u64 {{\n    let y = x + 1;\n    if y > 2 {{\n        y\n"
                ),
            ),
        ),
        (
            "unbalanced_paren_lines",
            FileEdit::ReplaceLines {
                path: PATH.into(),
                start_line: f.tag_line(k + 1),
                end_line: f.tag_line(k + 1),
                replacement: "    let tag = (\"oops\";".into(),
                rev: Some(f.rev()),
            },
        ),
    ];
    for (label, bad) in broken {
        let mut req = case.request.clone();
        req.edits.push(bad);
        let (_, _, resp) = run_once(root, &f.text, &req)?;
        anyhow::ensure!(
            resp.edit_status == EditStatus::AbortedAst,
            "{}: broken edit '{label}' must be AbortedAst, got {:?}: {:?}",
            case.name,
            resp.edit_status,
            resp.error
        );
        anyhow::ensure!(
            fs::read_to_string(root.join(PATH))? == f.text,
            "{}: '{label}' modified the file",
            case.name
        );
    }
    println!(
        "  {} AST gate: 3/3 broken edits rejected with AbortedAst, file untouched",
        case.name
    );
    Ok(())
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

fn measure(root: &Path, case: &Case) -> anyhow::Result<()> {
    check_case(root, case)?;
    let (warm_prepare, warm_total, resp) = run_once(root, &case.source.text, &case.request)?;
    anyhow::ensure!(
        resp.edit_status == EditStatus::Committed,
        "{}: warmup not committed",
        case.name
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
        let (p, t, resp) = run_once(root, &case.source.text, &case.request)?;
        anyhow::ensure!(
            resp.edit_status == EditStatus::Committed,
            "{}: timed run not committed",
            case.name
        );
        anyhow::ensure!(
            fs::read(root.join(PATH))? == case.expected.as_bytes(),
            "{}: timed run output drifted",
            case.name
        );
        prepare.push(p);
        total.push(t);
    }
    prepare.sort_unstable();
    total.sort_unstable();
    let mid = runs / 2;
    println!(
        "{:<32} lines={:<6} edits={:<3} runs={} prepare_med={:.3}ms [{:.3}..{:.3}] total_med={:.3}ms [{:.3}..{:.3}] warmup={:.3}/{:.3}ms maxrss={:.1}MiB",
        case.name,
        case.source.line_count(),
        case.request.edits.len(),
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

type CaseBuilder = (&'static str, fn() -> Case);

fn main() -> anyhow::Result<()> {
    let filter = std::env::args().nth(1).unwrap_or_default();
    let builders: [CaseBuilder; 7] = [
        ("1k_single_fn", case_1k_single_fn),
        ("10k_imports_and_adj", case_10k_imports_and_adj),
        ("50k_10_cross_fn", case_50k_10_cross_fn),
        (
            "100k_100_scattered_replace_all",
            case_100k_scattered_replace_all,
        ),
        (
            "100k_100_scattered_multi_block",
            case_100k_scattered_multi_block,
        ),
        ("100k_100_scattered_lines", case_100k_scattered_lines),
        ("100k_full_replace", case_100k_full_replace),
    ];
    let selected: Vec<_> = builders
        .iter()
        .filter(|(name, _)| name.contains(filter.as_str()))
        .collect();
    if selected.is_empty() {
        let names: Vec<_> = builders.iter().map(|(n, _)| *n).collect();
        anyhow::bail!(
            "no case matches filter {filter:?}; cases: {}",
            names.join(", ")
        );
    }
    let root = tempfile::tempdir()?;
    for (_, build) in selected {
        let case = build();
        measure(root.path(), &case)?;
    }
    Ok(())
}
