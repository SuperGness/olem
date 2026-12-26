//! Recognize diagnostic records in sanitized text. Keep one borrowed example per group.
use super::clip_line;
use std::fmt::Write as _;

const HEADER: &str = "--- Diagnostics ---";
const MAX_GROUPS: usize = 16;

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn typescript(line: &str) -> Option<&str> {
    const MARKER: &str = "error TS";
    for (offset, _) in line.match_indices(MARKER) {
        let prefix = &line[..offset];
        let after_err = &line[offset + MARKER.len()..];
        let Some((code, rest)) = after_err.split_once(": ") else {
            continue;
        };
        if !is_digits(code) || rest.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            let valid_paren = prefix
                .strip_suffix("): ")
                .and_then(|s| s.rsplit_once('('))
                .is_some_and(|(file, pos)| {
                    !file.is_empty()
                        && pos
                            .split_once(',')
                            .is_some_and(|(l, c)| is_digits(l) && is_digits(c))
                });
            let valid_colon = prefix.strip_suffix(" - ").and_then(|s| {
                let (file, c) = s.rsplit_once(':')?;
                let (file, l) = file.rsplit_once(':')?;
                Some(!file.is_empty() && is_digits(l) && is_digits(c))
            }) == Some(true);
            if !valid_paren && !valid_colon {
                continue;
            }
        }
        let start = offset + "error ".len();
        return Some(&line[start..start + 2 + code.len()]);
    }
    None
}

fn eslint(line: &str) -> Option<(bool, &str)> {
    let (pos, rest) = line.split_once(|c: char| c.is_ascii_whitespace())?;
    let (row, col) = pos.split_once(':')?;
    if !is_digits(row) || !is_digits(col) {
        return None;
    }
    let rest = rest.trim_start();
    let (warning, after_sev) = if let Some(r) = rest.strip_prefix("error") {
        (false, r)
    } else if let Some(r) = rest.strip_prefix("warning") {
        (true, r)
    } else {
        return None;
    };
    let body = after_sev
        .strip_prefix(|c: char| c.is_ascii_whitespace())?
        .trim_start();
    if body.is_empty() {
        return None;
    }
    let rule = body
        .rsplit_once("  ")
        .and_then(|(msg, tail)| {
            let rule = tail.trim_start();
            (!msg.trim().is_empty()
                && !rule.is_empty()
                && rule.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'@' | b'_' | b'.' | b'/' | b'-')
                }))
            .then_some(rule)
        })
        .or_else(|| {
            body.rsplit_once('\t').and_then(|(msg, tail)| {
                let rule = tail.trim_start();
                (!msg.trim().is_empty()
                    && !rule.is_empty()
                    && rule.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'@' | b'_' | b'.' | b'/' | b'-')
                    }))
                .then_some(rule)
            })
        });
    Some((warning, rule.unwrap_or(body)))
}

fn pytest_node(line: &str) -> Option<&str> {
    let rest = line
        .strip_prefix("FAILED ")
        .or_else(|| line.strip_prefix("ERROR "))?;
    let node = rest.split_once(" - ").map_or(rest, |(node, _)| node);
    (node.contains(".py::") || node.ends_with(".py")).then_some(node)
}

fn python_location(line: &str) -> Option<(&str, &str)> {
    let (_, rest) = line.rsplit_once(".py:")?;
    let (row, message) = rest.split_once(':')?;
    if row.is_empty() || !row.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((&line[..line.len() - message.len() - 1], message.trim()))
}

fn rust_location(line: &str) -> bool {
    let Some((_, pos)) = line
        .strip_prefix("--> ")
        .and_then(|s| s.rsplit_once(".rs:"))
    else {
        return false;
    };
    pos.split_once(':').is_some_and(|(row, col)| {
        [row, col]
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn clippy_rule(line: &str) -> Option<&str> {
    let rest = line
        .split_once("clippy::")
        .map(|(_, rest)| rest)
        .or_else(|| {
            let (_, url) = line.split_once("rust-lang.github.io/rust-clippy/")?;
            Some(url.split_once("index.html#")?.1)
        })?;
    let rule = rest
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-'))
        .next()?;
    (!rule.is_empty()).then_some(rule)
}

fn numbered_source(line: &str) -> bool {
    line.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && line
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .starts_with(' ')
}

/// Numeric templating loses locations, rule IDs and assertion values.
pub(super) fn protected(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("E   ")
        || line.starts_with(">   ")
        || rust_location(line)
        || pytest_node(line).is_some()
        || python_location(line).is_some()
        || typescript(line).is_some()
        || eslint(line).is_some()
        || (numbered_source(line) && line.contains(" |"))
}

#[derive(PartialEq, Eq)]
enum Key<'a> {
    TypeScript(&'a str),
    Eslint(&'a str),
    Pytest(&'a str),
    Trace(&'a str),
    Clippy(&'a str),
    Other,
}

struct Group<'a> {
    key: Key<'a>,
    row: usize,
    file: Option<&'a str>,
    count: usize,
}

fn classify<'a>(
    lines: &[&'a str],
    i: usize,
    file: &mut Option<&'a str>,
) -> Option<(bool, Key<'a>)> {
    let line = lines[i].trim();
    if let Some((warning, rule)) = eslint(line) {
        // Stylish prints one filename above a block of indented line:column rows.
        if file.is_none() {
            let path = lines[i.checked_sub(1)?].trim();
            let (_, ext) = path.rsplit_once('.')?;
            if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            *file = Some(path);
        }
        return Some((warning, Key::Eslint(rule)));
    }
    *file = None;
    if let Some(code) = typescript(line) {
        return Some((false, Key::TypeScript(code)));
    }
    if let Some(node) = pytest_node(line) {
        return Some((false, Key::Pytest(node)));
    }
    if let Some((location, message)) = python_location(line) {
        let exception = message.split(':').next()?;
        let short_trace = message.starts_with("in ")
            && lines[i + 1..].iter().take(4).any(|s| s.starts_with("E   "));
        if short_trace || exception.ends_with("Error") || exception.ends_with("Exception") {
            return Some((false, Key::Trace(location)));
        }
    }
    let warning = line.starts_with("warning: ");
    if (warning || line.starts_with("error: ")) && rust_location(lines.get(i + 1)?.trim()) {
        let rule = lines[i + 2..]
            .iter()
            .take(20)
            .take_while(|s| s.starts_with(char::is_whitespace) || numbered_source(s))
            .filter(|s| !numbered_source(s.trim_start()))
            .find_map(|s| clippy_rule(s))?;
        return Some((warning, Key::Clippy(rule)));
    }
    None
}

impl Group<'_> {
    fn sample(&self, lines: &[&str]) -> String {
        let i = self.row;
        let mut out = String::new();
        if self.count > 1 {
            let _ = write!(out, "[{} occurrences] ", self.count);
        }
        if let Some(file) = self.file {
            let _ = write!(out, "{}:", clip_line(file, 160));
        }
        if let Key::Clippy(rule) = self.key {
            let _ = write!(out, "[clippy::{rule}] ");
        }
        out.push_str(&clip_line(lines[i].trim(), 260));
        let detail = |line: &str| {
            let _ = write!(out, "\n{}", clip_line(line, 140));
        };
        let following = lines[i + 1..].iter().copied().take(4);
        match self.key {
            Key::TypeScript(_) => following
                .take_while(|s| {
                    s.is_empty() || s.starts_with(char::is_whitespace) || numbered_source(s)
                })
                .filter(|s| !s.is_empty())
                .take(3)
                .for_each(detail),
            Key::Trace(_) => {
                // Default pytest prints the assertion before the location, --tb=short after.
                let assertion = |s: &&str| s.starts_with("E   ") || s.starts_with(">   ");
                let before = &lines[i.saturating_sub(4)..i];
                let start = before
                    .iter()
                    .rposition(|s| !s.is_empty() && !assertion(s))
                    .map_or(0, |j| j + 1);
                before[start..]
                    .iter()
                    .copied()
                    .chain(following)
                    .filter(assertion)
                    .take(3)
                    .for_each(detail);
            }
            Key::Clippy(_) => following.take(3).for_each(detail),
            Key::Other => following.take(2).filter(|s| !s.is_empty()).for_each(detail),
            _ => {}
        }
        out
    }
}

pub(super) fn may_contain_diagnostics(text: &str) -> bool {
    text.contains("error") || text.contains("warning") || text.contains(".py")
}

/// Bound each family independently so earlier tracebacks cannot crowd out pytest
/// node IDs or later compiler errors. Errors take precedence over warnings.
pub(super) fn summary(lines: &[&str], primary: Option<usize>, budget: usize) -> Option<String> {
    let mut errors: [Vec<Group>; 5] = Default::default();
    let mut warnings = Vec::new();
    let mut extra_errors = Vec::new();
    let mut extra_warnings = Vec::new();
    let mut file = None;
    let mut generic = primary;
    for i in 0..lines.len() {
        let Some((warning, key)) = classify(lines, i, &mut file) else {
            continue;
        };
        if primary == Some(i)
            || (matches!(key, Key::Trace(_))
                && primary.is_some_and(|p| p.abs_diff(i) <= 4 && lines[p].starts_with("E   ")))
        {
            generic = None;
        }
        let bucket = match key {
            _ if warning => &mut warnings,
            Key::TypeScript(_) => &mut errors[0],
            Key::Eslint(_) => &mut errors[1],
            Key::Pytest(_) => &mut errors[2],
            Key::Trace(_) => &mut errors[3],
            Key::Clippy(_) => &mut errors[4],
            Key::Other => unreachable!(),
        };
        // Keep ESLint locations per file while reserving the first examples for distinct rules.
        let bucket = if file.is_some() && bucket.iter().any(|g| g.key == key && g.file != file) {
            if warning {
                &mut extra_warnings
            } else {
                &mut extra_errors
            }
        } else {
            bucket
        };
        if let Some(group) = bucket.iter_mut().find(|g| g.key == key && g.file == file) {
            group.count += 1;
        } else if bucket.len() < MAX_GROUPS {
            bucket.push(Group {
                key,
                row: i,
                file,
                count: 1,
            });
        }
    }
    if warnings.is_empty() && errors.iter().all(Vec::is_empty) {
        return None;
    }
    let first = generic.map(|row| Group {
        key: Key::Other,
        row,
        file: None,
        count: 1,
    });
    let mut ranked: Vec<_> = errors.iter().flat_map(|b| b.iter().enumerate()).collect();
    ranked.sort_unstable_by_key(|(rank, g)| (*rank, g.row));
    let mut out = String::from(HEADER);
    let examples = ranked.into_iter().map(|(_, g)| g);
    for group in first
        .iter()
        .chain(examples)
        .chain(&extra_errors)
        .chain(&warnings)
        .chain(&extra_warnings)
    {
        let sample = group.sample(lines);
        if out.len() + 1 + sample.len() > budget && out.len() > HEADER.len() {
            continue;
        }
        out.push('\n');
        out.push_str(&sample);
        if out.len() >= budget {
            out.truncate(out.floor_char_boundary(budget));
            break;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FIREWALL_SUMMARY_TARGET_BYTES, build_bounded_summary, focus_failure_windows,
        fold_similar_runs, redact_and_fold_log,
    };

    #[test]
    fn numeric_folding_retains_diagnostic_rows_and_source_locations() {
        for template in [
            "src/a.ts(12,1): error TS1234: invalid type",
            "src/main.ts:12:8 - error TS1234: unknown name",
            "  12:2  error  Unexpected console statement  no-console",
            "FAILED tests/test_math.py::test_case[12] - assert 0",
            "tests/test_math.py:12: in test_case",
            "E   assert actual_result == 12",
            "  --> src/long_file.rs:12:3",
            "12 |     let result = calculate(12);",
        ] {
            let lines = (1..=8)
                .map(|i| template.replace("12", &i.to_string()))
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(fold_similar_runs(&lines), (lines, 0), "{template}");
        }
        let progress = (0..20)
            .map(|i| format!("worker number {i} completed operation"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(fold_similar_runs(&progress).1, 18);
    }

    #[test]
    fn diagnostics_allow_paths_containing_typescript_marker_and_tab_rules() {
        assert_eq!(
            typescript("src/error TS docs.ts(1,2): error TS1234: bad type"),
            Some("TS1234")
        );
        assert_eq!(
            typescript("src/file.ts(1,2): error TS1234: message mentions error TS9999: later text"),
            Some("TS1234")
        );
        assert_eq!(
            eslint("12:2\terror\tUnexpected console statement\tno-console"),
            Some((false, "no-console"))
        );
        assert_eq!(
            eslint("12:2\terror\tUnexpected   token\tno-undef"),
            Some((false, "no-undef"))
        );
    }

    #[test]
    fn typescript_includes_distinct_codes_and_multiline_details_within_budget() {
        let mut raw = String::new();
        for i in 0..500 {
            let _ = writeln!(raw, "src/file{i}.ts({i},5): error TS2322: Type mismatch.");
            raw.push_str("  Type 'string' is not assignable to type 'number'.\n");
        }
        raw.push_str("C:\\work dir\\lib.ts:7:2 - error TS2304: Cannot find name 'key'.\n");
        raw.push_str("\n7 key()\n  ~~~\n");
        raw.push_str(&format!("{}\n", "明".repeat(350)).repeat(8));
        let (compact, _) = fold_similar_runs(&raw);
        let summary = build_bounded_summary(&compact, Some(("sp-1", 7)), &[]);
        assert!(summary.len() <= FIREWALL_SUMMARY_TARGET_BYTES);
        let focused = focus_failure_windows(&summary, 3_000);
        for part in [
            "sp-1",
            "[500 occurrences] src/file0.ts(0,5): error TS2322",
            "Type 'string' is not assignable",
            "C:\\work dir\\lib.ts:7:2 - error TS2304",
            "7 key()",
        ] {
            assert!(focused.contains(part), "{part}: {focused}");
        }
        assert!(focused.len() <= 3_000);
        assert_eq!(focus_failure_windows(&compact, 0), "");
    }

    #[test]
    fn eslint_stylish_keeps_the_filename_and_separates_errors_from_warnings() {
        let mut log = String::from("/work dir/src/module.tsx\n");
        for i in 1..=100 {
            let _ = writeln!(
                log,
                "  {i}:8  warning  unused foo  @typescript-eslint/no-unused-vars"
            );
        }
        log.push_str("  99:1  error  unexpected use of console  no-console\n");
        log.push_str(
            "\nD:\\src\\b.js\n  4:6  error  unused bar  @typescript-eslint/no-unused-vars\n",
        );
        let focused = focus_failure_windows(&log, 550);
        assert!(
            focused.contains("/work dir/src/module.tsx:99:1  error"),
            "{focused}"
        );
        assert!(focused.contains("D:\\src\\b.js:4:6  error"), "{focused}");
        assert!(
            focused.contains("[100 occurrences] /work dir/src/module.tsx:1:8"),
            "{focused}"
        );
        assert!(focused.len() <= 550);
    }

    #[test]
    fn eslint_keeps_other_files_without_crowding_out_a_late_rule() {
        let mut log = String::new();
        for n in 0..100 {
            let _ = writeln!(
                log,
                "/src/file{n}.tsx\n  {n}:3  error  unused name  no-unused-vars\n"
            );
        }
        log.push_str("/src/last.ts\n  7:4  error  undefined name  no-undef\n");
        let focused = focus_failure_windows(&log, 500);
        assert!(focused.contains("/src/file0.tsx:0:3"), "{focused}");
        assert!(focused.contains("/src/file1.tsx:1:3"), "{focused}");
        assert!(focused.contains("/src/last.ts:7:4"), "{focused}");
        assert_eq!(focused.matches("undefined name  no-undef").count(), 1);
        assert!(focused.len() <= 500);
    }

    #[test]
    fn pytest_includes_failure_nodes_and_assertions_in_both_traceback_styles() {
        let mut log = "setup output\n".repeat(80);
        log.push_str(concat!(
            ">       assert result == 3\nE       assert 42 == 3\n\n",
            "tests/test_math.py:17: AssertionError\n",
            "tests/test_io.py:9: in test_read\n    read()\nE   ValueError: missing file\n",
            "FAILED tests/test_math.py::test_sum[1] - assert 42 == 3\n",
            "ERROR tests/test_io.py::test_read - ValueError: missing file\n",
        ));
        let focused = focus_failure_windows(&log, 500);
        for part in [
            "tests/test_math.py:17: AssertionError",
            "assert 42 == 3",
            "tests/test_io.py:9: in test_read",
            "E   ValueError: missing file",
            "FAILED tests/test_math.py::test_sum[1]",
            "ERROR tests/test_io.py::test_read",
        ] {
            assert!(focused.contains(part), "{part}: {focused}");
        }
    }

    #[test]
    fn late_test_ids_and_compiler_errors_survive_a_large_traceback_section() {
        let mut log = String::new();
        for row in 1..=200 {
            let _ = writeln!(log, "tests/test_math.py:{row}: AssertionError");
        }
        log.push_str("FAILED tests/test_math.py::test_sum - assert 3 == 2\n");
        log.push_str("src/app.ts(8,1): error TS2345: bad argument\n");
        log.push_str("test result: FAILED. 1 failed\n");
        let focused = focus_failure_windows(&log, 350);
        assert!(focused.len() <= 350);
        assert!(focused.contains("tests/test_math.py:1: AssertionError"));
        assert!(focused.contains("tests/test_math.py::test_sum"));
        assert!(focused.contains("src/app.ts(8,1): error TS2345"));
        let summary = build_bounded_summary(&log, None, &[]);
        assert!(summary.ends_with("test result: FAILED. 1 failed"));
    }

    #[test]
    fn clippy_joins_rust_location_and_source_with_rule_from_help_or_note() {
        let mut log = String::new();
        for row in 1..=100 {
            let _ = writeln!(log, "warning: redundant clone\n  --> src/main.rs:{row}:6");
            log.push_str("   |\n10 |     foo.clone();\n   |     ^^^^^^^^^^^\n");
            log.push_str("   = help: https://rust-lang.github.io/rust-clippy/master/index.html#redundant_clone\n\n");
        }
        log.push_str("error: manual map\n --> src/lib.rs:3:8\n  = note: `-D clippy::manual-map` implied by `-D warnings`\n");
        let focused = focus_failure_windows(&log, 500);
        assert!(
            focused.contains("[100 occurrences] [clippy::redundant_clone]"),
            "{focused}"
        );
        assert!(focused.contains("[clippy::manual-map]"));
        assert!(focused.contains("src/main.rs:1:6"));
        assert!(focused.contains("foo.clone()"));
        assert!(focused.contains("error: manual map"));
        assert!(focused.contains("src/lib.rs:3:8"));
    }

    #[test]
    fn short_or_unrelated_output_is_left_alone_and_summaries_only_use_redacted_text() {
        let lines = [
            "read the docs for error TS1234: invalid option",
            "12:45  warning  clock drift",
            "FAILED to read config.json",
            "tests/test_math.py::test_case PASSED",
            "tests/test_math.py:4: DeprecationWarning: old API",
            "warning: update recommended",
            "   = help: see clippy::manual_map",
        ];
        assert!(summary(&lines, None, 300).is_none());
        let short = "src/t.ts(2,1): error TS2322: mismatch\n";
        assert_eq!(focus_failure_windows(short, short.len()), short);
        let raw = "line one\nline two\n".repeat(120)
            + "src/t.ts(2,1): error TS2322: password=leak_test_1234\n";
        let cleaned = redact_and_fold_log(&raw);
        assert!(cleaned.redaction_count > 0);
        let focused = focus_failure_windows(&cleaned.text, 200);
        assert!(focused.starts_with(HEADER));
        assert!(focused.contains("TS2322"));
        assert!(!focused.contains("leak_test_1234"));
    }
}
