//! cargo run --release --locked -p olem-edit --example bench_edits
use olem_edit::{commit_prepared_edits_with_hooks, prepare_edits};
use olem_proto::{ApplyRequest, EditStatus, FileEdit, TextBlock};
use std::fs;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let path = "data.txt";
    for (rows, lines) in [
        (32, 1),
        (2_000, 2_000),
        (20_000, 0),
        (20_000, 100),
        (20_000, 20_000),
        (50_000, 50_000),
    ] {
        let source = "old\nkeep\n".repeat(rows);
        let expected = "updated\nchanged\n".repeat(lines) + &"updated\nkeep\n".repeat(rows - lines);
        let rev = blake3::hash(source.as_bytes()).to_hex()[..6].to_owned();
        let mut req = ApplyRequest::default();
        req.edits.push(FileEdit::ReplaceBlocks {
            path: path.into(),
            blocks: vec![TextBlock {
                target: "old".into(),
                replacement: "updated".into(),
                replace_all: true,
                start_line: None,
                end_line: None,
            }],
            rev: None,
        });
        for i in 1..=lines {
            req.edits.push(FileEdit::ReplaceLines {
                path: path.into(),
                start_line: 2 * i,
                end_line: 2 * i,
                replacement: "changed".into(),
                rev: Some(rev.clone()),
            });
        }
        measure(
            root.path(),
            &format!("matches={rows} lines={lines}"),
            &source,
            &req,
            &expected,
        )?;
    }
    for (name, row, target, replacement, updated) in [
        (
            "tolerant",
            "  old  \nkeep\n",
            "old\nkeep",
            "updated",
            "updated\n",
        ),
        ("mixed", "one\r\ntwo\n", "middle", "changed", "changed\r\n"),
        ("crlf", "one\r\ntwo\r\n", "middle", "changed", "changed\r\n"),
        ("lf", "one\ntwo\n", "middle", "changed", "changed\n"),
    ] {
        let half = row.repeat(50_000);
        let (source, expected) = if name == "tolerant" {
            (half, updated.repeat(50_000))
        } else {
            let nl = if name == "lf" { "\n" } else { "\r\n" };
            (
                format!("{half}middle{nl}{half}"),
                format!("{half}{updated}{half}"),
            )
        };
        let request = ApplyRequest {
            edits: vec![FileEdit::ReplaceBlocks {
                path: path.into(),
                rev: None,
                blocks: vec![TextBlock {
                    target: target.into(),
                    replacement: replacement.into(),
                    start_line: None,
                    end_line: None,
                    replace_all: true,
                }],
            }],
            ..Default::default()
        };
        measure(root.path(), name, &source, &request, &expected)?;
    }
    Ok(())
}

fn measure(
    root: &std::path::Path,
    label: &str,
    source: &str,
    req: &ApplyRequest,
    expected: &str,
) -> anyhow::Result<()> {
    let file = root.join("data.txt");
    let mut prepare = Vec::new();
    let mut total = Vec::new();
    for round in 0..10 {
        fs::write(&file, source)?;
        let start = Instant::now();
        let staged = prepare_edits(root, req)?;
        let elapsed = start.elapsed();
        let outcome = commit_prepared_edits_with_hooks(staged, None, None, None, None)?;
        let end = start.elapsed();
        assert_eq!(outcome.response.edit_status, EditStatus::Committed);
        assert_eq!(fs::read(&file)?, expected.as_bytes());
        if round > 0 {
            prepare.push(elapsed);
            total.push(end);
        }
    }
    prepare.sort_unstable();
    total.sort_unstable();
    println!(
        "{label} prepare={:?} total={:?} total_range={:?}..{:?}",
        prepare[4], total[4], total[0], total[8]
    );
    Ok(())
}
