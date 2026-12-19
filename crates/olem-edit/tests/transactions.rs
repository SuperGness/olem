use olem_edit::{apply_edits, apply_edits_with_tx_and_hook, recover_pending_journals};
use olem_proto::{ApplyRequest, EditStatus, FileEdit, TextBlock};
use std::fs;
use tempfile::tempdir;

fn create(path: &str) -> FileEdit {
    FileEdit::CreateFile {
        path: path.into(),
        create: "published".into(),
        overwrite: false,
    }
}

fn block(target: &str, replacement: &str) -> FileEdit {
    FileEdit::ReplaceBlocks {
        path: "data.txt".into(),
        blocks: vec![TextBlock {
            target: target.into(),
            replacement: replacement.into(),
            start_line: None,
            end_line: None,
            replace_all: true,
        }],
        rev: None,
    }
}

#[test]
fn malformed_revision_is_not_echoed_and_mass_ambiguity_is_bounded() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("data.txt");
    let source = "old\n".repeat(10_000);
    fs::write(&file, &source).unwrap();
    let mut request = ApplyRequest::default();
    let mut edit = block("old", "new");
    if let FileEdit::ReplaceBlocks { rev, blocks, .. } = &mut edit {
        *rev = Some("private-input\nforged-log".into());
        blocks[0].replace_all = false;
    }
    request.edits.push(edit);
    let invalid = apply_edits(dir.path(), &request).unwrap();
    assert_eq!(invalid.edit_status, EditStatus::AbortedConflict);
    let message = invalid.error.unwrap();
    assert!(message.contains("6 hex digits") && !message.contains("private-input"));
    if let FileEdit::ReplaceBlocks { rev, .. } = &mut request.edits[0] {
        *rev = None;
    }
    let ambiguous = apply_edits(dir.path(), &request).unwrap();
    assert_eq!(ambiguous.edit_status, EditStatus::AbortedConflict);
    let message = ambiguous.error.unwrap();
    assert!(message.contains("10000 occurrences") && message.contains("replace_all"));
    assert!(message.len() < 1024);
    assert_eq!(fs::read_to_string(file).unwrap(), source);
}

#[test]
fn tolerant_batch_keeps_only_the_terminators_present_in_the_file() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("data.txt");
    for (replacement, expected) in [
        ("新", "start\r\n新\r\n新"),
        ("新\r\n", "start\r\n新\r\n新\r\n"),
        ("", "start\r\n\r\n"),
    ] {
        fs::write(&file, "start\r\n  a\r\n b\r\n a\r\n  b").unwrap();
        let req = ApplyRequest {
            edits: vec![block("a\nb", replacement)],
            ..Default::default()
        };
        let response = apply_edits(dir.path(), &req).unwrap();
        assert_eq!(response.edit_status, EditStatus::Committed, "{response:?}");
        assert_eq!(fs::read(&file).unwrap(), expected.as_bytes());
    }
}

#[test]
fn mixed_endings_and_changed_ranges_follow_insertions_and_deletions() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("data.txt");
    let source = "\u{feff}head\r\nold\nlast\r\ntail";
    for (replacement, expected, range) in [
        (
            "新\r\n二",
            "\u{feff}head\r\n新\r\n二\r\nlast\r\ntail",
            "L2-L3",
        ),
        ("", "\u{feff}head\r\nlast\r\ntail", "L2"),
    ] {
        fs::write(&file, source).unwrap();
        let req = ApplyRequest {
            edits: vec![FileEdit::ReplaceLines {
                path: "data.txt".into(),
                start_line: 2,
                end_line: 2,
                replacement: replacement.into(),
                rev: Some(blake3::hash(source.as_bytes()).to_hex()[..6].to_owned()),
            }],
            ..Default::default()
        };
        let response = apply_edits(dir.path(), &req).unwrap();
        assert_eq!(response.edit_status, EditStatus::Committed, "{response:?}");
        assert_eq!(response.files[0].changed_ranges, [range]);
        assert_eq!(fs::read(&file).unwrap(), expected.as_bytes());
    }
}

#[test]
fn original_lines_survive_out_of_order_edits_and_multiple_length_changes() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("data.txt");
    let source = "一\r\nold\r\n二\r\nold\r\n三\r\nold\r\n四";
    fs::write(&file, source).unwrap();
    let line = |n, replacement: &str| FileEdit::ReplaceLines {
        path: "data.txt".into(),
        start_line: n,
        end_line: n,
        replacement: replacement.into(),
        rev: Some(blake3::hash(source.as_bytes()).to_hex()[..6].to_owned()),
    };
    let mut request = ApplyRequest {
        edits: vec![
            block("old", "new\nremove"),
            block("\nremove", ""),
            line(7, "D"),
            line(1, "A"),
            line(3, ""),
            line(5, "C"),
        ],
        ..Default::default()
    };
    request.edits.push(line(4, "overlap"));
    let error = apply_edits(dir.path(), &request).unwrap();
    assert_eq!(error.edit_status, EditStatus::AbortedConflict);
    assert_eq!(fs::read_to_string(&file).unwrap(), source);
    request.edits.pop();
    let response = apply_edits(dir.path(), &request).unwrap();
    assert_eq!(response.edit_status, EditStatus::Committed, "{response:?}");
    assert_eq!(
        fs::read_to_string(file).unwrap(),
        "A\r\nnew\r\nnew\r\nC\r\nnew\r\nD"
    );
}

#[test]
fn concurrent_save_after_first_publish_rolls_back_new_directories() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let tx = root.join("tx");
    let data = root.join("data.txt");
    fs::write(&data, "old").unwrap();
    let req = ApplyRequest {
        edits: vec![create("new/sub/a.txt"), block("old", "replacement")],
        ..Default::default()
    };
    let save = |_: usize, _: &str| {
        fs::write(&data, "user version")?;
        Ok(())
    };
    let result = apply_edits_with_tx_and_hook(root, Some(&tx), &req, Some(&save)).unwrap();
    assert_eq!(result.response.edit_status, EditStatus::AbortedConflict);
    assert!(result.response.error.unwrap().contains("data.txt"));
    assert_eq!(fs::read_to_string(data).unwrap(), "user version");
    assert!(!root.join("new").exists());
    assert_eq!(fs::read_dir(tx).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn crash_recovery_journal_does_not_expose_private_source_bytes() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let root = dir.path();
    let tx = root.join("tx");
    let path = root.join("data.txt");
    fs::write(&path, "private source").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let req = ApplyRequest {
        edits: vec![block("private source", "changed")],
        ..Default::default()
    };
    let stop = |_: usize, _: &str| anyhow::bail!("interrupted");
    apply_edits_with_tx_and_hook(root, Some(&tx), &req, Some(&stop)).unwrap_err();
    let journal = fs::read_dir(&tx).unwrap().next().unwrap().unwrap();
    assert_eq!(journal.metadata().unwrap().permissions().mode() & 0o077, 0);
    recover_pending_journals(&tx).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "private source");
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn crash_recovery_removes_shared_new_parents_in_one_pass() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let tx = root.join("tx");
    let req = ApplyRequest {
        edits: vec![create("new/sub/a.txt"), create("new/sub/b.txt")],
        ..Default::default()
    };
    let crash = |idx: usize, _: &str| {
        anyhow::ensure!(idx != 1, "interrupted");
        Ok(())
    };
    apply_edits_with_tx_and_hook(root, Some(&tx), &req, Some(&crash)).unwrap_err();
    assert!(root.join("new/sub/b.txt").is_file());
    assert!(!recover_pending_journals(&tx).unwrap().is_empty());
    assert!(!root.join("new").exists());
    assert!(recover_pending_journals(&tx).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn recovery_preserves_a_new_file_after_only_its_special_permission_bits_change() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let root = dir.path();
    let tx = root.join("tx");
    let file = root.join("new.txt");
    let req = ApplyRequest {
        edits: vec![create("new.txt")],
        ..Default::default()
    };
    let crash = |_: usize, _: &str| anyhow::bail!("interrupted");
    apply_edits_with_tx_and_hook(root, Some(&tx), &req, Some(&crash)).unwrap_err();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o1644)).unwrap();
    let notes = recover_pending_journals(&tx).unwrap();
    assert!(notes.iter().any(|note| note.contains("permission change")));
    assert_eq!(fs::read_to_string(&file).unwrap(), "published");
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o7777,
        0o1644
    );
}

#[cfg(unix)]
#[test]
fn recovery_never_removes_an_identical_file_under_a_redirected_parent() {
    let dir = tempdir().unwrap();
    let other = tempdir().unwrap();
    let root = dir.path();
    let tx = root.join("tx");
    let req = ApplyRequest {
        edits: vec![create("new/a.txt")],
        ..Default::default()
    };
    let crash = |_: usize, _: &str| anyhow::bail!("interrupted");
    apply_edits_with_tx_and_hook(root, Some(&tx), &req, Some(&crash)).unwrap_err();
    fs::rename(root.join("new"), root.join("saved")).unwrap();
    fs::write(other.path().join("a.txt"), "published").unwrap();
    std::os::unix::fs::symlink(other.path(), root.join("new")).unwrap();
    let result = recover_pending_journals(&tx);
    assert_eq!(
        fs::read_to_string(other.path().join("a.txt")).unwrap(),
        "published"
    );
    assert!(result.unwrap_err().to_string().contains("new/a.txt"));
    fs::remove_file(root.join("new")).unwrap();
    fs::rename(root.join("saved"), root.join("new")).unwrap();
    recover_pending_journals(&tx).unwrap();
    assert!(!root.join("new").exists());
}

#[test]
fn gdscript_ast_gate_blocks_broken_syntax_and_supports_symbol_edits() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("player.gd");
    let initial = "@tool\nclass_name Player\nextends Node2D\n\nfunc move(delta: float) -> void:\n\tposition.x += delta\n";
    fs::write(&file, initial).unwrap();

    // 1. Broken GDScript syntax must be rejected by the Tree-sitter AST gate without modifying disk.
    let bad_req = ApplyRequest {
        edits: vec![FileEdit::ReplaceSymbolBody {
            path: "player.gd".into(),
            symbol: "move".into(),
            replacement: "func move(delta: float -> void:\n\tposition.x += (delta\n".into(),
            rev: None,
        }],
        ..Default::default()
    };
    let bad_resp = apply_edits(dir.path(), &bad_req).unwrap();
    assert_ne!(bad_resp.edit_status, EditStatus::Committed, "{bad_resp:?}");
    assert_eq!(fs::read_to_string(&file).unwrap(), initial);

    // 2. Valid GDScript symbol replacement succeeds and preserves file header.
    let good_req = ApplyRequest {
        edits: vec![FileEdit::ReplaceSymbolBody {
            path: "player.gd".into(),
            symbol: "move".into(),
            replacement: "func move(delta: float) -> void:\n\tposition.x += delta * 2.0".into(),
            rev: None,
        }],
        ..Default::default()
    };
    let good_resp = apply_edits(dir.path(), &good_req).unwrap();
    assert_eq!(
        good_resp.edit_status,
        EditStatus::Committed,
        "{good_resp:?}"
    );
    let updated = fs::read_to_string(&file).unwrap();
    assert!(updated.starts_with("@tool\nclass_name Player\nextends Node2D\n"));
    assert!(updated.contains("delta * 2.0"));
}

#[test]
fn php_ast_gate_blocks_broken_syntax_and_supports_symbol_and_import_edits() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("OrderController.php");
    let initial = "<?php\n\ndeclare(strict_types=1);\n\nnamespace App\\Http;\n\nclass OrderController\n{\n    #[Route('/orders')]\n    public function store(int $id): int\n    {\n        return $id;\n    }\n}\n";
    fs::write(&file, initial).unwrap();

    // 1. Broken PHP syntax must be rejected by the Tree-sitter AST gate without touching disk.
    let bad_req = ApplyRequest {
        edits: vec![FileEdit::ReplaceSymbolBody {
            path: "OrderController.php".into(),
            symbol: "OrderController::store".into(),
            replacement: "    public function store(int $id: int { return ($id; }".into(),
            rev: None,
        }],
        ..Default::default()
    };
    let bad_resp = apply_edits(dir.path(), &bad_req).unwrap();
    assert_ne!(bad_resp.edit_status, EditStatus::Committed, "{bad_resp:?}");
    assert_eq!(fs::read_to_string(&file).unwrap(), initial);

    // 2. Inserting imports via `symbol="imports"` places `use` AFTER `<?php`, `declare`, and `namespace`.
    let imp_req = ApplyRequest {
        edits: vec![FileEdit::ReplaceSymbolBody {
            path: "OrderController.php".into(),
            symbol: "imports".into(),
            replacement: "use App\\Models\\Order;".into(),
            rev: None,
        }],
        ..Default::default()
    };
    let imp_resp = apply_edits(dir.path(), &imp_req).unwrap();
    assert_eq!(imp_resp.edit_status, EditStatus::Committed, "{imp_resp:?}");
    let with_import = fs::read_to_string(&file).unwrap();
    assert!(
        with_import.starts_with(
            "<?php\n\ndeclare(strict_types=1);\n\nnamespace App\\Http;\n\nuse App\\Models\\Order;\n"
        ),
        "import must be placed after <?php, declare, and namespace:\n{with_import}"
    );

    // 3. Valid PHP method replacement succeeds and preserves header + use statements.
    let good_req = ApplyRequest {
        edits: vec![FileEdit::ReplaceSymbolBody {
            path: "OrderController.php".into(),
            symbol: "OrderController::store".into(),
            replacement: "    #[Route('/orders')]\n    public function store(int $id): int\n    {\n        return $id * 2;\n    }".into(),
            rev: None,
        }],
        ..Default::default()
    };
    let good_resp = apply_edits(dir.path(), &good_req).unwrap();
    assert_eq!(
        good_resp.edit_status,
        EditStatus::Committed,
        "{good_resp:?}"
    );
    let updated = fs::read_to_string(&file).unwrap();
    assert!(updated.contains("use App\\Models\\Order;"));
    assert!(updated.contains("return $id * 2;"));

    // 4. Mixed HTML+PHP `.phtml` templates with prose parens in HTML text must not trip delimiter check.
    let tpl = dir.path().join("view.phtml");
    fs::write(&tpl, "<div>Note (draft: <?= $name ?></div>\n").unwrap();
    let tpl_req = ApplyRequest {
        edits: vec![FileEdit::ReplaceBlocks {
            path: "view.phtml".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "<?= $name ?>".into(),
                replacement: "<?= htmlspecialchars($name) ?>".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
            rev: None,
        }],
        ..Default::default()
    };
    let tpl_resp = apply_edits(dir.path(), &tpl_req).unwrap();
    assert_eq!(tpl_resp.edit_status, EditStatus::Committed, "{tpl_resp:?}");
    assert!(
        fs::read_to_string(&tpl)
            .unwrap()
            .contains("htmlspecialchars($name)")
    );
}
