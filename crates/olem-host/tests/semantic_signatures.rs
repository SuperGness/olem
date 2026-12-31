#[path = "../../test-support/cache.rs"]
mod test_cache;

use olem_graph::invalidate_walk_cache_for_root;
use olem_host::OlemEngine;
use olem_proto::ImpactRequest;
use std::fs;
use std::path::Path;

#[tokio::test]
async fn published_partial_indexes_cannot_hide_syntax_errors_after_upgrade() {
    for (lang, file, source, version) in [
        (
            "go",
            "broken.go",
            "package p\nfunc PRIVATE_BODY_MARKER( {",
            "go-sem-v2\0",
        ),
        (
            "java",
            "Broken.java",
            "class Broken { void PRIVATE_BODY_MARKER( }",
            "java-sem-v5\0",
        ),
        (
            "python",
            "broken.py",
            "def PRIVATE_BODY_MARKER(\n",
            "py-sem-v2\0",
        ),
        (
            "rust",
            "broken.rs",
            "pub fn PRIVATE_BODY_MARKER( {",
            "analyzer:rust-sem-v18\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join(file), source).unwrap();
        let stamps = olem_graph::AllSemanticStamps::load(root).unwrap();
        let tree_stamp = match lang {
            "go" => stamps.go.1,
            "java" => stamps.java.1,
            "python" => stamps.python.1,
            "rust" => stamps.rust.1,
            _ => unreachable!(),
        };
        let engine = OlemEngine::open_with_db(root, root.join("semantic.sqlite")).unwrap();
        engine
            .store
            .save_semantic_index(olem_proto::SemanticIndexSnapshot {
                parse_issue: None,
                worktree_id: engine.repo.worktree_id.clone(),
                lang: lang.into(),
                config_hash: blake3::hash(version.as_bytes()).to_hex().to_string(),
                tree_stamp,
                edges: vec![],
                exports: vec![],
            })
            .await
            .unwrap();
        let error = engine.ensure_semantic_snapshots(root).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("syntax error") && message.contains(file),
            "{message}"
        );
        assert!(message.contains("stage=semantic_parse"), "{message}");
        assert!(
            message.contains("at line ") && message.contains("byte column "),
            "{message}"
        );
        assert!(!message.contains("PRIVATE_BODY_MARKER"), "{message}");
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn recovered_syntax_does_not_replace_a_complete_index_or_hide_missing_edges() {
    for (lang, path, clean, suffix) in [
        (
            "typescript",
            "lib.ts",
            "export function good() {}\n",
            "export function PRIVATE_BODY_MARKER(",
        ),
        (
            "typescript",
            "lib.mjs",
            "export function good() {}\n",
            "export function PRIVATE_BODY_MARKER(",
        ),
        (
            "cpp",
            "lib.cpp",
            "int good(){return 0;}\n",
            "void PRIVATE_BODY_MARKER(",
        ),
        (
            "cpp",
            "lib.c",
            "int good(){return 0;}\n",
            "void PRIVATE_BODY_MARKER(",
        ),
        (
            "gdscript",
            "lib.gd",
            "func good():\n    pass\n",
            "func PRIVATE_BODY_MARKER(",
        ),
        (
            "php",
            "lib.php",
            "<?php function good(){}\n",
            "function PRIVATE_BODY_MARKER(",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let file = root.join(path);
        fs::write(&file, clean).unwrap();
        let open = || OlemEngine::open_with_db(&root, root.join("semantic.sqlite")).unwrap();
        let req = || ImpactRequest {
            symbols: vec!["good".into()],
            paths: vec![path.into()],
            ..Default::default()
        };
        let engine = open();
        engine.impact(req()).await.unwrap();
        let id = engine.repo.worktree_id.clone();
        let initial = engine.store.semantic_snapshot_headers(&id).await.unwrap();
        assert!(initial.contains_key(lang), "{path}");
        let mut scope = olem_proto::ChangeScope::default();
        scope.normalize().unwrap();
        let changes = || ImpactRequest {
            changes: Some(scope.clone()),
            ..Default::default()
        };
        let clean_view = engine.impact(changes()).await.unwrap().revision.unwrap();
        assert!(clean_view.parse_issue.is_none());
        fs::write(&file, format!("{clean}{suffix}")).unwrap();
        invalidate_walk_cache_for_root(&root);
        for engine in [engine, open()] {
            for calls in [None, Some(olem_proto::CallQuery::default())] {
                let mut response = engine
                    .impact(ImpactRequest {
                        calls: calls.clone(),
                        ..req()
                    })
                    .await
                    .unwrap();
                if let Some(query) = calls {
                    let page = response.call_json(16_384, &query).unwrap();
                    assert!(
                        page.contains("stage=semantic_parse") && page.contains(path),
                        "{page}"
                    );
                    assert!(!page.contains("PRIVATE_BODY_MARKER"), "{page}");
                }
                let analysis = response.analysis.unwrap();
                assert!(!analysis.scan_complete, "{path}");
                assert!(
                    analysis
                        .unresolved_reasons
                        .iter()
                        .any(|s| s == "semantic_parse"),
                    "{path}: {analysis:?}"
                );
                assert!(
                    response.warnings.iter().any(|s| s.contains(path)
                        && s.contains("at line ")
                        && !s.contains("PRIVATE_BODY_MARKER")),
                    "{path}: {:?}",
                    response.warnings
                );
                assert!(response.signature_changes.is_empty());
            }
            let partial = engine.impact(changes()).await.unwrap().revision.unwrap();
            for summary in [false, true] {
                for (view, before) in [
                    (&partial, None),
                    (&partial, Some(clean_view.as_ref())),
                    (&clean_view, Some(partial.as_ref())),
                ] {
                    let report: serde_json::Value =
                        serde_json::from_str(&view.report(before, summary).unwrap()).unwrap();
                    assert_eq!(
                        report["status"],
                        if before.is_none() {
                            "baseline"
                        } else {
                            "delta"
                        }
                    );
                    assert_eq!(report["complete"], false);
                    let warning = report["warnings"][0].as_str().unwrap();
                    assert!(
                        warning.contains(&partial.revision)
                            && warning.contains("stage=semantic_parse")
                            && warning.contains(path),
                        "{warning}"
                    );
                }
            }
            assert_eq!(
                engine
                    .store
                    .semantic_snapshot_headers(&id)
                    .await
                    .unwrap()
                    .get(lang),
                initial.get(lang),
                "{path}"
            );
            engine.shutdown().await;
        }
        fs::write(&file, format!("{clean}\n")).unwrap();
        invalidate_walk_cache_for_root(&root);
        let engine = open();
        let response = engine.impact(req()).await.unwrap();
        assert!(
            !response
                .analysis
                .unwrap()
                .unresolved_reasons
                .iter()
                .any(|s| s == "semantic_parse")
        );
        assert_ne!(
            engine
                .store
                .semantic_snapshot_headers(&id)
                .await
                .unwrap()
                .get(lang),
            initial.get(lang),
            "{path}"
        );
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn rebuilding_a_large_index_keeps_changes_and_omits_unrelated_exports() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    project(&root);
    let file = root.join("src/lib.rs");
    fs::write(
        &file,
        "pub fn only_export() -> u8 { 1 }\npub fn stable() {}\npub fn gone() {}\n",
    )
    .unwrap();
    let mut prior = olem_graph::index_rust_worktree(&root, "initial").unwrap();
    prior.config_hash = "older-analyzer".into();
    prior.edges = (1..=200_000)
        .map(|line| {
            olem_proto::SemanticEdge::new(
                ("client.rs", "client", line),
                ("unrelated.rs", "unrelated", 1),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            )
        })
        .collect();
    fs::write(
        &file,
        "pub fn only_export() -> u32 { 123 }\npub fn stable() {}\n",
    )
    .unwrap();
    invalidate_walk_cache_for_root(&root);
    let engine = OlemEngine::open_with_db(&root, root.join("semantic.sqlite")).unwrap();
    prior.worktree_id.clone_from(&engine.repo.worktree_id);
    let prior = std::sync::Arc::new(prior);
    for req in [
        request(),
        ImpactRequest {
            error_hint: Some("types differ".into()),
            ..Default::default()
        },
    ] {
        engine
            .store
            .save_semantic_index_shared(prior.clone())
            .await
            .unwrap();
        let changes = engine.impact(req.clone()).await.unwrap().signature_changes;
        assert!(
            changes
                .iter()
                .any(|s| s.starts_with("changed src/lib.rs:only_export ")),
            "{changes:?}"
        );
        if req.symbols.is_empty() {
            assert!(
                changes
                    .iter()
                    .any(|s| s.starts_with("removed src/lib.rs:gone ")),
                "{changes:?}"
            );
            assert_eq!(changes.len(), 2);
        } else {
            assert_eq!(changes.len(), 1);
        }
        assert!(
            engine
                .impact(req)
                .await
                .unwrap()
                .signature_changes
                .is_empty()
        );
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn removing_a_whole_module_keeps_the_other_modules_exports() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    project(&root);
    fs::write(root.join("src/lib.rs"), "pub fn stable() {}\n").unwrap();
    let other = root.join("src/other.rs");
    fs::write(&other, "pub fn removed() {}\n").unwrap();
    let engine = OlemEngine::open_with_db(&root, root.join("semantic.sqlite")).unwrap();
    let req = ImpactRequest {
        error_hint: Some("not found".into()),
        ..Default::default()
    };
    engine.impact(req.clone()).await.unwrap();
    fs::remove_file(other).unwrap();
    invalidate_walk_cache_for_root(&root);
    let changes = engine.impact(req.clone()).await.unwrap().signature_changes;
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(changes[0].starts_with("removed src/other.rs:removed "));
    assert!(
        engine
            .impact(req)
            .await
            .unwrap()
            .signature_changes
            .is_empty()
    );
    engine.shutdown().await;
}

fn project(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"signature_change\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
}

fn request() -> ImpactRequest {
    ImpactRequest {
        symbols: vec!["only_export".into()],
        paths: vec!["src/lib.rs".into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn deleting_the_last_source_file_reports_removal_once_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    project(&root);
    let db = dir.path().join("semantic.sqlite");
    let source = root.join("src/lib.rs");
    fs::write(&source, "pub fn only_export() -> i32 { 1 }\n").unwrap();

    let engine = OlemEngine::open_with_db(&root, &db).unwrap();
    let first = engine.impact(request()).await.unwrap();
    assert!(first.signature_changes.is_empty());
    let prev = engine
        .store
        .load_latest_semantic_exports(&engine.repo.worktree_id, "rust")
        .await
        .unwrap();
    assert_eq!(prev.len(), 1);
    assert_eq!(prev[0].symbol, "only_export");
    engine.shutdown().await;

    fs::remove_file(&source).unwrap();
    invalidate_walk_cache_for_root(&root);
    let engine = OlemEngine::open_with_db(&root, &db).unwrap();
    let second = engine.impact(request()).await.unwrap();
    assert_eq!(
        second.signature_changes,
        [format!(
            "removed src/lib.rs:only_export `{}`",
            prev[0].signature
        )]
    );
    assert!(
        engine
            .impact(request())
            .await
            .unwrap()
            .signature_changes
            .is_empty()
    );
    engine.shutdown().await;

    let reopened = OlemEngine::open_with_db(&root, &db).unwrap();
    assert!(
        reopened
            .impact(request())
            .await
            .unwrap()
            .signature_changes
            .is_empty()
    );
    fs::write(&source, "pub fn only_export(x: u32) -> u32 { x }\n").unwrap();
    invalidate_walk_cache_for_root(&root);
    assert!(
        reopened
            .impact(request())
            .await
            .unwrap()
            .signature_changes
            .is_empty()
    );
    reopened.shutdown().await;
}

#[tokio::test]
async fn hint_only_delta_does_not_report_unchanged_files_as_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    project(&root);
    fs::write(
        root.join("src/lib.rs"),
        "pub mod other;\npub fn stable() -> i32 { 1 }\n",
    )
    .unwrap();
    let file = root.join("src/other.rs");
    fs::write(&file, "pub fn updated() -> i32 { 2 }\npub fn gone() {}\n").unwrap();
    let engine = OlemEngine::open_with_db(&root, root.join("semantic.sqlite")).unwrap();
    let hint = ImpactRequest {
        error_hint: Some("mismatched types".into()),
        ..Default::default()
    };
    assert!(
        engine
            .impact(hint.clone())
            .await
            .unwrap()
            .signature_changes
            .is_empty()
    );
    fs::write(&file, "pub fn updated() -> u64 { 22 }\n").unwrap();
    invalidate_walk_cache_for_root(&root);
    let changes = engine.impact(hint.clone()).await.unwrap().signature_changes;
    assert!(
        changes
            .iter()
            .any(|s| s.starts_with("changed src/other.rs:updated ")),
        "{changes:?}"
    );
    assert!(
        changes
            .iter()
            .any(|s| s.starts_with("removed src/other.rs:gone ")),
        "{changes:?}"
    );
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert!(
        engine
            .impact(hint)
            .await
            .unwrap()
            .signature_changes
            .is_empty()
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn invalid_line_does_not_consume_a_pending_signature_change() {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    project(&root);
    let source = root.join("src/lib.rs");
    fs::write(&source, "pub fn only_export() -> i32 { 1 }\n").unwrap();
    let engine = OlemEngine::open_with_db(&root, root.join("semantic.sqlite")).unwrap();
    engine.impact(request()).await.unwrap();
    fs::write(&source, "pub fn only_export(x: u32) -> u32 { x }\n").unwrap();
    invalidate_walk_cache_for_root(&root);
    let err = engine
        .impact(ImpactRequest {
            line: Some(0),
            ..request()
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("E_INVALID_LINE"));
    let changes = engine.impact(request()).await.unwrap().signature_changes;
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(
        changes[0].starts_with("changed src/lib.rs:only_export "),
        "{changes:?}"
    );
    engine.shutdown().await;
}
