use olem_graph::invalidate_walk_cache_for_root;
use olem_host::OlemEngine;
use olem_proto::ImpactRequest;
use std::fs;
use std::path::Path;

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
        .map(|line| olem_proto::SemanticEdge {
            from_file: "client.rs".into(),
            from_symbol: "client".into(),
            from_line: line,
            to_file: "unrelated.rs".into(),
            to_symbol: "unrelated".into(),
            to_line: 1,
            kind: olem_proto::EdgeKind::Calls,
            source: olem_proto::EdgeSource::SyntaxInferred,
            detail: String::new(),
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
