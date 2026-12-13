use super::*;
use olem_proto::{FileEdit, SliceRequest};
use tempfile::tempdir;

#[tokio::test]
async fn explore_redacts_secrets_dedups_slices_and_respects_budget_with_dotenv_keys() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/app.rs"),
        "pub fn greet(name: &str) -> String {\n    let key = \"sk-proj-1234567890abcdefghijklmnopqrstuvwxyzABCD\";\n    format!(\"{name}:{key}\")\n}\n",
    )
    .unwrap();
    fs::write(root.join(".env"), "DATABASE_URL=postgres://user:pass@host/db\nAPI_KEY=secret123\n").unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let first = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "pub fn greet".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                read_slices: vec![
                    SliceRequest {
                        path: "src/app.rs".into(),
                        start_line: Some(1),
                        end_line: Some(4),
                        symbol: None,
                        fresh: false,
                    },
                    SliceRequest {
                        path: ".env".into(),
                        start_line: Some(1),
                        end_line: Some(5),
                        symbol: None,
                        fresh: false,
                    },
                ],
                max_inline_bytes: Some(olem_proto::DSH_TOTAL_INLINE_CAP_BYTES),
                economic_budget: true,
                ..Default::default()
            },
            Some("sess-1"),
        )
        .await
        .unwrap();

    let rendered = crate::mcp::render_explore_mcp_text_for_root(&first, Some(root));
    assert!(rendered.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
    assert!(!rendered.contains("sk-proj-1234567890"));
    assert!(!rendered.contains("secret123"));
    assert!(rendered.contains("DATABASE_URL") && rendered.contains("API_KEY"));

    // Second identical slice read in same session hits dedup cache.
    let second = engine
        .explore_with_session(
            ExploreRequest {
                read_slices: vec![SliceRequest {
                    path: "src/app.rs".into(),
                    start_line: Some(1),
                    end_line: Some(4),
                    symbol: None,
                    fresh: false,
                }],
                ..Default::default()
            },
            Some("sess-1"),
        )
        .await
        .unwrap();
    let has_cache_hit = second.results.iter().any(|item| match item {
        ExploreResultItem::Slices { slices } => slices.iter().any(|s| s.cache_hit),
        _ => false,
    });
    assert!(has_cache_hit, "expected session dedup cache hit: {second:?}");
}

#[tokio::test]
async fn zero_hit_lexical_never_rewrites_matches_and_emits_readonly_note_only() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("other")).unwrap();
    fs::write(root.join("src/a.rs"), "pub fn alpha() {}\n").unwrap();
    fs::write(root.join("other/b.rs"), "pub fn target_symbol() {}\n").unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Lexical {
                pattern: "target_symbol".into(),
                path: Some("src".into()),
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: None,
            }],
            ..Default::default()
        })
        .await
        .unwrap();

    let Some(ExploreResultItem::Matches {
        total_matches,
        matches,
        ..
    }) = resp.results.first()
    else {
        panic!("expected Matches item first: {resp:?}");
    };
    assert_eq!(*total_matches, 0);
    assert!(matches.is_empty(), "Matches must not be mutated on 0 hits");
    assert!(resp.results.iter().any(|it| matches!(
        it,
        ExploreResultItem::Note { text } if text.contains("elsewhere: other/b.rs:1")
    )));
}

#[tokio::test]
async fn apply_commit_persists_op_and_reconciles_orphaned_pid_identity() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .apply(ApplyRequest {
            edits: vec![FileEdit::ReplaceBlocks {
                rev: None,
                path: "lib.rs".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "1".into(),
                    replacement: "2".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(resp.edit_status, EditStatus::Committed);
    let op_id = resp.op_id.clone().expect("op_id");
    assert_eq!(
        fs::read_to_string(root.join("lib.rs")).unwrap(),
        "pub fn v() -> i32 { 2 }\n"
    );

    // Inject an orphaned in-progress record with mismatched process start_token -> must reconcile.
    let mut rec = PersistedOpRecord {
        op_id: op_id.clone(),
        worktree_root: fs::canonicalize(root).unwrap(),
        edits_fingerprint: "fp".into(),
        post_apply_hashes: BTreeMap::new(),
        in_progress: true,
        verify_attempt: 1,
        latest_verify_req_ns: 1,
        state_seq: 99,
        active_verify_instance: "dead-instance".into(),
        active_verify_pid: u32::MAX - 1,
        active_verify_proc_start: Some(12345),
        verified_by_instance: String::new(),
        verified_env_fingerprint: String::new(),
        response: resp,
        updated_at_secs: now_secs(),
        receipt_persisted: true,
        pending_persist_warning: None,
    };
    assert!(engine.is_op_verify_orphaned(&rec));
    assert!(engine.reconcile_orphaned_op_record(&mut rec));
    assert!(!rec.in_progress);
    assert_eq!(rec.response.verify_status, VerifyStatus::InfraError);
}

#[tokio::test]
async fn retry_with_unreadable_receipt_does_not_repeat_edit() {
    for explicit_op_id in [Some("op-retry-receipt".into()), None] {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let path = root.join("values.txt");
        fs::write(&path, "value = 1\n").unwrap();
        let req = ApplyRequest {
            op_id: explicit_op_id,
            edits: vec![FileEdit::ReplaceBlocks {
                rev: None,
                path: "values.txt".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "value = 1".into(),
                    replacement: "value = 1\nadded = 2".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            ..Default::default()
        };

        let first_engine = OlemEngine::open(root).unwrap();
        let (op_id, response, _, _) = first_engine.apply_commit_only(req.clone()).await.unwrap();
        assert_eq!(response.edit_status, EditStatus::Committed);
        assert_eq!(fs::read_to_string(&path).unwrap(), "value = 1\nadded = 2\n");
        let key = format!("op:{op_id}");
        let receipt = first_engine.store.kv_get(&key).await.unwrap().unwrap();
        first_engine.store.kv_put(&key, "{").await.unwrap();
        assert!(matches!(first_engine.begin_op_verify(&op_id).await,
            VerifyStartOutcome::Unpersisted(message) if message.contains(&op_id)));
        assert_eq!(first_engine.store.kv_get(&key).await.unwrap().as_deref(), Some("{"));
        first_engine.shutdown().await;

        let retry_engine = OlemEngine::open(root).unwrap();
        let retry = retry_engine.apply_commit_only(req.clone()).await;
        assert_eq!(fs::read_to_string(&path).unwrap(), "value = 1\nadded = 2\n");
        let error = retry.unwrap_err().to_string();
        assert!(
            error.contains("failed to decode SQLite operation receipt"),
            "{error}"
        );
        assert!(error.contains(&op_id), "{error}");

        retry_engine.store.kv_put(key, receipt).await.unwrap();
        let (replayed_id, response, _, reused) = retry_engine.apply_commit_only(req.clone()).await.unwrap();
        assert_eq!(replayed_id, op_id);
        assert_eq!(response.edit_status, EditStatus::Committed);
        assert!(reused);
        assert_eq!(fs::read_to_string(&path).unwrap(), "value = 1\nadded = 2\n");
        if req.op_id.is_some() {
            fs::write(&path, "external change\n").unwrap();
            let (_, response, _, reused) = retry_engine.apply_commit_only(req).await.unwrap();
            assert!(!reused);
            assert_eq!(response.edit_status, EditStatus::AbortedConflict);
            assert!(response.error.unwrap().contains(&op_id));
            assert_eq!(fs::read_to_string(&path).unwrap(), "external change\n");
        }
        retry_engine.shutdown().await;
    }
}

#[tokio::test]
async fn p0_explore_files_and_multiword_token_fallback_work() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::write(
        root.join("src/billing/settlement_batch.rs"),
        "pub fn settle_batch_rounding(amount: i64) -> i64 {\n    // 中文 rounding overflow protection\n    amount.saturating_add(1)\n}\n",
    )
    .unwrap();
    fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![
                    ExploreQuery::Files {
                        pattern: "settlebatch".into(),
                        path: None,
                        glob: None,
                        max_results: Some(10),
                    },
                    ExploreQuery::Files {
                        pattern: "*.rs".into(),
                        path: Some("src/billing".into()),
                        glob: None,
                        max_results: Some(10),
                    },
                    ExploreQuery::Lexical {
                        pattern: "settlement rounding overflow".into(),
                        path: None,
                        glob: None,
                        case_sensitive: None,
                        word: None,
                        output_mode: None,
                        max_results: Some(10),
                    },
                ],
                ..Default::default()
            },
            Some("p0-s1"),
        )
        .await
        .unwrap();

    let mut saw_fuzzy_file = false;
    let mut saw_glob_file = false;
    let mut saw_fallback = false;
    for item in &resp.results {
        if let ExploreResultItem::Matches {
            query_index,
            pattern,
            files,
            matches,
            ..
        } = item
        {
            match *query_index {
                0 => {
                    assert!(
                        files.iter().any(|f| f == "src/billing/settlement_batch.rs"),
                        "fuzzy files missing target: {files:?}"
                    );
                    saw_fuzzy_file = true;
                }
                1 => {
                    assert_eq!(files.as_slice(), ["src/billing/settlement_batch.rs"]);
                    saw_glob_file = true;
                }
                2 => {
                    assert!(pattern.ends_with(" [token-fallback]"), "expected fallback tag: {pattern}");
                    assert!(matches.iter().any(|m| m.line == 2 && m.column == 11), "{matches:?}");
                    assert!(
                        matches.iter().any(|m| m.path == "src/billing/settlement_batch.rs"),
                        "expected multiword fallback hit: {matches:?}"
                    );
                    saw_fallback = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_fuzzy_file && saw_glob_file && saw_fallback);
    engine.shutdown().await;
}

#[tokio::test]
async fn p0_impact_attaches_rev_and_editable_caller_slices() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod calc;\npub fn entry(v: i32) -> i32 {\n    calc::compute(v)\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/calc.rs"),
        "pub fn compute(v: i32) -> i32 {\n    let doubled = v * 2;\n    doubled + 1\n}\n",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .impact(ImpactRequest {
            worktree_root: None,
            symbols: vec!["compute".into()],
            paths: vec!["src/calc.rs".into()],
            line: Some(3),
            var: Some("doubled".into()),
            error_hint: None,
            run_checks: false,
        })
        .await
        .unwrap();

    let sl = resp.slice.as_ref().expect("backward slice");
    assert!(sl.rev.as_deref().is_some_and(|r| r.len() == 6));
    let rendered = crate::mcp::render_impact_u_shaped(&resp);
    assert!(rendered.contains("rev="), "expected rev in rendered impact:\n{rendered}");
    engine.shutdown().await;
}
