use super::*;
use olem_proto::{FileEdit, SliceRequest};
use tempfile::tempdir;

#[tokio::test]
async fn expired_read_history_is_not_reused_when_the_same_session_returns() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = OlemEngine::open(root).unwrap();
    let file = root.join("stale.txt");
    let body = "a complete previously visible source line\n".repeat(24);
    fs::write(&file, &body).unwrap();
    let request = ExploreRequest {
        read_files: vec!["stale.txt:1-24".into()],
        ..Default::default()
    };
    for sid in ["idle", "reattach"] {
        engine
            .explore_with_session(request.clone(), Some(sid))
            .await
            .unwrap();
        let old = now_secs() - DEDUP_SESSION_TTL_SECS;
        let shard = engine.session_shard_get(sid).unwrap();
        shard.last_active_secs.store(old, Ordering::Relaxed);
        shard.state.lock().last_active_secs = old;
        if sid == "reattach" {
            engine.register_session_meta(sid, root, None, None, None);
            fs::write(&file, format!("{body}append\n")).unwrap();
        }
        let response = engine
            .explore_with_session(request.clone(), Some(sid))
            .await
            .unwrap();
        let ExploreResultItem::Slices { slices } = &response.results[0] else {
            panic!("expected source")
        };
        assert!(!slices[0].cache_hit, "expired {sid} history was reused");
    }
    engine.shutdown().await;
}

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
    fs::write(
        root.join(".env"),
        "DATABASE_URL=postgres://user:pass@host/db\nAPI_KEY=secret123\n",
    )
    .unwrap();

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
                        ..Default::default()
                    },
                    SliceRequest {
                        path: ".env".into(),
                        start_line: Some(1),
                        end_line: Some(5),
                        symbol: None,
                        fresh: false,
                        ..Default::default()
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
                    ..Default::default()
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
    assert!(
        has_cache_hit,
        "expected session dedup cache hit: {second:?}"
    );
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
        assert_eq!(
            first_engine.store.kv_get(&key).await.unwrap().as_deref(),
            Some("{")
        );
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
        let (replayed_id, response, _, reused) =
            retry_engine.apply_commit_only(req.clone()).await.unwrap();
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
                    assert!(
                        pattern.ends_with(" [token-fallback]"),
                        "expected fallback tag: {pattern}"
                    );
                    assert!(
                        matches.iter().any(|m| m.line == 2 && m.column == 11),
                        "{matches:?}"
                    );
                    assert!(
                        matches
                            .iter()
                            .any(|m| m.path == "src/billing/settlement_batch.rs"),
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
    assert!(
        rendered.contains("rev="),
        "expected rev in rendered impact:\n{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn explore_skips_host_config_dirs_and_never_displaces_source_definitions() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".codex")).unwrap();
    fs::write(
        root.join(".codex/hooks.json"),
        "{\"hooks\":{\"SessionStart\":[{\"command\":\"olem hook session-start --host codex\"}]}}\n",
    )
    .unwrap();
    fs::write(
        root.join("AGENTS.md"),
        "<!-- OLEM_MANAGED_START -->\nUse start_line and end_line for edits.\n<!-- OLEM_MANAGED_END -->\n",
    )
    .unwrap();
    fs::write(
        root.join("app.py"),
        "from settings import resolve_port\n\ndef start(args):\n    return resolve_port(args.port)\n",
    )
    .unwrap();
    fs::write(
        root.join("settings.py"),
        "import os\n\nDEFAULT_PORT = 8040\n\ndef resolve_port(cli_port):\n    if cli_port is not None:\n        return cli_port\n    raw = os.environ.get(\"APP_PORT\")\n    if raw is not None:\n        return int(raw)\n    return DEFAULT_PORT\n",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                economic_budget: true,
                queries: vec![
                    ExploreQuery::Lexical {
                        pattern: "start".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: Some(false),
                        output_mode: None,
                        max_results: None,
                    },
                    ExploreQuery::Lexical {
                        pattern: "resolve_port".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: Some(false),
                        output_mode: None,
                        max_results: None,
                    },
                ],
                ..Default::default()
            },
            Some("sess-host-cfg-filter"),
        )
        .await
        .unwrap();

    let mut match_paths = Vec::new();
    let mut slice_paths = Vec::new();
    for item in &resp.results {
        match item {
            ExploreResultItem::Matches { matches, .. } => {
                match_paths.extend(matches.iter().map(|m| m.path.clone()));
            }
            ExploreResultItem::Slices { slices } => {
                slice_paths.extend(slices.iter().map(|s| s.path.clone()));
            }
            _ => {}
        }
    }
    assert!(
        !match_paths.iter().any(|p| p.starts_with(".codex/")),
        ".codex/ must be skipped in default search: {match_paths:?}"
    );
    assert!(
        !slice_paths
            .iter()
            .any(|p| p == "AGENTS.md" || p.starts_with(".codex/")),
        "host config files must never be auto-attached as decisive slices: {slice_paths:?}"
    );
    assert!(
        slice_paths.iter().any(|p| p == "app.py") && slice_paths.iter().any(|p| p == "settings.py"),
        "both app.py and settings.py definitions must be auto-attached: {slice_paths:?}"
    );
    engine.shutdown().await;
}

#[test]
fn single_pass_bounded_line_offsets_matches_std_lines_and_enforces_cap() {
    let cases = [
        "",
        "\n",
        "\n\n",
        "single_line_no_newline",
        "a\nb",
        "a\nb\n",
        "a\r\nb\r\n",
        "a\rb\nc\r\n",
        "你好\n世界\r\n🚀\n",
    ];
    for text in cases {
        let base = text.as_ptr() as usize;
        let expected: Vec<usize> = text.lines().map(|l| l.as_ptr() as usize - base).collect();
        let actual = super::explore::build_bounded_line_offsets(text, 1024 * 1024).unwrap();
        assert_eq!(actual, expected, "mismatch on input {text:?}");
    }
    // Tight budget allowing text (10 bytes) + at most 2 usize entries (16 bytes) = 26 bytes:
    // 3-line input ("a\nb\nc\n", len 6, 3 * 8 = 24, 6 + 24 = 30 > 26) must bail immediately.
    let err = super::explore::build_bounded_line_offsets("a\nb\nc\n", 26).unwrap_err();
    assert!(
        err.to_string()
            .contains("exceeds explore execution byte limit")
    );
}

#[tokio::test]
async fn span_parse_cache_reuses_content_hash_and_deferred_followup_slices_read_once() {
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
        "pub mod calc;\npub mod tall;\npub fn entry(v: i32) -> i32 {\n    calc::compute(v) + tall::helper(v)\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/calc.rs"),
        "pub fn compute(v: i32) -> i32 {\n    v * 2 + 1\n}\n",
    )
    .unwrap();
    // Small byte size (< 3600 B) but > 90 lines so deferred max_whole_file_lines falls back to fallback_ranges
    let mut tall_src = String::new();
    for i in 1..=95 {
        tall_src.push_str(&format!("pub fn f{i}() -> i32 {{ {i} }}\n"));
    }
    tall_src.push_str("pub fn helper(v: i32) -> i32 { crate::calc::compute(v) }\n");
    fs::write(root.join("src/tall.rs"), &tall_src).unwrap();

    let engine = OlemEngine::open(root).unwrap();

    // 1. Cold outline read parses Tree-sitter once and populates SpanParseCache.
    let _ = engine
        .explore_with_session(
            ExploreRequest {
                outline_paths: vec!["src/calc.rs".into()],
                ..Default::default()
            },
            Some("s-cache"),
        )
        .await
        .unwrap();
    let st1 = engine.explore_io_parse_stats();
    assert_eq!(st1.files_read, 1);
    assert_eq!(st1.files_decoded, 1);
    assert_eq!(st1.tree_parses, 1);
    assert_eq!(st1.span_cache_hits, 0);
    assert_eq!(st1.span_cache_entries, 1);

    // 2. Second cross-call symbol/outline lookup validates the unchanged file stamp
    //    without rereading bytes, then hits SpanParseCache without a second parse.
    let sym_resp = engine
        .explore_with_session(
            ExploreRequest {
                read_files: vec!["src/calc.rs#compute".into()],
                ..Default::default()
            },
            Some("s-cache"),
        )
        .await
        .unwrap();
    let st2 = engine.explore_io_parse_stats();
    assert_eq!(
        st2.files_read, 1,
        "unchanged file stamp should avoid a second disk read"
    );
    assert_eq!(
        st2.files_decoded, 1,
        "DocDecodeCache must skip redundant UTF-8 decode and line-offset scan on matching BLAKE3"
    );
    assert_eq!(
        st2.tree_parses, 1,
        "must reuse parsed SymbolSpans on matching BLAKE3 hash"
    );
    assert_eq!(st2.span_cache_hits, 1);
    assert!(crate::mcp::render_explore_mcp_text(&sym_resp).contains("pub fn compute"));

    // 3. `?fresh` forces raw numbered lines even after prior read in same session while still reusing DocDecodeCache.
    let fresh_resp = engine
        .explore_with_session(
            ExploreRequest {
                read_files: vec!["src/calc.rs#compute?fresh".into()],
                ..Default::default()
            },
            Some("s-cache"),
        )
        .await
        .unwrap();
    assert!(crate::mcp::render_explore_mcp_text(&fresh_resp).contains("1|pub fn compute"));
    assert_eq!(engine.explore_io_parse_stats().files_decoded, 1);

    // 4. Same-length edit on disk changes BLAKE3 hash and triggers a new decode + Tree-sitter parse.
    fs::write(
        root.join("src/calc.rs"),
        "pub fn compute(v: i32) -> i32 {\n    v * 3 + 1\n}\n",
    )
    .unwrap();
    let _ = engine
        .explore_with_session(
            ExploreRequest {
                outline_paths: vec!["src/calc.rs".into()],
                ..Default::default()
            },
            Some("s-cache"),
        )
        .await
        .unwrap();
    let st3 = engine.explore_io_parse_stats();
    assert_eq!(
        st3.files_decoded, 2,
        "same-length content edit must bypass DocDecodeCache and decode once"
    );
    assert_eq!(
        st3.tree_parses, 2,
        "modified file content must bypass stale hash entry and re-parse"
    );

    // 5. Deferred conditional SliceRequest + MCP 2-batch followup timing stats:
    let before_reads = engine.explore_io_parse_stats().files_read;
    let srv = crate::mcp::OlemMcpServer::direct(engine.clone());
    assert_eq!(srv.session_followup_batch_calls(), (0, 0));
    let impact_txt = srv
        .invoke_tool_json(
            "olem_impact",
            serde_json::json!({
                "paths": ["src/calc.rs"],
                "symbols": ["compute"]
            }),
        )
        .await
        .unwrap();
    let after_reads = engine.explore_io_parse_stats().files_read;
    assert_eq!(
        srv.session_followup_batch_calls(),
        (1, 1),
        "per-server Batch 1 and Batch 2 RPC counters must advance once each"
    );
    assert_eq!(
        after_reads - before_reads,
        2,
        "unchanged calc.rs is served by the stamp cache while lib.rs and tall.rs are read"
    );
    // src/calc.rs (<=90L) attached as full, src/tall.rs (96L > 90L) fell back to ranged caller window!
    assert!(
        impact_txt.contains("src/calc.rs:L1-L3 (full 1-3/3L"),
        "expected full primary slice:\n{impact_txt}"
    );
    assert!(
        impact_txt.contains("src/tall.rs:L84-L96 (partial 84-96/96L"),
        "expected fallback partial slice for >90L small-byte file:\n{impact_txt}"
    );

    // Subsequent olem_explore on the same MCP server session must observe SessionReadMap dedup!
    let followup_explore = srv
        .invoke_tool_json(
            "olem_explore",
            serde_json::json!({
                "read_files": ["src/calc.rs"]
            }),
        )
        .await
        .unwrap();
    assert!(
        followup_explore.contains("[Cache Hit"),
        "followup slice must register in SessionReadMap:\n{followup_explore}"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn explore_whole_if_small_overlapping_symbol_span_no_duplicate_lines() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut src = String::from("pub fn big_target(mut x: i32) -> i32 {\n");
    for i in 2..=109 {
        src.push_str(&format!("    x += {i};\n"));
    }
    src.push_str("    x\n}\n");
    for i in 112..=124 {
        src.push_str(&format!("// pad {i}\n"));
    }
    src.push_str("pub fn internal_caller() -> i32 { big_target(1) }\n");
    for i in 126..=140 {
        src.push_str(&format!("// tail {i}\n"));
    }
    assert!(
        src.len() <= 3_600,
        "fixture must stay <= 3600 B: {} B",
        src.len()
    );
    fs::write(root.join("src/overlap.rs"), src).unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                read_slices: vec![SliceRequest {
                    path: "src/overlap.rs".into(),
                    symbol: Some("big_target".into()),
                    max_whole_file_lines: Some(90),
                    fallback_ranges: vec![(1, 23), (113, 137)],
                    ..Default::default()
                }],
                ..Default::default()
            },
            Some("s-overlap"),
        )
        .await
        .unwrap();

    let slices: Vec<&FileSliceResult> = resp
        .results
        .iter()
        .filter_map(|it| match it {
            ExploreResultItem::Slices { slices } => Some(slices.iter().collect::<Vec<_>>()),
            _ => None,
        })
        .flatten()
        .collect();
    for pair in slices.windows(2) {
        assert!(
            pair[0].end_line < pair[1].start_line,
            "delivered slices must be strictly disjoint: {:?} vs {:?}",
            (pair[0].start_line, pair[0].end_line),
            (pair[1].start_line, pair[1].end_line)
        );
    }
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    let mut seen_line_nums = HashSet::new();
    for line in rendered.lines() {
        if let Some((lhs, _)) = line.split_once('|') {
            let t = lhs.trim();
            if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
                let n: usize = t.parse().unwrap();
                assert!(
                    seen_line_nums.insert(n),
                    "duplicate line prefix {n}| in rendered output:\n{rendered}"
                );
            }
        }
    }
    assert!(
        seen_line_nums.contains(&1)
            && seen_line_nums.contains(&110)
            && seen_line_nums.contains(&125)
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn small_inlined_definition_does_not_auto_attach_redundant_callsite_slices() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("lib.rs"),
        "\
pub fn tiny_wrapper(v: i32) -> i32 {
    v + 1
}

pub fn caller_a() -> i32 {
    tiny_wrapper(1)
}

pub fn caller_b() -> i32 {
    tiny_wrapper(2)
}
",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                economic_budget: true,
                queries: vec![ExploreQuery::Lexical {
                    pattern: "tiny_wrapper".into(),
                    path: Some("lib.rs".into()),
                    glob: None,
                    case_sensitive: Some(true),
                    word: Some(false),
                    output_mode: None,
                    max_results: None,
                }],
                ..Default::default()
            },
            Some("sess-small-def"),
        )
        .await
        .unwrap();

    let slice_count: usize = resp
        .results
        .iter()
        .filter_map(|it| match it {
            ExploreResultItem::Slices { slices } => Some(slices.len()),
            _ => None,
        })
        .sum();
    assert_eq!(
        slice_count, 0,
        "<=6L definition is already inlined in Matches; no redundant callsite slices should be auto-attached: {:?}",
        resp.results
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn implicit_outline_parses_skip_minified_single_line_files() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("app.js"),
        "function run() {\n    return compute(1);\n}\nfunction other() {\n    return 2;\n}\n",
    )
    .unwrap();
    let mut min_src = String::new();
    let mut n = 0usize;
    while min_src.len() < 200 * 1024 {
        min_src.push_str(&format!("var n{n}=compute({n});"));
        n += 1;
    }
    min_src.push('\n');
    fs::write(root.join("min.js"), &min_src).unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Lexical {
                pattern: "compute".into(),
                path: None,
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
    let matches: Vec<&olem_proto::SearchMatch> = resp
        .results
        .iter()
        .filter_map(|it| match it {
            ExploreResultItem::Matches { matches, .. } => Some(matches),
            _ => None,
        })
        .flatten()
        .collect();
    let app = matches.iter().find(|m| m.path == "app.js").unwrap();
    let scope = app.scope.as_ref().expect("app.js match must have a scope");
    assert!(scope.name.contains("run"), "{scope:?}");
    let min = matches.iter().find(|m| m.path == "min.js").unwrap();
    assert!(min.scope.is_none(), "{:?}", min.scope);
    assert_eq!(engine.explore_io_parse_stats().tree_parses, 1);

    let whole = engine
        .explore(ExploreRequest {
            read_files: vec!["min.js".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!whole.results.is_empty());
    assert_eq!(
        engine.explore_io_parse_stats().tree_parses,
        1,
        "whole-file read must not parse a minified file"
    );

    engine
        .explore(ExploreRequest {
            outline_paths: vec!["min.js".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        engine.explore_io_parse_stats().tree_parses,
        2,
        "explicit outline requests are not gated"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn small_wrapper_definition_emits_same_file_delegation_chain_note() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/api.rs"),
        "pub fn entry_defs(flag: bool) -> Vec<&'static str> {\n\
         \x20   entry_defs_with_sidecar(flag, false)\n\
         }\n\
         \n\
         pub fn entry_defs_with_sidecar(flag: bool, sidecar: bool) -> Vec<&'static str> {\n\
         \x20   entry_defs_with_options(flag, sidecar, false)\n\
         }\n\
         \n\
         pub fn entry_defs_with_options(flag: bool, sidecar: bool, extra: bool) -> Vec<&'static str> {\n\
         \x20   let mut out = vec![\"a\", \"b\"];\n\
         \x20   if flag { out.push(\"c\"); }\n\
         \x20   if sidecar { out.push(\"d\"); }\n\
         \x20   if extra { out.push(\"e\"); }\n\
         \x20   let _ = out.len();\n\
         \x20   let _ = out.is_empty();\n\
         \x20   out\n\
         }\n",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "pub fn entry_defs".into(),
                    path: Some("src/api.rs".into()),
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                economic_budget: true,
                ..Default::default()
            },
            Some("wrapper-chain-s1"),
        )
        .await
        .unwrap();

    let matches: Vec<&olem_proto::SearchMatch> = resp
        .results
        .iter()
        .filter_map(|it| match it {
            ExploreResultItem::Matches { matches, .. } => Some(matches),
            _ => None,
        })
        .flatten()
        .collect();
    let entry_match = matches.iter().find(|m| m.line == 1).expect("entry_defs at L1");
    assert_eq!(
        entry_match.text,
        "pub fn entry_defs(flag: bool) -> Vec<&'static str> {\n    entry_defs_with_sidecar(flag, false)\n}",
        "m.text must remain verbatim for copy-paste edits"
    );
    let has_chain = resp.results.iter().any(|it| {
        matches!(
            it,
            ExploreResultItem::Note { text }
                if text.contains("same-file wrapper in src/api.rs:")
                    && text.contains("entry_defs_with_sidecar (L5-7")
                    && text.contains("entry_defs_with_options (L9-17)")
        )
    });
    assert!(
        has_chain,
        "expected same-file wrapper chain note, got: {:?}",
        resp.results
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn wrapper_to_large_target_emits_param_branch_anchor_and_decisive_slice() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut src = String::from(
        "pub fn entry_defs(mode: u8) -> Vec<&'static str> {\n\
         \x20   build_defs_mid(mode, false)\n\
         }\n\
         \n\
         pub fn build_defs_mid(mode: u8, extra: bool) -> Vec<&'static str> {\n\
         \x20   build_defs_impl(mode, extra, false)\n\
         }\n\
         \n\
         pub fn build_defs_impl(\n\
         \x20   mode: u8,\n\
         \x20   extra: bool,\n\
         \x20   dyn_root: bool,\n\
         ) -> Vec<&'static str> {\n\
         \x20   let mut out = vec![\"base\"];\n",
    );
    for i in 0..65 {
        src.push_str(&format!("    let _pad_{i} = ({i}usize, extra, dyn_root);\n"));
    }
    src.push_str(
        "    if mode != 0 {\n\
         \x20       out.push(\"impact\");\n\
         \x20       out.push(\"code_mode\");\n\
         \x20   }\n\
         \x20   out\n\
         }\n\
         \n\
         pub struct Holder { mode: u8 }\n\
         impl Holder {\n\
         \x20   pub fn mode(&self) -> u8 { self.mode }\n\
         }\n",
    );
    fs::write(root.join("src/api.rs"), &src).unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![ExploreQuery::Regex {
                    pattern: "pub fn entry_defs".into(),
                    path: Some("src/api.rs".into()),
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                economic_budget: true,
                ..Default::default()
            },
            Some("wrapper-large-branch"),
        )
        .await
        .unwrap();

    let notes: Vec<&str> = resp
        .results
        .iter()
        .filter_map(|it| match it {
            ExploreResultItem::Note { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("build_defs_impl") && n.contains("uses 'mode' at L80-85")),
        "expected wrapper param branch anchor L80-85, got: {notes:?}"
    );
    assert!(
        !notes.iter().any(|n| n.contains("Holder::mode")),
        "parameter name 'mode' must not falsely match Holder::mode: {notes:?}"
    );
    let slices: Vec<&olem_proto::FileSliceResult> = resp
        .results
        .iter()
        .filter_map(|it| match it {
            ExploreResultItem::Slices { slices } => Some(slices.iter()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        slices
            .iter()
            .any(|s| s.path == "src/api.rs" && s.start_line == 80 && s.content.contains("code_mode")),
        "expected decisive parameter-branch slice auto-attached, got: {slices:?}"
    );
    assert!(
        !slices.iter().any(|s| s.content.contains("pub fn mode(&self)")),
        "slice footer must not attach unrelated Holder::mode method: {slices:?}"
    );
    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn index_worktree_propagates_manifest_write_error_on_readonly_db() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path().join("manifest-ro");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();

    // First run populates AST blobs, worktree overlay, L0 cache, and manifest.
    let engine = OlemEngine::open(&root).unwrap();
    let db_path = engine.repo.db_path();
    let l0_cache = engine.repo.l0_cache_path();
    engine.index_worktree(&root).await.unwrap();
    engine.shutdown().await;

    // Remove only the L0 cache so ASTs and overlay are already up-to-date while manifest write runs.
    let _ = fs::remove_file(&l0_cache);
    let orig_mode = fs::metadata(&db_path).unwrap().permissions().mode();
    fs::set_permissions(&db_path, fs::Permissions::from_mode(orig_mode & !0o222)).unwrap();

    let engine2 = OlemEngine::open(&root).unwrap();
    let err = engine2
        .index_worktree(&root)
        .await
        .expect_err("manifest kv_put failure on readonly DB must not be swallowed");
    engine2.shutdown().await;
    fs::set_permissions(&db_path, fs::Permissions::from_mode(orig_mode)).unwrap();

    let msg = format!("{err:#}").to_ascii_lowercase();
    assert!(
        msg.contains("manifest") && msg.contains("readonly"),
        "expected manifest + readonly error chain, got: {msg}"
    );
}
