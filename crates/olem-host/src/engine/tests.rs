use super::*;
use crate::test_project::write_file;
use olem_proto::{FileEdit, SliceRequest};
use tempfile::tempdir;

#[tokio::test]
async fn incomplete_or_unrelated_checks_cannot_create_historical_fix_hints() {
    use olem_proto::VerifiedCoverage;
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = OlemEngine::open(root).unwrap();
    let wt = discover_repo(root).worktree_id;
    for name in ["a", "b"] {
        engine
            .store
            .record_pending_failure(&wt, name, format!("{name}.rs"), "failed")
            .await
            .unwrap();
    }
    let mut report: VerifyResponse = serde_json::from_value(serde_json::json!({
        "passed": true, "commands_succeeded": true, "exit_code": 0, "scope": "affected",
        "verified_scope": "explicit_commands", "toolchain": "node", "executed_targets": ["node --test"],
        "executed_test_count": 1, "selection_rationale": "fixture", "output": "",
        "raw_bytes": 0, "folded_bytes": 0, "snapshot_isolated": true, "duration_ms": 1
    })).unwrap();
    let hints = || {
        engine.store.query_fix_clues(
            Some(wt.clone()),
            vec!["a".into(), "b".into()],
            vec![],
            None,
            2,
        )
    };
    let paths = ["a.rs".into()];
    for reason in [
        "explicit",
        "zero",
        "unknown",
        "skipped",
        "concurrent",
        "uncovered",
    ] {
        let mut partial = report.clone();
        partial.verified_scope = VerifiedCoverage::AffectedTargets;
        match reason {
            "explicit" => partial.verified_scope = VerifiedCoverage::ExplicitCommands,
            "zero" => partial.executed_test_count = Some(0),
            "unknown" => partial.executed_test_count = None,
            "skipped" => partial.uncovered_scope.push("a was skipped".into()),
            "concurrent" => partial.tainted_by_concurrent_edit = true,
            _ => partial.verified_scope = VerifiedCoverage::Uncovered,
        }
        engine
            .record_verify_outcome_for_fix_clues(root, &paths, &partial, u64::MAX)
            .await;
        assert!(hints().await.unwrap().is_empty(), "{reason}");
    }
    report.verified_scope = VerifiedCoverage::AffectedTargets;
    engine
        .record_verify_outcome_for_fix_clues(root, &paths, &report, u64::MAX)
        .await;
    let fixes = hints().await.unwrap();
    assert_eq!(fixes.len(), 1);
    assert_eq!(fixes[0].symbol, "a");
    report.verified_scope = VerifiedCoverage::FullSuite;
    report.scope = VerifyScope::Full;
    engine
        .record_verify_outcome_for_fix_clues(root, &[], &report, u64::MAX)
        .await;
    assert_eq!(hints().await.unwrap().len(), 2);
    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn one_subproject_test_suite_does_not_clear_a_sibling_failure() {
    use olem_proto::VerifiedCoverage;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = OlemEngine::open(root).unwrap();
    let wt = discover_repo(root).worktree_id;
    for name in ["billing", "shipping"] {
        let project = root.join(name);
        let source = format!("{name}/src/Main.java");
        write_file(root.join(&source), "class Main {}");
        write_file(project.join("pom.xml"), "<project/>");
        let wrapper = project.join("mvnw");
        fs::write(&wrapper, "#!/bin/sh\ntest -f src/Main.java || exit 1\necho 'Tests run: 1, Failures: 0, Errors: 0, Skipped: 0'\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        engine
            .store
            .record_pending_failure(&wt, name, source, "old failure")
            .await
            .unwrap();
    }
    let request = VerifyRequest {
        scope: VerifyScope::Affected,
        changed_files: vec!["billing/src/Main.java".into()],
        mutate: Some(false),
        ..Default::default()
    };
    let (_, report) = engine.verify_before_fix_clues(&request).await.unwrap();
    assert!(report.passed, "{report:?}");
    assert_eq!(report.executed_test_count, Some(1));
    assert!(report.selection_rationale.contains("billing/"));
    engine
        .record_verify_outcome_for_fix_clues(root, &request.changed_files, &report, u64::MAX)
        .await;
    let fixes = || {
        engine.store.query_fix_clues(
            Some(wt.clone()),
            vec!["billing".into(), "shipping".into()],
            vec![],
            None,
            2,
        )
    };
    let hints = fixes().await.unwrap();
    assert_eq!(hints.len(), 1, "{hints:?}");
    assert_eq!(hints[0].symbol, "billing");
    assert_eq!(report.verified_scope, VerifiedCoverage::AffectedTargets);
    let all = engine
        .verify(VerifyRequest {
            scope: VerifyScope::Full,
            mutate: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all.executed_test_count, Some(2), "{all:?}");
    assert_eq!(all.verified_scope, VerifiedCoverage::FullSuite);
    assert_eq!(fixes().await.unwrap().len(), 2);
    engine.shutdown().await;
}

#[tokio::test]
async fn failed_verification_recovers_redacted_log_before_line_or_mcp_clipping() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = OlemEngine::open(root).unwrap();
    let python = if cfg!(windows) { "python" } else { "python3" };
    let command = format!(
        "{python} -c \"import sys; sys.stdout.buffer.write(open('failure.txt', 'rb').read()); sys.exit(7)\""
    );
    let left = "x".repeat(210);
    let right = "y".repeat(175);
    let assertion = format!(
        "AssertionError: values differ\nleft: {left}EXPECTED{right}\nright: {left}ACTUAL{right}\n"
    );
    let noisy = (0..500)
        .map(|i| format!("processed order item {i}\n"))
        .collect::<String>();
    let medium = (0..150)
        .map(|i| format!("detail record for input {i}\n"))
        .collect::<String>();
    for (body, needle) in [
        (assertion.clone(), "EXPECTED"),
        (format!("{assertion}{noisy}"), "ACTUAL"),
        (format!("{medium}error: unable to continue\n"), "input 76"),
    ] {
        let secret = "private_fixture_value";
        let log = format!("{body}password={secret}\n");
        fs::write(root.join("failure.txt"), &log).unwrap();
        let response = engine
            .verify(VerifyRequest {
                commands: vec![command.clone()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(response.exit_code, 7, "{response:?}");
        let shown = crate::mcp::render_verify_mcp_text(&response);
        assert!(
            !shown.contains(secret) && !shown.contains(needle),
            "{shown}"
        );
        let id = response.spill_id.expect("recoverable failure");
        assert!(shown.contains(&id), "{shown}");
        let page = engine
            .explore(ExploreRequest {
                queries: vec![ExploreQuery::Spill {
                    spill_id: id,
                    query: None,
                    offset: None,
                    limit: Some(50),
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        let ExploreResultItem::Spill(page) = &page.results[0] else {
            panic!("{page:?}")
        };
        let recovered = page
            .chunks
            .iter()
            .map(|chunk| chunk.content.as_str())
            .collect::<String>();
        assert!(
            recovered.contains(&body),
            "{needle} missing in recovered log"
        );
        assert!(recovered.contains(olem_firewall::REDACTED_MARKER));
        assert!(!recovered.contains(secret));
    }
    let events = engine
        .store
        .load_telemetry_events(Some(discover_repo(root).worktree_id), 10)
        .await
        .unwrap();
    let verified: Vec<_> = events.iter().filter(|e| e.tool == "olem_verify").collect();
    assert_eq!(verified.len(), 3, "{events:?}");
    assert!(
        verified.iter().all(|e| e.redaction_count == 1),
        "{verified:?}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn spill_cost_tracks_only_delivered_pages_without_advancing_source_history() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = OlemEngine::open(root).unwrap();
    let first = format!("needle {}\n", "码".repeat(350));
    let body = format!("{first}{}\n", "y".repeat(700));
    let id = engine
        .store
        .spill_put("test", &body)
        .await
        .unwrap()
        .spill_id;
    engine.register_session_meta("reader", root);
    let shard = engine.session_shard_get("reader").unwrap();
    let initial_seq = shard.lock().call_seq;
    let query = |pattern: &str| ExploreQuery::Spill {
        spill_id: id.clone(),
        query: Some(pattern.into()),
        offset: None,
        limit: Some(1),
    };
    let request = ExploreRequest {
        defer_session_commit: true,
        queries: vec![query("needle"), query("missing")],
        ..Default::default()
    };
    let prepare = || engine.prepare_explore(request.clone(), Some("reader"), None);
    drop(prepare().await.unwrap());
    for _ in 0..2 {
        let (_, pending) = prepare().await.unwrap();
        engine.commit_explore(pending.unwrap());
    }
    assert_eq!(shard.lock().call_seq, initial_seq);
    // Await a write queued after the asynchronous telemetry events.
    engine.store.kv_put("barrier", "done").await.unwrap();
    let events = engine
        .store
        .load_telemetry_events(Some(discover_repo(root).worktree_id), 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 4, "{events:?}");
    assert!(
        events
            .iter()
            .all(|e| e.tool == olem_store::SPILL_READ_TOOL && e.detail.is_empty())
    );
    assert_eq!(
        events.iter().map(|e| e.folded_bytes).sum::<u64>(),
        first.len() as u64 * 2
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn spill_pages_respect_host_budget_and_charge_only_complete_chunks() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = OlemEngine::open(root).unwrap();
    let body = (0..60)
        .map(|i| format!("example{i:02} {}\n", "码".repeat(350)))
        .collect::<String>();
    let id = engine
        .store
        .spill_put("test", &body)
        .await
        .unwrap()
        .spill_id;
    let query = |offset| ExploreQuery::Spill {
        spill_id: id.clone(),
        query: None,
        offset: Some(offset),
        limit: Some(50),
    };
    let cap = olem_proto::DSH_TOTAL_INLINE_CAP_BYTES;
    let mut delivered = 0;
    for mixed in [false, true] {
        let mut queries = vec![query(0)];
        if mixed {
            queries.push(ExploreQuery::Files {
                pattern: "*.md".into(),
                path: None,
                glob: None,
                max_results: None,
            });
        }
        let response = engine
            .explore(ExploreRequest {
                queries,
                max_inline_bytes: Some(cap),
                ..Default::default()
            })
            .await
            .unwrap();
        let text = crate::mcp::render_explore_mcp_text(&response);
        assert!(text.len() <= cap, "{} > {cap}", text.len());
        let ExploreResultItem::Spill(page) = &response.results[0] else {
            panic!("lost entire page: {text}")
        };
        let shown = page
            .chunks
            .iter()
            .map(|c| c.content.as_str())
            .collect::<String>();
        assert!(!shown.is_empty() && body.starts_with(&shown));
        assert_eq!(page.next_offset, Some(page.chunks.len()));
        assert!(text.contains(&format!("next_offset={}", page.chunks.len())));
        if mixed {
            assert!(text.contains("*.md"));
        }
        delivered += shown.len();
    }
    // A full batch still needs room for each deferred offset and empty page.
    let count = olem_proto::MAX_EXPLORE_QUERIES;
    for budget in [2048, cap] {
        let response = engine
            .explore(ExploreRequest {
                queries: (0..count - 1).chain([60]).map(query).collect(),
                max_inline_bytes: Some(budget),
                ..Default::default()
            })
            .await
            .unwrap();
        let text = crate::mcp::render_explore_mcp_text(&response);
        assert!(text.len() <= budget, "{} > {budget}", text.len());
        assert_eq!(response.results.len(), count, "{text}");
        assert!(
            matches!(&response.results[0], ExploreResultItem::Spill(_)),
            "{text}"
        );
        assert!(
            matches!(&response.results[count - 1], ExploreResultItem::Spill(page) if page.offset == 60 && page.chunks.is_empty())
        );
        for (index, item) in response.results.iter().take(count - 1).enumerate() {
            match item {
                ExploreResultItem::Spill(page) => {
                    assert_eq!(page.offset, index);
                    assert!(!page.chunks.is_empty());
                    delivered += page.chunks.iter().map(|c| c.content.len()).sum::<usize>();
                }
                ExploreResultItem::Note { text } => {
                    assert!(
                        text.contains(&id) && text.contains(&format!("offset={index}")),
                        "{text}"
                    );
                }
                _ => panic!("unexpected page {index}: {item:?}"),
            }
        }
    }
    engine.store.kv_put("barrier", "done").await.unwrap();
    let events = engine
        .store
        .load_telemetry_events(Some(discover_repo(root).worktree_id), 2 * count + 10)
        .await
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.tool == olem_store::SPILL_READ_TOOL)
            .map(|e| e.folded_bytes)
            .sum::<u64>(),
        delivered as u64
    );
    assert!(
        events.iter().all(|e| e.raw_bytes == e.folded_bytes),
        "omitted pages cannot earn savings: {events:?}"
    );
    let cli = engine
        .explore(ExploreRequest {
            queries: vec![query(0)],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        matches!(&cli.results[0], ExploreResultItem::Spill(page) if page.chunks.len() == 50 && page.next_offset == Some(50))
    );
    let batch = engine
        .explore(ExploreRequest {
            queries: vec![query(10), query(58)],
            max_inline_bytes: Some(cap),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(crate::mcp::render_explore_mcp_text(&batch).len() <= cap);
    assert!(
        matches!(&batch.results[0], ExploreResultItem::Spill(page) if !page.chunks.is_empty() && page.next_offset == Some(10 + page.chunks.len()))
    );
    assert!(
        matches!(&batch.results[1], ExploreResultItem::Spill(page) if page.chunks.len() == 2 && page.next_offset.is_none())
    );
    let wide = engine
        .store
        .spill_put("test", "x".repeat(2300))
        .await
        .unwrap();
    let too_wide = ExploreQuery::Spill {
        spill_id: wide.spill_id,
        query: None,
        offset: None,
        limit: None,
    };
    let mixed = engine
        .explore(ExploreRequest {
            queries: vec![too_wide.clone(), query(0)],
            max_inline_bytes: Some(2048),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        matches!(&mixed.results[0], ExploreResultItem::Note { text } if text.contains("max_inline_bytes >= "))
    );
    assert!(matches!(&mixed.results[1], ExploreResultItem::Spill(page) if page.chunks.len() == 1));
    let error = engine
        .explore(ExploreRequest {
            queries: vec![too_wide],
            max_inline_bytes: Some(2048),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("one spill chunk requires"),
        "{error}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn session_limit_evicts_the_least_recently_used_even_with_same_second_attaches() {
    let dir = tempdir().unwrap();
    let engine = OlemEngine::open(dir.path()).unwrap();
    for i in 0..MAX_ACTIVE_DEDUP_SESSIONS {
        engine.register_session_meta(&format!("session-{i}"), dir.path());
    }
    let active = engine.session_shard_get("session-0").unwrap();
    engine.register_session_meta("session-0", dir.path());
    engine.register_session_meta("incoming", dir.path());
    assert!(engine.session_shard_get("session-1").is_none());
    assert!(Arc::ptr_eq(
        &active,
        &engine.session_shard_get("session-0").unwrap()
    ));
    assert!(engine.session_shard_get("incoming").is_some());
    engine.shutdown().await;
}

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
        shard.lock().last_active_secs = old;
        if sid == "reattach" {
            engine.register_session_meta(sid, root);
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
    write_file(
        root.join("src/app.rs"),
        "pub fn greet(name: &str) -> String {\n    let key = \"sk-proj-1234567890abcdefghijklmnopqrstuvwxyzABCD\";\n    format!(\"{name}:{key}\")\n}\n",
    );
    write_file(
        root.join(".env"),
        "DATABASE_URL=postgres://user:pass@host/db\nAPI_KEY=secret123\n",
    );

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
async fn widening_a_search_redacts_multiline_credentials_in_the_note() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("config.yaml"),
        "db:\n  secret: |\n    shared-password-value\n",
    )
    .unwrap();
    fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
    let engine = OlemEngine::open(root).unwrap();
    let response = engine
        .explore(
            serde_json::from_value(serde_json::json!({
                "queries": [{"kind":"lexical","pattern":"shared","glob":"*.rs"}]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let note = response
        .results
        .iter()
        .find_map(|item| match item {
            ExploreResultItem::Note { text } if text.contains("config.yaml:3") => Some(text),
            _ => None,
        })
        .expect("the suggestion should still locate the matching line");
    assert!(!note.contains("shared-password-value"), "{note}");
}

#[tokio::test]
async fn long_search_matches_do_not_lose_the_credential_key_when_clipped() {
    let dir = tempdir().unwrap();
    let assignment = format!("password = \"{}tail-of-value\"\n", "x".repeat(800));
    write_file(dir.path().join("config.toml"), &assignment);
    let engine = OlemEngine::open(dir.path()).unwrap();
    let response = engine
        .explore(
            serde_json::from_value(serde_json::json!({
                "queries": [{"kind":"lexical","pattern":"tail-of"}]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let ExploreResultItem::Matches { matches, .. } = &response.results[0] else {
        panic!("{response:?}")
    };
    assert_eq!(matches[0].line, 1);
    assert!(!matches[0].text.contains("tail-of-value"), "{matches:?}");
}

#[tokio::test]
async fn outline_conversions_and_long_deferred_paths_share_the_response_budget() {
    let dir = tempdir().unwrap();
    let engine = OlemEngine::open(dir.path()).unwrap();
    let code: String = (0..160)
        .map(|i| format!("pub fn calculate_{i}() -> u32 {{ {i} }}\n"))
        .collect();
    for (ext, content) in [("txt", "data\n".repeat(900)), ("rs", code)] {
        let files: Vec<_> = (0..18)
            .map(|i| {
                let path = format!("{}-{i}.{ext}", "project".repeat(17));
                write_file(dir.path().join(&path), &content);
                path
            })
            .collect();
        let response = engine
            .explore(ExploreRequest {
                read_files: files.clone(),
                max_inline_bytes: Some(2048),
                economic_budget: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let text = crate::mcp::render_explore_mcp_text(&response);
        assert!(text.len() <= 2048, "{} bytes for {ext}: {text}", text.len());
        assert!(text.contains("deferred (budget)"), "{text}");
        let reread = engine
            .explore(ExploreRequest {
                read_files: vec![files.last().unwrap().clone()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(reread.results.iter().any(|item| matches!(item,
            ExploreResultItem::Slices {slices} if !slices[0].cache_hit && slices[0].content.starts_with("1|"))));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn continuation_with_quotes_and_tabs_is_a_usable_read_files_request() {
    let dir = tempdir().unwrap();
    let path = "one\t\"part.txt";
    write_file(dir.path().join(path), &"some source text\n".repeat(640));
    let engine = OlemEngine::open(dir.path()).unwrap();
    let response = engine
        .explore(ExploreRequest {
            read_files: vec![path.into()],
            max_inline_bytes: Some(2048),
            ..Default::default()
        })
        .await
        .unwrap();
    let text = crate::mcp::render_explore_mcp_text(&response);
    let (_, hint) = text
        .split_once("continue with read_files=")
        .expect("missing continuation");
    let files: Vec<String> =
        serde_json::from_str(hint.trim_end().strip_suffix(']').unwrap()).unwrap();
    let continued = engine
        .explore(ExploreRequest {
            read_files: files,
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &continued.results[0] else {
        panic!("{continued:?}")
    };
    assert_eq!(slices[0].path, path);
    assert!(!slices[0].cache_hit);
    assert_eq!(slices[0].end_line, 640);
}

#[tokio::test]
async fn oversized_errors_stay_errors_and_a_maximum_budget_does_not_wrap() {
    let dir = tempdir().unwrap();
    let engine = OlemEngine::open(dir.path()).unwrap();
    let response = engine
        .explore(
            serde_json::from_value(serde_json::json!({
                "max_inline_bytes": 2048,
                "queries": [{"kind":"regex","pattern":format!("[{}", "无效".repeat(900))}]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let text = crate::mcp::render_explore_mcp_text(&response);
    assert!(response.all_failed());
    assert!(
        text.contains("invalid search pattern") && text.contains("budget"),
        "{text}"
    );
    assert!(text.len() <= 2048);

    write_file(dir.path().join("a.txt"), "first line\nsecond line\n");
    let full = engine
        .explore(ExploreRequest {
            read_files: vec!["a.txt".into()],
            max_inline_bytes: Some(usize::MAX),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(crate::mcp::render_explore_mcp_text(&full).contains("2|second line"));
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
async fn unreadable_receipt_does_not_turn_a_completed_attempt_into_an_infra_error() {
    let dir = tempdir().unwrap();
    let engine = OlemEngine::open(dir.path()).unwrap();
    let req = ApplyRequest {
        edits: vec![FileEdit::CreateFile {
            path: "value.txt".into(),
            create: "ok".into(),
            overwrite: false,
        }],
        ..Default::default()
    };
    let (id, _, _, _) = engine.apply_commit_only(req).await.unwrap();
    let attempt = engine.mark_op_verify_started(&id).await.unwrap();
    assert!(attempt > 0);
    assert_eq!(
        engine
            .record_op_verify_attempt(&id, Some(attempt), VerifyStatus::Passed, None, None)
            .await,
        None
    );
    let key = format!("op:{id}");
    let saved = engine.store.kv_get(&key).await.unwrap().unwrap();
    engine.store.kv_put(&key, "{").await.unwrap();
    let warning = engine
        .record_op_verify_attempt(&id, Some(attempt), VerifyStatus::InfraError, None, None)
        .await
        .unwrap();
    assert!(warning.contains(&id));
    engine.store.kv_put(&key, saved).await.unwrap();
    let (running, response) = engine.get_operation(&id).await.unwrap().unwrap();
    assert!(!running);
    assert_eq!(response.verify_status, VerifyStatus::Passed);
    engine.shutdown().await;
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
async fn fresh_overlaps_share_one_copy_and_repeat_hints_never_hide_source() {
    let dir = tempdir().unwrap();
    write_file(dir.path().join("file.txt"), &"example line\n".repeat(250));
    let engine = OlemEngine::open(dir.path()).unwrap();
    let read = |specs: &[&str]| {
        engine.explore_with_session(
            ExploreRequest {
                read_files: specs.iter().map(|s| s.to_string()).collect(),
                economic_budget: true,
                ..Default::default()
            },
            Some("fresh-batch"),
        )
    };
    let first = read(&["file.txt:1-190?fresh", "file.txt:100-250?fresh"])
        .await
        .unwrap();
    let text = crate::mcp::render_explore_mcp_text(&first);
    assert_eq!(text.matches("|example line").count(), 250);
    assert!(!text.contains("?fresh repeated"));
    let again = read(&["file.txt:100-150?fresh"]).await.unwrap();
    let text = crate::mcp::render_explore_mcp_text(&again);
    assert_eq!(text.matches("|example line").count(), 51);
    assert!(text.contains("?fresh repeated"));
    let reuse = read(&["file.txt:100-150"]).await.unwrap();
    assert!(crate::mcp::render_explore_mcp_text(&reuse).contains("[Cache Hit]"));
}

#[tokio::test]
async fn partial_reads_flag_whitespace_without_rewriting_valid_paths() {
    let dir = tempdir().unwrap();
    write_file(dir.path().join("rules.md"), "first\n");
    write_file(dir.path().join(" intentional.md"), "second\n");
    let engine = OlemEngine::open(dir.path()).unwrap();
    let r = engine
        .explore(ExploreRequest {
            read_files: vec![" rules.md".into(), " intentional.md".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let text = crate::mcp::render_explore_mcp_text(&r);
    assert!(text.starts_with("[Partial results: 1 failed."), "{text}");
    assert!(
        text.contains("whitespace") && text.contains("1|second"),
        "{text}"
    );
    assert!(!text.contains("1|first"));
}

#[tokio::test]
async fn regex_hint_is_scoped_and_never_replaces_literal_matches() {
    let dir = tempdir().unwrap();
    write_file(
        dir.path().join("src/watch.rs"),
        "fn watch_seq() {}\nfn pending() {}\n// alpha|beta\n",
    );
    write_file(dir.path().join("other.rs"), "fn watch_seq() {}\n");
    let engine = OlemEngine::open(dir.path()).unwrap();
    let queries = [
        "watch_seq|pending",
        "fn .*seq",
        "alpha|beta",
        "x || y",
        "nonexistent|absent",
    ]
    .map(|pattern| ExploreQuery::Lexical {
        pattern: pattern.into(),
        path: Some("src".into()),
        glob: None,
        case_sensitive: None,
        word: None,
        output_mode: None,
        max_results: None,
    });
    let r = engine
        .explore(ExploreRequest {
            queries: queries.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let notes: Vec<_> = r
        .results
        .iter()
        .filter_map(|r| match r {
            ExploreResultItem::Note { text } if text.contains("kind=regex") => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(notes.len(), 3, "{r:?}");
    assert!(notes[2].ends_with("total=0)]"));
    assert!(notes[0].contains("total=2") && notes[0].contains("src/watch.rs"));
    assert!(notes[1].contains("total=1"));
    let counts: Vec<_> = r
        .results
        .iter()
        .filter_map(|r| match r {
            ExploreResultItem::Matches { total_matches, .. } => Some(*total_matches),
            _ => None,
        })
        .collect();
    assert_eq!(counts, [0, 0, 1, 0, 0]);
}

#[tokio::test]
async fn p0_explore_files_and_multiword_token_fallback_work() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    write_file(
        root.join("src/billing/settlement_batch.rs"),
        "pub fn settle_batch_rounding(amount: i64) -> i64 {\n    // 中文 rounding overflow protection\n    amount.saturating_add(1)\n}\n",
    );
    write_file(root.join("src/main.rs"), "fn main() {}\n");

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
    crate::write_calc_fixture(root);

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .impact(ImpactRequest {
            symbols: vec!["compute".into()],
            paths: vec!["src/calc.rs".into()],
            line: Some(3),
            var: Some("doubled".into()),
            ..Default::default()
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
    write_file(
        root.join(".codex/hooks.json"),
        "{\"hooks\":{\"SessionStart\":[{\"command\":\"olem hook session-start --host codex\"}]}}\n",
    );
    write_file(
        root.join("AGENTS.md"),
        "<!-- OLEM_MANAGED_START -->\nUse start_line and end_line for edits.\n<!-- OLEM_MANAGED_END -->\n",
    );
    write_file(
        root.join("app.py"),
        "from settings import resolve_port\n\ndef start(args):\n    return resolve_port(args.port)\n",
    );
    write_file(
        root.join("settings.py"),
        "import os\n\nDEFAULT_PORT = 8040\n\ndef resolve_port(cli_port):\n    if cli_port is not None:\n        return cli_port\n    raw = os.environ.get(\"APP_PORT\")\n    if raw is not None:\n        return int(raw)\n    return DEFAULT_PORT\n",
    );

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
        let actual = olem_graph::outline::build_bounded_line_offsets(text, 1024 * 1024).unwrap();
        assert_eq!(actual, expected, "mismatch on input {text:?}");
    }
    // Tight budget allowing text (10 bytes) + at most 2 usize entries (16 bytes) = 26 bytes:
    // 3-line input ("a\nb\nc\n", len 6, 3 * 8 = 24, 6 + 24 = 30 > 26) must bail immediately.
    let err = olem_graph::outline::build_bounded_line_offsets("a\nb\nc\n", 26).unwrap_err();
    assert!(
        err.to_string()
            .contains("exceeds explore execution byte limit")
    );
}

#[path = "../../../test-support/git.rs"]
mod test_git;

#[tokio::test]
async fn full_verify_reuses_only_an_exact_cached_outline_for_opaque_large_bodies() {
    // A multiline string intentionally rules out the sparse snapshot parser.
    let pad = "value\n".repeat(360_000);
    for (ext, source, caller, edits, line) in [
        (
            "py",
            format!("def shared(x):\n    data = \"\"\"{pad}\"\"\"\n    return x + 1\n"),
            "from calc import shared\nshared(2)\n",
            ["x + 1", "x + 2", "x + 3"],
            360_003,
        ),
        (
            "ts",
            format!(
                "export function shared(\n    x: number,\n): number {{\n    const note = `{pad}`;\n    if (x > 0) {{\n        return x;\n    }}\n    return 0;\n}}\n"
            ),
            "import {shared} from './calc'; shared(2);\n",
            ["x > 0", "x >= 0", "x >= 1"],
            360_005,
        ),
    ] {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let path = format!("calc.{ext}");
        let file = root.join(&path);
        fs::write(&file, &source).unwrap();
        for i in 0..3 {
            fs::write(root.join(format!("u{i}.{ext}")), caller).unwrap();
        }
        for args in [
            ["init", "-q"].as_slice(),
            &["add", "."],
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "base",
            ],
        ] {
            assert!(test_git::run(root, args).success());
        }
        let engine = OlemEngine::open(root).unwrap();
        fs::write(&file, source.replace(edits[0], edits[1])).unwrap();
        let request = VerifyRequest {
            mode: Some(OlemMode::Full),
            changed_files: vec![path.clone()],
            commands: vec!["echo baseline".into()],
            ..Default::default()
        };
        assert!(
            engine
                .verify(request.clone())
                .await
                .unwrap()
                .mutation_report
                .is_none()
        );
        engine
            .explore_with_session(
                ExploreRequest {
                    outline_paths: vec![path],
                    ..Default::default()
                },
                Some("large-verify"),
            )
            .await
            .unwrap();
        let before = engine.explore_io_parse_stats();
        assert_eq!(before.span_cache_entries, 1);
        let result = engine.verify(request.clone()).await.unwrap();
        let report = result.mutation_report.unwrap();
        assert_eq!(report.total_mutants, 1);
        assert_eq!(report.results[0].line, line);
        let after = engine.explore_io_parse_stats();
        assert_eq!(after.files_read, before.files_read);
        assert_eq!(after.tree_parses, before.tree_parses);
        fs::write(&file, source.replace(edits[0], edits[2])).unwrap();
        assert!(
            engine
                .verify(request)
                .await
                .unwrap()
                .mutation_report
                .is_none()
        );
    }
}

#[tokio::test]
async fn span_parse_cache_reuses_content_hash_and_deferred_followup_slices_read_once() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    write_file(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        root.join("src/lib.rs"),
        "pub mod calc;\npub mod tall;\npub fn entry(v: i32) -> i32 {\n    calc::compute(v) + tall::helper(v)\n}\n",
    );
    write_file(
        root.join("src/calc.rs"),
        "pub fn compute(v: i32) -> i32 {\n    v * 2 + 1\n}\n",
    );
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
    let entry_match = matches
        .iter()
        .find(|m| m.line == 1)
        .expect("entry_defs at L1");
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
async fn decisive_auto_slice_falls_back_to_full_file_when_coverage_is_near_complete() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut source = String::from("pub fn target() {\n");
    for i in 0..48 {
        source.push_str(&format!("    let _line_{i} = {i};\n"));
    }
    source.push_str("}\n");
    source.push_str("// tail marker must survive the full-file fallback\n");
    for i in 0..10 {
        source.push_str(&format!("// trailing context {i}\n"));
    }
    fs::write(root.join("src/near.rs"), source).unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let response = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "pub fn target".into(),
                    path: Some("src/near.rs".into()),
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                economic_budget: true,
                max_inline_bytes: Some(olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("near-full-fallback"),
        )
        .await
        .unwrap();
    let slices: Vec<_> = response
        .results
        .iter()
        .filter_map(|item| match item {
            ExploreResultItem::Slices { slices } => Some(slices.iter()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        slices.iter().any(|slice| {
            slice.path == "src/near.rs"
                && slice.start_line == 1
                && slice.end_line == slice.total_lines
                && slice.content.contains("tail marker")
        }),
        "expected a full source fallback, got {slices:?}"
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
        src.push_str(&format!(
            "    let _pad_{i} = ({i}usize, extra, dyn_root);\n"
        ));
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
        slices.iter().any(|s| s.path == "src/api.rs"
            && s.start_line == 80
            && s.content.contains("code_mode")),
        "expected decisive parameter-branch slice auto-attached, got: {slices:?}"
    );
    assert!(
        !slices
            .iter()
            .any(|s| s.content.contains("pub fn mode(&self)")),
        "slice footer must not attach unrelated Holder::mode method: {slices:?}"
    );
    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn index_worktree_preserves_distinct_unix_filenames() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let names = [r"src\data.rs", "src/data.rs"];
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join(names[0]), "fn literal() {}\n").unwrap();
    fs::write(root.join(names[1]), "fn nested() {}\n").unwrap();
    let engine = OlemEngine::open(root).unwrap();
    engine.index_worktree(root).await.unwrap();
    let files = engine.visible_indexed_files(root).await.unwrap();
    let map = fs::read_to_string(engine.repo.l0_cache_path()).unwrap();
    for name in names {
        assert!(files.iter().any(|file| file == name), "{files:?}");
        assert!(map.contains(name), "{map}");
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn index_worktree_skips_only_olem_staging_files() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let staging = [
        ".olem-cfg-tmp-11079-5",
        ".olem-atomic-stage-dbb1898aa67a852b.tmp",
    ];
    let sources = [
        ".olem-cfg-tmp-11079-5.rs",
        ".olem-atomic-stage-dbb1898aa67a852b.tmp.rs",
        ".olem-tmp-00000000000000000000000000000000",
    ];
    for name in staging.into_iter().chain(sources) {
        fs::write(root.join(name), "fn visible() {}").unwrap();
    }
    let engine = OlemEngine::open(root).unwrap();
    engine.index_worktree(root).await.unwrap();
    let files = engine.visible_indexed_files(root).await.unwrap();
    for name in sources {
        assert!(files.iter().any(|file| file == name), "{files:?}");
    }
    for name in staging {
        assert!(!files.iter().any(|file| file == name), "{files:?}");
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn index_worktree_does_not_certify_an_unwritten_map() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("a.rs"), "pub fn ready() {}\n").unwrap();
    let engine = OlemEngine::open(root).unwrap();
    let map = engine.repo.l0_cache_path();
    let stamp = engine.repo.l0_stamp_path();
    fs::create_dir_all(&map).unwrap();
    engine.index_worktree(root).await.unwrap();
    assert!(!stamp.exists(), "failed map publication left a valid stamp");
    fs::remove_dir(&map).unwrap();
    engine.index_worktree(root).await.unwrap();
    assert!(map.is_file());
    assert!(stamp.is_file());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_indexers_publish_a_worktree_change_once() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let file = root.join("lib.go");
    fs::write(&file, "package p\nfunc Before() {}\n").unwrap();
    let open = || OlemEngine::open_with_db(root, root.join("semantic.sqlite")).unwrap();
    let engines = [open(), open()];
    engines[0].ensure_semantic_snapshots(root).await.unwrap();
    fs::write(file, "package p\nfunc After() {}\n").unwrap();
    invalidate_walk_cache_for_root(root);

    let start = Arc::new(tokio::sync::Barrier::new(12));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..12 {
        let start = Arc::clone(&start);
        let engine = engines[i % engines.len()].clone();
        tasks.spawn(async move {
            start.wait().await;
            engine
                .ensure_semantic_snapshots_arc(&engine.repo.worktree_root)
                .await
                .unwrap()
        });
    }
    let mut removed = Vec::new();
    while let Some(done) = tasks.join_next().await {
        let (current, previous) = done.unwrap();
        let symbols = current
            .iter()
            .flat_map(|s| &s.exports)
            .map(|e| e.symbol.as_str())
            .collect::<Vec<_>>();
        assert_eq!(symbols, ["After"]);
        removed.extend(previous.into_iter().map(|e| e.symbol));
    }
    assert_eq!(removed, ["Before"]);
    for engine in engines {
        engine.shutdown().await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn incomplete_semantic_scan_does_not_publish_an_empty_graph() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path();
    let src = root.join("src");
    let file = src.join("lib.go");
    fs::create_dir(&src).unwrap();
    fs::write(&file, "package p\nfunc Exported() {}\n").unwrap();
    let engine = OlemEngine::open(root).unwrap();
    let id = &engine.repo.worktree_id;
    engine.ensure_semantic_snapshots(root).await.unwrap();
    let exports = || engine.store.load_latest_semantic_exports(id, "go");
    let header = async || {
        engine
            .store
            .semantic_snapshot_headers(id)
            .await
            .unwrap()
            .remove("go")
            .unwrap()
    };
    let published = header().await;
    assert!(
        exports()
            .await
            .unwrap()
            .iter()
            .any(|e| e.symbol == "Exported")
    );

    for path in [&file, &src] {
        let saved = fs::metadata(path).unwrap().permissions();
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::read(&file).is_err();
        invalidate_walk_cache_for_root(root);
        let result = engine.ensure_semantic_snapshots(root).await;
        fs::set_permissions(path, saved).unwrap();
        if denied {
            let error = result.expect_err("an unreadable source is still part of the project");
            assert!(format!("{error:#}").contains("src"), "{error:#}");
        }
        assert_eq!(header().await, published);
        assert!(
            exports()
                .await
                .unwrap()
                .iter()
                .any(|e| e.symbol == "Exported")
        );
    }

    fs::remove_file(file).unwrap();
    invalidate_walk_cache_for_root(root);
    let (_, previous) = engine.ensure_semantic_snapshots(root).await.unwrap();
    assert!(previous.iter().any(|e| e.symbol == "Exported"));
    assert!(exports().await.unwrap().is_empty());
    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn index_worktree_preserves_published_files_on_unreadable_inputs() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path();
    let src = root.join("src");
    let file = src.join("lib.rs");
    fs::create_dir(&src).unwrap();
    fs::write(&file, "pub fn ready() {}\n").unwrap();
    let engine = OlemEngine::open(root).unwrap();
    engine.index_worktree(root).await.unwrap();
    let published = engine.visible_indexed_files(root).await.unwrap();
    assert!(published.iter().any(|name| name == "src/lib.rs"));

    for path in [&file, &src] {
        let saved = fs::metadata(path).unwrap().permissions();
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        // Privileged runners may still be able to read a mode-000 file.
        let denied = fs::read(&file).is_err();
        let result = engine.index_worktree(root).await;
        fs::set_permissions(path, saved).unwrap();
        if denied {
            let error = result.expect_err("an incomplete scan must not publish deletions");
            assert!(format!("{error:#}").contains("src"), "{error:#}");
        }
        assert_eq!(engine.visible_indexed_files(root).await.unwrap(), published);
    }

    fs::remove_file(file).unwrap();
    assert_eq!(engine.index_worktree(root).await.unwrap().deleted_masked, 1);
    assert!(
        !engine
            .visible_indexed_files(root)
            .await
            .unwrap()
            .contains(&"src/lib.rs".into())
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

#[tokio::test]
async fn batch_reads_cover_every_file_and_resume_each_range_exactly_once() {
    let dir = tempdir().unwrap();
    let paths: Vec<_> = (0..6).map(|id| {
        let path = format!("src/report{id}.ts");
        let body = (1..=150).map(|row| format!(
            "export function file{id}row{row:03}() {{ return \"item-{id}-{row:03}-content-entry\"; }}\n"
        )).collect::<String>();
        write_file(dir.path().join(&path), &body);
        path
    }).collect();
    let engine = OlemEngine::open(dir.path()).unwrap();
    for (cap, suffix) in [
        (olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES, ":1-150"),
        (olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES, ""),
        (olem_proto::DSH_TOTAL_INLINE_CAP_BYTES, "?full"),
    ] {
        let mut files: Vec<_> = paths.iter().map(|p| format!("{p}{suffix}")).collect();
        let mut end = [0; 6];
        let session = format!("page-{cap}-{suffix}");
        let mut pages = 0;
        while !files.is_empty() {
            pages += 1;
            let response = engine
                .explore_with_session(
                    ExploreRequest {
                        read_files: files.clone(),
                        max_inline_bytes: Some(cap),
                        economic_budget: true,
                        ..Default::default()
                    },
                    Some(&session),
                )
                .await
                .unwrap();
            let text = crate::mcp::render_explore_mcp_text(&response);
            assert!(text.len() <= cap);
            let mut shown = 0;
            let mut next = Vec::new();
            for item in &response.results {
                match item {
                    ExploreResultItem::Slices { slices } => {
                        for slice in slices {
                            let id = paths.iter().position(|p| p == &slice.path).unwrap();
                            assert!(!slice.cache_hit);
                            assert_eq!(slice.start_line, end[id] + 1);
                            assert!(slice.end_line >= slice.start_line);
                            for line in slice.start_line..=slice.end_line {
                                assert!(
                                    slice
                                        .content
                                        .contains(&format!("item-{id}-{line:03}-content-entry"))
                                );
                            }
                            end[id] = slice.end_line;
                            shown += 1;
                        }
                    }
                    ExploreResultItem::Note { text }
                        if text.contains("continue with read_files=") =>
                    {
                        let (_, hint) = text.split_once("continue with read_files=").unwrap();
                        next = serde_json::from_str(hint.strip_suffix(']').unwrap()).unwrap();
                    }
                    _ => {}
                }
            }
            assert_eq!(
                shown,
                files.len(),
                "cap={cap}, suffix={suffix}, page={pages}, last lines={end:?}"
            );
            assert!(pages <= 15, "last lines={end:?}");
            files = next;
        }
        assert_eq!(end, [150; 6]);
        if cap == olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES {
            assert_eq!(pages, 3);
        }
    }

    let mixed = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![
                    serde_json::from_value(serde_json::json!({
                        "kind": "lexical", "pattern": "file0row030"
                    }))
                    .unwrap(),
                ],
                read_files: paths.clone(),
                max_inline_bytes: Some(olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES),
                economic_budget: true,
                ..Default::default()
            },
            Some("mixed"),
        )
        .await
        .unwrap();
    let text = crate::mcp::render_explore_mcp_text(&mixed);
    assert!(text.len() <= olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES);
    let slices = mixed
        .results
        .iter()
        .find_map(|r| match r {
            ExploreResultItem::Slices { slices } => Some(slices),
            _ => None,
        })
        .unwrap();
    assert_eq!(slices.len(), paths.len());
    assert!(slices[0].content.contains("30|export function file0row030"));
    let next = text
        .lines()
        .find_map(|l| l.split_once("continue with read_files="))
        .unwrap()
        .1;
    let ranges: Vec<String> = serde_json::from_str(next.strip_suffix(']').unwrap()).unwrap();
    let mut expected = Vec::new();
    for s in slices {
        if s.start_line > 1 {
            expected.push(format!("{}:1-{}", s.path, s.start_line - 1));
        }
        expected.push(format!("{}:{}-150", s.path, s.end_line + 1));
    }
    assert_eq!(ranges, expected);
}

#[tokio::test]
async fn batch_reads_make_progress_when_one_row_exceeds_an_equal_share() {
    let dir = tempdir().unwrap();
    let engine = OlemEngine::open(dir.path()).unwrap();
    let mut files = vec!["a.txt:1-1".to_owned(), "b.txt:1-1".to_owned()];
    for name in ["a.txt", "b.txt"] {
        write_file(dir.path().join(name), &"value".repeat(240));
    }
    let mut shown = HashSet::new();
    for _ in 0..2 {
        let response = engine
            .explore(ExploreRequest {
                read_files: std::mem::take(&mut files),
                max_inline_bytes: Some(2048),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(crate::mcp::render_explore_mcp_text(&response).len() <= 2048);
        for item in response.results {
            match item {
                ExploreResultItem::Slices { slices } => {
                    for slice in slices {
                        assert!(shown.insert(slice.path));
                        assert_eq!(slice.content, format!("1|{}", "value".repeat(240)));
                    }
                }
                ExploreResultItem::Note { text } => {
                    let hint = text.split_once("continue with read_files=").unwrap().1;
                    files = serde_json::from_str(hint.strip_suffix(']').unwrap()).unwrap();
                }
                _ => panic!("{item:?}"),
            }
        }
        assert_eq!(files.len() + shown.len(), 2);
    }
    assert_eq!(shown.len(), 2);
}

#[tokio::test]
async fn oversized_source_line_reports_the_blocked_range_without_marking_it_read() {
    let dir = tempdir().unwrap();
    let engine = OlemEngine::open(dir.path()).unwrap();
    let wide = "界".repeat(900);
    write_file(
        dir.path().join("wide.txt"),
        &format!("one\n{wide}\nthree\n"),
    );
    write_file(dir.path().join("small.txt"), "ok\n");
    let read = |files: &[&str], budget| {
        engine.explore(ExploreRequest {
            read_files: files.iter().map(|f| f.to_string()).collect(),
            max_inline_bytes: Some(budget),
            ..Default::default()
        })
    };
    for files in [&["wide.txt:2-3"][..], &["wide.txt:2-3", "small.txt"]] {
        let response = read(files, 2048).await.unwrap();
        let text = crate::mcp::render_explore_mcp_text(&response);
        assert_eq!(response.all_failed(), files.len() == 1, "{text}");
        assert!(text.len() <= 2048 && text.contains("[Error] L2"), "{text}");
        assert!(!text.contains("L0-L0"), "{text}");
        assert!(text.contains(r#"read_files=["wide.txt:3-3"]"#), "{text}");
        assert!(!text.contains("wide.txt:2-3"), "{text}");
        if files.len() == 2 {
            assert!(text.contains("1|ok"), "{text}");
        }
    }
    let tail = read(&["wide.txt:3-3"], 2048).await.unwrap();
    assert!(crate::mcp::render_explore_mcp_text(&tail).contains("3|three"));
    let retry = read(&["wide.txt:2-2"], 4096).await.unwrap();
    assert!(crate::mcp::render_explore_mcp_text(&retry).contains(&format!("2|{wide}")));

    // The line fits alone, but there is no room for a continuation alongside it.
    write_file(
        dir.path().join("near.txt"),
        &format!("{}\n{wide}\n", "x".repeat(1900)),
    );
    let near = read(&["near.txt:1-2"], 2048).await.unwrap();
    let text = crate::mcp::render_explore_mcp_text(&near);
    assert!(
        text.contains(r#"read_files=["near.txt:1-1"]"#)
            && text.contains(r#"read_files=["near.txt:2-2"]"#),
        "{text}"
    );
}
