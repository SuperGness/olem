use super::*;
use tempfile::tempdir;

#[tokio::test]
async fn session_read_dedup_covers_consecutive_retry_precompact_sliding_window_and_fresh() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("demo.rs"), "pub fn alpha() -> i32 {\n    42\n}\n").unwrap();
    for i in 0..12 {
        fs::write(
            root.join(format!("other_{i}.rs")),
            format!("pub fn f{i}() {{}}\n"),
        )
        .unwrap();
    }

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    // 1. Initial read via `read_files` shorthand -> full text
    let r1 = engine
        .explore(ExploreRequest {
            read_files: vec!["demo.rs:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r1.results[0] else {
        panic!()
    };
    assert!(!slices[0].cache_hit);

    // 2. Second read -> [Cache Hit]
    let r2 = engine
        .explore(ExploreRequest {
            read_files: vec!["demo.rs:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r2.results[0] else {
        panic!()
    };
    assert!(slices[0].cache_hit);

    // 3. Immediate consecutive retry after [Cache Hit] -> auto-recovers full raw text!
    let r3 = engine
        .explore(ExploreRequest {
            read_files: vec!["demo.rs:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r3.results[0] else {
        panic!()
    };
    assert!(
        !slices[0].cache_hit,
        "consecutive retry must restore raw text"
    );

    // 4. Next read hits cache again; then PreCompact `clear_session_reads` restores raw text!
    let r4 = engine
        .explore(ExploreRequest {
            read_files: vec!["demo.rs:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r4.results[0] else {
        panic!()
    };
    assert!(slices[0].cache_hit);

    engine.clear_session_reads(None);
    let r5 = engine
        .explore(ExploreRequest {
            read_files: vec!["demo.rs:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r5.results[0] else {
        panic!()
    };
    assert!(
        !slices[0].cache_hit,
        "PreCompact clear must restore raw text"
    );

    // 5. Advance 11 unrelated calls -> sliding window expires old entry and restores raw text!
    for i in 0..11 {
        let _ = engine
            .explore(ExploreRequest {
                read_files: vec![format!("other_{i}.rs")],
                ..Default::default()
            })
            .await
            .unwrap();
    }
    let r6 = engine
        .explore(ExploreRequest {
            read_files: vec!["demo.rs:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r6.results[0] else {
        panic!()
    };
    assert!(
        !slices[0].cache_hit,
        "sliding window expiry must restore raw text"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn worktree_indexing_reuses_95_percent_separates_ts_tsx_and_masks_deleted_files() {
    let dir = tempdir().unwrap();
    let main_ws = dir.path().join("main");
    let wt_ws = dir.path().join("wt-branch");
    fs::create_dir_all(main_ws.join("src")).unwrap();

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&main_ws)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "T"])
        .current_dir(&main_ws)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "t@t"])
        .current_dir(&main_ws)
        .status()
        .unwrap();

    // Keep checked-out files byte-identical to the LF fixtures written below.
    let status = Command::new("git")
        .args(["config", "--local", "core.autocrlf", "false"])
        .current_dir(&main_ws)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "failed to disable Git line ending conversion: {status}"
    );

    // Create 20 shared Rust modules + identical-byte .ts and .tsx files!
    for i in 0..20 {
        fs::write(
            main_ws.join(format!("src/m{i}.rs")),
            format!("pub fn func_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    let identical_bytes = "export function Comp() { return 1; }\n";
    fs::write(main_ws.join("src/same.ts"), identical_bytes).unwrap();
    fs::write(main_ws.join("src/same.tsx"), identical_bytes).unwrap();

    Command::new("git")
        .args(["add", "."])
        .current_dir(&main_ws)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(&main_ws)
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "worktree",
            "add",
            "-q",
            "-b",
            "branch-b",
            wt_ws.to_str().unwrap(),
        ])
        .current_dir(&main_ws)
        .status()
        .unwrap();

    let engine = OlemEngine::open(&main_ws).unwrap();

    // 1. Index main worktree (cold -> parses all 22 files)
    let s_main = engine.index_worktree(&main_ws).await.unwrap();
    assert_eq!(s_main.total_files, 22);
    assert_eq!(s_main.newly_parsed, 22);

    // Verify TS vs TSX identical bytes produce distinct GrammarId outlines without overwriting!
    let ts_out = engine
        .explore(ExploreRequest {
            worktree_root: Some(main_ws.clone()),
            outline_paths: vec!["src/same.ts".into(), "src/same.tsx".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Outlines { outlines } = &ts_out.results[0] else {
        panic!()
    };
    assert_eq!(outlines[0].grammar, GrammarId::TypeScript);
    assert_eq!(outlines[1].grammar, GrammarId::Tsx);

    // 2. In linked worktree: delete `src/m0.rs` and modify `src/same.ts` -> 20/21 (>=95%) reused!
    fs::remove_file(wt_ws.join("src/m0.rs")).unwrap();
    fs::write(
        wt_ws.join("src/same.ts"),
        "export function BranchOnly() { return 2; }\n",
    )
    .unwrap();

    let s_wt = engine.index_worktree(&wt_ws).await.unwrap();
    assert_eq!(s_wt.deleted_masked, 1);
    assert!(
        s_wt.reuse_ratio >= 0.95,
        "expected >=95% reuse ratio, got {:.3} (reused={}, new={})",
        s_wt.reuse_ratio,
        s_wt.cached_reused,
        s_wt.newly_parsed
    );

    // Deleted `src/m0.rs` must NOT reappear in `wt_ws`, while still remaining in `main_ws`!
    let vis_wt = engine.visible_indexed_files(&wt_ws).await.unwrap();
    let vis_main = engine.visible_indexed_files(&main_ws).await.unwrap();
    assert!(!vis_wt.contains(&"src/m0.rs".to_string()));
    assert!(vis_main.contains(&"src/m0.rs".to_string()));

    // Same-path `src/same.ts` outlines in main vs wt must NOT overwrite each other!
    let main_same = engine
        .explore(ExploreRequest {
            worktree_root: Some(main_ws.clone()),
            outline_paths: vec!["src/same.ts".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let wt_same = engine
        .explore(ExploreRequest {
            worktree_root: Some(wt_ws.clone()),
            outline_paths: vec!["src/same.ts".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let ExploreResultItem::Outlines { outlines: o_m } = &main_same.results[0] else {
        panic!()
    };
    let ExploreResultItem::Outlines { outlines: o_w } = &wt_same.results[0] else {
        panic!()
    };
    assert_eq!(o_m[0].symbols[0].name, "Comp");
    assert_eq!(o_w[0].symbols[0].name, "BranchOnly");

    engine.shutdown().await;
}

#[tokio::test]
async fn symbol_addressed_slices_preserve_attributes_and_deduplicate_per_session() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
            root.join("lib.rs"),
            "use std::fmt;\n\n/// Important doc\n#[derive(Debug)]\npub struct Order {\n    pub total: i64,\n}\n\npub fn helper() -> i64 {\n    42\n}\n",
        )
        .unwrap();

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    let r1 = engine
        .explore_with_session(
            ExploreRequest {
                read_files: vec!["lib.rs#imports".into(), "lib.rs#Order".into()],
                ..Default::default()
            },
            Some("sym-sess"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &r1.results[0] else {
        panic!()
    };
    assert_eq!(slices.len(), 2);
    assert!(slices[0].content.contains("use std::fmt;"));
    assert_eq!(slices[1].start_line, 3);
    assert!(slices[1].content.contains("/// Important doc"));
    assert!(slices[1].content.contains("#[derive(Debug)]"));
    assert!(slices[1].content.contains("pub struct Order"));
    assert!(!slices[1].content.contains("pub fn helper"));

    // Second read of `lib.rs#Order` in same session deduplicates via the exact same span table!
    let r2 = engine
        .explore_with_session(
            ExploreRequest {
                read_files: vec!["lib.rs#Order".into()],
                ..Default::default()
            },
            Some("sym-sess"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices: s2 } = &r2.results[0] else {
        panic!()
    };
    assert!(s2[0].cache_hit);
    assert!(s2[0].content.contains("Verified identical on disk"));

    // Trailing `?fresh` shorthand bypasses SessionReadMap dedup and reloads raw lines
    let r3 = engine
        .explore_with_session(
            ExploreRequest {
                read_files: vec!["lib.rs#Order?fresh".into()],
                ..Default::default()
            },
            Some("sym-sess"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices: s3 } = &r3.results[0] else {
        panic!()
    };
    assert!(!s3[0].cache_hit);
    assert!(s3[0].content.contains("pub struct Order"));

    engine.shutdown().await;
}

#[tokio::test]
async fn mixed_explore_with_small_queries_and_30kb_read_files_does_not_spill() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut paths = Vec::new();
    for i in 0..10 {
        let rel = format!("src/mod_{i:02}.rs");
        let mut body = format!("pub const TOKEN_{i}: u32 = {i};\n");
        for j in 0..45 {
            body.push_str(&format!(
                "pub fn helper_{i}_{j}(v: &str) -> String {{ format!(\"mod_{i}_{j}:{{v}}\") }}\n"
            ));
        }
        fs::write(root.join(&rel), body).unwrap();
        paths.push(rel);
    }

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "TOKEN_0".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(5),
                }],
                read_files: paths,
                ..Default::default()
            },
            Some("mixed-no-spill"),
        )
        .await
        .unwrap();

    assert!(
        resp.spill_id.is_none(),
        "mixed batch with small query + ~30KB plain-text read_files must NOT spill: {:?}",
        resp.summary
    );
    assert!(
        resp.results
            .iter()
            .any(|it| matches!(it, ExploreResultItem::Matches { .. }))
    );
    let slice_cnt = resp
        .results
        .iter()
        .find_map(|it| match it {
            ExploreResultItem::Slices { slices } => Some(slices.len()),
            _ => None,
        })
        .unwrap_or(0);
    assert_eq!(slice_cnt, 10);

    engine.shutdown().await;
}

#[tokio::test]
async fn impact_combines_dto_sql_cochange_and_runs_affected_checks() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("migrations")).unwrap();

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "T"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "t@t"])
        .current_dir(root)
        .status()
        .unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\n[package]\nname = \"dto_impact\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub mod dto;\npub mod svc;\n").unwrap();
    fs::write(
            root.join("src/dto.rs"),
            "pub fn order_total(base: i64) -> i64 {\n    let res = base + 5;\n    res\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn dto_ok() { assert_eq!(super::order_total(10), 15); }\n}\n",
        )
        .unwrap();
    fs::write(
        root.join("src/svc.rs"),
        "use crate::dto::order_total;\npub fn bill(base: i64) -> i64 { order_total(base) }\n",
    )
    .unwrap();

    for i in 1..=3 {
        fs::write(
            root.join("migrations/orders.sql"),
            format!("-- v{i}\nSELECT {i};\n"),
        )
        .unwrap();
        let mut s = fs::read_to_string(root.join("src/dto.rs")).unwrap();
        s.push_str(&format!("// rev {i}\n"));
        fs::write(root.join("src/dto.rs"), s).unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", &format!("dto+sql {i}")])
            .current_dir(root)
            .status()
            .unwrap();
    }

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .impact(ImpactRequest {
            worktree_root: Some(root.to_path_buf()),
            symbols: vec!["order_total".into()],
            paths: vec!["src/dto.rs".into()],
            line: Some(3),
            var: Some("res".into()),
            error_hint: None,
            run_checks: true,
        })
        .await
        .unwrap();

    assert!(
        resp.inferred_edges
            .iter()
            .any(|e| e.from_file == "src/svc.rs" && e.to_symbol == "order_total")
    );
    assert!(
        resp.co_changes
            .iter()
            .any(|c| c.co_file == "migrations/orders.sql" && c.support >= 3)
    );
    assert!(resp.slice.is_some());
    assert!(
        resp.suggested_checks
            .iter()
            .any(|c| c.kind == "schema_sync" && c.target == "migrations/orders.sql")
    );
    let vrep = resp
        .verify_report
        .expect("run_checks=true must execute olem_verify");
    assert!(
        vrep.passed,
        "expected affected checks to pass, got: {}",
        vrep.output
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn historical_fix_clues_persist_across_sessions_and_redact_secrets() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let db_path = dir.path().join("shared-olem.db");
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\n[package]\nname = \"clue_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    // Broken implementation whose failing assertion leaks a fake API secret!
    fs::write(
        root.join("src/lib.rs"),
        r#"pub fn calc_rate(x: i64) -> i64 {
    x + 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn rate_matches_spec() {
        let got = super::calc_rate(10);
        assert_eq!(got, 20, "mismatch token=sk-live-secret1234567890abcdef");
    }
}
"#,
    )
    .unwrap();

    // Session 1: verify fails -> fix code -> verify passes -> shut down Session 1 completely!
    {
        let eng1 = OlemEngine::open_with_db(root, &db_path).unwrap();
        let v_fail = eng1
            .verify(VerifyRequest {
                worktree_root: Some(root.to_path_buf()),
                scope: VerifyScope::Affected,
                changed_files: vec!["src/lib.rs".into()],
                commands: vec![],
                expected_post_apply_hashes: Default::default(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!v_fail.passed);

        // Apply fix and re-verify -> resolves pending failure into a historical fix clue!
        fs::write(
            root.join("src/lib.rs"),
            r#"pub fn calc_rate(x: i64) -> i64 {
    x * 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn rate_matches_spec() {
        let got = super::calc_rate(10);
        assert_eq!(got, 20, "mismatch token=sk-live-secret1234567890abcdef");
    }
}
"#,
        )
        .unwrap();

        let v_pass = eng1
            .verify(VerifyRequest {
                worktree_root: Some(root.to_path_buf()),
                scope: VerifyScope::Affected,
                changed_files: vec!["src/lib.rs".into()],
                commands: vec![],
                expected_post_apply_hashes: Default::default(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(v_pass.passed, "fixed verify must pass: {}", v_pass.output);
        eng1.shutdown().await;
    }

    // Session 2 (brand-new independent OlemEngine opening same SQLite DB): query olem_impact!
    {
        let eng2 = OlemEngine::open_with_db(root, &db_path).unwrap();
        let imp = eng2
            .impact(ImpactRequest {
                worktree_root: Some(root.to_path_buf()),
                symbols: vec!["calc_rate".into()],
                paths: vec!["src/lib.rs".into()],
                line: None,
                var: None,
                error_hint: Some("mismatch".into()),
                run_checks: false,
            })
            .await
            .unwrap();

        assert!(
            !imp.historical_hints.is_empty() && imp.historical_hints.len() <= 2,
            "expected 1..=2 historical hints across sessions, got {:?}",
            imp.historical_hints
        );
        for h in &imp.historical_hints {
            assert!(
                h.hint.chars().count() <= 120,
                "hint exceeded 120 chars ({}): {}",
                h.hint.chars().count(),
                h.hint
            );
            assert!(
                !h.hint.contains("sk-live-secret1234567890abcdef")
                    && !h.error_sig.contains("sk-live-secret1234567890abcdef")
                    && !h.match_basis.contains("sk-live-secret1234567890abcdef"),
                "secret MUST be redacted from historical clue: {h:?}"
            );
            assert!(
                !h.match_basis.is_empty(),
                "match_basis must be populated: {h:?}"
            );
        }
        eng2.shutdown().await;
    }
}

#[tokio::test]
async fn apply_invalidates_stale_reads_without_cross_session_false_cache_hit_and_agy_cap_converts_whole_file_to_outline_at_9500b()
 {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/demo.rs"),
        "pub fn kept() -> i32 { 9 }\npub fn v() -> i32 { 1 }\n",
    )
    .unwrap();
    let mut big = String::new();
    for i in 0..160 {
        big.push_str(&format!(
            "pub fn line_{i}() -> &'static str {{ \"{}\" }}\n",
            "Z".repeat(50)
        ));
    }
    fs::write(root.join("src/big.rs"), &big).unwrap();

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    // Session B reads an unrelated file so it is registered on this worktree, never having read src/demo.rs
    let _ = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/big.rs:1-2".into()],
                ..Default::default()
            },
            Some("session-b"),
        )
        .await
        .unwrap();

    // 1. Session A edits src/demo.rs -> neither Session B nor Session A gets a false `[Cache Hit]`
    //    before actually receiving the post-edit body text!
    let applied = engine
        .apply(ApplyRequest {
            worktree_root: Some(root.to_path_buf()),
            op_id: None,
            edits: vec![olem_proto::FileEdit::ReplaceBlocks {
                path: "src/demo.rs".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "pub fn v() -> i32 { 1 }".into(),
                    replacement: "pub fn v() -> i32 { 42 }".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            verify: None,
            best_effort: false,
        })
        .await
        .unwrap();
    assert_eq!(applied.edit_status, EditStatus::Committed);

    // Session B's first read MUST receive actual body text (including `kept` and `42`), NOT `[Cache Hit]`!
    let b_first = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/demo.rs".into()],
                ..Default::default()
            },
            Some("session-b"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices: b1 } = &b_first.results[0] else {
        panic!("expected Slices")
    };
    assert!(
        !b1[0].cache_hit,
        "Session B first read must NOT be a false Cache Hit"
    );
    assert!(b1[0].content.contains("kept") && b1[0].content.contains("42"));

    // Session B's second read AFTER actually receiving the body hits `[Cache Hit]`!
    let b_second = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/demo.rs".into()],
                ..Default::default()
            },
            Some("session-b"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices: b2 } = &b_second.results[0] else {
        panic!("expected Slices")
    };
    assert!(
        b2[0].cache_hit,
        "Session B second read after receiving body should hit cache"
    );

    // 2. `--host agy` 9,500-byte total budget turns a ~14KB whole-file read into outline + note, whereas default stays inline!
    let agy_resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/big.rs".into()],
                max_inline_bytes: Some(olem_proto::AGY_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("agy-cap-sess"),
        )
        .await
        .unwrap();
    assert!(
        agy_resp.spill_id.is_none(),
        "explore never spills its own results"
    );
    assert!(
        agy_resp
            .results
            .iter()
            .any(|i| matches!(i, ExploreResultItem::Outlines { .. })),
        "14KB whole-file read must degrade to an outline under AGY budget"
    );
    assert!(
        crate::mcp::render_explore_mcp_text(&agy_resp).len()
            <= olem_proto::AGY_TOTAL_INLINE_CAP_BYTES
    );

    let default_resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/big.rs".into()],
                max_inline_bytes: None,
                ..Default::default()
            },
            Some("default-cap-sess"),
        )
        .await
        .unwrap();
    assert!(
        default_resp.spill_id.is_none(),
        "14KB slice must stay inline under default 32KB cap"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn warpgrep_prunes_matches_via_sidecar_and_falls_back_when_down() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".olem")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(
        root.join("src/billing.rs"),
        "pub fn settle_invoice(cents: i64) -> i64 { cents }\n",
    )
    .unwrap();
    fs::write(
        root.join("docs/notes.md"),
        "Mention of settle_invoice in markdown docs only\n",
    )
    .unwrap();

    // Start a mock WarpGrep sidecar returning `[1]` or `[0]` matching whichever index is `src/billing.rs`
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                            for l in hdr.lines() {
                                if let Some((k, v)) = l.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(he) = header_end
                            && req_buf.len() >= he + content_len
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let req_str = String::from_utf8_lossy(&req_buf);
            // Pick the index whose line mentions `src/billing.rs`
            let kept_idx = if req_str.contains("[0] src/billing.rs") {
                "[0]"
            } else {
                "[1]"
            };
            let body = serde_json::json!({
                "choices": [{ "message": { "role": "assistant", "content": kept_idx } }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    fs::write(
            root.join(".olem/config.toml"),
            format!("[sidecar]\nendpoint = \"http://{addr}\"\nbackend = \"mindie\"\nmodel = \"warpgrep-mini\"\n"),
        )
        .unwrap();

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let pruned = engine
        .explore(ExploreRequest {
            worktree_root: Some(root.to_path_buf()),
            queries: vec![ExploreQuery::Lexical {
                pattern: "settle_invoice".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: None,
            }],
            warp_grep: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = handle.join();

    match &pruned.results[0] {
        ExploreResultItem::Matches { matches, .. } => {
            assert_eq!(
                matches.len(),
                1,
                "WarpGrep must prune noisy doc hit: {matches:?}"
            );
            assert_eq!(matches[0].path, "src/billing.rs");
        }
        other => panic!("expected Matches, got {other:?}"),
    }

    // Now sidecar listener is closed -> `warp_grep: true` MUST gracefully return unpruned matches!
    let fallback = engine
        .explore(ExploreRequest {
            worktree_root: Some(root.to_path_buf()),
            queries: vec![ExploreQuery::Lexical {
                pattern: "settle_invoice".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: None,
            }],
            warp_grep: true,
            ..Default::default()
        })
        .await
        .unwrap();
    match &fallback.results[0] {
        ExploreResultItem::Matches { matches, .. } => {
            assert_eq!(
                matches.len(),
                2,
                "down sidecar must fall back to full unpruned matches"
            );
        }
        other => panic!("expected Matches, got {other:?}"),
    }
    engine.shutdown().await;
}

#[test]
fn verify_status_and_scope_reusable_rejects_cross_scope_and_plan_mismatch() {
    let make_report = |scope: VerifyScope, passed: bool, snap: &str, plan: &str| VerifyResponse {
        passed,
        exit_code: if passed { 0 } else { 101 },
        scope,
        toolchain: "cargo".into(),
        executed_targets: vec![],
        executed_test_count: Some(1),
        zero_tests_executed: false,
        selection_rationale: String::new(),
        uncovered_scope: vec![],
        shell_checks: vec![],
        raw_bytes: 0,
        folded_bytes: 0,
        output: String::new(),
        spill_id: None,
        input_snapshot_id: snap.into(),
        plan_id: plan.into(),
        sandbox_backend: String::new(),
        tainted_by_concurrent_edit: false,
        workspace_cloned: true,
        write_fenced: false,
        network_isolated: false,
        snapshot_isolated: true,
        queue_wait_ms: 0,
        duration_ms: 1,
        diagnostic_snapshot: None,
        mutation_report: None,
        persistence_warning: None,
    };

    let affected_pass = make_report(
        VerifyScope::Affected,
        true,
        "snap-0123456789abcdef",
        "plan-1111111111111111",
    );
    let full_pass = make_report(
        VerifyScope::Full,
        true,
        "snap-0123456789abcdef",
        "plan-2222222222222222",
    );
    let full_fail = make_report(
        VerifyScope::Full,
        false,
        "snap-0123456789abcdef",
        "plan-2222222222222222",
    );
    let empty_snap = make_report(VerifyScope::Full, true, "", "plan-2222222222222222");
    let empty_plan = make_report(VerifyScope::Full, true, "snap-0123456789abcdef", "");

    // Cross-scope retries (`Affected -> Full` AND `Full -> Affected`) must short-circuit before hashing
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::Passed,
        Some(&affected_pass),
        VerifyScope::Full
    ));
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::Passed,
        Some(&full_pass),
        VerifyScope::Affected
    ));
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::Failed,
        Some(&full_fail),
        VerifyScope::Affected
    ));
    // Non-terminal statuses cannot reuse the old report
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::InfraError,
        Some(&affected_pass),
        VerifyScope::Affected
    ));
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::NotRequested,
        Some(&affected_pass),
        VerifyScope::Affected
    ));
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::SkippedEditAborted,
        Some(&affected_pass),
        VerifyScope::Affected
    ));
    // Empty snapshot id, empty plan id, or missing report cannot reuse
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::Passed,
        Some(&empty_snap),
        VerifyScope::Full
    ));
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::Passed,
        Some(&empty_plan),
        VerifyScope::Full
    ));
    assert!(!verify_status_and_scope_reusable(
        VerifyStatus::Passed,
        None,
        VerifyScope::Affected
    ));
    // Exact scope + snapshot + plan matches; differing plan rejects even with identical snapshot
    assert!(verify_status_and_scope_reusable(
        VerifyStatus::Passed,
        Some(&affected_pass),
        VerifyScope::Affected
    ));
    assert!(verify_satisfies_requested_scope(
        VerifyStatus::Passed,
        Some(&affected_pass),
        VerifyScope::Affected,
        Some("snap-0123456789abcdef"),
        Some("plan-1111111111111111"),
    ));
    assert!(!verify_satisfies_requested_scope(
        VerifyStatus::Passed,
        Some(&affected_pass),
        VerifyScope::Affected,
        Some("snap-0123456789abcdef"),
        Some("plan-9999999999999999"),
    ));
}

#[tokio::test]
async fn multi_query_explore_degrades_only_oversized_item_preserving_small_sibling_and_slices() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut heavy = String::new();
    for i in 0..160 {
        heavy.push_str(&format!(
            "pub fn noisy_blob_{i:03}() {{ let p = \"{}\"; }}\n",
            "Z".repeat(75)
        ));
    }
    fs::write(root.join("src/heavy.rs"), heavy).unwrap();
    fs::write(
        root.join("src/small.rs"),
        "pub fn target_currency() -> &'static str { \"USD\" }\npub fn other_currency() -> &'static str { \"EUR\" }\n",
    )
    .unwrap();

    let engine = OlemEngine::open(root).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![
                    ExploreQuery::Lexical {
                        pattern: "noisy_blob_".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: Some(150),
                    },
                    ExploreQuery::Lexical {
                        pattern: "currency".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: Some(20),
                    },
                ],
                read_files: vec!["src/small.rs".into()],
                ..Default::default()
            },
            Some("per-item-spill-sess"),
        )
        .await
        .unwrap();

    assert!(resp.spill_id.is_none() && resp.summary.is_none());
    assert!(
        !resp
            .results
            .iter()
            .any(|item| matches!(item, ExploreResultItem::Spilled { .. })),
        "explore must degrade structurally instead of spilling: {:?}",
        resp.results
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Matches { query_index: 0, matches, .. } if !matches.is_empty()
        )),
        "oversized q#0 must keep at least one match: {:?}",
        resp.results
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Note { text } if text.contains("q#0: showing")
        )),
        "oversized q#0 must carry a budget note: {:?}",
        resp.results
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Matches {
                query_index: 1,
                total_matches: 2,
                matches,
                ..
            } if matches.len() == 2
        )),
        "small sibling q#1 must remain fully inline: {:?}",
        resp.results
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Slices { slices } if slices.len() == 1 && !slices[0].content.is_empty()
        )),
        "inline slice must remain intact alongside degraded q#0: {:?}",
        resp.results
    );

    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(rendered.contains("target_currency"), "{rendered}");
    assert!(rendered.contains("=== Slice src/small.rs"), "{rendered}");

    engine.shutdown().await;
}

fn explore_regex(pattern: &str, max_results: usize) -> ExploreQuery {
    ExploreQuery::Regex {
        pattern: pattern.into(),
        path: None,
        glob: None,
        case_sensitive: Some(true),
        word: None,
        output_mode: None,
        max_results: Some(max_results),
    }
}

fn deferred_specs(resp: &ExploreResponse) -> Vec<String> {
    let text = resp
        .results
        .iter()
        .find_map(|item| match item {
            ExploreResultItem::Note { text } if text.contains("deferred (budget)") => Some(text),
            _ => None,
        })
        .expect("deferred note");
    let inner = text
        .split("read_files=[")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .expect("read_files list");
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .collect()
}

#[tokio::test]
async fn dsh_budget_keeps_total_under_cap_and_defers_slices() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut body = String::new();
    for i in 1..=400 {
        body.push_str(&format!(
            "pub fn func_{i:03}() -> &'static str {{ \"{}\" }}\n",
            "x".repeat(10)
        ));
    }
    fs::write(root.join("src/lib.rs"), body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    let specs = ["1-55", "100-155", "160-215", "220-275", "280-335"];
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: specs.iter().map(|r| format!("src/lib.rs:{r}")).collect(),
                max_inline_bytes: Some(olem_proto::DSH_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("dsh-sess"),
        )
        .await
        .unwrap();

    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
        "{} bytes: {rendered}",
        rendered.len()
    );
    assert!(resp.spill_id.is_none());
    let slices = resp
        .results
        .iter()
        .find_map(|item| match item {
            ExploreResultItem::Slices { slices } => Some(slices),
            _ => None,
        })
        .expect("slices");
    assert_eq!(slices[0].start_line, 1);
    assert_eq!(slices[0].end_line, 55);
    assert!(slices[0].content.contains("func_055"));
    assert!(
        slices
            .iter()
            .filter(|s| s.content.contains("... [truncated:"))
            .count()
            <= 1
    );
    assert!(slices.len() < specs.len());

    let deferred = deferred_specs(&resp);
    assert!(!deferred.is_empty());
    let replay = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: deferred.clone(),
                max_inline_bytes: Some(olem_proto::DSH_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("dsh-sess"),
        )
        .await
        .unwrap();
    let replay_text = crate::mcp::render_explore_mcp_text(&replay);
    assert!(!replay_text.contains("[Cache Hit]"), "{replay_text}");
    let ExploreResultItem::Slices { slices: replayed } = &replay.results[0] else {
        panic!("expected replayed slices: {replay_text}");
    };
    assert!(!replayed.is_empty());
    for s in replayed {
        assert!(!s.cache_hit);
        assert!(s.content.contains(&format!("func_{:03}", s.start_line)));
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn mixed_batch_over_discovery_cap_degrades_structurally_without_spill() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    for f in 0..5 {
        let mut body = String::new();
        for j in 0..40 {
            body.push_str(&format!(
                "pub fn alpha_{f}_{j}() {{}}\npub fn beta_{f}_{j}() {{}}\npub fn gamma_{f}_{j}() {{}}\n"
            ));
        }
        fs::write(root.join(format!("src/mod_{f}.rs")), body).unwrap();
    }
    let mut big = String::new();
    for i in 0..40 {
        big.push_str(&format!(
            "pub fn top_level_{i}(value: u32) -> u32 {{ value + {i} }}\n"
        ));
    }
    big.push_str("#[cfg(test)]\nmod tests {\n    use super::*;\n");
    for i in 0..120 {
        big.push_str(&format!(
            "    #[test]\n    fn check_case_{i}() {{ assert_eq!(top_level_0({i}), {i}); }}\n"
        ));
    }
    big.push_str("}\n");
    fs::write(root.join("src/big.rs"), big).unwrap();
    fs::write(
        root.join("src/small.rs"),
        "pub const SMALL_MARKER: u32 = 7;\n",
    )
    .unwrap();

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![
                    explore_regex("alpha_", 200),
                    explore_regex("beta_", 200),
                    explore_regex("gamma_", 200),
                ],
                outline_paths: vec!["src/big.rs".into()],
                read_files: vec!["src/small.rs".into()],
                ..Default::default()
            },
            Some("mixed-sess"),
        )
        .await
        .unwrap();

    assert!(resp.spill_id.is_none());
    assert!(
        !resp
            .results
            .iter()
            .any(|i| matches!(i, ExploreResultItem::Spilled { .. }))
    );
    for qi in 0..3 {
        assert!(
            resp.results.iter().any(|i| matches!(
                i,
                ExploreResultItem::Matches { query_index, matches, .. }
                    if *query_index == qi && !matches.is_empty()
            )),
            "q#{qi} must keep >=1 match"
        );
    }
    assert!(
        resp.results
            .iter()
            .any(|i| matches!(i, ExploreResultItem::Note { text } if text.contains("showing")))
    );
    let slices = resp
        .results
        .iter()
        .find_map(|i| match i {
            ExploreResultItem::Slices { slices } => Some(slices),
            _ => None,
        })
        .expect("small slice stays");
    assert!(slices[0].content.contains("SMALL_MARKER"));

    let discovery_bytes: usize = resp
        .results
        .iter()
        .filter(|i| {
            matches!(
                i,
                ExploreResultItem::Matches { .. }
                    | ExploreResultItem::Outlines { .. }
                    | ExploreResultItem::Note { .. }
            )
        })
        .filter_map(crate::mcp::render_explore_item_text)
        .map(|t| t.len() + 2)
        .sum();
    assert!(discovery_bytes <= 8 * 1024 + 600, "{discovery_bytes}");
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(rendered.contains("nested symbols folded"), "{rendered}");
    engine.shutdown().await;
}

#[tokio::test]
async fn whole_file_read_over_budget_returns_outline_and_note() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut body = String::new();
    for i in 1..=3000 {
        if i % 50 == 1 {
            body.push_str(&format!("pub fn section_{i}() -> u32 {{ {i} }}\n"));
        } else {
            body.push_str(&format!("// filler line {i}\n"));
        }
    }
    fs::write(root.join("big.rs"), body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["big.rs".into()],
                max_inline_bytes: Some(olem_proto::AGY_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("agy-sess"),
        )
        .await
        .unwrap();
    assert!(resp.results.iter().any(|i| matches!(
        i,
        ExploreResultItem::Outlines { outlines } if outlines.iter().any(|o| o.path == "big.rs")
    )));
    assert!(resp.results.iter().any(|i| matches!(
        i,
        ExploreResultItem::Note { text } if text.contains("outline shown instead")
    )));
    assert!(
        !resp
            .results
            .iter()
            .any(|i| matches!(i, ExploreResultItem::Slices { .. }))
    );
    assert!(
        crate::mcp::render_explore_mcp_text(&resp).len() <= olem_proto::AGY_TOTAL_INLINE_CAP_BYTES
    );

    let follow = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["big.rs:1-40".into()],
                max_inline_bytes: Some(olem_proto::AGY_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("agy-sess"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &follow.results[0] else {
        panic!("expected slices");
    };
    assert!(!slices[0].cache_hit);
    assert!(slices[0].content.contains("section_1"));
    engine.shutdown().await;
}

#[tokio::test]
async fn tight_outline_truncation_keeps_fn_names_over_consts_and_mods() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut body = String::new();
    for i in 0..80 {
        body.push_str(&format!("pub const C_{i}: u32 = {i};\n"));
    }
    for i in 0..20 {
        body.push_str(&format!("pub mod m_{i} {{}}\n"));
    }
    for i in 0..400 {
        body.push_str(&format!(
            "pub fn handler_{i}(arg: u32, other: &str) -> Result<String, std::io::Error> {{ Ok(other.into()) }}\n"
        ));
    }
    fs::write(root.join("wide.rs"), body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                outline_paths: vec!["wide.rs".into()],
                ..Default::default()
            },
            Some("wide-sess"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(rendered.contains("handler_0"), "{rendered}");
    assert!(!rendered.contains("C_0"), "{rendered}");
    assert!(!rendered.contains("m_0"), "{rendered}");
    assert!(rendered.contains("outlines trimmed (budget)"), "{rendered}");
    engine.shutdown().await;
}

#[tokio::test]
async fn symbol_less_whole_file_read_over_budget_is_head_trimmed_not_outlined() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut body = String::new();
    for i in 1..=600 {
        body.push_str(&format!(
            "plain notes line number {i} with some padding text\n"
        ));
    }
    fs::write(root.join("notes.txt"), body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["notes.txt".into()],
                max_inline_bytes: Some(olem_proto::AGY_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("txt-sess"),
        )
        .await
        .unwrap();
    assert!(
        !resp
            .results
            .iter()
            .any(|i| matches!(i, ExploreResultItem::Outlines { .. }))
    );
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(rendered.contains("... [truncated:"), "{rendered}");
    assert!(rendered.len() <= olem_proto::AGY_TOTAL_INLINE_CAP_BYTES);
    engine.shutdown().await;
}

fn numbered_fixture(root: &Path, name: &str, lines: usize, pad: usize) {
    let mut body = String::new();
    for i in 1..=lines {
        body.push_str(&format!(
            "pub fn line_{i:03}() {{ let _ = \"{}\"; }}\n",
            "p".repeat(pad)
        ));
    }
    fs::write(root.join(name), body).unwrap();
}

async fn explore_reads(
    engine: &OlemEngine,
    root: &Path,
    session: &str,
    reads: &[&str],
    budget: Option<usize>,
) -> ExploreResponse {
    engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: reads.iter().map(|s| s.to_string()).collect(),
                max_inline_bytes: budget,
                ..Default::default()
            },
            Some(session),
        )
        .await
        .unwrap()
}

fn slices_of(resp: &ExploreResponse) -> Vec<FileSliceResult> {
    resp.results
        .iter()
        .find_map(|i| match i {
            ExploreResultItem::Slices { slices } => Some(slices.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn partial_overlap_reads_split_into_cache_hit_and_raw_segments() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    numbered_fixture(root, "p.rs", 130, 4);
    numbered_fixture(root, "other.rs", 20, 4);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    explore_reads(&engine, root, "s", &["p.rs:1-60"], None).await;

    let second = explore_reads(&engine, root, "s", &["p.rs:40-120"], None).await;
    let slices = slices_of(&second);
    assert_eq!(slices.len(), 2, "{slices:?}");
    assert!(slices[0].cache_hit);
    assert_eq!((slices[0].start_line, slices[0].end_line), (40, 60));
    assert!(
        slices[0]
            .content
            .starts_with("[Cache Hit] L40-L60 unchanged since call #1")
    );
    assert!(!slices[1].cache_hit);
    assert_eq!((slices[1].start_line, slices[1].end_line), (61, 120));
    let rendered = crate::mcp::render_explore_mcp_text(&second);
    assert!(!rendered.contains("line_040"), "{rendered}");
    assert!(rendered.contains("61|pub fn line_061"), "{rendered}");

    explore_reads(&engine, root, "s", &["other.rs"], None).await;
    let third = explore_reads(&engine, root, "s", &["p.rs:1-120"], None).await;
    let slices = slices_of(&third);
    assert_eq!(slices.len(), 1);
    assert!(slices[0].cache_hit);
    assert_eq!((slices[0].start_line, slices[0].end_line), (1, 120));

    let retry = explore_reads(&engine, root, "s", &["p.rs:1-120"], None).await;
    let slices = slices_of(&retry);
    assert!(!slices[0].cache_hit, "consecutive retry must reload raw");
    assert!(slices[0].content.contains("line_001"));

    fs::write(root.join("p.rs"), "pub fn changed() {}\n".repeat(130)).unwrap();
    explore_reads(&engine, root, "s", &["other.rs:1-2"], None).await;
    let after_edit = explore_reads(&engine, root, "s", &["p.rs:1-120"], None).await;
    let slices = slices_of(&after_edit);
    assert_eq!(slices.len(), 1);
    assert!(!slices[0].cache_hit);
    assert!(slices[0].content.contains("changed"));

    numbered_fixture(root, "q.rs", 120, 4);
    explore_reads(&engine, root, "s2", &["q.rs:1-60"], None).await;
    let small_overlap = explore_reads(&engine, root, "s2", &["q.rs:56-100"], None).await;
    let slices = slices_of(&small_overlap);
    assert_eq!(slices.len(), 1);
    assert!(!slices[0].cache_hit);
    assert_eq!((slices[0].start_line, slices[0].end_line), (56, 100));
    engine.shutdown().await;
}

#[tokio::test]
async fn partial_overlap_under_tight_budget_defers_raw_segment_and_replays_real_lines() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    numbered_fixture(root, "r.rs", 300, 70);
    numbered_fixture(root, "t.rs", 300, 70);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    explore_reads(&engine, root, "s3", &["r.rs:1-60"], None).await;

    let resp = explore_reads(
        &engine,
        root,
        "s3",
        &["r.rs:40-200", "t.rs:1-100"],
        Some(2048),
    )
    .await;
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.len() <= 2048,
        "{} bytes\n{rendered}",
        rendered.len()
    );
    assert!(rendered.contains("[Cache Hit] L40-L60"), "{rendered}");
    let deferred = deferred_specs(&resp);
    assert!(
        deferred.iter().any(|s| s.starts_with("t.rs:")),
        "{deferred:?}"
    );

    let replay = explore_reads(
        &engine,
        root,
        "s3",
        &deferred.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )
    .await;
    let replayed = slices_of(&replay);
    assert!(!replayed.is_empty());
    for s in &replayed {
        assert!(!s.cache_hit, "{s:?}");
        assert!(s.content.contains(&format!("line_{:03}", s.start_line)));
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn matches_carry_enclosing_scope_only_for_small_result_sets() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("scope.rs"),
        "pub fn alpha() {\n    let needle_a = 1;\n    let needle_b = 2;\n}\n\npub fn needle_fn() {\n    let x = 1;\n    let y = 2;\n}\n",
    )
    .unwrap();
    let mut many = String::new();
    for i in 0..30 {
        many.push_str(&format!("pub fn many_{i}() {{ let wide_hit = {i}; }}\n"));
    }
    fs::write(root.join("many.rs"), many).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![explore_regex("needle", 50), explore_regex("wide_hit", 50)],
                ..Default::default()
            },
            Some("scope-sess"),
        )
        .await
        .unwrap();
    let small = resp
        .results
        .iter()
        .find_map(|i| match i {
            ExploreResultItem::Matches {
                query_index: 0,
                matches,
                ..
            } => Some(matches),
            _ => None,
        })
        .unwrap();
    let def = small.iter().find(|m| m.line == 6).unwrap();
    assert_eq!(
        def.scope.as_ref().map(|s| (s.start_line, s.end_line)),
        Some((6, 9))
    );
    let body: Vec<_> = small
        .iter()
        .filter(|m| m.line == 2 || m.line == 3)
        .collect();
    assert!(
        body.iter()
            .all(|m| m.scope.as_ref().is_some_and(|s| s.name == "alpha"))
    );
    let big = resp
        .results
        .iter()
        .find_map(|i| match i {
            ExploreResultItem::Matches {
                query_index: 1,
                matches,
                ..
            } => Some(matches),
            _ => None,
        })
        .unwrap();
    assert_eq!(big.len(), 30);
    assert!(big.iter().all(|m| m.scope.is_none()));
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert_eq!(rendered.matches("@ alpha L1-4").count(), 1, "{rendered}");
    assert!(
        rendered.contains("6: pub fn needle_fn() { let x = 1; let y = 2; } [→L9]"),
        "{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn zero_hit_restricted_query_gets_widening_note() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/a")).unwrap();
    fs::create_dir_all(root.join("src/b")).unwrap();
    fs::write(root.join("src/a/foo.rs"), "pub fn other() {}\n").unwrap();
    fs::write(root.join("src/b/x.rs"), "\n\nfn target_fn() {}\n").unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let lexical = |pattern: &str, path: Option<&str>| ExploreQuery::Lexical {
        pattern: pattern.into(),
        path: path.map(String::from),
        glob: None,
        case_sensitive: Some(true),
        word: None,
        output_mode: None,
        max_results: Some(20),
    };
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![
                    lexical("fn target_fn", Some("src/a")),
                    lexical("nonexistent_zzz", None),
                    lexical("nonexistent_zzz", Some(".")),
                ],
                ..Default::default()
            },
            Some("widen-sess"),
        )
        .await
        .unwrap();
    let notes: Vec<&String> = resp
        .results
        .iter()
        .filter_map(|i| match i {
            ExploreResultItem::Note { text } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].starts_with("[q#0: 0 matches under path=\"src/a\"; elsewhere: src/b/x.rs:3"));
    let pos_matches = resp
        .results
        .iter()
        .position(|i| matches!(i, ExploreResultItem::Matches { query_index: 0, .. }))
        .unwrap();
    assert!(matches!(
        resp.results[pos_matches + 1],
        ExploreResultItem::Note { .. }
    ));
    engine.shutdown().await;
}

#[tokio::test]
async fn progressive_reads_keep_deduplicating_every_call() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    numbered_fixture(root, "prog.rs", 420, 4);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    explore_reads(&engine, root, "prog", &["prog.rs:245-320"], None).await;
    let n1 = slices_of(&explore_reads(&engine, root, "prog", &["prog.rs:273-340"], None).await);
    assert_eq!(n1.len(), 2, "{n1:?}");
    assert!(n1[0].cache_hit && (n1[0].start_line, n1[0].end_line) == (273, 320));
    assert!(!n1[1].cache_hit && (n1[1].start_line, n1[1].end_line) == (321, 340));

    let n2 = slices_of(&explore_reads(&engine, root, "prog", &["prog.rs:300-400"], None).await);
    let ranges: Vec<_> = n2
        .iter()
        .map(|s| (s.start_line, s.end_line, s.cache_hit))
        .collect();
    assert_eq!(
        ranges,
        vec![(300, 320, false), (321, 340, true), (341, 400, false)],
        "{n2:?}"
    );
    assert!(n2[0].content.contains("line_300") && n2[2].content.contains("line_400"));

    let n3 = slices_of(&explore_reads(&engine, root, "prog", &["prog.rs:321-340"], None).await);
    assert!(
        !n3[0].cache_hit,
        "exact repeat of a range just answered with a notice must come back raw"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn max_results_overflow_keeps_definitions_and_reports_not_shown() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let comments: String = (0..60).map(|i| format!("// quota note {i}\n")).collect();
    fs::write(root.join("a.rs"), comments).unwrap();
    fs::write(root.join("z.rs"), "pub const QUOTA_LIMIT: u32 = 7;\n").unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: "quota".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(false),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                ..Default::default()
            },
            Some("rank-sess"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Matches {
        total_matches,
        matches,
        ..
    } = &resp.results[0]
    else {
        panic!("expected Matches");
    };
    assert_eq!(*total_matches, 61);
    assert!(matches.iter().any(|m| m.path == "z.rs" && m.line == 1));
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(rendered.contains("z.rs"), "{rendered}");
    assert!(
        rendered.contains(
            "showing 50/61 matches (max_results, definitions first). Not shown: a.rs (+11)"
        ),
        "{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn zero_hit_widening_shows_the_matching_lines_not_only_locations() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/a")).unwrap();
    fs::create_dir_all(root.join("src/b")).unwrap();
    fs::write(root.join("src/a/foo.rs"), "pub fn other() {}\n").unwrap();
    fs::write(
        root.join("src/b/x.rs"),
        "fn target_fn() {}\nfn target_fn_two() {}\n",
    )
    .unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: "fn target_fn".into(),
                    path: Some("src/a".into()),
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(20),
                }],
                ..Default::default()
            },
            Some("widen-lines"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.contains(
            "[q#0: 0 matches under path=\"src/a\"; elsewhere: src/b/x.rs:1, src/b/x.rs:2]"
        ),
        "{rendered}"
    );
    assert!(rendered.contains("1: fn target_fn() {}"), "{rendered}");
    assert!(rendered.contains("2: fn target_fn_two() {}"), "{rendered}");
    engine.shutdown().await;
}

#[tokio::test]
async fn definition_match_line_shows_full_multiline_signature() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("sig.rs"),
        "pub struct S;\nimpl S {\n    async fn dispatch_apply(\n        &self,\n        root: PathBuf,\n        mut req: ApplyRequest,\n    ) -> Result<ApplyResponse> {\n        Ok(())\n    }\n}\n",
    )
    .unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![explore_regex("fn dispatch_apply", 20)],
                ..Default::default()
            },
            Some("sig-sess"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.contains("async fn dispatch_apply(&self, root: PathBuf, mut req: ApplyRequest) -> Result<ApplyResponse> [in S →L9]"),
        "{rendered}"
    );
    engine.shutdown().await;
}

fn symbol_redirect_fixture(root: &Path, extra_definition: bool) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/a.rs"), "pub fn unrelated() {}\n").unwrap();
    fs::write(
        root.join("src/b.rs"),
        "pub fn first() {}\n\npub fn target_fn(x: i32) -> i32 {\n    x + 1\n}\n",
    )
    .unwrap();
    if extra_definition {
        fs::write(root.join("src/c.rs"), "pub fn target_fn() {}\n").unwrap();
    }
}

#[tokio::test]
async fn symbol_miss_with_single_definition_elsewhere_redirects_and_serves_slice() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    symbol_redirect_fixture(root, false);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = explore_reads(&engine, root, "redir", &["src/a.rs#target_fn"], None).await;
    let slices = slices_of(&resp);
    assert_eq!(slices.len(), 2, "{slices:?}");
    assert!(
        slices[0].content.starts_with(
            "[Redirect] Symbol 'target_fn' is not in 'src/a.rs'; defined at src/b.rs:L3-L5"
        ),
        "{}",
        slices[0].content
    );
    assert_eq!(slices[1].path, "src/b.rs");
    assert!(slices[1].content.contains("x + 1"));
    assert!(slices[1].rev.is_some());
    engine.shutdown().await;
}

#[tokio::test]
async fn symbol_miss_with_several_definitions_lists_them_and_unknown_symbol_keeps_old_error() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    symbol_redirect_fixture(root, true);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = explore_reads(&engine, root, "redir2", &["src/a.rs#target_fn"], None).await;
    let slices = slices_of(&resp);
    assert_eq!(slices.len(), 1, "{slices:?}");
    assert!(
        slices[0].content.starts_with("[Error]"),
        "{}",
        slices[0].content
    );
    assert!(
        slices[0]
            .content
            .contains("Defined elsewhere: src/b.rs:L3-L5, src/c.rs:L1-L1"),
        "{}",
        slices[0].content
    );

    let resp = explore_reads(
        &engine,
        root,
        "redir2",
        &["src/a.rs#no_such_symbol_zz"],
        None,
    )
    .await;
    let slices = slices_of(&resp);
    assert!(
        slices[0].content.contains("Available symbols"),
        "{}",
        slices[0].content
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn mid_symbol_slice_header_names_enclosing_function() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut body = String::from("pub fn before() {}\n\n");
    body.push_str("pub fn big_handler() {\n");
    for i in 0..30 {
        body.push_str(&format!("    let v{i} = {i};\n"));
    }
    body.push_str("}\n");
    fs::write(root.join("scoped.rs"), body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = explore_reads(
        &engine,
        root,
        "slice-scope",
        &[
            "scoped.rs:10-14",
            "scoped.rs:3-5",
            "scoped.rs:1-2",
            "scoped.rs:34-34",
            "scoped.rs:32-34",
        ],
        None,
    )
    .await;
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.contains(", in big_handler L3-34) ==="),
        "{rendered}"
    );
    let slices = slices_of(&resp);
    assert!(slices[0].scope.is_some());
    assert!(slices[1].scope.is_none(), "{:?}", slices[1]);
    assert!(slices[2].scope.is_none());
    assert!(slices[3].scope.is_none(), "{:?}", slices[3]);
    assert!(slices[4].scope.is_none(), "{:?}", slices[4]);
    engine.shutdown().await;
}

#[tokio::test]
async fn converted_full_file_read_does_not_duplicate_explicit_outline() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut body = String::new();
    for i in 1..=3000 {
        if i % 50 == 1 {
            body.push_str(&format!("pub fn section_{i}() -> u32 {{ {i} }}\n"));
        } else {
            body.push_str(&format!("// filler line {i}\n"));
        }
    }
    fs::write(root.join("big.rs"), body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                outline_paths: vec!["big.rs".into()],
                read_files: vec!["big.rs".into()],
                max_inline_bytes: Some(olem_proto::AGY_TOTAL_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("dup-outline"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert_eq!(
        rendered.matches("=== Outline big.rs").count(),
        1,
        "{rendered}"
    );
    assert!(rendered.contains("outline shown instead"), "{rendered}");
    engine.shutdown().await;
}

async fn lexical_explore(
    engine: &OlemEngine,
    root: &Path,
    pattern: &str,
    path: Option<&str>,
) -> (ExploreResponse, String) {
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: pattern.into(),
                    path: path.map(String::from),
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(20),
                }],
                ..Default::default()
            },
            Some("relax-sess"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    (resp, rendered)
}

#[tokio::test]
async fn zero_hit_lexical_regex_like_pattern_is_retried_as_regex() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("a.rs"), "fn alpha_fn() {}\nfn beta_fn() {}\n").unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let (_, rendered) = lexical_explore(&engine, root, "alpha_fn|beta_fn", None).await;
    assert!(
        rendered.contains("[q#0: 0 literal matches; retried as regex]"),
        "{rendered}"
    );
    assert!(
        rendered.contains("fn alpha_fn() {}") && rendered.contains("fn beta_fn() {}"),
        "{rendered}"
    );
    assert!(
        rendered.contains("pattern=\"alpha_fn|beta_fn\""),
        "{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn zero_hit_lexical_identifier_tokens_and_word_lists_are_relaxed() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("a.rs"),
        "// sends hard SIGKILL after the kill timeout\npub const FOO_LIMIT: u32 = 1;\n\npub const BAR_LIMIT: u32 = 2;\n",
    )
    .unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let (_, rendered) = lexical_explore(&engine, root, "hard_kill", None).await;
    assert!(
        rendered.contains("[q#0: 0 literal matches; showing lines containing all of: hard, kill (case-insensitive)]"),
        "{rendered}"
    );
    assert!(
        rendered.contains("sends hard SIGKILL after the kill timeout"),
        "{rendered}"
    );

    let (_, rendered) = lexical_explore(&engine, root, "FOO_LIMIT BAR_LIMIT", None).await;
    assert!(
        rendered.contains("showing lines matching any of: FOO_LIMIT, BAR_LIMIT"),
        "{rendered}"
    );
    assert!(
        rendered.contains("FOO_LIMIT: u32") && rendered.contains("BAR_LIMIT: u32"),
        "{rendered}"
    );

    let (resp, rendered) = lexical_explore(&engine, root, "zzz_qqq", None).await;
    assert!(rendered.contains("total=0"), "{rendered}");
    assert!(!rendered.contains("literal matches;"), "{rendered}");
    assert!(matches!(
        &resp.results[0],
        ExploreResultItem::Matches {
            total_matches: 0,
            ..
        }
    ));
    engine.shutdown().await;
}

#[tokio::test]
async fn literal_pipe_hit_is_not_relaxed_and_scoped_regex_like_query_widens() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/a")).unwrap();
    fs::create_dir_all(root.join("src/b")).unwrap();
    fs::write(root.join("src/a/lit.txt"), "x = a|b\n").unwrap();
    fs::write(root.join("src/a/foo.rs"), "pub fn other() {}\n").unwrap();
    fs::write(
        root.join("src/b/x.rs"),
        "fn alpha_fn() {}\nfn beta_fn() {}\n",
    )
    .unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let (_, rendered) = lexical_explore(&engine, root, "a|b", Some("src/a/lit.txt")).await;
    assert!(rendered.contains("x = a|b"), "{rendered}");
    assert!(!rendered.contains("literal matches;"), "{rendered}");

    let (_, rendered) = lexical_explore(&engine, root, "alpha_fn|beta_fn", Some("src/a")).await;
    assert!(
        rendered.contains("[q#0: 0 matches under path=\"src/a\"; elsewhere: "),
        "{rendered}"
    );
    assert!(
        rendered.contains("fn alpha_fn() {}") && rendered.contains("fn beta_fn() {}"),
        "{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn outline_paths_expand_directories_into_source_files() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("big")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    for n in ["a", "b", "c"] {
        fs::write(
            root.join(format!("src/{n}.rs")),
            format!("pub fn {n}_fn() {{}}\n"),
        )
        .unwrap();
    }
    for i in 0..15 {
        fs::write(
            root.join(format!("big/f{i:02}.rs")),
            format!("pub fn f{i}() {{}}\n"),
        )
        .unwrap();
    }
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let outline = |paths: &[&str]| ExploreRequest {
        worktree_root: Some(root.to_path_buf()),
        outline_paths: paths.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    let resp = engine
        .explore_with_session(outline(&["src"]), Some("od"))
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert_eq!(
        rendered.matches("=== Outline src/").count(),
        3,
        "{rendered}"
    );

    let resp = engine
        .explore_with_session(outline(&["big"]), Some("od"))
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert_eq!(
        rendered.matches("=== Outline big/").count(),
        12,
        "{rendered}"
    );
    assert!(rendered.contains("[dir big: outlined 12/15 source files; not outlined: big/f12.rs, big/f13.rs, big/f14.rs]"), "{rendered}");

    let resp = engine
        .explore_with_session(outline(&["empty"]), Some("od"))
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.contains("[dir empty: no source files]"),
        "{rendered}"
    );
    engine.shutdown().await;
}

#[test]
fn read_file_specs_accept_range_placeholders() {
    let range = |spec: &str| {
        let r = parse_read_file_spec(spec);
        (r.path, r.start_line, r.end_line, r.symbol)
    };
    assert_eq!(range("a.rs:s-40"), ("a.rs".into(), Some(1), Some(40), None));
    assert_eq!(
        range("a.rs:100-e"),
        ("a.rs".into(), Some(100), Some(usize::MAX), None)
    );
    assert_eq!(
        range("a.rs:s-e"),
        ("a.rs".into(), Some(1), Some(usize::MAX), None)
    );
    assert_eq!(
        range("a.rs:120-"),
        ("a.rs".into(), Some(120), Some(usize::MAX), None)
    );
    assert_eq!(range("a.rs:-50"), ("a.rs".into(), Some(1), Some(50), None));
    assert_eq!(
        range("a.rs#s-e"),
        ("a.rs".into(), Some(1), Some(usize::MAX), None)
    );
    assert_eq!(
        range("a.rs#some-symbol"),
        ("a.rs".into(), None, None, Some("some-symbol".into()))
    );
    assert_eq!(
        range("a.rs:L10-L20"),
        ("a.rs".into(), Some(10), Some(20), None)
    );
}

#[tokio::test]
async fn placeholder_range_reads_clamp_to_file_length() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    numbered_fixture(root, "p.rs", 30, 4);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = explore_reads(&engine, root, "ph", &["p.rs:20-e"], None).await;
    let slices = slices_of(&resp);
    assert_eq!((slices[0].start_line, slices[0].end_line), (20, 30));
    engine.shutdown().await;
}

async fn peek_reads(engine: &OlemEngine, root: &Path, reads: &[&str]) -> ExploreResponse {
    engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: reads.iter().map(|s| s.to_string()).collect(),
                internal_peek: true,
                ..Default::default()
            },
            Some("peek"),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn internal_peek_reads_neither_arm_nor_trigger_insist_logic() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    numbered_fixture(root, "f.rs", 60, 4);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    explore_reads(&engine, root, "peek", &["f.rs:1-40"], None).await;

    let first = peek_reads(&engine, root, &["f.rs:10-20"]).await;
    assert!(slices_of(&first)[0].cache_hit);
    let second = peek_reads(&engine, root, &["f.rs:10-20"]).await;
    assert!(slices_of(&second)[0].cache_hit, "{:?}", slices_of(&second));

    let normal = explore_reads(&engine, root, "peek", &["f.rs:10-20"], None).await;
    assert!(slices_of(&normal)[0].cache_hit);
    let again = explore_reads(&engine, root, "peek", &["f.rs:10-20"], None).await;
    assert!(!slices_of(&again)[0].cache_hit);

    let fresh = peek_reads(&engine, root, &["f.rs:50-60"]).await;
    let slices = slices_of(&fresh);
    assert!(!slices[0].cache_hit && slices[0].content.contains("line_050"));
    let follow = explore_reads(&engine, root, "peek", &["f.rs:50-60"], None).await;
    assert!(slices_of(&follow)[0].cache_hit);
    engine.shutdown().await;
}

#[tokio::test]
async fn b1_dsh_budget_with_six_slices_and_two_queries_achieves_high_fill_rate() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let long_dir = root.join("crates/olem-deep-workspace/src/very_long_subsystem_name");
    fs::create_dir_all(&long_dir).unwrap();
    let mut specs = Vec::new();
    for i in 0..6 {
        let rel = format!("crates/olem-deep-workspace/src/very_long_subsystem_name/module_alpha_{i}.rs");
        numbered_fixture(root, &rel, 90, 48);
        specs.push(format!("{rel}:1-90"));
    }
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![
                    ExploreQuery::Lexical {
                        pattern: "line_005".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: Some(10),
                    },
                    ExploreQuery::Lexical {
                        pattern: "line_010".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: Some(10),
                    },
                ],
                read_files: specs,
                max_inline_bytes: Some(7_700),
                ..Default::default()
            },
            Some("b1-dsh"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.len() <= 7_700,
        "must respect DSH 7700 B hard cap, got {} B",
        rendered.len()
    );
    assert!(
        rendered.contains("deferred (budget)"),
        "expected overflow to defer remaining slices:\n{rendered}"
    );
    assert!(
        rendered.len() >= 6_545,
        "B1 regression: expected >=85% fill (>=6545 B) when deferring, got {} B:\n{rendered}",
        rendered.len()
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn b4_same_file_outline_dropped_when_whole_file_delivered_and_dir_read_redirects_to_outline() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("pkg")).unwrap();
    fs::write(
        root.join("pkg/a.rs"),
        "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
    )
    .unwrap();
    fs::write(root.join("pkg/b.rs"), "pub fn gamma() -> i32 { 3 }\n").unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    // 1. Same file in both outline_paths and whole-file read_files -> redundant outline dropped
    let r1 = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                outline_paths: vec!["pkg/a.rs".into()],
                read_files: vec!["pkg/a.rs".into()],
                ..Default::default()
            },
            Some("b4-dup"),
        )
        .await
        .unwrap();
    let t1 = crate::mcp::render_explore_mcp_text(&r1);
    assert!(t1.contains("pub fn alpha()"), "{t1}");
    assert!(
        !t1.contains("=== Outline pkg/a.rs"),
        "redundant outline for whole-file read must be dropped:\n{t1}"
    );

    // 2. Directory passed to read_files -> redirected to directory outlines without os error 21
    let r2 = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["pkg".into()],
                ..Default::default()
            },
            Some("b4-dir"),
        )
        .await
        .unwrap();
    let t2 = crate::mcp::render_explore_mcp_text(&r2);
    assert!(
        !t2.contains("Is a directory") && !t2.contains("os error 21"),
        "directory read_files must not fail with EISDIR:\n{t2}"
    );
    assert!(t2.contains("pkg/a.rs") && t2.contains("pkg/b.rs"), "{t2}");
    engine.shutdown().await;
}

#[test]
fn b4_parse_read_file_spec_strips_copied_placeholder_affixes() {
    let r = parse_read_file_spec("tests/suite.rs:s-1-60");
    assert_eq!(r.path, "tests/suite.rs");
    assert_eq!((r.start_line, r.end_line), (Some(1), Some(60)));
    let r2 = parse_read_file_spec("tests/suite.rs:10-40-e");
    assert_eq!((r2.start_line, r2.end_line), (Some(10), Some(40)));
}

#[tokio::test]
async fn a1_inline_small_def_and_auto_expand_decisive_symbol_with_dedup() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/journal.rs"),
        "pub fn prepared_journal_path_for_op(op: &str) -> String {\n    format!(\"{op}.journal\")\n}\n\n\
pub fn dispatch_apply_demo(flag: bool) -> i32 {\n    let a = 1;\n    let b = 2;\n    let c = 3;\n    let d = 4;\n    let e = 5;\n    let f = 6;\n    if flag { a + b + c } else { d + e + f }\n}\n\n\
pub fn call_demo() -> i32 {\n    dispatch_apply_demo(true)\n}\n",
    )
    .unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    // A1-a: <=6-line helper body is inlined directly in Matches
    let r_small = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: "prepared_journal_path_for_op".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                ..Default::default()
            },
            Some("a1-small"),
        )
        .await
        .unwrap();
    let t_small = crate::mcp::render_explore_mcp_text(&r_small);
    assert!(
        t_small.contains(".journal"),
        "A1-a must inline <=6-line definition body in Matches:\n{t_small}"
    );

    // A1-b: decisive 7..=60-line symbol auto-attaches slice AND registers in session dedup
    let r_decisive = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: "dispatch_apply_demo".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                economic_budget: true,
                ..Default::default()
            },
            Some("a1-decisive"),
        )
        .await
        .unwrap();
    let t_decisive = crate::mcp::render_explore_mcp_text(&r_decisive);
    assert!(
        t_decisive.contains("let f = 6;"),
        "A1-b must auto-attach decisive symbol definition body:\n{t_decisive}"
    );
    let r_reread = explore_reads(&engine, root, "a1-decisive", &["src/journal.rs:5-13"], None).await;
    assert!(
        slices_of(&r_reread)[0].cache_hit,
        "A1-b auto-attached slice must register in session read dedup"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn a2_economic_budget_caps_mixed_batch_whole_file_and_outline_but_keeps_solo_read_whole() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut big_rs = String::from("pub const SPECIAL_TOKEN_LIMIT: usize = 999;\n");
    for i in 1..=220 {
        big_rs.push_str(&format!(
            "pub fn helper_func_{i:03}(val: usize) -> usize {{ val + {i} }} // padding commentary text\n"
        ));
    }
    fs::write(root.join("src/allocator.rs"), &big_rs).unwrap();
    assert!(big_rs.len() > 12_000 && big_rs.len() < 24_000);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    // 1. Solo 1-file unranged read (<24 KB) stays whole (preserves micro_bench M2 dedup semantics)
    let r_solo = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/allocator.rs".into()],
                economic_budget: true,
                ..Default::default()
            },
            Some("a2-solo"),
        )
        .await
        .unwrap();
    let t_solo = crate::mcp::render_explore_mcp_text(&r_solo);
    assert!(
        t_solo.contains("helper_func_220"),
        "solo <24 KB file must stay whole under economic_budget:\n{}",
        &t_solo[..t_solo.len().min(600)]
    );

    // 2. Mixed batch (query + unranged whole-file read >8 KB) converts whole file to outline + hit window
    let r_mixed = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: "SPECIAL_TOKEN_LIMIT".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                read_files: vec!["src/allocator.rs".into()],
                economic_budget: true,
                ..Default::default()
            },
            Some("a2-mixed"),
        )
        .await
        .unwrap();
    let t_mixed = crate::mcp::render_explore_mcp_text(&r_mixed);
    assert!(
        t_mixed.contains("SPECIAL_TOKEN_LIMIT"),
        "mixed batch must keep query match:\n{t_mixed}"
    );
    assert!(
        t_mixed.len() < big_rs.len() / 2,
        "A2 economic_budget must shrink mixed-batch >8KB unranged read (got {} B vs {} B raw)",
        t_mixed.len(),
        big_rs.len()
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn multiword_natural_language_lexical_query_relaxes_to_keyword_pairs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("crates/olem-sandbox/src")).unwrap();
    fs::write(
        root.join("crates/olem-sandbox/src/allocator.rs"),
        "pub const DEFAULT_JS_QUOTA_BYTES: usize = 64 * 1024 * 1024;\npub const DEFAULT_MANAGED_QUOTA_BYTES: usize = 128 * 1024 * 1024;\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/olem-sandbox/src/worker.rs"),
        "/// Cooperative interrupt timeout in ms.\npub const DEFAULT_COOP_TIMEOUT_MS: u64 = 500;\npub const DEFAULT_KILL_TIMEOUT_MS: u64 = 650;\n",
    )
    .unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let (_, rendered) = lexical_explore(
        &engine,
        root,
        "olem-sandbox default JS heap quota total managed memory cooperative interrupt timeout",
        None,
    )
    .await;
    assert!(
        rendered.contains("showing lines matching >=2 keywords from:"),
        "expected multi-word phrase relaxation note:\n{rendered}"
    );
    assert!(
        rendered.contains("DEFAULT_JS_QUOTA_BYTES") && rendered.contains("DEFAULT_MANAGED_QUOTA_BYTES"),
        "expected sandbox quota constants from relaxed phrase query:\n{rendered}"
    );
    assert!(
        rendered.contains("Cooperative interrupt timeout"),
        "expected worker timeout comment/line from relaxed phrase query:\n{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn partial_mcp_slice_appends_referenced_same_file_micro_defs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut code = String::from(
        "fn prepared_journal_path_for_op(dir: &str, op: &str) -> String {\n    format!(\"{dir}/prepared-{op}.journal\")\n}\n",
    );
    for i in 4..=19 {
        code.push_str(&format!("// spacer line {i}\n"));
    }
    code.push_str(
        "pub fn stage_tx(dir: &str, op: &str) -> String {\n    let jpath = prepared_journal_path_for_op(dir, op);\n    jpath\n}\n",
    );
    fs::write(root.join("src/tx.rs"), &code).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/tx.rs:20-23".into()],
                economic_budget: true,
                ..Default::default()
            },
            Some("micro-def-test"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.contains("[same-file defs referenced above]"),
        "partial MCP slice must append referenced same-file micro-defs:\n{rendered}"
    );
    assert!(
        rendered.contains("prepared-{op}.journal"),
        "expected inlined helper body in slice footer:\n{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn partial_mcp_slice_appends_line_pointers_for_larger_same_file_callees() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let mut code = String::from(
        "pub fn run_pipeline(x: i32) -> i32 {\n    check_ast_regression(x)\n}\n",
    );
    for i in 4..=39 {
        code.push_str(&format!("// spacer {i}\n"));
    }
    code.push_str("fn check_ast_regression(x: i32) -> i32 {\n");
    for i in 1..=18 {
        code.push_str(&format!("    let v_{i} = x + {i};\n"));
    }
    code.push_str("    v_18\n}\n");
    fs::write(root.join("src/edit.rs"), &code).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/edit.rs:1-3".into()],
                economic_budget: true,
                ..Default::default()
            },
            Some("larger-ptr-test"),
        )
        .await
        .unwrap();
    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(
        rendered.contains("[same-file symbols referenced above: check_ast_regression L40-60]"),
        "expected line-range pointer for >6L same-file callee:\n{rendered}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn mcp_same_call_overlapping_slices_coalesce_without_fusing_huge_spans() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    numbered_fixture(root, "f.rs", 260, 12);
    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

    // Overlapping & nearby ranges within <=165 lines coalesce into a single 10-90 slice
    let r1 = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["f.rs:10-60".into(), "f.rs:30-55".into(), "f.rs:62-90".into()],
                economic_budget: true,
                ..Default::default()
            },
            Some("coalesce-1"),
        )
        .await
        .unwrap();
    let s1 = slices_of(&r1);
    assert_eq!(s1.len(), 1, "expected 1 coalesced slice, got {:?}", s1);
    assert_eq!((s1[0].start_line, s1[0].end_line), (10, 90));

    // Adjacent huge spans whose union exceeds 165 lines stay separate to preserve tight host budgets
    let r2 = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["f.rs:10-120".into(), "f.rs:121-240".into()],
                economic_budget: true,
                ..Default::default()
            },
            Some("coalesce-2"),
        )
        .await
        .unwrap();
    let s2 = slices_of(&r2);
    assert_eq!(s2.len(), 2, "expected 2 separate slices for >165L union");
    engine.shutdown().await;
}

#[tokio::test]
async fn engine_impact_supports_go_java_python_cpp_and_standalone_scip_overlay() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("pom.xml"), "<project></project>\n").unwrap();
    fs::create_dir_all(root.join("src/main/java/com/demo")).unwrap();
    fs::create_dir_all(root.join("src/test/java/com/demo")).unwrap();
    fs::write(
        root.join("src/main/java/com/demo/Repo.java"),
        "package com.demo;\npublic interface Repo { int load(int id); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main/java/com/demo/SqlRepo.java"),
        "package com.demo;\npublic class SqlRepo implements Repo {\n    public int load(int id) {\n        int v = id * 2;\n        return v;\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main/java/com/demo/App.java"),
        "package com.demo;\npublic class App {\n    private final Repo repo;\n    public App(Repo repo) { this.repo = repo; }\n    public int run(int id) { return repo.load(id); }\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/test/java/com/demo/SqlRepoTest.java"),
        "package com.demo;\nclass SqlRepoTest { void ok() { new SqlRepo().load(1); } }\n",
    )
    .unwrap();

    // Also include a standalone SCIP overlay `index.scip` on this pure Java repo (zero .rs/.ts files)
    let scip_idx = olem_graph::scip_wire::ScipIndex {
        documents: vec![
            olem_graph::scip_wire::ScipDocument {
                relative_path: "src/main/java/com/demo/Repo.java".into(),
                language: "java".into(),
                occurrences: vec![olem_graph::scip_wire::ScipOccurrence {
                    range: vec![1, 26, 30],
                    symbol: "scip-java maven demo 1.0 com/demo/Repo#load().".into(),
                    symbol_roles: olem_graph::scip_wire::SCIP_ROLE_DEFINITION,
                }],
                symbols: vec![],
            },
            olem_graph::scip_wire::ScipDocument {
                relative_path: "src/main/java/com/demo/App.java".into(),
                language: "java".into(),
                occurrences: vec![olem_graph::scip_wire::ScipOccurrence {
                    range: vec![4, 38, 42],
                    symbol: "scip-java maven demo 1.0 com/demo/Repo#load().".into(),
                    symbol_roles: 0,
                }],
                symbols: vec![],
            },
        ],
    };
    fs::write(
        root.join("index.scip"),
        olem_graph::scip_wire::encode_scip_index(&scip_idx),
    )
    .unwrap();

    let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
    let resp = engine
        .impact(ImpactRequest {
            worktree_root: Some(root.to_path_buf()),
            symbols: vec!["Repo::load".into()],
            paths: vec!["src/main/java/com/demo/SqlRepo.java".into()],
            line: Some(5),
            var: Some("v".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    // Native Java inferred edge + standalone SCIP exact edge + dynamic override + Java slice + test discovery
    assert!(
        resp.inferred_edges
            .iter()
            .any(|e| e.from_symbol == "App::run" && e.to_symbol == "Repo::load"),
        "expected native Java inferred caller: {:?}",
        resp.inferred_edges
    );
    assert!(
        resp.exact_edges
            .iter()
            .any(|e| e.from_file == "src/main/java/com/demo/App.java"),
        "expected standalone SCIP exact edge on pure Java repo: {:?}",
        resp.exact_edges
    );
    assert!(
        resp.dynamic_candidates
            .iter()
            .any(|e| e.from_symbol == "SqlRepo::load" && e.to_symbol == "Repo::load"),
        "expected Java interface override candidate: {:?}",
        resp.dynamic_candidates
    );
    assert!(
        resp.affected_tests
            .iter()
            .any(|t| t == "src/test/java/com/demo/SqlRepoTest.java"),
        "expected Java test discovery: {:?}",
        resp.affected_tests
    );
    let sl = resp.slice.expect("expected Java backward slice");
    assert!(
        sl.lines.iter().any(|l| l.line == 4 && l.text.contains("int v = id * 2")),
        "expected Java slice def line: {:?}",
        sl.lines
    );

    engine.shutdown().await;
}
