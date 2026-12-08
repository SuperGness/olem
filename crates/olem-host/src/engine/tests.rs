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
async fn apply_invalidates_stale_reads_without_cross_session_false_cache_hit_and_agy_cap_spills_at_8600b()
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

    // 2. `--host agy` 8,600-byte inline cap spills ~14KB slice, whereas default 32KB stays inline!
    let agy_resp = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["src/big.rs".into()],
                max_inline_bytes: Some(olem_proto::AGY_SLICE_INLINE_CAP_BYTES),
                ..Default::default()
            },
            Some("agy-cap-sess"),
        )
        .await
        .unwrap();
    assert!(
        agy_resp.spill_id.is_some(),
        "14KB slice must spill under AGY 8,600-byte cap"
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
async fn multi_query_explore_spills_only_oversized_item_preserving_small_sibling_and_slices() {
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

    assert!(
        resp.spill_id.is_none(),
        "multi-query batch must spill per-item instead of wiping whole response: {:?}",
        resp.summary
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Spilled {
                query_index: Some(0),
                ..
            }
        )),
        "oversized q#0 must become ExploreResultItem::Spilled: {:?}",
        resp.results
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Matches {
                query_index: 1,
                total_matches: 2,
                ..
            }
        )),
        "small sibling q#1 must remain inline unspilled: {:?}",
        resp.results
    );
    assert!(
        resp.results.iter().any(|item| matches!(
            item,
            ExploreResultItem::Slices { slices } if slices.len() == 1 && !slices[0].content.is_empty()
        )),
        "inline slice must remain intact alongside per-item spill: {:?}",
        resp.results
    );

    let rendered = crate::mcp::render_explore_mcp_text(&resp);
    assert!(rendered.contains("[Spill spill_id="), "{rendered}");
    assert!(rendered.contains("target_currency"), "{rendered}");
    assert!(rendered.contains("=== Slice src/small.rs"), "{rendered}");

    engine.shutdown().await;
}
