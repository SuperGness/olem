#[path = "../../test-support/cache.rs"]
mod test_cache;

use olem_host::{OlemEngine, mcp::render_explore_mcp_text};
use olem_proto::{
    ApplyRequest, EditStatus, ExploreRequest, ExploreResponse, ExploreResultItem, FileEdit,
    FileSliceResult,
};
use tempfile::{TempDir, tempdir};

struct Fixture {
    dir: TempDir,
    engine: OlemEngine,
}

impl Fixture {
    fn new(text: &str) -> Self {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("sample.rs"), text).unwrap();
        let engine = OlemEngine::open(dir.path()).unwrap();
        Self { dir, engine }
    }

    async fn request(&self, sid: &str, req: ExploreRequest) -> ExploreResponse {
        self.engine
            .explore_with_session(req, Some(sid))
            .await
            .unwrap()
    }

    async fn read(&self, sid: &str, spec: &str) -> ExploreResponse {
        self.request(
            sid,
            ExploreRequest {
                read_files: vec![spec.into()],
                economic_budget: true,
                ..Default::default()
            },
        )
        .await
    }
}

fn lines(count: usize) -> String {
    (1..=count)
        .map(|i| format!("// unique source line {i:04} with enough content for a useful hit\n"))
        .collect()
}

#[tokio::test]
async fn shifted_ranges_reuse_only_previously_delivered_lines_and_show_current_revision() {
    for insert in [true, false] {
        let original = lines(170);
        let shifted = format!("// inserted heading\n{original}");
        let (before, after, old_start, start) = if insert {
            (&original, &shifted, 51, 52)
        } else {
            (&shifted, &original, 52, 51)
        };
        let f = Fixture::new(before);
        let old = f
            .read(
                "shift",
                &format!("sample.rs:{old_start}-{}", old_start + 99),
            )
            .await;
        let rev = assert_source(&old).rev.as_ref().unwrap();
        std::fs::write(f.dir.path().join("sample.rs"), after).unwrap();
        let spec = format!("sample.rs:{}-{}", start - 2, start + 101);
        let mixed = f.read("shift", &spec).await;
        let baseline = f.read("unrelated", &spec).await;
        let current = assert_source(&baseline);
        let [left, hit, right] = slices(&mixed) else {
            panic!("expected a shifted cached range")
        };
        assert!(left.content.contains("line 0049") && right.content.contains("line 0152"));
        assert!(hit.cache_hit);
        assert!(
            hit.content.contains(rev)
                && hit
                    .content
                    .contains(&format!("L{old_start}-L{}", old_start + 99))
        );
        assert_eq!((hit.start_line, hit.end_line), (start, start + 99));
        assert_ne!(Some(rev.as_str()), current.rev.as_deref());
        assert!(
            slices(&mixed)
                .iter()
                .all(|s| s.rev == current.rev && s.total_lines == current.total_lines)
        );
        check_savings(&baseline, &mixed);
        let insisted = f.read("shift", &spec).await;
        assert_eq!(assert_source(&insisted).content, current.content);
        let fresh = f.read("shift", &format!("{spec}?fresh")).await;
        assert_eq!(assert_source(&fresh).content, current.content);
        f.engine.shutdown().await;
    }
}

#[tokio::test]
async fn apply_keeps_verified_sides_but_always_delivers_changed_lines() {
    let f = Fixture::new(&lines(120));
    let old = f.read("edited", "sample.rs:1-120").await;
    let old_rev = assert_source(&old).rev.clone();
    let edit = f
        .engine
        .apply(ApplyRequest {
            edits: vec![FileEdit::ReplaceLines {
                path: "sample.rs".into(),
                start_line: 61,
                end_line: 61,
                replacement: "// newly edited line".into(),
                rev: old_rev.clone(),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(edit.edit_status, EditStatus::Committed, "{edit:?}");
    let mixed = f.read("edited", "sample.rs:1-120").await;
    let baseline = f.read("never-read", "sample.rs:1-120").await;
    assert_source(&baseline);
    let [prefix, changed, suffix] = slices(&mixed) else {
        panic!("expected both unchanged sides")
    };
    assert!(prefix.cache_hit && suffix.cache_hit && !changed.cache_hit);
    assert_ne!(prefix.rev, old_rev);
    assert_eq!((prefix.end_line, suffix.start_line), (60, 62));
    assert_eq!(changed.content, "61|// newly edited line");
    check_savings(&baseline, &mixed);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn changed_redaction_context_disables_cross_revision_reuse_in_both_directions() {
    let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n".repeat(12);
    let hidden = format!("-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n");
    let visible = format!("sample data\n{body}-----END PRIVATE KEY-----\n");
    for (before, after) in [(&hidden, &visible), (&visible, &hidden)] {
        let f = Fixture::new(before);
        let old = f.read("ctx", "sample.rs:2-13").await;
        std::fs::write(f.dir.path().join("sample.rs"), after).unwrap();
        let actual = f.read("ctx", "sample.rs:2-13").await;
        let fresh = f.read("ctx", "sample.rs:2-13?fresh").await;
        assert_ne!(assert_source(&old).content, assert_source(&fresh).content);
        assert_eq!(
            assert_source(&actual).content,
            assert_source(&fresh).content
        );
        f.engine.shutdown().await;
    }
}

#[tokio::test]
async fn expiry_and_document_eviction_require_source_again() {
    let original = lines(60);
    let f = Fixture::new(&original);
    f.read("expired", "sample.rs:10-50").await;
    f.read("evicted", "sample.rs:10-50").await;
    std::fs::write(f.dir.path().join("other.txt"), &original).unwrap();
    for _ in 0..olem_host::engine::DEDUP_SLIDING_WINDOW_CALLS {
        f.read("expired", "other.txt:1-1?fresh").await;
    }
    std::fs::write(
        f.dir.path().join("sample.rs"),
        format!("// insert\n{original}"),
    )
    .unwrap();
    assert_source(&f.read("expired", "sample.rs:11-51").await);
    for batch in 0..5 {
        let paths = (0..27)
            .map(|i| {
                let path = format!("evict-{batch}-{i}.txt");
                std::fs::write(f.dir.path().join(&path), "filler\n").unwrap();
                path
            })
            .collect();
        f.request(
            "other",
            ExploreRequest {
                read_files: paths,
                ..Default::default()
            },
        )
        .await;
    }
    assert_source(&f.read("evicted", "sample.rs:11-51").await);
    f.engine.shutdown().await;
}

fn slices(response: &ExploreResponse) -> &[FileSliceResult] {
    response
        .results
        .iter()
        .find_map(|item| {
            if let ExploreResultItem::Slices { slices } = item {
                Some(slices.as_slice())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

fn assert_source(response: &ExploreResponse) -> &FileSliceResult {
    let [only] = slices(response) else {
        panic!("expected one continuous source range: {response:?}")
    };
    assert!(
        !only.cache_hit && only.saved_bytes == 0 && only.rev.is_some(),
        "{only:?}"
    );
    only
}

fn check_savings(plain: &ExploreResponse, compact: &ExploreResponse) -> usize {
    let original = render_explore_mcp_text(plain);
    let actual = render_explore_mcp_text(compact);
    let saved = slices(compact)
        .iter()
        .map(|s| {
            assert_eq!(s.cache_hit, s.saved_bytes > 0, "{s:?}");
            s.saved_bytes
        })
        .sum::<usize>();
    assert!(saved > 0, "expected a useful hit: {actual}");
    assert_eq!(actual.len() + saved, original.len(), "{actual}");
    saved
}

#[tokio::test]
async fn tiny_source_and_low_value_overlap_stay_contiguous() {
    let f = Fixture::new("x\n\n}\n");
    for i in 1..=3 {
        let spec = format!("sample.rs:{i}-{i}");
        let first = f.read("tiny", &spec).await;
        let second = f.read("tiny", &spec).await;
        assert_eq!(
            assert_source(&first).content,
            assert_source(&second).content
        );
    }
    let path = format!("{}.txt", "long_path_".repeat(14));
    std::fs::write(f.dir.path().join(&path), "x\n".repeat(20)).unwrap();
    f.read("short", &format!("{path}:4-11")).await;
    let full = f.read("short", &format!("{path}:1-20")).await;
    assert_eq!(assert_source(&full).content.lines().count(), 20);
    let duplicate = f
        .request(
            "twice",
            ExploreRequest {
                read_files: vec!["sample.rs:1-1".into(); 2],
                ..Default::default()
            },
        )
        .await;
    assert_eq!(slices(&duplicate).len(), 2);
    assert!(
        slices(&duplicate)
            .iter()
            .all(|s| !s.cache_hit && s.content == "1|x")
    );
    assert_eq!(f.engine.total_dedup_saved_bytes(), 0);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn savings_match_real_headers_scopes_footers_and_redaction() {
    let mut text = String::from(
        "fn helper_name() -> usize { 123 }\nfn calculate_with_a_long_descriptive_name() {\n",
    );
    for _ in 0..40 {
        text.push_str("    let value = helper_name();\n");
    }
    text.push_str("}\n");
    text.push_str(&format!("const TOKEN: &str = \"sk-{}\";\n", "a".repeat(88)));
    let f = Fixture::new(&text);
    let first = f.read("same", "sample.rs:3-39").await;
    let raw = assert_source(&first);
    assert!(
        raw.scope.is_some() && raw.content.contains("[same-file defs"),
        "{raw:?}"
    );
    let hit = f.read("same", "sample.rs:3-39").await;
    let mut savings = check_savings(&first, &hit);
    assert_eq!(slices(&hit)[0].rev, raw.rev);
    assert_source(&f.read("same", "sample.rs:3-39").await);
    assert_source(&f.read("same", "sample.rs:3-39?fresh").await);
    assert_source(&f.read("other", "sample.rs:3-39").await);

    f.read("partial", "sample.rs:9-18").await;
    f.read("partial", "sample.rs:24-33").await;
    let mixed = f.read("partial", "sample.rs:3-40").await;
    let full = f.read("baseline", "sample.rs:3-40?fresh").await;
    assert_eq!(slices(&mixed).iter().filter(|s| s.cache_hit).count(), 2);
    savings += check_savings(&full, &mixed);
    let redacted = f.read("secret", "sample.rs:44-44").await;
    assert!(
        assert_source(&redacted)
            .content
            .contains("<REDACTED_SECRET>")
    );
    let redacted_hit = f.read("secret", "sample.rs:44-44").await;
    savings += check_savings(&redacted, &redacted_hit);
    assert_eq!(f.engine.total_dedup_saved_bytes(), savings);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn whole_source_does_not_turn_into_a_larger_outline_plus_notice() {
    let f = Fixture::new("pub fn kept() -> i32 { 2 }\n");
    let req = ExploreRequest {
        outline_paths: vec!["sample.rs".into()],
        read_files: vec!["sample.rs".into()],
        economic_budget: true,
        ..Default::default()
    };
    let first = f.request("both", req.clone()).await;
    let next = f.request("both", req).await;
    let original = render_explore_mcp_text(&first);
    let actual = render_explore_mcp_text(&next);
    assert!(actual.len() <= original.len(), "{original}\nvs.\n{actual}");
    assert_eq!(
        slices(&next).iter().map(|s| s.saved_bytes).sum::<usize>(),
        original.len() - actual.len()
    );
    f.engine.shutdown().await;
}

#[tokio::test]
async fn profitable_whole_source_deducts_the_reappearing_outline_exactly_once() {
    let f = Fixture::new(&format!("pub fn long_body() {{\n{}}}\n", lines(100)));
    let req = ExploreRequest {
        outline_paths: vec!["sample.rs".into()],
        read_files: vec!["sample.rs".into()],
        economic_budget: true,
        ..Default::default()
    };
    let first = f.request("outline", req.clone()).await;
    let second = f.request("outline", req).await;
    assert!(!render_explore_mcp_text(&first).contains("=== Outline"));
    assert!(render_explore_mcp_text(&second).contains("=== Outline"));
    check_savings(&first, &second);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn multiple_long_whole_file_cache_hits_price_shared_outline_tip_exact() {
    let f = Fixture::new("");
    for name in ["a", "b"] {
        std::fs::write(
            f.dir.path().join(format!("{name}.rs")),
            format!("pub fn long_body_{name}() {{\n{}}}\n", lines(210)),
        )
        .unwrap();
    }
    let req = ExploreRequest {
        outline_paths: vec!["a.rs".into(), "b.rs".into()],
        read_files: vec!["a.rs".into(), "b.rs".into()],
        max_inline_bytes: Some(64 * 1024),
        economic_budget: false,
        ..Default::default()
    };
    let first = f.request("multi-outline", req.clone()).await;
    let second = f.request("multi-outline", req).await;
    let first_text = render_explore_mcp_text(&first);
    let second_text = render_explore_mcp_text(&second);
    assert!(!first_text.contains("=== Outline"));
    assert!(second_text.contains("=== Outline a.rs"));
    assert!(second_text.contains("=== Outline b.rs"));
    assert_eq!(second_text.matches("[Tip:").count(), 1);
    check_savings(&first, &second);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn duplicate_in_one_batch_charges_only_the_visible_notice_and_keeps_the_revision() {
    let f = Fixture::new(&lines(100));
    let batch = |spec: &str| ExploreRequest {
        read_files: vec![spec.into(); 2],
        ..Default::default()
    };
    let compact = f.request("duplicates", batch("sample.rs:10-80")).await;
    let plain = f.request("plain", batch("sample.rs:10-80?fresh")).await;
    let [raw, notice] = slices(&compact) else {
        panic!("expected a source and a notice")
    };
    assert!(!raw.cache_hit && notice.cache_hit && notice.content.contains("see above"));
    assert_eq!(raw.rev, notice.rev);
    check_savings(&plain, &compact);
    let hit = f.read("duplicates", "sample.rs:10-80").await;
    assert!(slices(&hit)[0].cache_hit);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn discarded_outline_preview_is_not_delivered() {
    let text: String = (1..=600).map(|i| format!(
        "pub fn source_line_{i:04}() -> usize {{ {i} }} // extra text for the preview window\n"
    )).collect();
    let f = Fixture::new(&text);
    let search = |cap| ExploreRequest {
        queries: vec![
            serde_json::from_value(serde_json::json!({
                "kind":"lexical", "pattern":"source_line_0300", "path":"sample.rs"
            }))
            .unwrap(),
        ],
        read_files: vec!["sample.rs".into()],
        economic_budget: true,
        max_inline_bytes: Some(cap),
        ..Default::default()
    };
    let roomy = f.request("roomy", search(6000)).await;
    assert!(
        slices(&roomy)
            .iter()
            .any(|s| s.content.contains("300|pub fn source_line_0300"))
    );
    let limited = f.request("tight", search(2600)).await;
    assert!(slices(&limited).is_empty());
    assert!(render_explore_mcp_text(&limited).len() <= 2600);
    let read = f.read("tight", "sample.rs:292-308").await;
    assert!(
        assert_source(&read)
            .content
            .contains("300|pub fn source_line_0300")
    );
    f.engine.shutdown().await;
}

#[tokio::test]
async fn definition_footers_never_extend_the_delivered_line_range() {
    let mut text = String::new();
    for name in ["helper_one", "helper_two", "helper_three"] {
        text.push_str(&format!(
            "fn {name}() -> usize {{ 1 }} // {}\n",
            "z".repeat(75)
        ));
    }
    text.push_str("fn calculate() {\n");
    text.push_str(&"    let n = helper_one() + helper_two() + helper_three();\n".repeat(32));
    text.push_str("    let unseen = 999999999;\n}\n");
    let f = Fixture::new(&text);
    let full = f.read("control", "sample.rs:5-36").await;
    let body = assert_source(&full)
        .content
        .split_once("\n[same-file defs")
        .unwrap()
        .0;
    let cap = body.len() + 355;
    assert!(cap >= 2048 && cap < render_explore_mcp_text(&full).len());
    let limited = f
        .request(
            "footers",
            ExploreRequest {
                read_files: vec!["sample.rs:5-36".into()],
                economic_budget: true,
                max_inline_bytes: Some(cap),
                ..Default::default()
            },
        )
        .await;
    let shown = assert_source(&limited);
    assert!(
        shown.end_line <= 36,
        "footer counted as source up to L{}",
        shown.end_line
    );
    assert!(render_explore_mcp_text(&limited).len() <= cap);
    assert!(
        assert_source(&f.read("footers", "sample.rs:37-37").await)
            .content
            .contains("unseen")
    );
    f.engine.shutdown().await;
}

#[tokio::test]
async fn overlapping_deliveries_preserve_all_visible_intervals() {
    let f = Fixture::new(&lines(40));
    let read = f.read("sections", "sample.rs:1-40").await;
    let delivered =
        [(30, 40), (5, 15), (12, 18), (1, 2)].map(|(s, e)| ("sample.rs".to_owned(), s, e));
    assert_eq!(
        OlemEngine::compute_dropped_slice_spans(slices(&read), &delivered),
        vec![("sample.rs".into(), 3, 4), ("sample.rs".into(), 19, 29)]
    );
    f.engine
        .reconcile_delivered_slice_spans(f.dir.path(), "sections", slices(&read), &delivered);
    let compact = f.read("sections", "sample.rs:1-40").await;
    assert_eq!(
        slices(&compact)
            .iter()
            .filter(|s| s.cache_hit)
            .map(|s| (s.start_line, s.end_line))
            .collect::<Vec<_>>(),
        vec![(5, 18), (30, 40)]
    );
    check_savings(&read, &compact);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn only_delivered_lines_can_be_reused_after_trimming() {
    let f = Fixture::new(&lines(160));
    let limited = f
        .request(
            "trim",
            ExploreRequest {
                read_files: vec!["sample.rs:1-160".into(); 2],
                max_inline_bytes: Some(2048),
                ..Default::default()
            },
        )
        .await;
    assert!(render_explore_mcp_text(&limited).len() <= 2048);
    let head = assert_source(&limited);
    assert!((8..160).contains(&head.end_line) && head.content.contains("truncated"));
    let tail = f
        .read("trim", &format!("sample.rs:{}-160", head.end_line + 1))
        .await;
    assert!(assert_source(&tail).content.contains("line 0160"));
    let hit = f
        .read("trim", &format!("sample.rs:1-{}", head.end_line))
        .await;
    assert!(slices(&hit)[0].cache_hit);
    f.engine.shutdown().await;
}

#[tokio::test]
async fn many_long_cache_headers_respect_budget_and_only_displayed_hits_affect_rereads() {
    let f = Fixture::new("");
    let paths: Vec<_> = (0..30)
        .map(|i| format!("{}_{}.txt", "long_path_".repeat(10), i))
        .collect();
    for path in &paths {
        std::fs::write(f.dir.path().join(path), lines(2)).unwrap();
    }
    let req = ExploreRequest {
        read_files: paths.clone(),
        ..Default::default()
    };
    let first = f.request("long", req.clone()).await;
    assert_eq!(slices(&first).len(), 30);
    let limited = f
        .request(
            "long",
            ExploreRequest {
                max_inline_bytes: Some(2048),
                ..req.clone()
            },
        )
        .await;
    let actual = render_explore_mcp_text(&limited);
    assert!(actual.len() <= 2048, "{} bytes", actual.len());
    assert!(!slices(&limited).is_empty());
    assert!(slices(&limited).iter().all(|s| s.cache_hit));
    let next = f.request("long", req).await;
    assert_eq!(slices(&next).len(), 30);
    for s in slices(&next) {
        assert_ne!(
            s.cache_hit,
            slices(&limited).iter().any(|seen| seen.path == s.path)
        );
    }
    f.engine.shutdown().await;
}

#[tokio::test]
async fn a_disappearing_file_does_not_cancel_pending_line_removal() {
    let source = lines(48);
    let f = Fixture::new(&source);
    let path = f.dir.path().join("sample.rs");
    let read = f.read("replaced", "sample.rs:1-48").await;
    std::fs::remove_file(&path).unwrap();
    f.engine.reconcile_delivered_slice_spans(
        f.dir.path(),
        "replaced",
        slices(&read),
        &[("sample.rs".into(), 1, 16), ("sample.rs".into(), 33, 48)],
    );
    std::fs::write(&path, &source).unwrap();
    let middle = f.read("replaced", "sample.rs:17-32").await;
    assert!(assert_source(&middle).content.contains("line 0025"));
    let first = f.read("replaced", "sample.rs:1-16").await;
    assert!(slices(&first)[0].cache_hit);
    f.engine.shutdown().await;
}

#[test]
fn dropped_ranges_do_not_wrap_after_the_last_representable_line() {
    let path = "sample.rs".to_string();
    let fetched = [FileSliceResult {
        path: path.clone(),
        start_line: 1,
        end_line: usize::MAX,
        total_lines: usize::MAX,
        cache_hit: false,
        saved_bytes: 0,
        content: String::new(),
        rev: None,
        scope: None,
    }];
    let delivered = [(path.clone(), 42, usize::MAX), (path.clone(), 1, 27)];
    assert_eq!(
        OlemEngine::compute_dropped_slice_spans(&fetched, &delivered),
        [(path, 28, 41)]
    );
}
