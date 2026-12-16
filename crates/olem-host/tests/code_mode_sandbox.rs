use olem_host::{DaemonClient, DaemonServer, OlemEngine};
use olem_proto::{
    CodeModeRequest, CodeModeStatus, DaemonRequest, DaemonResponse, ExploreQuery, ExploreRequest,
    IpcStream,
};
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::tempdir;

#[tokio::test]
async fn dual_tier_quotas_js_64mb_and_combined_128mb_with_separate_rss() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // 1. JS-only hits 64 MB sub-quota cleanly (separate from 128 MB combined managed quota!)
    let js_oom = olem_sandbox::run_code_mode(
        root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.to_path_buf()),
            code: r#"
                const chunks: Uint8Array[] = [];
                for (let i = 0; i < 200; i++) {
                    chunks.push(new Uint8Array(1024 * 1024));
                }
                return chunks.length;
            "#
            .to_string(),
            js_quota_bytes: Some(64 * 1024 * 1024),
            managed_quota_bytes: Some(128 * 1024 * 1024),
            coop_timeout_ms: Some(3000),
            kill_timeout_ms: Some(3500),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        js_oom.status,
        CodeModeStatus::JsQuotaExceeded,
        "expected JsQuotaExceeded at 64MB, got: {js_oom:?}"
    );
    assert!(
        js_oom.js_heap_peak_bytes <= 64 * 1024 * 1024
            && js_oom.js_heap_peak_bytes >= 32 * 1024 * 1024,
        "JS peak must enforce 64MB sub-quota, got {} bytes",
        js_oom.js_heap_peak_bytes
    );
    assert!(
        js_oom.rss_bytes > 0,
        "OS RSS must be reported separately from managed heap: {js_oom:?}"
    );

    // 2. Combined JS (~32 MB, under 64 MB JS sub-quota!) + native parse (~105 MB) hits 128 MB managed cap!
    unsafe {
        std::env::set_var("OLEM_SANDBOX_TEST_HOOKS", "1");
    }
    let combined_oom = olem_sandbox::run_code_mode(
        root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.to_path_buf()),
            code: r#"
                const jsChunks: Uint8Array[] = [];
                for (let i = 0; i < 32; i++) {
                    jsChunks.push(new Uint8Array(1024 * 1024));
                }
                // Retain native parses in Rust heap until combined JS + native exceeds 128 MB
                olem.retainNativeParse("export function demo(x: number): number { return x + 1; }", 110);
                return jsChunks.length;
            "#
            .to_string(),
            js_quota_bytes: Some(64 * 1024 * 1024),
            managed_quota_bytes: Some(128 * 1024 * 1024),
            coop_timeout_ms: Some(3000),
            kill_timeout_ms: Some(3500),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        combined_oom.status,
        CodeModeStatus::ManagedQuotaExceeded,
        "expected ManagedQuotaExceeded at 128MB combined JS+native, got: {combined_oom:?}"
    );
    assert!(
        combined_oom.js_heap_peak_bytes < 64 * 1024 * 1024,
        "JS heap must stay below 64MB sub-quota while combined hits 128MB: {combined_oom:?}"
    );
    assert!(
        combined_oom.managed_heap_peak_bytes >= 96 * 1024 * 1024,
        "managed heap peak should reflect combined JS + native usage: {combined_oom:?}"
    );
    assert!(combined_oom.rss_bytes > 0);

    // 3. Fresh context isolation + read-only SDK verification
    let r1 = olem_sandbox::run_code_mode(
        root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.to_path_buf()),
            code: r#"
                (globalThis as any).leakedSecret = 42;
                return {
                    hasEval: typeof (globalThis as any).eval !== "undefined",
                    hasProcess: typeof (globalThis as any).process !== "undefined",
                    olemFrozen: Object.isFrozen(olem),
                };
            "#
            .to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.status, CodeModeStatus::Ok, "{r1:?}");
    let v1: serde_json::Value = serde_json::from_str(&r1.output).unwrap();
    assert_eq!(v1["hasEval"], false);
    assert_eq!(v1["hasProcess"], false);
    assert_eq!(v1["olemFrozen"], true);

    let r2 = olem_sandbox::run_code_mode(
        root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.to_path_buf()),
            code: "return typeof (globalThis as any).leakedSecret;".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.status, CodeModeStatus::Ok);
    assert_eq!(r2.output, "undefined");
}

#[tokio::test]
async fn multistep_ts_sdk_and_output_budget() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("migrations")).unwrap();

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "T"])
        .current_dir(&root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "t@t"])
        .current_dir(&root)
        .status()
        .unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"cm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub mod dto;\npub mod svc;\n").unwrap();
    fs::write(
        root.join("src/dto.rs"),
        "pub fn price(x: i64) -> i64 {\n    if x < 0 { return 0; }\n    let out = x * 3;\n    out\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/svc.rs"),
        "use crate::dto::price;\npub fn quote(x: i64) -> i64 { price(x) + 1 }\n",
    )
    .unwrap();

    for i in 1..=3 {
        fs::write(root.join("migrations/prices.sql"), format!("-- v{i}\n")).unwrap();
        let mut s = fs::read_to_string(root.join("src/dto.rs")).unwrap();
        s.push_str(&format!("// rev {i}\n"));
        fs::write(root.join("src/dto.rs"), s).unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(&root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", &format!("v{i}")])
            .current_dir(&root)
            .status()
            .unwrap();
    }

    let engine = OlemEngine::open(&root).unwrap();
    // Seed a real spill in SQLite so `olem.querySpill` executes end-to-end!
    let spill = engine
        .store
        .spill_put(
            "test-spill",
            "line1 alpha\nline2 needle_token_777\nline3 omega\n",
        )
        .await
        .unwrap();

    let sock = dir.path().join("cm-daemon.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Warm child worker binary + parent daemon Explore/Impact code pages on freshly linked debug builds
    // before starting the timed 4000ms 7-step SDK execution budget.
    let warm = olem_sandbox::run_code_mode(
        &root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.clone()),
            code: "return 1;".to_string(),
            coop_timeout_ms: Some(15_000),
            kill_timeout_ms: Some(16_000),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(warm.status, CodeModeStatus::Ok);
    let _ = engine
        .impact(olem_proto::ImpactRequest {
            worktree_root: Some(root.clone()),
            symbols: vec!["price".into()],
            ..Default::default()
        })
        .await;
    let _ = DaemonClient::send(
        &sock,
        &DaemonRequest::Explore(ExploreRequest {
            worktree_root: Some(root.clone()),
            queries: vec![ExploreQuery::Lexical {
                pattern: "price".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(5),
            }],
            ..Default::default()
        }),
    )
    .await;

    let script = format!(
        r#"
        interface Summary {{
            exploreOk: boolean;
            astCount: number;
            outlineSyms: number;
            callerFiles: string[];
            sliceLines: number[];
            cochangeFiles: string[];
            spillHit: boolean;
        }}
        const exp = olem.explore({{ queries: [{{ kind: "lexical", pattern: "price" }}] }});
        const ast = olem.astSearch("pub fn $NAME($$$ARGS) -> i64 {{ $$$BODY }}", "rust");
        const out = olem.outline(["src/dto.rs"]);
        const imp = olem.callers("price");
        const sl = olem.slice("src/dto.rs", 4, "out");
        const cc = olem.cochange(["src/dto.rs"]);
        const sp = olem.querySpill("{}", "needle_token_777", 0, 5);
        const summary: Summary = {{
            exploreOk: exp.results.length === 1,
            astCount: ast.results[0].matches.length,
            outlineSyms: out.results[0].outlines[0].symbols.length,
            callerFiles: imp.inferred_edges.map((e: any) => e.from_file),
            sliceLines: sl.lines.map((l: any) => l.line),
            cochangeFiles: cc.map((c: any) => c.co_file),
            spillHit: JSON.stringify(sp).includes("needle_token_777"),
        }};
        return summary;
        "#,
        spill.spill_id
    );

    let resp = match DaemonClient::send(
        &sock,
        &DaemonRequest::CodeMode(CodeModeRequest {
            worktree_root: Some(root.clone()),
            code: script,
            coop_timeout_ms: Some(4000),
            kill_timeout_ms: Some(4500),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    {
        DaemonResponse::CodeMode { result: r } => r,
        other => panic!("expected CodeMode response, got {other:?}"),
    };

    assert_eq!(resp.status, CodeModeStatus::Ok, "{resp:?}");
    assert!(
        resp.sdk_calls >= 7,
        "expected >=7 SDK calls, got {}",
        resp.sdk_calls
    );
    let parsed: serde_json::Value = serde_json::from_str(&resp.output).unwrap();
    assert_eq!(parsed["exploreOk"], true);
    assert!(parsed["astCount"].as_u64().unwrap() >= 2);
    assert!(parsed["outlineSyms"].as_u64().unwrap() >= 1);
    assert!(
        parsed["callerFiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "src/svc.rs")
    );
    assert!(
        parsed["sliceLines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == 2)
    );
    assert!(
        parsed["cochangeFiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "migrations/prices.sql")
    );
    assert_eq!(parsed["spillHit"], true);

    // Output budget cap enforcement
    let capped = olem_sandbox::run_code_mode(
        &root,
        Some(&sock),
        None,
        CodeModeRequest {
            worktree_root: Some(root.clone()),
            code: "return 'A'.repeat(2000);".to_string(),
            max_output_bytes: Some(128),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(capped.status, CodeModeStatus::Ok);
    assert!(capped.truncated);
    assert!(capped.output.len() <= 128);

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn timeouts_500ms_coop_650ms_sigkill_under_700ms_and_daemon_scan_cancel() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("cancel-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    for i in 0..250 {
        fs::write(
            root.join(format!("src/f_{i:03}.rs")),
            format!(
                "pub fn scan_fn_{i}(v: i64) -> i64 {{ let s = \"{}\"; v + {i} }}\n",
                "payload_data_".repeat(40)
            ),
        )
        .unwrap();
    }

    // Warm OS dyld / binary signature pages once so timing measures worker execution cleanly
    let warm = olem_sandbox::run_code_mode(
        &root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.clone()),
            code: "return 1;".to_string(),
            coop_timeout_ms: Some(3000),
            kill_timeout_ms: Some(3500),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(warm.status, CodeModeStatus::Ok);

    // 1. 500 ms cooperative cancellation of infinite JS loop -> returns < 700 ms!
    let t_coop = Instant::now();
    let coop = olem_sandbox::run_code_mode(
        &root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.clone()),
            code: "let n = 0; while (true) { n++; }".to_string(),
            coop_timeout_ms: Some(500),
            kill_timeout_ms: Some(650),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let coop_wall_ms = t_coop.elapsed().as_millis();
    assert_eq!(
        coop.status,
        CodeModeStatus::TimedOutCooperative,
        "expected TimedOutCooperative, got: {coop:?}"
    );
    let max_wall_ms = if cfg!(windows) { 1500 } else { 700 };
    assert!(
        (480..max_wall_ms).contains(&coop_wall_ms),
        "cooperative timeout must complete in [480ms, {max_wall_ms}ms), got {coop_wall_ms}ms"
    );

    // 2. 650 ms hard SIGKILL on non-cooperative native stall -> caller receives result < 700 ms!
    unsafe {
        std::env::set_var("OLEM_SANDBOX_TEST_HOOKS", "1");
    }
    let t_kill = Instant::now();
    let killed = olem_sandbox::run_code_mode(
        &root,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(root.clone()),
            code: "(olem as any).__testNativeBlock(5000); return 1;".to_string(),
            coop_timeout_ms: Some(500),
            kill_timeout_ms: Some(650),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let kill_wall_ms = t_kill.elapsed().as_millis();
    assert_eq!(
        killed.status,
        CodeModeStatus::TimedOutKilled,
        "expected TimedOutKilled at 650ms, got: {killed:?}"
    );
    assert!(
        (630..max_wall_ms).contains(&kill_wall_ms),
        "SIGKILL timeout must return to caller in [630ms, {max_wall_ms}ms), got {kill_wall_ms}ms"
    );

    // 3. Daemon in-flight scan cancellation on worker/client UDS disconnect + immediate next-query recovery!
    let sock = dir.path().join("cancel-daemon.sock");
    let engine = OlemEngine::open(&root).unwrap();
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Fire a heavy 20-query batch over raw UDS and immediately drop the socket (simulating SIGKILLed worker!)
    {
        let mut raw_stream = IpcStream::connect(&sock).await.unwrap();
        let heavy_queries: Vec<ExploreQuery> = (0..20)
            .map(|q| ExploreQuery::Regex {
                pattern: format!(r"scan_fn_\d+.*payload_data_{q}?"),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(50),
            })
            .collect();
        let payload = serde_json::to_vec(&DaemonRequest::Explore(ExploreRequest {
            worktree_root: Some(root.clone()),
            queries: heavy_queries,
            ..Default::default()
        }))
        .unwrap();
        olem_proto::write_ipc_frame_async(
            &mut raw_stream,
            &payload,
            olem_proto::MAX_IPC_REQUEST_BYTES,
        )
        .await
        .unwrap();
        // Drop immediately without waiting for reply -> kernel sends EOF to daemon `reader.fill_buf()`!
    }

    // Wait briefly for in-flight scan to wind down cleanly (0 active scans)
    for _ in 0..50 {
        if engine.active_explore_scans() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        engine.active_explore_scans(),
        0,
        "in-flight daemon scan must terminate after worker disconnect"
    );

    // Immediately execute next daemon query and verify clean normal response!
    let next_resp = DaemonClient::send(
        &sock,
        &DaemonRequest::Explore(ExploreRequest {
            worktree_root: Some(root.clone()),
            queries: vec![ExploreQuery::Lexical {
                pattern: "scan_fn_123".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(5),
            }],
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    match next_resp {
        DaemonResponse::Explore(er) => {
            assert_eq!(er.results.len(), 1);
        }
        other => panic!("expected clean next Explore response after cancel, got {other:?}"),
    }

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}
