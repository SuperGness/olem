#[path = "../../test-support/cache.rs"]
mod test_cache;

#[path = "../../test-support/process.rs"]
mod isolated;
use isolated::rerun_with_env;

#[path = "../../test-support/project.rs"]
mod test_project;
use test_project::write_file;

mod common;

use common::{git, start_daemon, stop_daemon};
use olem_host::{DaemonClient, OlemEngine};
use olem_proto::{
    CodeModeRequest, CodeModeResponse, CodeModeStatus, DaemonRequest, DaemonResponse, ExploreQuery,
    ExploreRequest, IpcStream,
};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::tempdir;

// libtest runs cases in one process. Match the suite's nextest and Olem isolation
// so unrelated cases cannot exhaust the shared worker pool or skew deadlines.
static WORKER_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn deadlines(cooperative_ms: u64, kill_ms: u64) -> CodeModeRequest {
    CodeModeRequest {
        coop_timeout_ms: Some(cooperative_ms),
        kill_timeout_ms: Some(kill_ms),
        ..Default::default()
    }
}

async fn local_worker(root: &Path, code: &str, options: CodeModeRequest) -> CodeModeResponse {
    let request = CodeModeRequest {
        worktree_root: Some(root.to_owned()),
        code: code.to_owned(),
        ..options
    };
    olem_sandbox::run_code_mode(root, None, None, request)
        .await
        .unwrap()
}

async fn search(socket: &Path, root: &Path, pattern: &str) -> DaemonResponse {
    let query = ExploreQuery::Lexical {
        pattern: pattern.into(),
        path: None,
        glob: None,
        case_sensitive: Some(true),
        word: None,
        output_mode: None,
        max_results: Some(5),
    };
    let request = ExploreRequest {
        worktree_root: Some(root.to_owned()),
        queries: vec![query],
        ..Default::default()
    };
    DaemonClient::send(socket, &DaemonRequest::Explore(request))
        .await
        .unwrap()
}

#[tokio::test]
async fn standalone_worker_can_read_git_status_and_check_diffs() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    assert!(git(&root, &["init", "-q"]).success());
    write_file(root.join("source.ts"), "export const value = 1;\n");
    let r = local_worker(
        &root,
        r#"return olem.explore({queries:[
        {kind:'git', args:'status --short -- source.ts'}, {kind:'git', args:'diff --check'}
    ]}).results.map(r => r.output);"#,
        CodeModeRequest::default(),
    )
    .await;
    assert_eq!(r.status, CodeModeStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{r:?}");
    let output: Vec<String> = serde_json::from_str(&r.output).unwrap();
    assert!(output[0].contains("source.ts"), "{r:?}");
    assert_eq!(output[1].trim(), "");
}

#[tokio::test]
async fn standalone_worker_preserves_git_batches_larger_than_the_windows_job_limit() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    assert!(git(&root, &["init", "-q"]).success());
    // Keep Git from consulting the user's ignore file outside the worker's read scope.
    assert!(git(&root, &["config", "core.excludesFile", ".git/info/exclude"]).success());
    for i in 0..6 {
        write_file(
            root.join(format!("item-{i}.ts")),
            "export const value = 1;\n",
        );
    }
    let response = local_worker(
        &root,
        r#"const queries = Array.from({length: 6}, (_, i) => ({
            kind: 'git', args: `status --short -- item-${i}.ts`
        }));
        queries.splice(2, 0, {kind: 'files', pattern: 'item-3.ts'});
        return olem.explore({queries}).results.map(r => r.output ?? r.total_matches);"#,
        CodeModeRequest::default(),
    )
    .await;
    assert_eq!(response.status, CodeModeStatus::Ok, "{response:?}");
    assert!(response.warnings.is_empty(), "{response:?}");
    let output: Vec<serde_json::Value> = serde_json::from_str(&response.output).unwrap();
    assert_eq!(output.len(), 7);
    assert_eq!(output[2], 1);
    for i in 0..6 {
        let position = i + usize::from(i >= 2);
        assert_eq!(
            output[position].as_str().unwrap().trim(),
            format!("?? item-{i}.ts")
        );
    }
}

#[tokio::test]
async fn code_mode_keeps_query_errors_even_when_scripts_project_them_away() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(root.join("auth.ts"), "login(user);\n");
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let socket = root.join("warnings.sock");
    let task = start_daemon(engine.clone(), &socket, 30).await;
    let code = r#"const r = olem.explore({queries:[{kind:'regex',pattern:'login\('}, {kind:'regex',pattern:String.raw`login\(`}], read_files:['absent.ts']});
        return r.results.map(x=>x.total_matches);"#;
    for backend in [None, Some(socket.as_path())] {
        let r = engine
            .code_mode(
                CodeModeRequest {
                    code: code.into(),
                    ..Default::default()
                },
                backend,
            )
            .await
            .unwrap();
        assert_eq!(r.status, CodeModeStatus::Ok, "{r:?}");
        assert_eq!(r.output, "[null,1,null]", "{r:?}");
        assert!(r.warnings.iter().any(|w| w.contains("String.raw")), "{r:?}");
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("q#0") && w.contains("unclosed")),
            "{r:?}"
        );
        assert!(r.warnings.iter().any(|w| w.contains("absent.ts")), "{r:?}");
    }
    stop_daemon(&socket, task).await;
}

#[tokio::test]
async fn code_mode_reads_always_return_source_after_truncation() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(root.join("first.txt"), &"first ".repeat(100));
    let expected = "second line of source.".repeat(12);
    write_file(root.join("second.txt"), &expected);
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let socket = root.join("reads.sock");
    let task = start_daemon(engine.clone(), &socket, 30).await;
    let first = engine
        .code_mode(
            CodeModeRequest {
                code: "return ['first.txt','second.txt'].map(f => olem.read(f+'?full').results[0].slices[0].content).join('');".into(),
                max_output_bytes: Some(64),
                ..Default::default()
            },
            Some(&socket),
        )
        .await
        .unwrap();
    let second = engine
        .code_mode(
            CodeModeRequest {
                code: r#"
                    const one = olem.read('second.txt?full').results[0].slices[0];
                    const batch = olem.explore({read_files:['second.txt','second.txt:1-1']});
                    return [one, ...batch.results[0].slices].map(s => s.content);
                "#
                .into(),
                ..Default::default()
            },
            Some(&socket),
        )
        .await
        .unwrap();
    stop_daemon(&socket, task).await;
    assert_eq!(first.status, CodeModeStatus::Ok, "{first:?}");
    assert!(
        first.truncated && !first.output.contains("second"),
        "{first:?}"
    );
    assert_eq!(second.status, CodeModeStatus::Ok, "{second:?}");
    let contents: Vec<String> = serde_json::from_str(&second.output).unwrap();
    assert_eq!(contents, vec![format!("1|{expected}"); 3]);
}

#[tokio::test]
async fn issue5_thinkphp_app_propagates_class_tokens_to_all_four_direct_calls() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("composer.json"),
        r#"{"autoload":{"psr-4":{"app\\":"app/"}}}"#,
    );
    write_file(
        root.join("app/service/OrderService.php"),
        r#"<?php
namespace app\service;

final class OrderService
{
    public function __construct(private string $channel = 'default') {}

    public function create(): string
    {
        return $this->channel;
    }
}
"#,
    );
    write_file(
        root.join("app/controller/OrderController.php"),
        r#"<?php
namespace app\controller;

use app\service\OrderService;

final class OrderController
{
    public function chained(): string
    {
        return app(OrderService::class)->create();
    }

    public function assigned(): string
    {
        $service = app(OrderService::class);
        return $service->create();
    }

    public function withArguments(): string
    {
        $service = app(OrderService::class, ['channel' => 'web'], true);
        return $service->create();
    }

    public function injected(OrderService $service): string
    {
        return $service->create();
    }
}
"#,
    );
    let script = r#"
        const options = {depth:1,compact:true,includeTests:false,includeReferences:false,includeSource:false};
        const target = "OrderService::create";
        const up = olem.callers(target,options);
        const down = ["chained","assigned","withArguments","injected"].map(method =>
            olem.callees("OrderController::" + method,options).edges.filter(e => e.to[0] === target));
        return {up,down};
    "#;
    let local = local_worker(&root, script, deadlines(12_000, 13_000)).await;
    assert_eq!(local.status, CodeModeStatus::Ok, "{local:?}");
    let result: serde_json::Value = serde_json::from_str(&local.output).unwrap();
    let analysis = &result["up"]["analysis"];
    assert_eq!(analysis["inferred_calls"], 4, "{result}");
    assert_eq!(analysis["exact_calls"], 0);
    assert_eq!(analysis["unresolved_candidates"], 0);
    assert_eq!(analysis["scan_complete"], true);
    assert_eq!(analysis["truncated"], false);
    let edges = result["up"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 4);
    for (i, (method, line)) in [
        ("chained", 10),
        ("assigned", 16),
        ("withArguments", 22),
        ("injected", 27),
    ]
    .into_iter()
    .enumerate()
    {
        let edge = &edges[i];
        assert_eq!(edge["hop"], 1);
        assert_eq!(edge["source"], "syntax_inferred");
        assert_eq!(
            edge["from"],
            serde_json::json!([
                format!("OrderController::{method}"),
                "app/controller/OrderController.php",
                line
            ])
        );
        assert_eq!(
            edge["to"],
            serde_json::json!(["OrderService::create", "app/service/OrderService.php", 8])
        );
        assert_eq!(result["down"][i], serde_json::json!([edge]));
    }

    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let sock = root.join("php.sock");
    let task = start_daemon(engine.clone(), &sock, 30).await;
    let remote = engine
        .code_mode(
            CodeModeRequest {
                worktree_root: Some(root.clone()),
                code: script.into(),
                ..deadlines(12_000, 13_000)
            },
            Some(&sock),
        )
        .await
        .unwrap();
    stop_daemon(&sock, task).await;
    assert_eq!(remote.status, CodeModeStatus::Ok, "{remote:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&remote.output).unwrap(),
        result
    );
}

#[tokio::test]
async fn issue5_ambiguous_routes_stop_and_source_is_redacted_before_script_access() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let secret = format!("ghp_{}", "a1B2c3D4e5F6".repeat(3));
    write_file(root.join("client.ts"), format!(
        "export function submit() {{ return fetch('/list'); }}\nexport function load() {{ submit(); const token = '{secret}'; }}\n"
    ).as_str());
    for name in ["one", "two"] {
        write_file(
            root.join(format!("{name}.py")),
            format!("@app.get('/list')\ndef {name}():\n    return 1\n").as_str(),
        );
    }
    let script = r#"
        const query = olem.callees("submit",{includeContracts:true});
        const callers = olem.callers("submit",{includeSource:true});
        const source = callers.edges[0].source_line;
        return [query.analysis.contract_links || 0,query.analysis.scan_complete,
            query.analysis.unresolved_reasons, query.candidates.filter(e=>e.detail.startsWith('contract:')).length,
            source.includes("submit()"),source.includes("a1B2c3D4")];
    "#;
    let result = local_worker(&root, script, deadlines(12_000, 13_000)).await;
    assert_eq!(result.status, CodeModeStatus::Ok, "{result:?}");
    let data: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(
        data,
        serde_json::json!([0, false, ["ambiguous_contract"], 2, true, false])
    );
}

#[tokio::test]
async fn issue5_call_reports_and_http_links_match_in_both_backends() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("client.ts"),
        "export function submit() { return fetch('/orders/42'); }\nexport function checkout() { return submit(); }\n",
    );
    write_file(
        root.join("orders.py"),
        "@app.get('/orders/{id}')\ndef read_order(id):\n    return load(id)\n\ndef load(id):\n    return id\n",
    );
    write_file(root.join("a.test.ts"), "// submit and checkout\n");
    write_file(
        root.join("z.test.ts"),
        "import {submit} from './client';\nexport function directTest() { submit(); }\n",
    );
    write_file(
        root.join("b.test.ts"),
        "import {checkout} from './client';\nexport function indirectTest() { checkout(); }\n",
    );
    let script = r#"
        const options={depth:2,includeTests:false};
        const short=olem.callers('submit',{...options,compact:true});
        const full=olem.callers('submit',{...options,format:'detailed'});
        const path=olem.callPath({from:'checkout',to:'load',includeContracts:true});
        const local=olem.callPath({from:'checkout',to:'load'});
        const tests=olem.tests('submit',{expand:true});
        const examples=olem.callers({symbols:['checkout','submit']}).call_paths;
        const hidden=olem.tests('submit',{limit:0});
        const initial=olem.changes({paths:['client.ts'], include:['calls']});
        const diff=olem.changes({since:initial.revision});
        return {short,full,path,local,tests,examples,hidden, diff:[diff.added,diff.removed,diff.changed], kinds:initial.items.map(x=>x.kind)};
    "#;
    let local = local_worker(&root, script, deadlines(12_000, 13_000)).await;
    assert_eq!(local.status, CodeModeStatus::Ok, "{local:?}");
    let result: serde_json::Value = serde_json::from_str(&local.output).unwrap();
    let short = &result["short"];
    let full = &result["full"];
    assert_eq!(short["edges"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(short["edges"][0]["from"][0], "checkout");
    assert_eq!(short["analysis"], full["analysis"]);
    assert!(
        full["edges"][0]["source_line"]
            .as_str()
            .unwrap()
            .contains("return submit()")
    );
    assert!(short.to_string().len() < full.to_string().len());
    assert_eq!(result["path"]["path_found"], true, "{result}");
    assert_ne!(result["local"]["path_found"], true);
    assert_eq!(result["path"]["analysis"]["contract_links"], 1);
    assert_eq!(result["path"]["edges"][1]["kind"], "references");
    assert_eq!(result["tests"]["tests"][0]["path"], "z.test.ts", "{result}");
    assert_eq!(result["tests"]["tests"][0]["rank"], "direct");
    assert_eq!(result["tests"]["tests"][1]["rank"], "indirect");
    assert_eq!(result["tests"]["total"], 2);
    assert_eq!(result["tests"]["test_search"]["max_caller_hops"], 2);
    assert_eq!(result["tests"]["test_search"]["coverage_measured"], false);
    assert_eq!(
        result["hidden"]["test_search"]["status"],
        "candidates_hidden"
    );
    assert_eq!(result["hidden"]["omitted_by_limit"], 2);
    assert_eq!(result["examples"][0][0]["from_symbol"], "checkout");
    assert_eq!(result["examples"][0][0]["to_symbol"], "submit");
    assert_eq!(result["diff"], serde_json::json!([[], [], []]));
    assert_eq!(result["kinds"], serde_json::json!(["calls"]));
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let sock = root.join("issue5.sock");
    let task = start_daemon(engine.clone(), &sock, 30).await;
    let remote = engine
        .code_mode(
            CodeModeRequest {
                worktree_root: Some(root.clone()),
                code: script.into(),
                ..deadlines(12_000, 13_000)
            },
            Some(&sock),
        )
        .await
        .unwrap();
    stop_daemon(&sock, task).await;
    assert_eq!(remote.status, CodeModeStatus::Ok, "{remote:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&remote.output).unwrap(),
        result
    );
}

#[tokio::test]
async fn index_warnings_follow_the_files_visited_by_the_query_in_both_backends() {
    let _guard = WORKER_TEST.lock().await;
    use olem_graph::scip_wire::{ScipDocument, ScipIndex, encode_scip_index};
    use std::time::SystemTime;

    if rerun_with_env(
        index_warnings_follow_the_files_visited_by_the_query_in_both_backends,
        &[("OLEM_DISABLE_FSWATCH", Some("1"))],
    )
    .await
    {
        return;
    }
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("start.ts"),
        "import {middle} from './mid';\nexport function start() { return middle(); }\n",
    );
    write_file(
        root.join("mid.ts"),
        "export function middle() { return 1; }\n",
    );
    write_file(
        root.join("end.ts"),
        "export function finish() { return 2; }\n",
    );
    let index = root.join("index.scip");
    fs::write(
        &index,
        encode_scip_index(&ScipIndex {
            documents: ["mid.ts", "elsewhere.ts"]
                .map(|file| ScipDocument {
                    relative_path: file.into(),
                    language: "typescript".into(),
                    ..Default::default()
                })
                .into(),
        }),
    )
    .unwrap();
    fs::File::options()
        .write(true)
        .open(index)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    let script = r#"
        const miss = olem.callPath({from:'start',to:'finish',depth:4});
        const hit = olem.callPath({from:'start',to:'middle',depth:4});
        const other = olem.callees('finish');
        const tests = olem.tests('middle');
        const missing = olem.tests({paths:['gone.ts']});
        return {miss,hit,other,tests,missing};
    "#;
    let local = local_worker(&root, script, deadlines(12_000, 13_000)).await;
    assert_eq!(local.status, CodeModeStatus::Ok, "{local:?}");
    let data: serde_json::Value = serde_json::from_str(&local.output).unwrap();
    let expected = serde_json::json!({"scip_stale_count":1, "scip_stale_files":["mid.ts"], "scip_stale_elsewhere":1, "watcher":"disabled"});
    for key in ["miss", "hit", "tests"] {
        assert_eq!(
            data[key]["analysis"]["index_status"], expected,
            "{key} {}",
            data[key]
        );
        assert_eq!(data[key]["analysis"]["scan_complete"], false);
    }
    assert!(data["miss"].get("path_found").is_none());
    assert_eq!(data["hit"]["path_found"], true);
    assert_eq!(data["tests"]["test_search"]["complete"], false);
    assert_eq!(data["missing"]["test_search"]["status"], "inconclusive");
    assert_eq!(
        data["missing"]["analysis"]["unresolved_reasons"],
        serde_json::json!(["path_not_found"])
    );
    assert_eq!(
        data["other"]["analysis"]["index_status"],
        serde_json::json!({"scip_stale_elsewhere":2, "watcher":"disabled"})
    );
    assert_eq!(data["other"]["analysis"]["scan_complete"], true);
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let sock = root.join("fresh.sock");
    let task = start_daemon(engine.clone(), &sock, 30).await;
    let remote = engine
        .code_mode(
            CodeModeRequest {
                worktree_root: Some(root.clone()),
                code: script.into(),
                ..deadlines(12_000, 13_000)
            },
            Some(&sock),
        )
        .await
        .unwrap();
    stop_daemon(&sock, task).await;
    assert_eq!(remote.status, CodeModeStatus::Ok, "{remote:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&remote.output).unwrap(),
        data
    );
}

#[tokio::test]
async fn call_sdk_cursors_work_across_workers_and_daemon_requests() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("flow.ts"),
        "export function left() {}\nexport function right() {}\n\
         export function middle() { left(); right(); }\n\
         export function first() { middle(); }\nexport function second() { middle(); }\n",
    );
    let first = r#"
        return ['callers','callees','callChain'].map(method => {
            const p = olem[method]('middle', {limit:1, compact:true, includeTotal:true});
            return [p.edges[0].from[0], p.edges[0].to[0], p.returned, p.total, p.has_more, p.next_cursor];
        });
    "#;
    let second = r#"
        return ['callers','callees','callChain'].map((method,i) => {
            const p = olem[method]('middle', {cursor:previous[i][5]});
            return [p.edges.map(e=>[e.from_symbol,e.to_symbol]), p.has_more, 'next_cursor' in p];
        });
    "#;
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let sock = root.join("pages.sock");
    let task = start_daemon(engine.clone(), &sock, 30).await;
    for socket in [None, Some(sock.as_path())] {
        let run = async |code: String| {
            let response = engine
                .code_mode(
                    CodeModeRequest {
                        worktree_root: Some(root.clone()),
                        code,
                        ..deadlines(12_000, 13_000)
                    },
                    socket,
                )
                .await
                .unwrap();
            assert_eq!(response.status, CodeModeStatus::Ok, "{response:?}");
            serde_json::from_str::<serde_json::Value>(&response.output).unwrap()
        };
        let previous = run(first.into()).await;
        for (i, (from, to, total)) in [
            ("first", "middle", 2),
            ("middle", "left", 2),
            ("first", "middle", 4),
        ]
        .into_iter()
        .enumerate()
        {
            let row = previous[i].as_array().unwrap();
            assert_eq!(
                row[..5],
                *serde_json::json!([from, to, 1, total, true])
                    .as_array()
                    .unwrap()
            );
            assert!(row[5].is_string());
        }
        let next = run(format!("const previous = {previous}; {second}")).await;
        assert_eq!(
            next,
            serde_json::json!([
                [[["second", "middle"]], false, false],
                [[["middle", "right"]], false, false],
                [
                    [
                        ["second", "middle"],
                        ["middle", "left"],
                        ["middle", "right"]
                    ],
                    false,
                    false
                ]
            ])
        );
    }
    stop_daemon(&sock, task).await;
}

#[tokio::test]
async fn call_sdk_mcp_resumes_at_the_last_delivered_edge_and_rejects_stale_pages() {
    use serde_json::{Value, json};
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let path = root.join("flow.ts");
    let mut source = String::from("export function pay() {}\n");
    for line in 2..=609 {
        source.push_str(&format!("export function caller{line}() {{ pay(); }}\n"));
    }
    fs::write(&path, &source).unwrap();
    let server = olem_host::OlemMcpServer::direct(OlemEngine::open(&root).unwrap());
    let mut request = json!({"symbols":["pay"], "calls":{"limit":512, "include_total":true}});
    let mut lines = Vec::new();
    loop {
        let raw = server
            .invoke_tool_json("olem_impact", request.clone())
            .await
            .unwrap();
        let page: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(page["total"], 608);
        let edges = page["edges"].as_array().unwrap();
        assert!(!edges.is_empty() && edges.len() < 512);
        assert_eq!(page["returned"], edges.len());
        lines.extend(edges.iter().map(|e| e["from_line"].as_u64().unwrap()));
        assert!(lines.len() <= 608);
        if page["has_more"] == false {
            break;
        }
        request["calls"]["cursor"] = page["next_cursor"].clone();
    }
    assert!(lines.into_iter().eq(2..=609));
    fs::write(&path, source.replace("caller2()", "changedCaller()")).unwrap();
    let err = server
        .invoke_tool_json("olem_impact", request)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("stale call cursor"), "{err}");
}

#[tokio::test]
async fn call_sdk_direct_return_respects_the_host_envelope() {
    let _guard = WORKER_TEST.lock().await;
    use serde_json::{Value, json};
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let mut source = String::from("export function pay() {}\n");
    for line in 2..=101 {
        source.push_str(&format!("export function caller{line}() {{ pay(); }}\n"));
    }
    fs::write(root.join("pay.ts"), source).unwrap();
    let server = olem_host::OlemMcpServer::direct_with_options(
        OlemEngine::open(&root).unwrap(),
        olem_proto::OlemMode::Full,
        olem_proto::HostKind::Dsh,
    );
    let mut cursor = Value::Null;
    let mut expected = 2;
    loop {
        let code =
            format!("return olem.callers('pay', {{limit:100,compact:true,cursor:{cursor}}})");
        let raw = server
            .invoke_tool_json(
                "olem_code_mode",
                json!({"code":code,"max_output_bytes":30000}),
            )
            .await
            .unwrap();
        assert!(raw.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
        let response: CodeModeResponse = serde_json::from_str(&raw).unwrap();
        assert!(!response.truncated, "{response:?}");
        let page: Value = serde_json::from_str(&response.output).unwrap();
        let rows = page["edges"].as_array().unwrap();
        assert_eq!(page["returned"], rows.len());
        assert!(!rows.is_empty() && rows.len() < 100);
        for item in rows {
            assert_eq!(item["from"][2], expected);
            expected += 1;
        }
        if page["has_more"] == false {
            break;
        }
        cursor = page["next_cursor"].clone();
        assert!(cursor.is_string());
    }
    assert_eq!(expected, 102);
}

#[tokio::test]
async fn call_sdk_resolves_directed_paths_and_disambiguates_identical_method_names() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    write_file(
        root.join("payments.ts"),
        "export class PaymentService { pay() {} unused() {} }\n",
    );
    write_file(
        root.join("orders.ts"),
        r#"
        import { PaymentService } from './payments';
        export class Online {
            constructor(private payment: PaymentService) {}
            create() { this.payment.pay(); }
            submit() { this.create(); }
        }
        class Offline {
            create() {}
            archive() { this.create(); }
        }
        export function entry(service: Online) { service.submit(); }
    "#,
    );
    let code = r#"
        const path=olem.callPath({from:"entry", to:"PaymentService.pay"});
        const short=olem.callChain("create",{direction:"callers"});
        const online=short.analysis.targets[0].candidates.find(c=>c.symbol==="Online.create");
        const scoped=olem.callers("PaymentService.pay",{file:"orders.ts"});
        const up=olem.callers("PaymentService.pay",{depth:3, includeTests:false});
        const all=olem.callers("PaymentService.pay");
        return [
          path.path_found,path.edges.map(e=>e.from_symbol),
          short.analysis.targets[0].status, short.edges.length,
          olem.callees({symbolId:online.id}).edges.map(e=>e.to_symbol),
          scoped.inferred_edges.length,up.edges.map(e=>e.from_symbol),
          all.inferred_edges.filter(e=>e.kind==="calls").map(e=>e.from_symbol).sort(),
          olem.callers("PaymentService.unused").analysis.targets[0].status,
          olem.callers("PaymentService.missing").analysis.targets[0].status
        ];
    "#;
    let expected = serde_json::json!([
        true,
        ["entry", "Online.submit", "Online.create"],
        "ambiguous",
        0,
        ["PaymentService.pay"],
        0,
        ["Online.create", "Online.submit", "entry"],
        ["Online.create", "Online.submit"],
        "found",
        "not_found"
    ]);
    let local = local_worker(&root, code, deadlines(12_000, 13_000)).await;
    assert_eq!(local.status, CodeModeStatus::Ok, "{local:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&local.output).unwrap(),
        expected
    );
    let engine = OlemEngine::open_with_db(&root, root.join("index.sqlite")).unwrap();
    let sock = root.join("queries.sock");
    let task = start_daemon(engine.clone(), &sock, 30).await;
    let remote = engine
        .code_mode(
            CodeModeRequest {
                worktree_root: Some(root.clone()),
                code: code.into(),
                ..deadlines(12_000, 13_000)
            },
            Some(&sock),
        )
        .await
        .unwrap();
    stop_daemon(&sock, task).await;
    assert_eq!(remote.status, CodeModeStatus::Ok, "{remote:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&remote.output).unwrap(),
        expected
    );
}

#[tokio::test]
async fn dual_tier_quotas_js_64mb_and_combined_128mb_with_separate_rss() {
    let _guard = WORKER_TEST.lock().await;
    if rerun_with_env(
        dual_tier_quotas_js_64mb_and_combined_128mb_with_separate_rss,
        &[("OLEM_SANDBOX_TEST_HOOKS", Some("1"))],
    )
    .await
    {
        return;
    }
    let dir = tempdir().unwrap();
    let root = dir.path();

    // 1. JS-only hits 64 MB sub-quota cleanly (separate from 128 MB combined managed quota!)
    let quotas = CodeModeRequest {
        js_quota_bytes: Some(64 * 1024 * 1024),
        managed_quota_bytes: Some(128 * 1024 * 1024),
        ..deadlines(3000, 3500)
    };
    let js_oom = local_worker(
        root,
        r#"
                const chunks: Uint8Array[] = [];
                for (let i = 0; i < 200; i++) {
                    chunks.push(new Uint8Array(1024 * 1024));
                }
                return chunks.length;
            "#,
        quotas.clone(),
    )
    .await;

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
    let combined_oom = local_worker(root, r#"
                const jsChunks: Uint8Array[] = [];
                for (let i = 0; i < 32; i++) {
                    jsChunks.push(new Uint8Array(1024 * 1024));
                }
                // Retain native parses in Rust heap until combined JS + native exceeds 128 MB
                olem.retainNativeParse("export function demo(x: number): number { return x + 1; }", 110);
                return jsChunks.length;
            "#, quotas).await;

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
    let r1 = local_worker(
        root,
        r#"
                (globalThis as any).leakedSecret = 42;
                return {
                    hasEval: typeof (globalThis as any).eval !== "undefined",
                    hasProcess: typeof (globalThis as any).process !== "undefined",
                    olemFrozen: Object.isFrozen(olem),
                };
            "#,
        CodeModeRequest::default(),
    )
    .await;
    assert_eq!(r1.status, CodeModeStatus::Ok, "{r1:?}");
    let v1: serde_json::Value = serde_json::from_str(&r1.output).unwrap();
    assert_eq!(v1["hasEval"], false);
    assert_eq!(v1["hasProcess"], false);
    assert_eq!(v1["olemFrozen"], true);

    let r2 = local_worker(
        root,
        "return typeof (globalThis as any).leakedSecret;",
        CodeModeRequest::default(),
    )
    .await;
    assert_eq!(r2.status, CodeModeStatus::Ok);
    assert_eq!(r2.output, "undefined");
}

#[tokio::test]
async fn multistep_ts_sdk_and_output_budget() {
    let _guard = WORKER_TEST.lock().await;
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("migrations")).unwrap();

    assert!(git(&root, &["init", "-q"]).success());
    assert!(git(&root, &["config", "user.name", "T"]).success());
    assert!(git(&root, &["config", "user.email", "t@t"]).success());

    write_file(
        root.join("Cargo.toml"),
        "[package]\nname = \"cm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(root.join("src/lib.rs"), "pub mod dto;\npub mod svc;\n");
    write_file(
        root.join("src/dto.rs"),
        "pub fn price(x: i64) -> i64 {\n    if x < 0 { return 0; }\n    let out = x * 3;\n    out\n}\n",
    );
    write_file(
        root.join("src/svc.rs"),
        "use crate::dto::price;\npub fn quote(x: i64) -> i64 { price(x) + 1 }\n",
    );

    for i in 1..=3 {
        fs::write(root.join("migrations/prices.sql"), format!("-- v{i}\n")).unwrap();
        let mut s = fs::read_to_string(root.join("src/dto.rs")).unwrap();
        s.push_str(&format!("// rev {i}\n"));
        fs::write(root.join("src/dto.rs"), s).unwrap();
        assert!(git(&root, &["add", "."]).success());
        assert!(git(&root, &["commit", "-q", "-m", &format!("v{i}")]).success());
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
    let srv_handle = start_daemon(engine.clone(), &sock, 10).await;

    // Warm child worker binary + parent daemon Explore/Impact code pages on freshly linked debug builds
    // before starting the timed 4000ms 7-step SDK execution budget.
    let warm = local_worker(&root, "return 1;", deadlines(15_000, 16_000)).await;
    assert_eq!(warm.status, CodeModeStatus::Ok);
    engine
        .impact(olem_proto::ImpactRequest {
            worktree_root: Some(root.clone()),
            symbols: vec!["price".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let warmup = search(&sock, &root, "price").await;
    assert!(matches!(warmup, DaemonResponse::Explore(_)), "{warmup:?}");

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

    // Both SDK entry points can read the same page. Only the script's summary
    // is displayed, so none of these internal reads are billable spill pages.
    let inspect = format!(
        r#"
        const page = olem.querySpill("{0}", "needle_token_777", 0, 1);
        let missingThrew = false;
        try {{
            olem.querySpill("missing_spill_id", null, 0, 1);
        }} catch (_err) {{
            missingThrew = String(_err).includes("unknown spill_id");
        }}
        const items = olem.explore({{queries: [
            {{kind: "lexical", pattern: "price"}},
            {{kind: "outline", paths: ["src/dto.rs"]}},
            {{kind: "spill", spill_id: "{0}", query: "needle_token_777", limit: 1}},
            {{kind: "spill", spill_id: "missing"}},
            {{kind: "spill", spill_id: "{0}", offset: 1, limit: 1}}
        ]}}).results;
        return [
            page.spill_id === "{0}" && Array.isArray(page.chunks) && page.chunks[0].content.includes("needle_token_777"),
            missingThrew,
            items[0].query_index,
            items[1].chunks[0].content.includes("needle_token_777"),
            items[2].query_index,
            items[3].chunks.length,
            items[4].outlines[0].path
        ];
        "#,
        spill.spill_id
    );
    for socket in [None, Some(sock.as_path())] {
        let response = olem_sandbox::run_code_mode(
            &root,
            socket,
            Some(engine.store.db_path()),
            CodeModeRequest {
                worktree_root: Some(root.clone()),
                code: inspect.clone(),
                ..deadlines(4000, 4500)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            response.status,
            CodeModeStatus::Ok,
            "{socket:?}: {response:?}"
        );
        assert_eq!(response.sdk_calls, 3);
        let summary: serde_json::Value = serde_json::from_str(&response.output).unwrap();
        assert_eq!(
            summary,
            serde_json::json!([true, true, 0, true, 3, 0, "src/dto.rs"])
        );
    }
    engine
        .store
        .kv_put("telemetry_barrier", "done")
        .await
        .unwrap();
    let totals = engine
        .store
        .load_telemetry_totals(Some(olem_proto::discover_repo(&root).worktree_id), 100)
        .await
        .unwrap();
    assert!(
        !totals.contains_key(olem_store::SPILL_READ_TOOL),
        "{totals:?}"
    );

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

    stop_daemon(&sock, srv_handle).await;
}

#[tokio::test]
async fn timeouts_500ms_coop_650ms_sigkill_under_700ms_and_daemon_scan_cancel() {
    let _guard = WORKER_TEST.lock().await;
    if rerun_with_env(
        timeouts_500ms_coop_650ms_sigkill_under_700ms_and_daemon_scan_cancel,
        &[("OLEM_SANDBOX_TEST_HOOKS", Some("1"))],
    )
    .await
    {
        return;
    }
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
    let warm = local_worker(&root, "return 1;", deadlines(3000, 3500)).await;
    assert_eq!(warm.status, CodeModeStatus::Ok);

    // 1. 500 ms cooperative cancellation of infinite JS loop -> returns < 700 ms!
    let t_coop = Instant::now();
    let coop = local_worker(
        &root,
        "let n = 0; while (true) { n++; }",
        deadlines(500, 650),
    )
    .await;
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
    let t_kill = Instant::now();
    let killed = local_worker(
        &root,
        "(olem as any).__testNativeBlock(5000); return 1;",
        deadlines(500, 650),
    )
    .await;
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
    let srv_handle = start_daemon(engine.clone(), &sock, 10).await;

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
    let next_resp = search(&sock, &root, "scan_fn_123").await;
    match next_resp {
        DaemonResponse::Explore(er) => {
            assert_eq!(er.results.len(), 1);
        }
        other => panic!("expected clean next Explore response after cancel, got {other:?}"),
    }

    stop_daemon(&sock, srv_handle).await;
}
