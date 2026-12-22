use super::*;
use serde_json::json;

fn fixture(root: &Path, path: &str) {
    let dynamic = "import calc\ndef price(key): return getattr(calc, key)(1)\n";
    write_project_files(
        root,
        &[
            (
                ".olem/config.toml",
                &format!("[verify.mutation]\nruntime_calls = ['{path}']\n"),
            ),
            ("calc.py", PY),
            ("a.py", dynamic),
            ("b.py", dynamic),
            ("c.py", dynamic),
            ("tests/test_price.py", dynamic),
        ],
    );
}

fn calls(files: &[&str]) -> Value {
    json!({"calls": files.iter().map(|file| json!({"caller": file, "callee":"calc.py", "symbol":"shared", "line":1})).collect::<Vec<_>>()})
}

fn replay(target: &str) -> VerifyRequest {
    let mut req = request(target);
    req.commands = vec![
        if cfg!(windows) {
            "copy /y recorded.json runtime.json"
        } else {
            "cp recorded.json runtime.json"
        }
        .into(),
    ];
    req
}

async fn verify(root: &Path, req: &VerifyRequest, expected: bool) -> VerifyResponse {
    let result = run_verify(root, req, None).await.unwrap();
    assert!(result.passed, "{result:?}");
    assert_eq!(result.executed_targets, req.commands);
    assert_eq!(result.mutation_report.is_some(), expected, "{result:?}");
    if let Some(report) = &result.mutation_report {
        assert_eq!(report.triggered_by, "high_impact");
        assert_eq!(report.total_mutants, 1, "{report:?}");
        assert_eq!(report.results[0].line, 1);
    }
    result
}

#[tokio::test]
async fn runtime_observations_are_verified_against_the_frozen_target() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "runtime.json");
    let data = calls(&["./a.py", "./b.py", "./c.py"]);
    fs::write(root.join("recorded.json"), data.to_string()).unwrap();
    let mut req = replay("calc.py");
    verify(root, &req, true).await;
    fs::write(root.join("replacement.txt"), PY.replace("+ 1", "- 1")).unwrap();
    req.commands.push(
        if cfg!(windows) {
            "copy /y replacement.txt calc.py"
        } else {
            "cp replacement.txt calc.py"
        }
        .into(),
    );
    verify(root, &req, false).await;
    assert_eq!(fs::read_to_string(root.join("calc.py")).unwrap(), PY);
}

#[tokio::test]
async fn fresh_calls_are_scoped_to_the_passing_automatic_full_run() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "runtime.json");
    let path = root.join("recorded.json");
    fs::write(&path, calls(&["a.py", "b.py", "c.py"]).to_string()).unwrap();
    let req = replay("calc.py");
    verify(root, &req, true).await;
    assert!(!root.join("runtime.json").exists());
    verify(root, &request("calc.py"), false).await;
    let mut disabled = req.clone();
    disabled.mutate = Some(false);
    verify(root, &disabled, false).await;
    let mut lite = req.clone();
    lite.mode = Some(olem_proto::OlemMode::Lite);
    verify(root, &lite, false).await;
    let mut failed = req.clone();
    failed.commands.push("exit 1".into());
    let result = run_verify(root, &failed, None).await.unwrap();
    assert!(!result.passed && result.mutation_report.is_none());
    fs::write(root.join(".olem/config.toml"), "").unwrap();
    verify(root, &req, false).await;
}

#[tokio::test]
async fn partial_static_and_runtime_callers_count_once_per_definition_and_file() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "runtime.json");
    let direct = "from calc import shared\nshared(2)\n";
    write_project_files(root, &[("a.py", direct), ("b.py", direct)]);
    let req = replay("calc.py");
    let path = root.join("recorded.json");
    for (from, expected) in [
        ("a.py", false),
        ("calc.py", false),
        ("missing.py", false),
        ("tests/test_price.py", false),
        ("../c.py", false),
        ("c.py", true),
    ] {
        fs::write(&path, calls(&[from, from, from]).to_string()).unwrap();
        verify(root, &req, expected).await;
    }
    for (key, value) in [
        ("symbol", json!("other")),
        ("line", json!(2)),
        ("callee", json!("b.py")),
    ] {
        let mut report = calls(&["c.py"]);
        report["calls"][0][key] = value;
        fs::write(&path, report.to_string()).unwrap();
        verify(root, &req, false).await;
    }
    let mut other = calls(&["c.py"]);
    other["input_snapshot_id"] = json!("snap-old");
    other["plan_id"] = json!("plan-old");
    fs::write(&path, other.to_string()).unwrap();
    verify(root, &req, false).await;
}

#[tokio::test]
async fn observations_of_distinct_same_named_definitions_stay_separate() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "runtime.json");
    fs::write(
        root.join("calc.py"),
        format!("{PY}first = shared\ndef shared(x): return x - 1\n"),
    )
    .unwrap();
    let path = root.join("recorded.json");
    let req = replay("calc.py");
    let mut report = calls(&["a.py", "b.py", "c.py", "a.py", "b.py", "c.py"]);
    for i in 3..6 {
        report["calls"][i]["line"] = json!(3);
    }
    fs::write(&path, report.to_string()).unwrap();
    let result = run_verify(root, &req, None).await.unwrap();
    let report = result.mutation_report.unwrap();
    assert_eq!(
        report
            .results
            .iter()
            .map(|m| m.line)
            .collect::<HashSet<_>>(),
        HashSet::from([1, 3])
    );
    let mut split = calls(&["a.py", "b.py", "c.py"]);
    split["calls"][2]["line"] = json!(3);
    fs::write(&path, split.to_string()).unwrap();
    verify(root, &req, false).await;
    // Two static callers refer to the second binding. They must not count
    // towards the first binding just because its runtime name is the same.
    let direct = "from calc import shared\nshared(2)\n";
    write_project_files(root, &[("a.py", direct), ("b.py", direct)]);
    fs::write(&path, calls(&["c.py"]).to_string()).unwrap();
    verify(root, &req, false).await;
}

#[tokio::test]
async fn static_and_runtime_functions_can_share_a_changed_file() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "runtime.json");
    fs::write(
        root.join("calc.py"),
        format!("{PY}def frequent(x): return x - 1\n"),
    )
    .unwrap();
    for path in ["a.py", "b.py", "c.py"] {
        fs::write(
            root.join(path),
            "import calc\ncalc.frequent(2)\ndef call(name): return getattr(calc, name)(2)\n",
        )
        .unwrap();
    }
    fs::write(
        root.join("recorded.json"),
        calls(&["a.py", "b.py", "c.py"]).to_string(),
    )
    .unwrap();
    let result = run_verify(root, &replay("calc.py"), None).await.unwrap();
    let report = result.mutation_report.unwrap();
    assert_eq!(report.total_mutants, 2, "{report:?}");
    assert_eq!(
        report
            .results
            .iter()
            .map(|m| m.line)
            .collect::<HashSet<_>>(),
        HashSet::from([1, 2])
    );
}

#[tokio::test]
async fn preexisting_reports_require_matching_snapshot_and_plan() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "coverage/calls.json");
    // Existing reports must be outside the hashed inputs they describe.
    fs::write(root.join(".gitignore"), "/coverage/\n").unwrap();
    commit_fixture(root);
    fs::write(root.join("calc.py"), PY.replace("+ 1", "+ 2")).unwrap();
    let req = request("calc.py");
    let initial = verify(root, &req, false).await;
    let mut report = calls(&["a.py", "b.py", "c.py"]);
    let path = root.join("coverage/calls.json");
    fs::create_dir(root.join("coverage")).unwrap();
    fs::write(&path, report.to_string()).unwrap();
    verify(root, &req, false).await;
    report["input_snapshot_id"] = json!(initial.input_snapshot_id);
    report["plan_id"] = json!(initial.plan_id);
    fs::write(&path, report.to_string()).unwrap();
    verify(root, &req, true).await;
    let mut changed_plan = req.clone();
    changed_plan.commands = vec!["echo different".into()];
    verify(root, &changed_plan, false).await;
    fs::write(root.join("c.py"), "import calc\n").unwrap();
    verify(root, &req, false).await;
}

#[tokio::test]
async fn v8_uses_direct_frame_edges_and_zero_based_declaration_lines() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    let call = "import * as calc from './calc'; export function call(key) { return calc[key](1); }";
    write_project_files(
        root,
        &[
            (
                ".olem/config.toml",
                "[verify.mutation]\nruntime_calls=['runtime.json']\n",
            ),
            ("calc.js", "export function shared(x){ return x+1; }"),
            ("a.js", call),
            ("b.js", call),
            ("c.js", call),
        ],
    );
    let mut nodes = Vec::new();
    for (i, caller) in ["a.js", "b.js", "c.js"].iter().enumerate() {
        let url = format!(
            "file://{}",
            slash_path(&olem_proto::normalize_canon_path(root).join(caller))
        );
        nodes.push(json!({"id":2*i+1, "children":[2*i+2], "callFrame":{"url":url,"functionName":"call","lineNumber":0}}));
        nodes.push(json!({"id":2*i+2, "callFrame":{"url":"calc.js","functionName":"shared","lineNumber":0}}));
    }
    let req = replay("calc.js");
    let path = root.join("recorded.json");
    fs::write(&path, json!({"nodes":nodes}).to_string()).unwrap();
    verify(root, &req, true).await;
    nodes[5]["callFrame"]["lineNumber"] = json!(1);
    fs::write(&path, json!({"nodes":nodes}).to_string()).unwrap();
    verify(root, &req, false).await;
    nodes[5]["callFrame"]["lineNumber"] = json!(0);
    nodes[4]["children"] = json!([7]);
    nodes.push(json!({"id":7,"children":[6],"callFrame":{"url":"node:internal","functionName":"run","lineNumber":0}}));
    fs::write(&path, json!({"nodes":nodes}).to_string()).unwrap();
    verify(root, &req, false).await;
}

#[tokio::test]
async fn invalid_oversized_and_unchanged_files_do_not_enable_mutation() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    fixture(root, "runtime.json");
    let data = calls(&["a.py", "b.py", "c.py"]).to_string();
    fs::write(root.join("runtime.json"), &data).unwrap();
    verify(root, &request("calc.py"), false).await;
    for bytes in [
        "bad JSON".to_owned(),
        format!("{data}{}", " ".repeat(1024 * 1024)),
    ] {
        fs::write(root.join("recorded.json"), bytes).unwrap();
        verify(root, &replay("calc.py"), false).await;
    }
}
