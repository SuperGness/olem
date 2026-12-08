use anyhow::{Context, Result};
use olem_host::{
    InstallOptions, OlemEngine, install_agy, install_claude, install_codex, install_dsh,
    tool_definitions_for_mode,
};
use olem_proto::{CodeModeRequest, CodeModeStatus, ImpactRequest, OlemMode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as AsyncCommand;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactQualityCase {
    pub case_name: String,
    pub expected_files: Vec<String>,
    pub predicted_files: Vec<String>,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    pub expected_tests: Vec<String>,
    pub predicted_tests: Vec<String>,
    pub test_true_positives: usize,
    pub test_false_positives: usize,
    pub missed_tests: usize,
    pub test_precision: f64,
    pub test_recall: f64,
    pub estimated_rounds_saved: usize,
    pub estimated_tokens_saved: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M3BenchReport {
    pub samples: usize,
    pub scoring_methodology_version: String,
    pub scoring_methodology_note: String,
    pub five_tool_schema_bytes: usize,
    pub all_array_items_valid: bool,
    pub three_hosts_five_tools_e2e_ok: bool,
    pub impact_quality_cases: Vec<ImpactQualityCase>,
    pub impact_with_slice_p50_ms: f64,
    pub impact_with_slice_p95_ms: f64,
    pub code_mode_coop_cancel_ms: u64,
    pub code_mode_kill_cancel_ms: u64,
    pub all_slas_passed: bool,
}

fn is_bench_test_file(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.ends_with("_test.rs")
        || norm.ends_with("_tests.rs")
        || norm.contains("(inline unit tests)")
}

fn check_arrays_have_items(v: &Value) -> bool {
    if let Some(obj) = v.as_object() {
        if obj.get("type").and_then(Value::as_str) == Some("array")
            && !obj.get("items").is_some_and(Value::is_object)
        {
            return false;
        }
        return obj.values().all(check_arrays_have_items);
    }
    if let Some(arr) = v.as_array() {
        return arr.iter().all(check_arrays_have_items);
    }
    true
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn send_rpc(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    msg: Value,
) -> Result<Value> {
    let mut line = serde_json::to_string(&msg)?;
    line.push('\n');
    stdin.write_all(line.as_bytes()).await?;
    stdin.flush().await?;
    let mut resp = String::new();
    let n = reader.read_line(&mut resp).await?;
    if n == 0 {
        anyhow::bail!("MCP stdio closed unexpectedly");
    }
    Ok(serde_json::from_str(resp.trim())?)
}

async fn verify_host_config_five_tools(
    host: &str,
    cmd: &str,
    args: &[String],
    root: &Path,
) -> Result<bool> {
    let mut full_args = args.to_vec();
    full_args.push("--direct".to_string());
    let mut child = AsyncCommand::new(cmd)
        .args(&full_args)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().context("missing stdin")?;
    let stdout = child.stdout.take().context("missing stdout")?;
    let mut reader = BufReader::new(stdout);

    let init = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": host, "version": "1.0" }
            }
        }),
    )
    .await?;
    if init.get("result").is_none() {
        return Ok(false);
    }
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await?;
    stdin.flush().await?;

    let list = send_rpc(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await?;
    let tools = list["result"]["tools"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    if tools != 5 {
        return Ok(false);
    }

    // Exercise olem_explore, olem_impact, olem_code_mode, olem_apply, olem_verify
    let exp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "olem_explore", "arguments": { "outline_paths": ["src/shipping.rs"] } }
        }),
    )
    .await?;
    let imp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "olem_impact", "arguments": { "symbols": ["compute_shipping"], "paths": ["src/shipping.rs"], "line": 12 } }
        }),
    )
    .await?;
    let cm = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "olem_code_mode", "arguments": { "code": "return olem.outline(['src/shipping.rs']).results.length;" } }
        }),
    )
    .await?;
    let ap = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "olem_apply",
                "arguments": {
                    "edits": [{
                        "path": "src/shipping.rs",
                        "target": "pub const STANDARD_SHIPPING_CENTS: i64 = 1_200;",
                        "replacement": "pub const STANDARD_SHIPPING_CENTS: i64 = 1_200; // ok"
                    }]
                }
            }
        }),
    )
    .await?;
    let vf = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "olem_verify", "arguments": { "scope": "affected", "changed_files": ["src/shipping.rs"] } }
        }),
    )
    .await?;

    drop(stdin);
    let _ = child.wait().await;

    let ok = exp["result"]["isError"] != true
        && imp["result"]["isError"] != true
        && cm["result"]["isError"] != true
        && ap["result"]["isError"] != true
        && vf["result"]["isError"] != true;
    Ok(ok)
}

pub async fn run_m3_suite(olem_bin: &Path) -> Result<M3BenchReport> {
    // 1. 5-tool schema byte budget & Gemini array `items` verification
    let tools = tool_definitions_for_mode(OlemMode::Full);
    let five_tool_schema_bytes = serde_json::to_string(&tools)?.len();
    let all_array_items_valid = tools
        .iter()
        .all(|t| check_arrays_have_items(&t.schema_as_json_value()));

    let dir = tempdir()?;

    // 2. Multi-host 5-tool E2E using real installed configs (`claude`, `codex`, `agy`, `dsh`)
    let mut three_hosts_ok = true;
    for host in ["claude", "codex", "agy", "dsh"] {
        let ws = dir.path().join(format!("host-{host}"));
        crate::bench::create_seed_repo(&ws)?;
        let opts = InstallOptions {
            target_dir: ws.clone(),
            olem_binary: olem_bin.to_path_buf(),
            repo_root: ws.clone(),
            mode: OlemMode::Full,
            dry_run: false,
        };
        let (cmd, args): (String, Vec<String>) = match host {
            "claude" => {
                install_claude(&opts)?;
                let v: Value = serde_json::from_str(&fs::read_to_string(ws.join(".mcp.json"))?)?;
                (
                    v["mcpServers"]["olem"]["command"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    v["mcpServers"]["olem"]["args"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().to_string())
                        .collect(),
                )
            }
            "codex" => {
                install_codex(&opts)?;
                let t: toml::Table = fs::read_to_string(ws.join(".codex/config.toml"))?.parse()?;
                (
                    t["mcp_servers"]["olem"]["command"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    t["mcp_servers"]["olem"]["args"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().to_string())
                        .collect(),
                )
            }
            "dsh" => {
                install_dsh(&opts)?;
                let patch_raw = fs::read_to_string(ws.join(".dsh/olem.patch.yml"))?;
                let mut d_bin = String::new();
                let mut d_args = Vec::new();
                let mut in_args = false;
                for line in patch_raw.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("command:") {
                        d_bin = rest.trim().trim_matches('"').to_string();
                        in_args = false;
                    } else if t == "args:" {
                        in_args = true;
                    } else if in_args {
                        if let Some(item) = t.strip_prefix("- ") {
                            d_args.push(item.trim().trim_matches('"').to_string());
                        } else if !t.starts_with('#') && !t.is_empty() {
                            in_args = false;
                        }
                    }
                }
                (d_bin, d_args)
            }
            _ => {
                install_agy(&opts)?;
                let v: Value = serde_json::from_str(&fs::read_to_string(
                    ws.join(".agents/plugins/olem/mcp_config.json"),
                )?)?;
                (
                    v["mcpServers"]["olem"]["command"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    v["mcpServers"]["olem"]["args"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().to_string())
                        .collect(),
                )
            }
        };
        if !verify_host_config_five_tools(host, &cmd, &args, &ws).await? {
            three_hosts_ok = false;
        }
    }

    // 3. Semantic Impact Quality Evaluation against hand-verified ground truth:
    //    Case A: `ledger-kit` baseline task (`compute_shipping` in `src/shipping.rs`)
    let ledger_dir = dir.path().join("ledger-quality");
    crate::bench::create_seed_repo(&ledger_dir)?;
    let ledger_eng = OlemEngine::open(&ledger_dir)?;
    // Warm semantic cache once
    let ledger_imp = ledger_eng
        .impact(ImpactRequest {
            worktree_root: Some(ledger_dir.clone()),
            symbols: vec!["compute_shipping".into()],
            paths: vec!["src/shipping.rs".into()],
            line: Some(12),
            var: Some("post_tier_subtotal_cents".into()),
            error_hint: None,
            run_checks: false,
        })
        .await?;

    let expected_ledger_files: BTreeSet<String> =
        ["src/invoice.rs".to_string()].into_iter().collect();
    let predicted_ledger_files: BTreeSet<String> = ledger_imp
        .exact_edges
        .iter()
        .chain(ledger_imp.inferred_edges.iter())
        .filter(|e| e.from_file != "src/shipping.rs" && !is_bench_test_file(&e.from_file))
        .map(|e| e.from_file.clone())
        .collect();
    let tp_a = expected_ledger_files
        .intersection(&predicted_ledger_files)
        .count();
    let fp_a = predicted_ledger_files
        .difference(&expected_ledger_files)
        .count();
    let fn_a = expected_ledger_files
        .difference(&predicted_ledger_files)
        .count();
    let expected_ledger_tests_set: BTreeSet<String> = [
        "tests/billing_flow.rs".to_string(),
        "tests/reporting.rs".to_string(),
    ]
    .into_iter()
    .collect();
    let predicted_ledger_tests_set: BTreeSet<String> =
        ledger_imp.affected_tests.iter().cloned().collect();
    let test_tp_a = expected_ledger_tests_set
        .intersection(&predicted_ledger_tests_set)
        .count();
    let test_fp_a = predicted_ledger_tests_set
        .difference(&expected_ledger_tests_set)
        .count();
    let missed_tests_a = expected_ledger_tests_set
        .difference(&predicted_ledger_tests_set)
        .count();

    let case_ledger = ImpactQualityCase {
        case_name: "ledger-kit::compute_shipping".to_string(),
        expected_files: expected_ledger_files.into_iter().collect(),
        predicted_files: predicted_ledger_files.into_iter().collect(),
        true_positives: tp_a,
        false_positives: fp_a,
        false_negatives: fn_a,
        precision: if tp_a + fp_a > 0 {
            tp_a as f64 / (tp_a + fp_a) as f64
        } else {
            1.0
        },
        recall: if tp_a + fn_a > 0 {
            tp_a as f64 / (tp_a + fn_a) as f64
        } else {
            1.0
        },
        expected_tests: expected_ledger_tests_set.into_iter().collect(),
        predicted_tests: predicted_ledger_tests_set.into_iter().collect(),
        test_true_positives: test_tp_a,
        test_false_positives: test_fp_a,
        missed_tests: missed_tests_a,
        test_precision: if test_tp_a + test_fp_a > 0 {
            test_tp_a as f64 / (test_tp_a + test_fp_a) as f64
        } else {
            1.0
        },
        test_recall: if test_tp_a + missed_tests_a > 0 {
            test_tp_a as f64 / (test_tp_a + missed_tests_a) as f64
        } else {
            1.0
        },
        estimated_rounds_saved: 3,
        estimated_tokens_saved: 4200,
    };

    //    Case B: DTO + SQL implicit co-change + 2-hop caller fixture
    let dto_dir = dir.path().join("dto-sql-quality");
    fs::create_dir_all(dto_dir.join("src"))?;
    fs::create_dir_all(dto_dir.join("tests"))?;
    fs::create_dir_all(dto_dir.join("migrations"))?;
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&dto_dir)
        .status()?;
    Command::new("git")
        .args(["config", "user.name", "T"])
        .current_dir(&dto_dir)
        .status()?;
    Command::new("git")
        .args(["config", "user.email", "t@t"])
        .current_dir(&dto_dir)
        .status()?;
    fs::write(
        dto_dir.join("Cargo.toml"),
        "[package]\nname = \"dto_q\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(dto_dir.join("src/lib.rs"), "pub mod dto;\npub mod svc;\n")?;
    fs::write(
        dto_dir.join("src/dto.rs"),
        "pub fn price(x: i64) -> i64 {\n    if x < 0 { return 0; }\n    let p = x * 2;\n    p\n}\n",
    )?;
    fs::write(
        dto_dir.join("src/svc.rs"),
        "use crate::dto::price;\npub fn quote(x: i64) -> i64 { price(x) }\n",
    )?;
    fs::write(
        dto_dir.join("tests/dto_test.rs"),
        "#[test]\nfn t() { assert_eq!(dto_q::svc::quote(4), 8); }\n",
    )?;
    for i in 1..=3 {
        fs::write(dto_dir.join("migrations/orders.sql"), format!("-- v{i}\n"))?;
        let mut s = fs::read_to_string(dto_dir.join("src/dto.rs"))?;
        s.push_str(&format!("// rev {i}\n"));
        fs::write(dto_dir.join("src/dto.rs"), s)?;
        Command::new("git")
            .args(["add", "."])
            .current_dir(&dto_dir)
            .status()?;
        Command::new("git")
            .args(["commit", "-q", "-m", &format!("v{i}")])
            .current_dir(&dto_dir)
            .status()?;
    }

    let dto_eng = OlemEngine::open(&dto_dir)?;
    let dto_imp = dto_eng
        .impact(ImpactRequest {
            worktree_root: Some(dto_dir.clone()),
            symbols: vec!["price".into()],
            paths: vec!["src/dto.rs".into()],
            line: Some(4),
            var: Some("p".into()),
            error_hint: None,
            run_checks: false,
        })
        .await?;
    let expected_dto_files: BTreeSet<String> = [
        "src/svc.rs".to_string(),
        "migrations/orders.sql".to_string(),
    ]
    .into_iter()
    .collect();
    let predicted_dto_files: BTreeSet<String> = dto_imp
        .exact_edges
        .iter()
        .chain(dto_imp.inferred_edges.iter())
        .filter(|e| e.from_file != "src/dto.rs" && !is_bench_test_file(&e.from_file))
        .map(|e| e.from_file.clone())
        .collect();
    let tp_b = expected_dto_files
        .intersection(&predicted_dto_files)
        .count();
    let fp_b = predicted_dto_files.difference(&expected_dto_files).count();
    let fn_b = expected_dto_files.difference(&predicted_dto_files).count();
    let expected_dto_tests_set: BTreeSet<String> =
        ["tests/dto_test.rs".to_string()].into_iter().collect();
    let predicted_dto_tests_set: BTreeSet<String> =
        dto_imp.affected_tests.iter().cloned().collect();
    let test_tp_b = expected_dto_tests_set
        .intersection(&predicted_dto_tests_set)
        .count();
    let test_fp_b = predicted_dto_tests_set
        .difference(&expected_dto_tests_set)
        .count();
    let missed_tests_b = expected_dto_tests_set
        .difference(&predicted_dto_tests_set)
        .count();

    let case_dto = ImpactQualityCase {
        case_name: "dto-sql::price+cochange".to_string(),
        expected_files: expected_dto_files.into_iter().collect(),
        predicted_files: predicted_dto_files.into_iter().collect(),
        true_positives: tp_b,
        false_positives: fp_b,
        false_negatives: fn_b,
        precision: if tp_b + fp_b > 0 {
            tp_b as f64 / (tp_b + fp_b) as f64
        } else {
            1.0
        },
        recall: if tp_b + fn_b > 0 {
            tp_b as f64 / (tp_b + fn_b) as f64
        } else {
            1.0
        },
        expected_tests: expected_dto_tests_set.into_iter().collect(),
        predicted_tests: predicted_dto_tests_set.into_iter().collect(),
        test_true_positives: test_tp_b,
        test_false_positives: test_fp_b,
        missed_tests: missed_tests_b,
        test_precision: if test_tp_b + test_fp_b > 0 {
            test_tp_b as f64 / (test_tp_b + test_fp_b) as f64
        } else {
            1.0
        },
        test_recall: if test_tp_b + missed_tests_b > 0 {
            test_tp_b as f64 / (test_tp_b + missed_tests_b) as f64
        } else {
            1.0
        },
        estimated_rounds_saved: 4,
        estimated_tokens_saved: 5600,
    };

    // 4. Warm Impact + Backward Slice P95 latency across N = 30 samples (< 50 ms SLA!)
    let samples = 30usize;
    let mut latencies_ms = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let r = ledger_eng
            .impact(ImpactRequest {
                worktree_root: Some(ledger_dir.clone()),
                symbols: vec!["compute_shipping".into()],
                paths: vec!["src/shipping.rs".into()],
                line: Some(12),
                var: Some("post_tier_subtotal_cents".into()),
                error_hint: None,
                run_checks: false,
            })
            .await?;
        assert!(r.slice.is_some());
        latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50_ms = percentile(&latencies_ms, 0.50);
    let p95_ms = percentile(&latencies_ms, 0.95);

    ledger_eng.shutdown().await;
    dto_eng.shutdown().await;

    // 5. Code Mode cooperative (500 ms) & SIGKILL (650 ms) cancellation SLA (< 700 ms caller return)
    unsafe {
        std::env::set_var("OLEM_WORKER_BIN", olem_bin);
    }
    let _warm = olem_sandbox::run_code_mode(
        &ledger_dir,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(ledger_dir.clone()),
            code: "return 1;".to_string(),
            coop_timeout_ms: Some(3000),
            kill_timeout_ms: Some(3500),
            ..Default::default()
        },
    )
    .await?;

    let t_coop = Instant::now();
    let r_coop = olem_sandbox::run_code_mode(
        &ledger_dir,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(ledger_dir.clone()),
            code: "let i = 0; while (true) { i++; }".to_string(),
            coop_timeout_ms: Some(500),
            kill_timeout_ms: Some(650),
            ..Default::default()
        },
    )
    .await?;
    let code_mode_coop_cancel_ms = t_coop.elapsed().as_millis() as u64;

    unsafe {
        std::env::set_var("OLEM_SANDBOX_TEST_HOOKS", "1");
    }
    let t_kill = Instant::now();
    let r_kill = olem_sandbox::run_code_mode(
        &ledger_dir,
        None,
        None,
        CodeModeRequest {
            worktree_root: Some(ledger_dir.clone()),
            code: "(olem as any).__testNativeBlock(5000); return 1;".to_string(),
            coop_timeout_ms: Some(500),
            kill_timeout_ms: Some(650),
            ..Default::default()
        },
    )
    .await?;
    let code_mode_kill_cancel_ms = t_kill.elapsed().as_millis() as u64;
    unsafe {
        std::env::remove_var("OLEM_SANDBOX_TEST_HOOKS");
    }

    let all_slas_passed = five_tool_schema_bytes <= 1843
        && all_array_items_valid
        && three_hosts_ok
        && p95_ms < 50.0
        && r_coop.status == CodeModeStatus::TimedOutCooperative
        && code_mode_coop_cancel_ms < 700
        && r_kill.status == CodeModeStatus::TimedOutKilled
        && code_mode_kill_cancel_ms < 700
        && case_ledger.recall >= 1.0
        && case_dto.recall >= 1.0
        && case_ledger.test_recall >= 1.0
        && case_dto.test_recall >= 1.0;

    Ok(M3BenchReport {
        samples,
        scoring_methodology_version: "m3-scoring-v2.1-source-and-test-recall-gated".to_string(),
        scoring_methodology_note: "v2.1 enforces both source recall >= 1.0 and test_recall >= 1.0 in all_slas_passed while keeping non-test files (expected_files) and test files (expected_tests) partitioned; precision and test_precision are reported separately for observation.".to_string(),
        five_tool_schema_bytes,
        all_array_items_valid,
        three_hosts_five_tools_e2e_ok: three_hosts_ok,
        impact_quality_cases: vec![case_ledger, case_dto],
        impact_with_slice_p50_ms: (p50_ms * 100.0).round() / 100.0,
        impact_with_slice_p95_ms: (p95_ms * 100.0).round() / 100.0,
        code_mode_coop_cancel_ms,
        code_mode_kill_cancel_ms,
        all_slas_passed,
    })
}
