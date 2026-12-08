use anyhow::{Context, Result};
use clap::Subcommand;
use olem_host::{DaemonClient, InstallOptions, install_agy, install_claude};
use olem_proto::discover_repo;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

pub const BENCH_TASK_PROMPT: &str = r#"You are working in the `ledger-kit` Rust crate. Currently `cargo test --all-targets` has 4 failing acceptance tests across `tests/billing_flow.rs` and `tests/reporting.rs`.

Implement the required cross-module behavior cleanly across the crate so that ALL tests pass (`cargo test --all-targets`):
1. `src/coupon.rs`: Support an optional cap (`max_discount_cents: Option<i64>`) on `CouponKind::PercentOff`, enforce `now_epoch_s > expires_at_s` expiration checks, and return whether the cap was actually triggered (`CouponResult { discount_cents, capped }`).
2. `src/tax.rs` & `src/invoice.rs`: Compute regional tax on the post-discount taxable base `(subtotal - tier_discount - coupon_discount).max(0)` instead of pre-discount subtotal, and return `0` tax when `customer.tax_exempt` is true. Record `tax_exempt_applied` and `coupon_capped` on `InvoiceSummary`.
3. `src/shipping.rs` & `src/invoice.rs`: Grant free shipping when post-tier-discount subtotal (`subtotal - tier_discount`) is `>= 10_000` cents OR when `customer.tier == Tier::Enterprise`.
4. `src/audit.rs` & `src/report.rs`: Propagate `tax_exempt_applied` and `coupon_capped` into `AuditRecord::from_summary`, and compute `total_tax_exempt_orders` and `total_discount_cents` (`tier_discount + coupon_discount`) accurately in `RevenueReport::summarize`.

Do not modify or weaken any test assertions in `tests/`. Verify that `cargo test --all-targets` passes completely before finishing."#;

pub const SYMPTOM_TASK_PROMPT: &str = r#"`cargo test --all-targets` is currently failing in this crate. Find the root causes and fix the library code so that all tests pass. Do not modify anything under `tests/`."#;

pub const COCHANGE_TASK_PROMPT: &str = r#"Customer support reports that order currency is being dropped: the API now sends an ISO-4217 `currency` code with every order, but it is never stored. Make `currency` a first-class part of an order end-to-end, keeping everything that describes the order record consistent. `cargo test --all-targets` must pass; do not modify existing tests."#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchTask {
    LedgerSpoiler,
    LedgerSymptom,
    CochangeScale,
}

impl BenchTask {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "ledger-spoiler" => Ok(Self::LedgerSpoiler),
            "ledger-symptom" => Ok(Self::LedgerSymptom),
            "cochange-scale" => Ok(Self::CochangeScale),
            other => anyhow::bail!(
                "unknown bench task `{other}` (expected: ledger-spoiler, ledger-symptom, cochange-scale)"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LedgerSpoiler => "ledger-spoiler",
            Self::LedgerSymptom => "ledger-symptom",
            Self::CochangeScale => "cochange-scale",
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            Self::LedgerSpoiler => "ledger-kit cross-module billing, tax, shipping & reporting fix",
            Self::LedgerSymptom => "ledger-kit symptom-only root-cause fix (no file hints)",
            Self::CochangeScale => {
                "order-svc implicit DTO<->SQL co-change under scale & noisy build"
            }
        }
    }

    pub fn prompt(&self) -> &'static str {
        match self {
            Self::LedgerSpoiler => BENCH_TASK_PROMPT,
            Self::LedgerSymptom => SYMPTOM_TASK_PROMPT,
            Self::CochangeScale => COCHANGE_TASK_PROMPT,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum BenchCmd {
    /// Materialize the seed repository and two verified-identical throwaway workspaces (Repo-Native & Repo-Olem).
    Prepare {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "ledger-spoiler")]
        task: String,
    },
    /// Run an unbiased A/B comparison on identical throwaway workspaces using a real host CLI (supports multi-trial `--trials`).
    Run {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "claude")]
        host: String,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        olem_binary: Option<PathBuf>,
        #[arg(long, default_value_t = 300)]
        timeout_sec: u64,
        /// Number of independent paired trials to execute for confidence-interval reporting.
        #[arg(long, default_value_t = 1)]
        trials: usize,
        /// Benchmark task name (`ledger-spoiler`, `ledger-symptom`, `cochange-scale`).
        #[arg(long, default_value = "ledger-spoiler")]
        task: String,
        /// Comma-separated arm subset to execute (`native,olem`, `native`, or `olem`).
        #[arg(long, default_value = "native,olem")]
        arms: String,
        /// Optional matrix label (e.g. `fast-off`, `fast-on`) recorded in output reports.
        #[arg(long)]
        label: Option<String>,
        /// Run selected arms of each trial concurrently in separate workspaces/target dirs.
        #[arg(long, default_value_t = false)]
        parallel_arms: bool,
    },
    /// Aggregate `ab_report.json` / `ab_multi_trial_report.json` runs with paired bootstrap 95% CIs.
    Report {
        #[arg(long, num_args = 1..)]
        runs: Vec<PathBuf>,
        #[arg(long)]
        out_file: Option<PathBuf>,
        #[arg(long)]
        markdown_out: Option<PathBuf>,
    },
    /// Run large-repository (50,000+ files, >512 directories) search, glob, and indexing scale benchmark (#8, #18).
    Scale {
        #[arg(long, default_value_t = 50_000)]
        files: usize,
        #[arg(long, default_value_t = 640)]
        dirs: usize,
        /// Number of generated functions per file (e.g. 34 reproduces a ~145 MB / 2M-symbol repository at 60k files).
        #[arg(long, default_value_t = 1)]
        funcs_per_file: usize,
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    /// Run the M2-08 fault-injection, 8-worktree concurrency, Seatbelt isolation, and 100k-LOC SLA benchmark suite.
    M2 {
        #[arg(long)]
        out_file: Option<PathBuf>,
        #[arg(long)]
        olem_binary: Option<PathBuf>,
    },
    /// Run the M3-09 5-tool schema contract, 3-host E2E, semantic impact quality, and <50ms slice+impact SLA benchmark suite.
    M3 {
        #[arg(long)]
        out_file: Option<PathBuf>,
        #[arg(long)]
        olem_binary: Option<PathBuf>,
    },
    /// Run the M4-05 full twin-workspace A/B evaluation, DAP/mutation/sidecar/gain verification, and release report generator.
    M4 {
        #[arg(long, default_value = ".")]
        workspace_root: PathBuf,
        #[arg(long)]
        out_file: Option<PathBuf>,
        #[arg(long)]
        markdown_out: Option<PathBuf>,
        #[arg(long)]
        olem_binary: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceCheck {
    pub path: PathBuf,
    pub head_commit: String,
    pub tree_blake3: String,
    pub initial_test_exit: i32,
    pub initial_passed: usize,
    pub initial_failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    pub task_name: String,
    pub task_prompt: String,
    pub seed_commit: String,
    pub native_workspace: WorkspaceCheck,
    pub olem_workspace: WorkspaceCheck,
    pub identical_initial_state: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolErrorRecord {
    pub tool: String,
    pub message: String,
}

/// Computes cache-weighted USD cost estimate using standard rates
/// (`in=$3.00/M`, `cache_read=$0.30/M`, `out=$15.00/M`).
/// Note: in Antigravity (`agy`) usage objects, `output_tokens` ALREADY include `thinking_tokens`,
/// so `thinking_tokens` MUST NOT be added a second time.
pub fn compute_estimated_cost_usd(
    input_tokens: Option<u64>,
    cache_read_tokens: Option<u64>,
    output_tokens: Option<u64>,
) -> Option<f64> {
    if input_tokens.is_none() && cache_read_tokens.is_none() && output_tokens.is_none() {
        return None;
    }
    let inp = input_tokens.unwrap_or(0) as f64;
    let cr = cache_read_tokens.unwrap_or(0) as f64;
    let out = output_tokens.unwrap_or(0) as f64;
    let usd = (inp * 3.0 + cr * 0.30 + out * 15.0) / 1_000_000.0;
    Some((usd * 1_000_000.0).round() / 1_000_000.0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenUsageReport {
    pub source: String,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub thinking_tokens: Option<u64>,
    pub cache_creation_input_tokens: Option<u64>,
    pub cache_read_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_prompt_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub total_cost_usd: Option<f64>,
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArmResult {
    pub arm: String,
    pub host: String,
    pub requested_model: Option<String>,
    pub resolved_models: Vec<String>,
    pub workspace: PathBuf,
    pub cli_exit_code: i32,
    pub wall_time_ms: u64,
    pub api_duration_ms: Option<u64>,
    pub num_turns: Option<u64>,
    pub tool_calls_total: usize,
    pub olem_tool_calls: Vec<String>,
    #[serde(default)]
    pub tool_errors: Vec<ToolErrorRecord>,
    #[serde(default)]
    pub olem_tool_error_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    pub host_is_error: Option<bool>,
    pub judge_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_judge_passed: Option<bool>,
    pub judge_exit_code: i32,
    pub judge_passed_tests: usize,
    pub judge_failed_tests: usize,
    pub token_usage: TokenUsageReport,
    pub raw_log_path: PathBuf,
    pub stderr_log_path: PathBuf,
    pub judge_log_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbBenchmarkReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_provenance: Option<Value>,
    pub manifest: BenchManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<ArmResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub olem: Option<ArmResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricInterval {
    pub min: f64,
    pub median: f64,
    pub p95: f64,
    pub mean: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiTrialAbReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_provenance: Option<Value>,
    pub trials: usize,
    pub host: String,
    pub model: Option<String>,
    pub native_pass_rate: f64,
    pub olem_pass_rate: f64,
    pub token_reduction_pct: Option<MetricInterval>,
    pub wall_time_reduction_pct: Option<MetricInterval>,
    pub runs: Vec<AbBenchmarkReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaleBenchReport {
    pub files: usize,
    pub dirs: usize,
    pub funcs_per_file: usize,
    pub total_source_bytes: u64,
    pub generation_ms: u64,
    pub cold_lexical_ms: f64,
    pub warm_lexical_p50_ms: f64,
    pub warm_lexical_p95_ms: f64,
    pub batch_20_lexical_ms: f64,
    pub short_2char_lexical_ms: f64,
    pub post_create_file_warm_p50_ms: f64,
    pub glob_query_p50_ms: f64,
    pub ast_query_ms: f64,
    pub cold_impact_ms: f64,
    pub warm_impact_ms: f64,
    pub incremental_1file_impact_ms: f64,
    pub process_rss_mb: Option<f64>,
    pub phys_footprint_mb: Option<f64>,
    pub sqlite_db_plus_wal_mb: f64,
}

fn summarize_interval(mut vals: Vec<f64>) -> MetricInterval {
    if vals.is_empty() {
        return MetricInterval {
            min: 0.0,
            median: 0.0,
            p95: 0.0,
            mean: 0.0,
        };
    }
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min = vals[0];
    let median = vals[vals.len() / 2];
    let p95_idx = ((vals.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(vals.len() - 1);
    let p95 = vals[p95_idx];
    let mean = vals.iter().sum::<f64>() / vals.len() as f64;
    MetricInterval {
        min,
        median,
        p95,
        mean,
    }
}

fn current_process_rss_mb() -> Option<f64> {
    #[cfg(unix)]
    {
        let pid = std::process::id().to_string();
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok()?;
        let kb: f64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        Some((kb / 1024.0 * 100.0).round() / 100.0)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn current_phys_footprint_mb() -> Option<f64> {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::proc_pid_rusage(
                std::process::id() as libc::c_int,
                libc::RUSAGE_INFO_V2,
                &mut info as *mut libc::rusage_info_v2 as *mut libc::rusage_info_t,
            )
        };
        if rc != 0 {
            return None;
        }
        Some((info.ri_phys_footprint as f64 / (1024.0 * 1024.0) * 100.0).round() / 100.0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn sqlite_db_and_wal_bytes(db_path: &Path) -> u64 {
    let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{suffix}", db_path.display()));
        total += fs::metadata(side).map(|m| m.len()).unwrap_or(0);
    }
    total
}

pub async fn run_scale_benchmark(
    file_count: usize,
    dir_count: usize,
    funcs_per_file: usize,
) -> Result<ScaleBenchReport> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("scale-repo");
    fs::create_dir_all(&root)?;
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()?;

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"scale_repo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn root_entry() -> i64 { 0 }\n",
    )?;

    let gen_start = Instant::now();
    let dirs_capped = dir_count.max(1);
    let funcs_n = funcs_per_file.max(1);
    for d in 0..dirs_capped {
        let bucket = root
            .join("crates")
            .join(format!("mod_{:02}", d % 32))
            .join(format!("sub_{d:04}"));
        fs::create_dir_all(&bucket)?;
    }

    let mid = file_count / 2;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let chunk_size = file_count.div_ceil(workers).max(1);
    let mut total_source_bytes = 0u64;

    std::thread::scope(|s| -> Result<()> {
        let mut handles = Vec::new();
        for w in 0..workers {
            let start = w * chunk_size;
            if start >= file_count {
                break;
            }
            let end = ((w + 1) * chunk_size).min(file_count);
            let root_ref = &root;
            handles.push(s.spawn(move || -> Result<u64> {
                let mut bytes_written = 0u64;
                let mut buf = String::with_capacity(funcs_n * 80 + 128);
                for i in start..end {
                    let d = i % dirs_capped;
                    let p = root_ref
                        .join("crates")
                        .join(format!("mod_{:02}", d % 32))
                        .join(format!("sub_{d:04}"))
                        .join(format!("f_{i:05}.rs"));
                    buf.clear();
                    if i == mid {
                        buf.push_str(&format!(
                            "pub fn scale_needle_target_{i}(v: i64) -> i64 {{ v + 42 }}\n"
                        ));
                    } else if i == mid + 1 {
                        buf.push_str(&format!(
                            "pub fn invoke_scale_needle(v: i64) -> i64 {{ scale_needle_target_{mid}(v) }}\n"
                        ));
                    }
                    for fn_idx in 0..funcs_n {
                        buf.push_str(&format!(
                            "pub fn unit_fn_{i}_{fn_idx}(v: i64) -> i64 {{ v.wrapping_add({}) }}\n",
                            i + fn_idx
                        ));
                    }
                    bytes_written += buf.len() as u64;
                    fs::write(p, buf.as_bytes())?;
                }
                Ok(bytes_written)
            }));
        }
        for h in handles {
            total_source_bytes += h
                .join()
                .map_err(|_| anyhow::anyhow!("scale file generator thread panicked"))??;
        }
        Ok(())
    })?;
    let generation_ms = gen_start.elapsed().as_millis() as u64;

    let engine = olem_host::OlemEngine::open(&root)?;
    let needle = format!("scale_needle_target_{mid}");
    let lex_req = olem_proto::ExploreRequest {
        queries: vec![olem_proto::ExploreQuery::Lexical {
            pattern: needle.clone(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: None,
            max_results: Some(10),
        }],
        ..Default::default()
    };

    let t0 = Instant::now();
    let cold_resp = engine.explore(lex_req.clone()).await?;
    let cold_lexical_ms = t0.elapsed().as_secs_f64() * 1000.0;
    anyhow::ensure!(!cold_resp.results.is_empty(), "cold lexical missed needle");

    let mut warm_samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let ts = Instant::now();
        let _ = engine.explore(lex_req.clone()).await?;
        warm_samples.push(ts.elapsed().as_secs_f64() * 1000.0);
    }
    let warm_iv = summarize_interval(warm_samples);

    let batch_20_queries: Vec<olem_proto::ExploreQuery> = (0..20)
        .map(|k| {
            let target_i = ((k * 997) + mid) % file_count.max(1);
            olem_proto::ExploreQuery::Lexical {
                pattern: format!("unit_fn_{target_i}_0"),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(5),
            }
        })
        .collect();
    let batch_start = Instant::now();
    let _ = engine
        .explore(olem_proto::ExploreRequest {
            queries: batch_20_queries,
            ..Default::default()
        })
        .await?;
    let batch_20_lexical_ms = batch_start.elapsed().as_secs_f64() * 1000.0;

    // 2-char / ultra-high-frequency literal (`fn`, 2M+ hits) with `max_results=5` early-termination check
    let short_start = Instant::now();
    let short_resp = engine
        .explore(olem_proto::ExploreRequest {
            queries: vec![olem_proto::ExploreQuery::Lexical {
                pattern: "fn".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(5),
            }],
            ..Default::default()
        })
        .await?;
    let short_2char_lexical_ms = short_start.elapsed().as_secs_f64() * 1000.0;
    anyhow::ensure!(
        !short_resp.results.is_empty(),
        "short 2-char lexical missed"
    );

    let glob_req = olem_proto::ExploreRequest {
        queries: vec![olem_proto::ExploreQuery::Lexical {
            pattern: needle.clone(),
            path: None,
            glob: Some("**/*.rs".into()),
            case_sensitive: Some(true),
            word: None,
            output_mode: None,
            max_results: Some(10),
        }],
        ..Default::default()
    };
    let mut glob_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let ts = Instant::now();
        let _ = engine.explore(glob_req.clone()).await?;
        glob_samples.push(ts.elapsed().as_secs_f64() * 1000.0);
    }
    let glob_iv = summarize_interval(glob_samples);

    let ast_start = Instant::now();
    let _ = engine
        .explore(olem_proto::ExploreRequest {
            queries: vec![olem_proto::ExploreQuery::Ast {
                pattern: format!("fn {needle}($$$ARGS) -> $RET {{ $$$BODY }}"),
                lang: Some("rust".into()),
                path: None,
                glob: None,
                max_results: Some(5),
            }],
            ..Default::default()
        })
        .await?;
    let ast_query_ms = ast_start.elapsed().as_secs_f64() * 1000.0;

    // Semantic impact: cold index -> warm query -> 1-file edit incremental delta impact
    let imp_req = olem_proto::ImpactRequest {
        worktree_root: Some(root.clone()),
        symbols: vec![needle.clone()],
        ..Default::default()
    };
    let imp_cold_t = Instant::now();
    let imp_cold = engine.impact(imp_req.clone()).await?;
    let cold_impact_ms = imp_cold_t.elapsed().as_secs_f64() * 1000.0;
    if file_count >= 4 {
        anyhow::ensure!(
            !imp_cold.inferred_edges.is_empty() || !imp_cold.exact_edges.is_empty(),
            "expected cross-file caller edge for {needle}"
        );
    }

    let imp_warm_t = Instant::now();
    let _ = engine.impact(imp_req.clone()).await?;
    let warm_impact_ms = imp_warm_t.elapsed().as_secs_f64() * 1000.0;

    // Create a brand-new file externally (testing OS watcher + Trigram file-set merge without degradation!)
    let created_rel = "crates/mod_00/sub_0000/newly_created_probe.rs";
    fs::write(
        root.join(created_rel),
        "pub fn newly_created_hot_needle_fn() -> i64 { 42 }\n",
    )?;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    olem_graph::invalidate_walk_cache_for_root(&root);
    #[cfg(target_os = "macos")]
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    let new_file_check = engine
        .explore(olem_proto::ExploreRequest {
            queries: vec![olem_proto::ExploreQuery::Lexical {
                pattern: "newly_created_hot_needle_fn".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(5),
            }],
            ..Default::default()
        })
        .await?;
    match new_file_check.results.first() {
        Some(olem_proto::ExploreResultItem::Matches { matches, .. }) => {
            anyhow::ensure!(
                !matches.is_empty(),
                "external file creation was not picked up by watcher/index"
            );
        }
        other => anyhow::bail!("unexpected explore result after file creation: {other:?}"),
    }

    let mut post_create_samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let ts = Instant::now();
        let _ = engine.explore(lex_req.clone()).await?;
        post_create_samples.push(ts.elapsed().as_secs_f64() * 1000.0);
    }
    let post_create_iv = summarize_interval(post_create_samples);

    // Modify 1 file (after a new file was also created!) and measure incremental delta `olem_impact`
    let mid_d = mid % dirs_capped;
    let mid_rel = format!("crates/mod_{:02}/sub_{mid_d:04}/f_{mid:05}.rs", mid_d % 32);
    let mid_abs = root.join(&mid_rel);
    let mut edited_body = fs::read_to_string(&mid_abs)?;
    edited_body = edited_body.replace("(v: i64) -> i64", "(v: i64, bonus: i64) -> i64");
    edited_body.push_str("\npub fn incremental_added_probe() -> i64 { 7 }\n");
    fs::write(&mid_abs, edited_body)?;
    olem_graph::invalidate_walk_cache_for_root(&root);

    let imp_inc_t = Instant::now();
    let imp_inc = engine
        .impact(olem_proto::ImpactRequest {
            worktree_root: Some(root.clone()),
            symbols: vec![needle],
            paths: vec![mid_rel],
            ..Default::default()
        })
        .await?;
    let incremental_1file_impact_ms = imp_inc_t.elapsed().as_secs_f64() * 1000.0;
    anyhow::ensure!(
        !imp_inc.signature_changes.is_empty(),
        "incremental 1-file impact must detect signature diff"
    );

    let process_rss_mb = current_process_rss_mb();
    let phys_footprint_mb = current_phys_footprint_mb();
    let db_bytes = sqlite_db_and_wal_bytes(engine.store.db_path());
    let sqlite_db_plus_wal_mb = ((db_bytes as f64) / (1024.0 * 1024.0) * 100.0).round() / 100.0;

    engine.shutdown().await;

    Ok(ScaleBenchReport {
        files: file_count,
        dirs: dirs_capped,
        funcs_per_file: funcs_n,
        total_source_bytes,
        generation_ms,
        cold_lexical_ms,
        warm_lexical_p50_ms: warm_iv.median,
        warm_lexical_p95_ms: warm_iv.p95,
        batch_20_lexical_ms,
        short_2char_lexical_ms,
        post_create_file_warm_p50_ms: post_create_iv.median,
        glob_query_p50_ms: glob_iv.median,
        ast_query_ms,
        cold_impact_ms,
        warm_impact_ms,
        incremental_1file_impact_ms,
        process_rss_mb,
        phys_footprint_mb,
        sqlite_db_plus_wal_mb,
    })
}

pub async fn run_bench(action: BenchCmd) -> Result<()> {
    match action {
        BenchCmd::Prepare { out_dir, task } => {
            let parsed_task = BenchTask::parse(&task)?;
            let manifest = prepare_workspaces_for_task(&out_dir, parsed_task)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        BenchCmd::Report {
            runs,
            out_file,
            markdown_out,
        } => {
            let report = generate_matrix_report(&runs)?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = out_file {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, &json)?;
            }
            if let Some(md_path) = markdown_out {
                if let Some(parent) = md_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&md_path, render_matrix_markdown(&report))?;
            }
            println!("{json}");
        }
        BenchCmd::Scale {
            files,
            dirs,
            funcs_per_file,
            out_file,
        } => {
            let report = run_scale_benchmark(files, dirs, funcs_per_file).await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = out_file {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, &json)?;
            }
            println!("{json}");
        }
        BenchCmd::Run {
            out_dir,
            host,
            model,
            olem_binary,
            timeout_sec,
            trials,
            task,
            arms,
            label,
            parallel_arms,
        } => {
            if !matches!(host.as_str(), "claude" | "agy" | "dsh") {
                anyhow::bail!(
                    "M1 bench runner supports real host CLIs `claude`, `agy`, and `dsh`; got `{host}`"
                );
            }
            let parsed_task = BenchTask::parse(&task)?;
            let (run_native, run_olem) = parse_arm_subset(&arms)?;
            let olem_bin = match olem_binary {
                Some(b) => fs::canonicalize(&b).unwrap_or(b),
                None => std::env::current_exe().context("cannot locate current olem binary")?,
            };
            let plugin_provenance = if host == "agy" {
                capture_agy_plugin_provenance()
            } else {
                None
            };
            let trial_count = trials.max(1);
            let mut runs = Vec::with_capacity(trial_count);

            for t_idx in 0..trial_count {
                let trial_dir = if trial_count == 1 {
                    out_dir.clone()
                } else {
                    out_dir.join(format!("trial-{:02}", t_idx + 1))
                };
                // Execute multi-trial runs inside a constant `.active-trial` workspace path so host
                // rule headers (`<RULE[/.../AGENTS.md]>`) keep a stable prefix cache across trials,
                // then archive the completed workspaces into `trial-XX/` after daemon shutdown.
                let exec_dir = if trial_count == 1 {
                    trial_dir.clone()
                } else {
                    if trial_dir.exists() {
                        fs::remove_dir_all(&trial_dir).with_context(|| {
                            format!("failed to reset trial dir {}", trial_dir.display())
                        })?;
                    }
                    fs::create_dir_all(&trial_dir)?;
                    let staging = out_dir.join(".active-trial");
                    let prev_olem = staging.join("repo-olem");
                    if prev_olem.exists() {
                        DaemonClient::shutdown_if_running(&discover_repo(&prev_olem).socket_path())
                            .await;
                    }
                    staging
                };
                let mut manifest = prepare_workspaces_for_task(&exec_dir, parsed_task)?;
                if !manifest.identical_initial_state {
                    anyhow::bail!(
                        "initial native and olem workspaces failed identity verification for task `{}`",
                        parsed_task.as_str()
                    );
                }
                let log_dir = if trial_count == 1 {
                    exec_dir.clone()
                } else {
                    fs::canonicalize(&trial_dir).unwrap_or_else(|_| trial_dir.clone())
                };
                let native_ws = manifest.native_workspace.path.clone();
                let olem_ws = manifest.olem_workspace.path.clone();
                if run_olem {
                    let install_opts = InstallOptions {
                        target_dir: olem_ws.clone(),
                        olem_binary: olem_bin.clone(),
                        repo_root: olem_ws.clone(),
                        mode: olem_proto::OlemMode::Full,
                        dry_run: false,
                    };
                    if host == "claude" {
                        install_claude(&install_opts)?;
                    } else if host == "dsh" {
                        olem_host::install_dsh(&install_opts)?;
                    } else {
                        install_agy(&install_opts)?;
                    }
                }

                let run_single_arm = |arm_name: &str| -> Result<ArmResult> {
                    if host == "claude" {
                        if arm_name == "native" {
                            run_claude_arm(
                                "native",
                                &native_ws,
                                &log_dir,
                                parsed_task,
                                model.as_deref(),
                                None,
                                timeout_sec,
                            )
                        } else {
                            let cfg = olem_ws.join(".mcp.json");
                            run_claude_arm(
                                "olem",
                                &olem_ws,
                                &log_dir,
                                parsed_task,
                                model.as_deref(),
                                Some(&cfg),
                                timeout_sec,
                            )
                        }
                    } else if host == "dsh" {
                        let ws = if arm_name == "native" {
                            &native_ws
                        } else {
                            &olem_ws
                        };
                        run_dsh_arm(
                            arm_name,
                            ws,
                            &log_dir,
                            parsed_task,
                            model.as_deref(),
                            timeout_sec,
                        )
                    } else if arm_name == "native" {
                        run_agy_arm(
                            "native",
                            &native_ws,
                            &log_dir,
                            parsed_task,
                            model.as_deref(),
                            timeout_sec,
                        )
                    } else {
                        run_agy_arm(
                            "olem",
                            &olem_ws,
                            &log_dir,
                            parsed_task,
                            model.as_deref(),
                            timeout_sec,
                        )
                    }
                };

                let (mut native_res, mut olem_res) = if parallel_arms && run_native && run_olem {
                    std::thread::scope(|s| {
                        let h_nat = s.spawn(|| run_single_arm("native"));
                        let h_olm = s.spawn(|| run_single_arm("olem"));
                        let nr = h_nat
                            .join()
                            .map_err(|_| anyhow::anyhow!("native arm thread panicked"))??;
                        let or = h_olm
                            .join()
                            .map_err(|_| anyhow::anyhow!("olem arm thread panicked"))??;
                        Ok::<_, anyhow::Error>((Some(nr), Some(or)))
                    })?
                } else {
                    let nr = if run_native {
                        Some(run_single_arm("native")?)
                    } else {
                        None
                    };
                    let or = if run_olem {
                        Some(run_single_arm("olem")?)
                    } else {
                        None
                    };
                    (nr, or)
                };

                if run_olem {
                    DaemonClient::shutdown_if_running(&discover_repo(&olem_ws).socket_path()).await;
                }
                if trial_count > 1 {
                    archive_active_trial_workspaces(
                        &exec_dir,
                        &log_dir,
                        &mut manifest,
                        &mut native_res,
                        &mut olem_res,
                    )?;
                }
                let trial_report = AbBenchmarkReport {
                    task: Some(parsed_task.as_str().to_string()),
                    label: label.clone(),
                    plugin_provenance: plugin_provenance.clone(),
                    manifest,
                    native: native_res,
                    olem: olem_res,
                };
                if trial_count > 1 {
                    let _ = fs::write(
                        trial_dir.join("ab_report.json"),
                        serde_json::to_string_pretty(&trial_report)?,
                    );
                }
                runs.push(trial_report);
            }

            if trial_count == 1 {
                let single = &runs[0];
                fs::create_dir_all(&out_dir)?;
                fs::write(
                    out_dir.join("ab_report.json"),
                    serde_json::to_string_pretty(single)?,
                )?;
                println!("{}", serde_json::to_string_pretty(single)?);
            } else {
                let nat_runs: Vec<&ArmResult> =
                    runs.iter().filter_map(|r| r.native.as_ref()).collect();
                let olm_runs: Vec<&ArmResult> =
                    runs.iter().filter_map(|r| r.olem.as_ref()).collect();
                let native_pass_rate = if nat_runs.is_empty() {
                    0.0
                } else {
                    nat_runs.iter().filter(|a| a.judge_passed).count() as f64
                        / nat_runs.len() as f64
                };
                let olem_pass_rate = if olm_runs.is_empty() {
                    0.0
                } else {
                    olm_runs.iter().filter(|a| a.judge_passed).count() as f64
                        / olm_runs.len() as f64
                };
                let tok_deltas: Vec<f64> = runs
                    .iter()
                    .filter_map(|r| {
                        let n = r.native.as_ref()?.token_usage.total_tokens? as f64;
                        let o = r.olem.as_ref()?.token_usage.total_tokens? as f64;
                        (n > 0.0).then_some((n - o) * 100.0 / n)
                    })
                    .collect();
                let wall_deltas: Vec<f64> = runs
                    .iter()
                    .filter_map(|r| {
                        let n = r.native.as_ref()?.wall_time_ms.max(1) as f64;
                        let o = r.olem.as_ref()?.wall_time_ms as f64;
                        Some((n - o) * 100.0 / n)
                    })
                    .collect();
                let multi = MultiTrialAbReport {
                    task: Some(parsed_task.as_str().to_string()),
                    label,
                    plugin_provenance,
                    trials: trial_count,
                    host,
                    model,
                    native_pass_rate,
                    olem_pass_rate,
                    token_reduction_pct: (!tok_deltas.is_empty())
                        .then(|| summarize_interval(tok_deltas)),
                    wall_time_reduction_pct: (!wall_deltas.is_empty())
                        .then(|| summarize_interval(wall_deltas)),
                    runs,
                };
                fs::create_dir_all(&out_dir)?;
                fs::write(
                    out_dir.join("ab_multi_trial_report.json"),
                    serde_json::to_string_pretty(&multi)?,
                )?;
                println!("{}", serde_json::to_string_pretty(&multi)?);
            }
        }
        BenchCmd::M2 {
            out_file,
            olem_binary,
        } => {
            let bin = match olem_binary {
                Some(b) => fs::canonicalize(&b).unwrap_or(b),
                None => std::env::current_exe().context("cannot locate current olem binary")?,
            };
            let report = crate::m2_bench::run_m2_suite(&bin).await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = out_file {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, &json)?;
            }
            println!("{json}");
            if !report.all_slas_passed {
                std::process::exit(1);
            }
        }
        BenchCmd::M3 {
            out_file,
            olem_binary,
        } => {
            let bin = match olem_binary {
                Some(b) => fs::canonicalize(&b).unwrap_or(b),
                None => std::env::current_exe().context("cannot locate current olem binary")?,
            };
            let report = crate::m3_bench::run_m3_suite(&bin).await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = out_file {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, &json)?;
            }
            println!("{json}");
            if !report.all_slas_passed {
                std::process::exit(1);
            }
        }
        BenchCmd::M4 {
            workspace_root,
            out_file,
            markdown_out,
            olem_binary,
        } => {
            let bin = olem_binary.map(|b| fs::canonicalize(&b).unwrap_or(b));
            let report = crate::m4_bench::run_m4_bench(
                &workspace_root,
                bin.as_deref(),
                markdown_out.as_deref(),
            )
            .await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = out_file {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, &json)?;
            }
            println!("{json}");
            if !report.all_release_gates_passed {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

/// Builds the deterministic `ledger-kit` seed Git repository and clones two verified-identical
/// throwaway workspaces (`repo-native` and `repo-olem`).
#[allow(dead_code)]
pub fn prepare_workspaces(out_dir: &Path) -> Result<BenchManifest> {
    prepare_workspaces_for_task(out_dir, BenchTask::LedgerSpoiler)
}

fn archive_active_trial_workspaces(
    exec_dir: &Path,
    trial_dir: &Path,
    manifest: &mut BenchManifest,
    native_res: &mut Option<ArmResult>,
    olem_res: &mut Option<ArmResult>,
) -> Result<()> {
    if exec_dir == trial_dir {
        return Ok(());
    }
    fs::create_dir_all(trial_dir)?;
    let move_subdir = |src: &Path, dst: &Path| -> Result<()> {
        if dst.exists() {
            let _ = fs::remove_dir_all(dst);
        }
        if src.exists() {
            fs::rename(src, dst).with_context(|| {
                format!(
                    "failed to archive trial workspace {} -> {}",
                    src.display(),
                    dst.display()
                )
            })?;
        }
        Ok(())
    };
    let canon_exec = fs::canonicalize(exec_dir).unwrap_or_else(|_| exec_dir.to_path_buf());
    move_subdir(&canon_exec.join("seed-repo"), &trial_dir.join("seed-repo"))?;
    let archived_native = trial_dir.join("repo-native");
    let archived_olem = trial_dir.join("repo-olem");
    move_subdir(&manifest.native_workspace.path, &archived_native)?;
    move_subdir(&manifest.olem_workspace.path, &archived_olem)?;
    manifest.native_workspace.path = archived_native.clone();
    manifest.olem_workspace.path = archived_olem.clone();
    if let Some(nr) = native_res.as_mut() {
        nr.workspace = archived_native;
    }
    if let Some(or) = olem_res.as_mut() {
        or.workspace = archived_olem;
    }
    let _ = fs::remove_dir_all(exec_dir);
    Ok(())
}

/// Builds the seed Git repository for `task` and clones two verified-identical throwaway workspaces.
pub fn prepare_workspaces_for_task(out_dir: &Path, task: BenchTask) -> Result<BenchManifest> {
    if out_dir.exists() {
        fs::remove_dir_all(out_dir)
            .with_context(|| format!("failed to reset bench dir {}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir)?;
    let canon_out = fs::canonicalize(out_dir)?;

    let seed_dir = canon_out.join("seed-repo");
    let native_dir = canon_out.join("repo-native");
    let olem_dir = canon_out.join("repo-olem");

    match task {
        BenchTask::LedgerSpoiler | BenchTask::LedgerSymptom => create_seed_repo(&seed_dir)?,
        BenchTask::CochangeScale => create_cochange_repo(&seed_dir)?,
    }
    let seed_commit = git_head(&seed_dir)?;

    run_git(
        &canon_out,
        &[
            "clone",
            "-q",
            seed_dir.to_str().unwrap(),
            native_dir.to_str().unwrap(),
        ],
    )?;
    run_git(
        &canon_out,
        &[
            "clone",
            "-q",
            seed_dir.to_str().unwrap(),
            olem_dir.to_str().unwrap(),
        ],
    )?;

    let native_check = verify_initial_workspace(&native_dir)?;
    let olem_check = verify_initial_workspace(&olem_dir)?;

    let expected_initial = match task {
        BenchTask::LedgerSpoiler | BenchTask::LedgerSymptom => {
            native_check.initial_failed == 4 && native_check.initial_test_exit != 0
        }
        BenchTask::CochangeScale => native_check.initial_test_exit != 0,
    };

    let identical = native_check.head_commit == seed_commit
        && olem_check.head_commit == seed_commit
        && native_check.tree_blake3 == olem_check.tree_blake3
        && native_check.initial_test_exit == olem_check.initial_test_exit
        && native_check.initial_passed == olem_check.initial_passed
        && native_check.initial_failed == olem_check.initial_failed
        && expected_initial;

    let manifest = BenchManifest {
        task: Some(task.as_str().to_string()),
        task_name: task.title().to_string(),
        task_prompt: task.prompt().to_string(),
        seed_commit,
        native_workspace: native_check,
        olem_workspace: olem_check,
        identical_initial_state: identical,
    };

    fs::write(
        canon_out.join("bench-manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;

    Ok(manifest)
}

fn parse_arm_subset(raw: &str) -> Result<(bool, bool)> {
    let mut nat = false;
    let mut olm = false;
    for part in raw.split(',') {
        match part.trim() {
            "" => {}
            "native" => nat = true,
            "olem" => olm = true,
            other => anyhow::bail!("unknown arm `{other}` in --arms (expected native, olem)"),
        }
    }
    if !nat && !olm {
        anyhow::bail!("--arms must select at least one arm (`native` or `olem`)");
    }
    Ok((nat, olm))
}

fn capture_agy_plugin_provenance() -> Option<Value> {
    let out = Command::new("agy")
        .args(["plugin", "list", "--json"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if stdout.is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(&stdout)
        .ok()
        .or(Some(Value::String(stdout)))
}

fn verify_initial_workspace(ws: &Path) -> Result<WorkspaceCheck> {
    let head_commit = git_head(ws)?;
    let tree_blake3 = compute_tree_blake3(ws)?;
    let (exit_code, passed, failed, _) = run_cargo_judge(ws)?;
    Ok(WorkspaceCheck {
        path: ws.to_path_buf(),
        head_commit,
        tree_blake3,
        initial_test_exit: exit_code,
        initial_passed: passed,
        initial_failed: failed,
    })
}

fn run_agy_arm(
    arm: &str,
    workspace: &Path,
    out_dir: &Path,
    task: BenchTask,
    model: Option<&str>,
    timeout_sec: u64,
) -> Result<ArmResult> {
    let mut cmd = Command::new("agy");
    cmd.current_dir(workspace)
        .arg("-p")
        .arg(task.prompt())
        .arg("--output-format")
        .arg("stream-json")
        .arg("--dangerously-skip-permissions")
        .arg("--print-timeout")
        .arg(format!("{timeout_sec}s"))
        .stdin(Stdio::null());

    if let Some(m) = model {
        cmd.arg("--model").arg(m);
    }

    let started = Instant::now();
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `agy` CLI")?;

    let deadline = Instant::now() + std::time::Duration::from_secs(timeout_sec + 15);
    let (status, stdout_bytes, stderr_bytes) = wait_child_draining_pipes(&mut child, deadline)?;
    let wall_time_ms = started.elapsed().as_millis() as u64;
    let cli_exit_code = status.code().unwrap_or(-1);

    let raw_log_path = out_dir.join(format!("{arm}_raw.jsonl"));
    let stderr_log_path = out_dir.join(format!("{arm}_stderr.log"));
    let judge_log_path = out_dir.join(format!("{arm}_judge.log"));

    fs::write(&raw_log_path, &stdout_bytes)?;
    fs::write(&stderr_log_path, &stderr_bytes)?;

    let parsed = parse_agy_stream_telemetry(&stdout_bytes, model);
    let estimated_cost_usd = compute_estimated_cost_usd(
        parsed.token_usage.input_tokens,
        parsed.token_usage.cache_read_input_tokens,
        parsed.token_usage.output_tokens,
    );

    let (judge_exit_code, judge_passed_tests, judge_failed_tests, hidden_judge_passed, judge_log) =
        run_task_judge(workspace, task)?;
    fs::write(&judge_log_path, &judge_log)?;

    let visible_ok = judge_exit_code == 0 && judge_failed_tests == 0;
    let judge_passed = visible_ok && hidden_judge_passed.unwrap_or(true);

    Ok(ArmResult {
        arm: arm.to_string(),
        host: "agy".to_string(),
        requested_model: model.map(str::to_string),
        resolved_models: parsed.token_usage.models.clone(),
        workspace: workspace.to_path_buf(),
        cli_exit_code,
        wall_time_ms,
        api_duration_ms: parsed.api_duration_ms,
        num_turns: parsed.num_turns,
        tool_calls_total: parsed.tool_calls_total,
        olem_tool_calls: parsed.olem_tool_calls,
        tool_errors: parsed.tool_errors,
        olem_tool_error_count: parsed.olem_tool_error_count,
        estimated_cost_usd,
        host_is_error: parsed.host_is_error,
        judge_passed,
        hidden_judge_passed,
        judge_exit_code,
        judge_passed_tests,
        judge_failed_tests,
        token_usage: parsed.token_usage,
        raw_log_path,
        stderr_log_path,
        judge_log_path,
    })
}

fn find_dsh_binary() -> Result<PathBuf> {
    if let Some(env_bin) = std::env::var_os("DSH_BIN")
        && !env_bin.is_empty()
    {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            #[cfg(windows)]
            let cands = [dir.join("dsh.cmd"), dir.join("dsh.exe"), dir.join("dsh")];
            #[cfg(not(windows))]
            let cands = [dir.join("dsh")];
            for c in cands {
                if c.is_file() {
                    return Ok(c);
                }
            }
        }
    }
    let mac_app_cli =
        PathBuf::from("/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh");
    if mac_app_cli.is_file() {
        return Ok(mac_app_cli);
    }
    anyhow::bail!(
        "cannot locate DeepSeek Harness `dsh` CLI in DSH_BIN, PATH, or `/Applications/DeepSeek Harness.app`"
    )
}

fn extract_top_level_yaml_entry_by_id(raw_yaml: &str, target_id: &str) -> Option<String> {
    let lines: Vec<&str> = raw_yaml.lines().collect();
    let needle_dq = format!("- id: \"{target_id}\"");
    let needle_sq = format!("- id: '{target_id}'");
    let needle_plain = format!("- id: {target_id}");
    let start = lines.iter().position(|l| {
        let t = l.trim_end();
        t == needle_plain || t == needle_dq || t == needle_sq
    })?;
    let mut end = lines.len();
    for (idx, line) in lines.iter().enumerate().skip(start + 1) {
        if line.starts_with("- ") || line.starts_with("# --- OLEM_MANAGED_START ---") {
            end = idx;
            break;
        }
    }
    Some(lines[start..end].join("\n"))
}

fn parse_dsh_provider_model(
    requested: Option<&str>,
    llm_block: Option<&str>,
) -> Option<(String, String)> {
    let raw = requested?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some((prov, model)) = raw.split_once('/').or_else(|| raw.split_once(':')) {
        let prov = prov.trim();
        let model = model.trim();
        if let Some(resolved) = find_model_under_dsh_provider(llm_block, Some(prov), model) {
            return Some(resolved);
        }
        return Some((prov.to_string(), model.to_string()));
    }
    find_model_under_dsh_provider(llm_block, None, raw)
}

fn find_model_under_dsh_provider(
    llm_block: Option<&str>,
    provider_filter: Option<&str>,
    model_query: &str,
) -> Option<(String, String)> {
    let block = llm_block?;
    let q_lower = model_query.to_ascii_lowercase();
    let mut cur_provider: Option<String> = None;
    let mut in_providers = false;
    let mut exact_hit: Option<(String, String)> = None;
    let mut substr_hit: Option<(String, String)> = None;

    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 4 && trimmed == "providers:" {
            in_providers = true;
            continue;
        }
        if !in_providers {
            continue;
        }
        if indent == 6 && trimmed.ends_with(':') {
            cur_provider = Some(trimmed.trim_end_matches(':').trim().to_string());
            continue;
        }
        if let Some(ref prov) = cur_provider
            && provider_filter.is_none_or(|pf| pf.eq_ignore_ascii_case(prov))
            && let Some(rest) = trimmed
                .strip_prefix("- id:")
                .or_else(|| trimmed.strip_prefix("id:"))
        {
            let mid = rest.trim().trim_matches('"').trim_matches('\'');
            if mid.eq_ignore_ascii_case(model_query) {
                exact_hit = Some((prov.clone(), mid.to_string()));
                break;
            }
            if substr_hit.is_none() && mid.to_ascii_lowercase().contains(&q_lower) {
                substr_hit = Some((prov.clone(), mid.to_string()));
            }
        }
    }
    exact_hit.or(substr_hit)
}

fn write_dsh_bench_runtime_patch(
    out_dir: &Path,
    arm: &str,
    model: Option<&str>,
) -> Result<(PathBuf, Option<String>)> {
    let dsh_home = std::env::var_os("DSH_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".dsh")));
    let mut llm_block = None;
    if let Some(ref home) = dsh_home {
        for prof in ["desktop", "web", "headless", "tui"] {
            let cand = home.join("profiles").join(prof).join("cordis.patch.yml");
            if let Ok(raw) = fs::read_to_string(&cand)
                && let Some(blk) = extract_top_level_yaml_entry_by_id(&raw, "llm-pi-ai")
            {
                llm_block = Some(blk);
                break;
            }
        }
    }
    let resolved_route = parse_dsh_provider_model(model, llm_block.as_deref());
    let mut yaml_parts = vec!["- id: credentials\n  disabled: false".to_string()];
    if let Some(ref blk) = llm_block {
        yaml_parts.push(blk.clone());
    }
    let resolved_label = if let Some((ref prov, ref mod_id)) = resolved_route {
        yaml_parts.push(format!(
            "- id: agent-default-model\n  config:\n    provider: \"{prov}\"\n    model: \"{mod_id}\""
        ));
        Some(format!("{prov}/{mod_id}"))
    } else {
        model.map(str::to_string)
    };
    let patch_path = out_dir.join(format!("{arm}_dsh_runtime.patch.yml"));
    fs::write(&patch_path, format!("{}\n", yaml_parts.join("\n")))?;
    Ok((patch_path, resolved_label))
}

fn run_dsh_arm(
    arm: &str,
    workspace: &Path,
    out_dir: &Path,
    task: BenchTask,
    model: Option<&str>,
    timeout_sec: u64,
) -> Result<ArmResult> {
    let dsh_bin = find_dsh_binary()?;
    let (runtime_patch, resolved_label) = write_dsh_bench_runtime_patch(out_dir, arm, model)?;

    let mut cmd = Command::new(&dsh_bin);
    cmd.current_dir(workspace)
        .arg("--profile")
        .arg("headless")
        .arg("--patch")
        .arg(&runtime_patch);
    if arm == "olem" {
        let olem_patch = workspace.join(".dsh").join("olem.patch.yml");
        cmd.arg("--patch").arg(&olem_patch);
    }
    cmd.arg("--json")
        .arg("--permission-mode")
        .arg("danger-full-access")
        .arg("--approval-policy")
        .arg("never")
        .arg(task.prompt())
        .stdin(Stdio::null());

    let started = Instant::now();
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn `dsh` CLI at {}", dsh_bin.display()))?;

    let deadline = Instant::now() + std::time::Duration::from_secs(timeout_sec + 15);
    let (status, stdout_bytes, stderr_bytes) = wait_child_draining_pipes(&mut child, deadline)?;
    let wall_time_ms = started.elapsed().as_millis() as u64;
    let cli_exit_code = status.code().unwrap_or(-1);

    let raw_log_path = out_dir.join(format!("{arm}_raw.jsonl"));
    let stderr_log_path = out_dir.join(format!("{arm}_stderr.log"));
    let judge_log_path = out_dir.join(format!("{arm}_judge.log"));

    fs::write(&raw_log_path, &stdout_bytes)?;
    fs::write(&stderr_log_path, &stderr_bytes)?;

    let parsed = parse_dsh_stream_telemetry(&stdout_bytes, resolved_label.as_deref().or(model));
    let estimated_cost_usd = compute_estimated_cost_usd(
        parsed.token_usage.input_tokens,
        parsed.token_usage.cache_read_input_tokens,
        parsed.token_usage.output_tokens,
    );

    let (judge_exit_code, judge_passed_tests, judge_failed_tests, hidden_judge_passed, judge_log) =
        run_task_judge(workspace, task)?;
    fs::write(&judge_log_path, &judge_log)?;

    let visible_ok = judge_exit_code == 0 && judge_failed_tests == 0;
    let judge_passed = visible_ok && hidden_judge_passed.unwrap_or(true);

    Ok(ArmResult {
        arm: arm.to_string(),
        host: "dsh".to_string(),
        requested_model: model.map(str::to_string),
        resolved_models: parsed.token_usage.models.clone(),
        workspace: workspace.to_path_buf(),
        cli_exit_code,
        wall_time_ms,
        api_duration_ms: parsed.api_duration_ms,
        num_turns: parsed.num_turns,
        tool_calls_total: parsed.tool_calls_total,
        olem_tool_calls: parsed.olem_tool_calls,
        tool_errors: parsed.tool_errors,
        olem_tool_error_count: parsed.olem_tool_error_count,
        estimated_cost_usd,
        host_is_error: parsed.host_is_error,
        judge_passed,
        hidden_judge_passed,
        judge_exit_code,
        judge_passed_tests,
        judge_failed_tests,
        token_usage: parsed.token_usage,
        raw_log_path,
        stderr_log_path,
        judge_log_path,
    })
}

fn parse_dsh_stream_telemetry(
    stdout: &[u8],
    requested_model: Option<&str>,
) -> ParsedStreamTelemetry {
    const ALL_OLEM_TOOLS: [&str; 5] = [
        "olem_explore",
        "olem_impact",
        "olem_apply",
        "olem_verify",
        "olem_code_mode",
    ];
    let text = String::from_utf8_lossy(stdout);
    let mut llm_steps = 0u64;
    let mut tool_calls_total = 0usize;
    let mut olem_tool_calls = Vec::new();
    let mut call_id_to_tool: BTreeMap<String, (String, Option<&'static str>)> = BTreeMap::new();
    let mut tool_errors = Vec::new();
    let mut olem_tool_error_count = 0usize;
    let mut sum_input = 0u64;
    let mut sum_output = 0u64;
    let mut sum_cache_read = 0u64;
    let mut sum_cache_write = 0u64;
    let mut sum_total = 0u64;
    let mut saw_usage = false;
    let mut host_is_error: Option<bool> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        match v.get("type").and_then(Value::as_str).unwrap_or("") {
            "status" => {
                let phase = v.get("phase").and_then(Value::as_str).unwrap_or("");
                if phase == "step_end" {
                    llm_steps += 1;
                    if let Some(u) = v.get("usage") {
                        saw_usage = true;
                        sum_input += u.get("inputTokens").and_then(Value::as_u64).unwrap_or(0);
                        sum_output += u.get("outputTokens").and_then(Value::as_u64).unwrap_or(0);
                        sum_cache_read += u
                            .get("cacheReadTokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        sum_cache_write += u
                            .get("cacheWriteTokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        sum_total += u.get("totalTokens").and_then(Value::as_u64).unwrap_or(0);
                    }
                }
            }
            "tool_call" => {
                tool_calls_total += 1;
                let tname = v.get("tool").and_then(Value::as_str).unwrap_or("unknown");
                let matched_olem = ALL_OLEM_TOOLS
                    .into_iter()
                    .find(|cand| tname.ends_with(cand));
                if let Some(short) = matched_olem {
                    olem_tool_calls.push(short.to_string());
                }
                if let Some(cid) = v.get("callId").and_then(Value::as_str) {
                    call_id_to_tool.insert(cid.to_string(), (tname.to_string(), matched_olem));
                }
            }
            "tool_result" => {
                let status = v.get("status").and_then(Value::as_str).unwrap_or("");
                if !status.is_empty() && status != "completed" {
                    let cid = v.get("callId").and_then(Value::as_str).unwrap_or("");
                    let (raw_name, matched_olem) = call_id_to_tool
                        .get(cid)
                        .map(|(n, m)| (n.as_str(), *m))
                        .unwrap_or(("unknown", None));
                    if matched_olem.is_some() {
                        olem_tool_error_count += 1;
                    }
                    let msg = v
                        .get("error")
                        .or_else(|| v.get("result"))
                        .and_then(|e| {
                            e.as_str().map(str::to_string).or_else(|| {
                                e.get("message").and_then(Value::as_str).map(str::to_string)
                            })
                        })
                        .unwrap_or_else(|| format!("tool_result status={status}"));
                    tool_errors.push(ToolErrorRecord {
                        tool: matched_olem.unwrap_or(raw_name).to_string(),
                        message: msg,
                    });
                }
            }
            "final" => {
                let kind = v
                    .get("reason")
                    .and_then(|r| r.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                host_is_error = Some(kind != "completed");
            }
            _ => {}
        }
    }

    let models = requested_model
        .map(|m| vec![m.to_string()])
        .unwrap_or_default();

    ParsedStreamTelemetry {
        api_duration_ms: None,
        num_turns: (llm_steps > 0).then_some(llm_steps),
        tool_calls_total,
        olem_tool_calls,
        tool_errors,
        olem_tool_error_count,
        host_is_error: Some(host_is_error.unwrap_or(true)),
        token_usage: TokenUsageReport {
            source: "dsh --profile headless --json (summed step_end.usage)".to_string(),
            input_tokens: saw_usage.then_some(sum_input),
            output_tokens: saw_usage.then_some(sum_output),
            thinking_tokens: None,
            cache_creation_input_tokens: (sum_cache_write > 0).then_some(sum_cache_write),
            cache_read_input_tokens: saw_usage.then_some(sum_cache_read),
            total_prompt_tokens: saw_usage.then_some(sum_input + sum_cache_read),
            total_tokens: saw_usage.then_some(sum_total),
            total_cost_usd: None,
            models,
        },
    }
}

struct ParsedStreamTelemetry {
    api_duration_ms: Option<u64>,
    num_turns: Option<u64>,
    tool_calls_total: usize,
    olem_tool_calls: Vec<String>,
    tool_errors: Vec<ToolErrorRecord>,
    olem_tool_error_count: usize,
    host_is_error: Option<bool>,
    token_usage: TokenUsageReport,
}

fn parse_agy_stream_telemetry(
    stdout: &[u8],
    requested_model: Option<&str>,
) -> ParsedStreamTelemetry {
    let text = String::from_utf8_lossy(stdout);
    let mut resolved_model: Option<String> = requested_model.map(str::to_string);
    let mut agent_response_turns = 0u64;
    let mut tool_calls_total = 0usize;
    let mut olem_tool_calls = Vec::new();
    let mut tool_errors = Vec::new();
    let mut olem_tool_error_count = 0usize;
    let mut final_result: Option<Value> = None;
    let mut sum_input = 0u64;
    let mut sum_output = 0u64;
    let mut sum_thinking = 0u64;
    let mut sum_cache_read = 0u64;
    let mut sum_total = 0u64;
    let mut saw_step_usage = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let event = v.get("event").and_then(Value::as_str).unwrap_or("");
        if event == "init" {
            if let Some(m) = v
                .get("init")
                .and_then(|i| i.get("model"))
                .and_then(Value::as_str)
            {
                resolved_model = Some(m.to_string());
            }
        } else if event == "step_update" {
            if let Some(su) = v.get("step_update") {
                let state = su.get("state").and_then(Value::as_str).unwrap_or("");
                let stype = su.get("step_type").and_then(Value::as_str).unwrap_or("");
                if state == "DONE" && matches!(stype, "agent_response" | "planner_response") {
                    agent_response_turns += 1;
                    if let Some(u) = su.get("usage") {
                        saw_step_usage = true;
                        sum_input += u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                        sum_output += u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
                        sum_thinking += u
                            .get("thinking_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        sum_cache_read += u
                            .get("cache_read_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        sum_total += u.get("total_tokens").and_then(Value::as_u64).unwrap_or(0);
                    }
                } else if matches!(state, "DONE" | "ERROR")
                    && !matches!(
                        stype,
                        "agent_response"
                            | "planner_response"
                            | "user_input"
                            | "system_message"
                            | ""
                    )
                {
                    const ALL_OLEM_TOOLS: [&str; 5] = [
                        "olem_explore",
                        "olem_impact",
                        "olem_apply",
                        "olem_verify",
                        "olem_code_mode",
                    ];
                    tool_calls_total += 1;
                    let tname = su.get("tool_name").and_then(Value::as_str).unwrap_or("");
                    let matched_olem = ALL_OLEM_TOOLS
                        .into_iter()
                        .find(|cand| tname.ends_with(cand))
                        .or_else(|| {
                            if tname == "call_mcp_tool" {
                                su.get("tool_info")
                                    .and_then(|ti| ti.get("parameters"))
                                    .and_then(|p| p.get("ToolName"))
                                    .and_then(Value::as_str)
                                    .filter(|inner| ALL_OLEM_TOOLS.contains(inner))
                            } else {
                                None
                            }
                        });
                    if let Some(short) = matched_olem {
                        olem_tool_calls.push(short.to_string());
                    }
                    if state == "ERROR" {
                        let msg = su
                            .get("tool_info")
                            .and_then(|ti| ti.get("error"))
                            .and_then(|e| {
                                e.get("message")
                                    .and_then(Value::as_str)
                                    .or_else(|| e.as_str())
                            })
                            .unwrap_or("unknown tool error")
                            .to_string();
                        if matched_olem.is_some() {
                            olem_tool_error_count += 1;
                        }
                        tool_errors.push(ToolErrorRecord {
                            tool: matched_olem.unwrap_or(tname).to_string(),
                            message: msg,
                        });
                    }
                }
            }
        } else if event == "result" {
            final_result = v.get("result").cloned();
        } else if v.get("status").is_some() && v.get("usage").is_some() {
            final_result = Some(v);
        }
    }

    let models = resolved_model.into_iter().collect::<Vec<_>>();

    let Some(res) = final_result else {
        return ParsedStreamTelemetry {
            api_duration_ms: None,
            num_turns: (agent_response_turns > 0).then_some(agent_response_turns),
            tool_calls_total,
            olem_tool_calls,
            tool_errors,
            olem_tool_error_count,
            host_is_error: Some(true),
            token_usage: TokenUsageReport {
                source: if saw_step_usage {
                    "agy --output-format stream-json (summed DONE step_update.usage on timeout)"
                        .to_string()
                } else {
                    "agy --output-format stream-json (missing result event)".to_string()
                },
                input_tokens: saw_step_usage.then_some(sum_input),
                output_tokens: saw_step_usage.then_some(sum_output),
                thinking_tokens: saw_step_usage.then_some(sum_thinking),
                cache_creation_input_tokens: None,
                cache_read_input_tokens: saw_step_usage.then_some(sum_cache_read),
                total_prompt_tokens: saw_step_usage.then_some(sum_input + sum_cache_read),
                total_tokens: saw_step_usage.then_some(sum_total),
                total_cost_usd: None,
                models,
            },
        };
    };

    let api_duration_ms = res
        .get("duration_seconds")
        .and_then(Value::as_f64)
        .map(|s| (s * 1000.0) as u64);
    let num_turns = if agent_response_turns > 0 {
        Some(agent_response_turns)
    } else {
        res.get("num_turns").and_then(Value::as_u64)
    };
    let host_is_error = res
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s != "SUCCESS");

    let usage = res.get("usage");
    let input_tokens = usage
        .and_then(|u| u.get("input_tokens"))
        .and_then(Value::as_u64);
    let output_tokens = usage
        .and_then(|u| u.get("output_tokens"))
        .and_then(Value::as_u64);
    let thinking_tokens = usage
        .and_then(|u| u.get("thinking_tokens"))
        .and_then(Value::as_u64);
    let cache_read = usage
        .and_then(|u| u.get("cache_read_tokens"))
        .and_then(Value::as_u64);
    let total_tokens = usage
        .and_then(|u| u.get("total_tokens"))
        .and_then(Value::as_u64);

    ParsedStreamTelemetry {
        api_duration_ms,
        num_turns,
        tool_calls_total,
        olem_tool_calls,
        tool_errors,
        olem_tool_error_count,
        host_is_error,
        token_usage: TokenUsageReport {
            source: "agy --output-format stream-json (result.usage + DONE/ERROR step_updates)"
                .to_string(),
            input_tokens,
            output_tokens,
            thinking_tokens,
            cache_creation_input_tokens: None,
            cache_read_input_tokens: cache_read,
            total_prompt_tokens: match (input_tokens, cache_read) {
                (None, None) => None,
                (i, cr) => Some(i.unwrap_or(0) + cr.unwrap_or(0)),
            },
            total_tokens,
            total_cost_usd: None,
            models,
        },
    }
}

fn run_claude_arm(
    arm: &str,
    workspace: &Path,
    out_dir: &Path,
    task: BenchTask,
    model: Option<&str>,
    mcp_config_file: Option<&Path>,
    timeout_sec: u64,
) -> Result<ArmResult> {
    let mut cmd = Command::new("claude");
    cmd.current_dir(workspace)
        .arg("-p")
        .arg(task.prompt())
        .arg("--output-format")
        .arg("stream-json")
        .arg("--verbose")
        .arg("--no-session-persistence")
        .arg("--dangerously-skip-permissions")
        .arg("--strict-mcp-config")
        .stdin(Stdio::null());

    if let Some(m) = model {
        cmd.arg("--model").arg(m);
    }

    match mcp_config_file {
        Some(cfg) => {
            cmd.arg("--mcp-config").arg(cfg);
        }
        None => {
            cmd.arg("--mcp-config").arg(r#"{"mcpServers":{}}"#);
        }
    }

    let started = Instant::now();
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `claude` CLI")?;

    // Drain stdout/stderr concurrently while polling timeout so OS 64 KB pipe buffers never deadlock!
    let deadline = Instant::now() + std::time::Duration::from_secs(timeout_sec);
    let (status, stdout_bytes, stderr_bytes) = wait_child_draining_pipes(&mut child, deadline)?;
    let wall_time_ms = started.elapsed().as_millis() as u64;
    let cli_exit_code = status.code().unwrap_or(-1);

    let raw_log_path = out_dir.join(format!("{arm}_raw.jsonl"));
    let stderr_log_path = out_dir.join(format!("{arm}_stderr.log"));
    let judge_log_path = out_dir.join(format!("{arm}_judge.log"));

    fs::write(&raw_log_path, &stdout_bytes)?;
    fs::write(&stderr_log_path, &stderr_bytes)?;

    let (
        api_duration_ms,
        num_turns,
        tool_calls_total,
        olem_tool_calls,
        tool_errors,
        host_is_error,
        token_usage,
    ) = parse_claude_json_telemetry(&stdout_bytes);
    let estimated_cost_usd = token_usage.total_cost_usd.or_else(|| {
        compute_estimated_cost_usd(
            token_usage.input_tokens,
            token_usage.cache_read_input_tokens,
            token_usage.output_tokens,
        )
    });

    // Run independent identical judge suite (`cargo test --all-targets`)
    let (judge_exit_code, judge_passed_tests, judge_failed_tests, hidden_judge_passed, judge_log) =
        run_task_judge(workspace, task)?;
    fs::write(&judge_log_path, &judge_log)?;

    let visible_ok = judge_exit_code == 0 && judge_failed_tests == 0;
    let judge_passed = visible_ok && hidden_judge_passed.unwrap_or(true);
    let olem_tool_error_count = tool_errors
        .iter()
        .filter(|e| e.tool.contains("olem_"))
        .count();

    Ok(ArmResult {
        arm: arm.to_string(),
        host: "claude".to_string(),
        requested_model: model.map(str::to_string),
        resolved_models: token_usage.models.clone(),
        workspace: workspace.to_path_buf(),
        cli_exit_code,
        wall_time_ms,
        api_duration_ms,
        num_turns,
        tool_calls_total,
        olem_tool_calls,
        tool_errors,
        olem_tool_error_count,
        estimated_cost_usd,
        host_is_error,
        judge_passed,
        hidden_judge_passed,
        judge_exit_code,
        judge_passed_tests,
        judge_failed_tests,
        token_usage,
        raw_log_path,
        stderr_log_path,
        judge_log_path,
    })
}

fn wait_child_draining_pipes(
    child: &mut std::process::Child,
    deadline: Instant,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    use std::io::Read;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };

    let stdout_bytes = out_reader.join().unwrap_or_default();
    let stderr_bytes = err_reader.join().unwrap_or_default();
    Ok((status, stdout_bytes, stderr_bytes))
}

fn collect_claude_tool_uses(
    val: &Value,
    total: &mut usize,
    olem_calls: &mut Vec<String>,
    id_to_name: &mut BTreeMap<String, String>,
    tool_errors: &mut Vec<ToolErrorRecord>,
) {
    match val {
        Value::Object(map) => {
            let btype = map.get("type").and_then(Value::as_str);
            if btype == Some("tool_use") {
                *total += 1;
                if let Some(name) = map.get("name").and_then(Value::as_str) {
                    if let Some(id) = map.get("id").and_then(Value::as_str) {
                        id_to_name.insert(id.to_string(), name.to_string());
                    }
                    if name.contains("olem_") {
                        olem_calls.push(name.to_string());
                    }
                }
            } else if btype == Some("tool_result")
                && map.get("is_error").and_then(Value::as_bool) == Some(true)
            {
                let tool = map
                    .get("tool_use_id")
                    .and_then(Value::as_str)
                    .and_then(|id| id_to_name.get(id))
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                let msg = map
                    .get("content")
                    .and_then(|c| {
                        c.as_str()
                            .map(str::to_string)
                            .or_else(|| Some(c.to_string()))
                    })
                    .unwrap_or_else(|| "tool_result error".to_string());
                tool_errors.push(ToolErrorRecord { tool, message: msg });
            }
            for child in map.values() {
                collect_claude_tool_uses(child, total, olem_calls, id_to_name, tool_errors);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_claude_tool_uses(item, total, olem_calls, id_to_name, tool_errors);
            }
        }
        _ => {}
    }
}

#[allow(clippy::type_complexity)]
fn parse_claude_json_telemetry(
    stdout: &[u8],
) -> (
    Option<u64>,
    Option<u64>,
    usize,
    Vec<String>,
    Vec<ToolErrorRecord>,
    Option<bool>,
    TokenUsageReport,
) {
    let text = String::from_utf8_lossy(stdout);
    let mut tool_calls_total = 0usize;
    let mut olem_tool_calls = Vec::new();
    let mut id_to_name = BTreeMap::new();
    let mut tool_errors = Vec::new();
    let mut result_obj: Option<Value> = None;

    if let Ok(whole) = serde_json::from_str::<Value>(text.trim()) {
        collect_claude_tool_uses(
            &whole,
            &mut tool_calls_total,
            &mut olem_tool_calls,
            &mut id_to_name,
            &mut tool_errors,
        );
        if let Some(arr) = whole.as_array() {
            result_obj = arr
                .iter()
                .rev()
                .find(|v| {
                    v.get("type").and_then(Value::as_str) == Some("result")
                        || v.get("usage").is_some()
                })
                .cloned();
        } else {
            result_obj = Some(whole);
        }
    } else {
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            collect_claude_tool_uses(
                &v,
                &mut tool_calls_total,
                &mut olem_tool_calls,
                &mut id_to_name,
                &mut tool_errors,
            );
            if v.get("type").and_then(Value::as_str) == Some("result") || v.get("usage").is_some() {
                result_obj = Some(v);
            }
        }
    }

    let Some(v) = result_obj else {
        return (
            None,
            None,
            tool_calls_total,
            olem_tool_calls,
            tool_errors,
            None,
            TokenUsageReport {
                source: "claude --output-format stream-json (unparseable)".to_string(),
                input_tokens: None,
                output_tokens: None,
                thinking_tokens: None,
                cache_creation_input_tokens: None,
                cache_read_input_tokens: None,
                total_prompt_tokens: None,
                total_tokens: None,
                total_cost_usd: None,
                models: vec![],
            },
        );
    };

    let api_duration_ms = v.get("duration_api_ms").and_then(Value::as_u64);
    let num_turns = v.get("num_turns").and_then(Value::as_u64);
    let host_is_error = v.get("is_error").and_then(Value::as_bool);
    let total_cost_usd = v.get("total_cost_usd").and_then(Value::as_f64);

    let usage = v.get("usage");
    let input_tokens = usage
        .and_then(|u| u.get("input_tokens"))
        .and_then(Value::as_u64);
    let output_tokens = usage
        .and_then(|u| u.get("output_tokens"))
        .and_then(Value::as_u64);
    let cache_creation = usage
        .and_then(|u| u.get("cache_creation_input_tokens"))
        .and_then(Value::as_u64);
    let cache_read = usage
        .and_then(|u| u.get("cache_read_input_tokens"))
        .and_then(Value::as_u64);

    let mut models = Vec::new();
    if let Some(mu) = v.get("modelUsage").and_then(Value::as_object) {
        for k in mu.keys() {
            models.push(k.clone());
        }
    }
    models.sort();

    let total_prompt_tokens = match (input_tokens, cache_creation, cache_read) {
        (None, None, None) => None,
        (i, cc, cr) => Some(i.unwrap_or(0) + cc.unwrap_or(0) + cr.unwrap_or(0)),
    };
    let total_tokens = match (total_prompt_tokens, output_tokens) {
        (Some(p), Some(o)) => Some(p + o),
        (Some(p), None) => Some(p),
        _ => None,
    };

    (
        api_duration_ms,
        num_turns,
        tool_calls_total,
        olem_tool_calls,
        tool_errors,
        host_is_error,
        TokenUsageReport {
            source: "claude --output-format stream-json (.usage & .modelUsage)".to_string(),
            input_tokens,
            output_tokens,
            thinking_tokens: usage
                .and_then(|u| u.get("output_tokens_details"))
                .and_then(|d| d.get("thinking_tokens"))
                .and_then(Value::as_u64),
            cache_creation_input_tokens: cache_creation,
            cache_read_input_tokens: cache_read,
            total_prompt_tokens,
            total_tokens,
            total_cost_usd,
            models,
        },
    )
}

fn run_cargo_judge(workspace: &Path) -> Result<(i32, usize, usize, String)> {
    let out = Command::new("cargo")
        .args(["test", "--all-targets", "--no-fail-fast"])
        .current_dir(workspace)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .context("failed to run cargo test judge")?;

    let exit_code = out.status.code().unwrap_or(-1);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let (passed, failed) = parse_cargo_test_totals(&combined);
    Ok((exit_code, passed, failed, combined))
}

fn parse_cargo_test_totals(log: &str) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    for line in log.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("test result:") {
            for part in trimmed.split(';') {
                let words: Vec<&str> = part.split_whitespace().collect();
                for w in words.windows(2) {
                    if w[1] == "passed" {
                        if let Ok(n) = w[0].parse::<usize>() {
                            passed += n;
                        }
                    } else if w[1] == "failed"
                        && let Ok(n) = w[0].parse::<usize>()
                    {
                        failed += n;
                    }
                }
            }
        }
    }
    (passed, failed)
}

fn run_git(dir: &Path, args: &[&str]) -> Result<()> {
    let mut last_stderr = String::new();
    for attempt in 1..=3 {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .with_context(|| format!("failed to run git {:?}", args))?;
        if out.status.success() {
            return Ok(());
        }
        last_stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if attempt < 3 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    }
    anyhow::bail!("git {:?} failed: {}", args, last_stderr);
}

fn git_head(dir: &Path) -> Result<String> {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(dir)
        .output()?;
    if !out.status.success() {
        anyhow::bail!("git rev-parse HEAD failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn compute_tree_blake3(root: &Path) -> Result<String> {
    let mut files = BTreeMap::<String, Vec<u8>>::new();
    collect_files_rec(root, root, &mut files)?;
    let mut hasher = blake3::Hasher::new();
    for (rel, bytes) in files {
        hasher.update(rel.as_bytes());
        hasher.update(&[0]);
        hasher.update(&bytes);
        hasher.update(&[0]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn collect_files_rec(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == "target" {
            continue;
        }
        if path.is_dir() {
            collect_files_rec(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}

pub fn create_seed_repo(root: &Path) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;

    let files: &[(&str, &str)] = &[
        (".gitignore", "/target\n"),
        (
            "Cargo.toml",
            r#"[workspace]

[package]
name = "ledger-kit"
version = "0.1.0"
edition = "2024"
"#,
        ),
        (
            "src/lib.rs",
            r#"pub mod audit;
pub mod coupon;
pub mod customer;
pub mod invoice;
pub mod money;
pub mod report;
pub mod shipping;
pub mod tax;
pub mod validator;
"#,
        ),
        (
            "src/money.rs",
            r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Currency {
    Usd,
    Eur,
    Cny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Money {
    pub cents: i64,
    pub currency: Currency,
}

impl Money {
    pub fn new(cents: i64, currency: Currency) -> Self {
        Self { cents, currency }
    }

    pub fn percent_bps(amount: i64, bps: i64) -> i64 {
        // Basis points: 10_000 bps = 100%, rounded to nearest cent
        (amount * bps + 5_000) / 10_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_bps_rounds_nearest() {
        assert_eq!(Money::percent_bps(10_000, 1_500), 1_500);
        assert_eq!(Money::percent_bps(999, 1_000), 100);
    }
}
"#,
        ),
        (
            "src/customer.rs",
            r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Standard,
    Pro,
    Enterprise,
}

impl Tier {
    pub fn discount_bps(self) -> i64 {
        match self {
            Tier::Standard => 0,
            Tier::Pro => 500,        // 5%
            Tier::Enterprise => 1500, // 15%
        }
    }
}

#[derive(Debug, Clone)]
pub struct Customer {
    pub id: String,
    pub tier: Tier,
    pub region: String,
    pub tax_exempt: bool,
}
"#,
        ),
        (
            "src/coupon.rs",
            r#"use crate::money::Money;

#[derive(Debug, Clone)]
pub enum CouponKind {
    PercentOff {
        bps: i64,
        max_discount_cents: Option<i64>,
    },
    FixedOff {
        cents: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CouponResult {
    pub discount_cents: i64,
    pub capped: bool,
}

#[derive(Debug, Clone)]
pub struct Coupon {
    pub code: String,
    pub kind: CouponKind,
    pub min_subtotal_cents: i64,
    pub expires_at_s: i64,
}

impl Coupon {
    /// Applies the coupon against `eligible_subtotal_cents` at timestamp `now_epoch_s`.
    pub fn evaluate(&self, eligible_subtotal_cents: i64, now_epoch_s: i64) -> CouponResult {
        let _ = now_epoch_s;
        if eligible_subtotal_cents < self.min_subtotal_cents {
            return CouponResult {
                discount_cents: 0,
                capped: false,
            };
        }
        match self.kind {
            CouponKind::PercentOff {
                bps,
                max_discount_cents: _,
            } => {
                // BUG: ignores max_discount_cents cap and ignores expires_at_s!
                let raw = Money::percent_bps(eligible_subtotal_cents, bps);
                CouponResult {
                    discount_cents: raw.min(eligible_subtotal_cents),
                    capped: false,
                }
            }
            CouponKind::FixedOff { cents } => CouponResult {
                discount_cents: cents.min(eligible_subtotal_cents).max(0),
                capped: false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_subtotal_guard_works() {
        let c = Coupon {
            code: "SAVE10".into(),
            kind: CouponKind::FixedOff { cents: 1000 },
            min_subtotal_cents: 5000,
            expires_at_s: 2_000_000_000,
        };
        assert_eq!(c.evaluate(4000, 1_700_000_000).discount_cents, 0);
        assert_eq!(c.evaluate(6000, 1_700_000_000).discount_cents, 1000);
    }
}
"#,
        ),
        (
            "src/tax.rs",
            r#"use crate::customer::Customer;
use crate::money::Money;

#[derive(Debug, Clone)]
pub struct TaxRule {
    pub region: String,
    pub rate_bps: i64,
}

impl TaxRule {
    pub fn for_region(region: &str) -> Self {
        let rate_bps = match region {
            "US-CA" => 825,
            "US-NY" => 888,
            "EU-DE" => 1900,
            _ => 500,
        };
        Self {
            region: region.to_string(),
            rate_bps,
        }
    }

    /// Computes regional tax for a customer on a taxable base.
    pub fn compute_tax(&self, customer: &Customer, taxable_base_cents: i64) -> i64 {
        // BUG: ignores customer.tax_exempt!
        let _ = customer;
        if taxable_base_cents <= 0 {
            return 0;
        }
        Money::percent_bps(taxable_base_cents, self.rate_bps)
    }
}
"#,
        ),
        (
            "src/shipping.rs",
            r#"use crate::customer::Customer;

pub const FREE_SHIPPING_THRESHOLD_CENTS: i64 = 10_000;
pub const STANDARD_SHIPPING_CENTS: i64 = 1_200;

/// Computes shipping cost based on order subtotal and customer tier.
pub fn compute_shipping(customer: &Customer, post_tier_subtotal_cents: i64) -> i64 {
    // BUG: misses Tier::Enterprise free shipping override!
    let _ = customer;
    if post_tier_subtotal_cents >= FREE_SHIPPING_THRESHOLD_CENTS {
        0
    } else {
        STANDARD_SHIPPING_CENTS
    }
}
"#,
        ),
        (
            "src/invoice.rs",
            r#"use crate::coupon::Coupon;
use crate::customer::Customer;
use crate::money::{Currency, Money};
use crate::shipping::compute_shipping;
use crate::tax::TaxRule;
use crate::validator::validate_invoice_draft;

#[derive(Debug, Clone)]
pub struct LineItem {
    pub sku: String,
    pub quantity: i64,
    pub unit_price: Money,
}

#[derive(Debug, Clone)]
pub struct InvoiceDraft {
    pub invoice_id: String,
    pub customer: Customer,
    pub currency: Currency,
    pub items: Vec<LineItem>,
    pub coupon: Option<Coupon>,
    pub now_epoch_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceSummary {
    pub invoice_id: String,
    pub customer_id: String,
    pub subtotal_cents: i64,
    pub tier_discount_cents: i64,
    pub coupon_discount_cents: i64,
    pub coupon_capped: bool,
    pub tax_cents: i64,
    pub tax_exempt_applied: bool,
    pub shipping_cents: i64,
    pub total_cents: i64,
}

pub struct InvoiceEngine;

impl InvoiceEngine {
    pub fn calculate(draft: &InvoiceDraft) -> Result<InvoiceSummary, String> {
        validate_invoice_draft(draft)?;

        let subtotal_cents: i64 = draft
            .items
            .iter()
            .map(|it| it.quantity * it.unit_price.cents)
            .sum();

        let tier_discount_cents =
            Money::percent_bps(subtotal_cents, draft.customer.tier.discount_bps());
        let after_tier = (subtotal_cents - tier_discount_cents).max(0);

        let coupon_res = match &draft.coupon {
            Some(c) => c.evaluate(after_tier, draft.now_epoch_s),
            None => crate::coupon::CouponResult {
                discount_cents: 0,
                capped: false,
            },
        };

        // BUG 1: passes pre-discount `subtotal_cents` to TaxRule instead of post-discount base
        let tax_rule = TaxRule::for_region(&draft.customer.region);
        let tax_cents = tax_rule.compute_tax(&draft.customer, subtotal_cents);

        // BUG 2: passes pre-discount `subtotal_cents` to shipping instead of `after_tier`
        let shipping_cents = compute_shipping(&draft.customer, subtotal_cents);

        let total_cents =
            (subtotal_cents - tier_discount_cents - coupon_res.discount_cents).max(0)
                + tax_cents
                + shipping_cents;

        Ok(InvoiceSummary {
            invoice_id: draft.invoice_id.clone(),
            customer_id: draft.customer.id.clone(),
            subtotal_cents,
            tier_discount_cents,
            coupon_discount_cents: coupon_res.discount_cents,
            coupon_capped: coupon_res.capped,
            tax_cents,
            // BUG 3: hardcoded false instead of reflecting customer.tax_exempt
            tax_exempt_applied: false,
            shipping_cents,
            total_cents,
        })
    }
}
"#,
        ),
        (
            "src/audit.rs",
            r#"use crate::invoice::InvoiceSummary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub invoice_id: String,
    pub customer_id: String,
    pub total_cents: i64,
    pub tax_exempt_applied: bool,
    pub coupon_capped: bool,
}

impl AuditRecord {
    pub fn from_summary(summary: &InvoiceSummary) -> Self {
        Self {
            invoice_id: summary.invoice_id.clone(),
            customer_id: summary.customer_id.clone(),
            total_cents: summary.total_cents,
            // BUG: drops flags from summary!
            tax_exempt_applied: false,
            coupon_capped: false,
        }
    }
}
"#,
        ),
        (
            "src/report.rs",
            r#"use crate::invoice::InvoiceSummary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevenueReport {
    pub invoice_count: usize,
    pub gross_subtotal_cents: i64,
    pub total_discount_cents: i64,
    pub total_tax_cents: i64,
    pub total_shipping_cents: i64,
    pub net_revenue_cents: i64,
    pub total_tax_exempt_orders: usize,
}

impl RevenueReport {
    pub fn summarize(summaries: &[InvoiceSummary]) -> Self {
        let mut gross_subtotal_cents = 0;
        let mut total_discount_cents = 0;
        let mut total_tax_cents = 0;
        let mut total_shipping_cents = 0;
        let mut net_revenue_cents = 0;
        let total_tax_exempt_orders = 0;

        for s in summaries {
            gross_subtotal_cents += s.subtotal_cents;
            // BUG: only sums coupon_discount_cents, missing tier_discount_cents, and misses tax_exempt counter!
            total_discount_cents += s.coupon_discount_cents;
            total_tax_cents += s.tax_cents;
            total_shipping_cents += s.shipping_cents;
            net_revenue_cents += s.total_cents;
        }

        Self {
            invoice_count: summaries.len(),
            gross_subtotal_cents,
            total_discount_cents,
            total_tax_cents,
            total_shipping_cents,
            net_revenue_cents,
            total_tax_exempt_orders,
        }
    }
}
"#,
        ),
        (
            "src/validator.rs",
            r#"use crate::invoice::InvoiceDraft;

pub fn validate_invoice_draft(draft: &InvoiceDraft) -> Result<(), String> {
    if draft.items.is_empty() {
        return Err("invoice must contain at least one item".to_string());
    }
    for item in &draft.items {
        if item.quantity <= 0 {
            return Err(format!("item '{}' has non-positive quantity", item.sku));
        }
        if item.unit_price.cents < 0 {
            return Err(format!("item '{}' has negative unit price", item.sku));
        }
        if item.unit_price.currency != draft.currency {
            return Err(format!("item '{}' currency mismatch", item.sku));
        }
    }
    Ok(())
}
"#,
        ),
        (
            "tests/validation.rs",
            r#"use ledger_kit::customer::{Customer, Tier};
use ledger_kit::invoice::{InvoiceDraft, InvoiceEngine, LineItem};
use ledger_kit::money::{Currency, Money};

#[test]
fn rejects_empty_items_and_currency_mismatch() {
    let customer = Customer {
        id: "cust-1".into(),
        tier: Tier::Standard,
        region: "US-CA".into(),
        tax_exempt: false,
    };

    let empty = InvoiceDraft {
        invoice_id: "inv-empty".into(),
        customer: customer.clone(),
        currency: Currency::Usd,
        items: vec![],
        coupon: None,
        now_epoch_s: 1_700_000_000,
    };
    assert!(InvoiceEngine::calculate(&empty).is_err());

    let mismatch = InvoiceDraft {
        invoice_id: "inv-mismatch".into(),
        customer,
        currency: Currency::Usd,
        items: vec![LineItem {
            sku: "SKU-1".into(),
            quantity: 1,
            unit_price: Money::new(5000, Currency::Eur),
        }],
        coupon: None,
        now_epoch_s: 1_700_000_000,
    };
    assert!(InvoiceEngine::calculate(&mismatch).is_err());
}
"#,
        ),
        (
            "tests/billing_flow.rs",
            r#"use ledger_kit::coupon::{Coupon, CouponKind};
use ledger_kit::customer::{Customer, Tier};
use ledger_kit::invoice::{InvoiceDraft, InvoiceEngine, LineItem};
use ledger_kit::money::{Currency, Money};

#[test]
fn acceptance_capped_percent_coupon_and_expiration() {
    let customer = Customer {
        id: "c-pro".into(),
        tier: Tier::Pro, // 5%
        region: "US-CA".into(),
        tax_exempt: false,
    };

    // Subtotal = 20_000, tier discount = 1_000 -> after_tier = 19_000.
    // 20% of 19_000 = 3_800, capped at 2_500 -> coupon_capped = true.
    let active_coupon = Coupon {
        code: "BIG20".into(),
        kind: CouponKind::PercentOff {
            bps: 2000,
            max_discount_cents: Some(2500),
        },
        min_subtotal_cents: 5000,
        expires_at_s: 1_800_000_000,
    };

    let draft = InvoiceDraft {
        invoice_id: "inv-cap".into(),
        customer: customer.clone(),
        currency: Currency::Usd,
        items: vec![LineItem {
            sku: "WIDGET".into(),
            quantity: 2,
            unit_price: Money::new(10_000, Currency::Usd),
        }],
        coupon: Some(active_coupon.clone()),
        now_epoch_s: 1_700_000_000,
    };

    let summary = InvoiceEngine::calculate(&draft).unwrap();
    assert_eq!(summary.coupon_discount_cents, 2500);
    assert!(summary.coupon_capped);

    // Expired coupon must yield 0 discount and coupon_capped = false
    let mut expired = draft;
    expired.now_epoch_s = 1_900_000_000;
    let exp_summary = InvoiceEngine::calculate(&expired).unwrap();
    assert_eq!(exp_summary.coupon_discount_cents, 0);
    assert!(!exp_summary.coupon_capped);
}

#[test]
fn acceptance_tax_on_post_discount_base_and_tax_exempt_customer() {
    let regular = Customer {
        id: "c-reg".into(),
        tier: Tier::Enterprise, // 15%
        region: "EU-DE".into(), // 19%
        tax_exempt: false,
    };

    // Subtotal = 10_000, tier_discount = 1_500 -> after_tier = 8_500.
    // Coupon fixed 500 -> taxable base = 8_000.
    // EU-DE 19% of 8_000 = 1_520 (NOT 19% of 10_000 = 1_900).
    let draft = InvoiceDraft {
        invoice_id: "inv-tax".into(),
        customer: regular,
        currency: Currency::Eur,
        items: vec![LineItem {
            sku: "PLAN".into(),
            quantity: 1,
            unit_price: Money::new(10_000, Currency::Eur),
        }],
        coupon: Some(Coupon {
            code: "FLAT5".into(),
            kind: CouponKind::FixedOff { cents: 500 },
            min_subtotal_cents: 0,
            expires_at_s: 2_000_000_000,
        }),
        now_epoch_s: 1_700_000_000,
    };

    let summary = InvoiceEngine::calculate(&draft).unwrap();
    assert_eq!(summary.tax_cents, 1_520);
    assert!(!summary.tax_exempt_applied);

    // Same order for tax-exempt customer must have 0 tax and tax_exempt_applied = true
    let mut exempt = draft;
    exempt.customer.tax_exempt = true;
    let exempt_summary = InvoiceEngine::calculate(&exempt).unwrap();
    assert_eq!(exempt_summary.tax_cents, 0);
    assert!(exempt_summary.tax_exempt_applied);
}

#[test]
fn acceptance_shipping_uses_post_tier_subtotal_and_enterprise_override() {
    // Pro customer: subtotal = 10_200, tier discount 5% = 510 -> post_tier = 9_690 (< 10_000) -> pays shipping 1_200!
    let pro = Customer {
        id: "c-pro-ship".into(),
        tier: Tier::Pro,
        region: "US-CA".into(),
        tax_exempt: false,
    };
    let pro_draft = InvoiceDraft {
        invoice_id: "inv-pro-ship".into(),
        customer: pro,
        currency: Currency::Usd,
        items: vec![LineItem {
            sku: "ITEM".into(),
            quantity: 1,
            unit_price: Money::new(10_200, Currency::Usd),
        }],
        coupon: None,
        now_epoch_s: 1_700_000_000,
    };
    let pro_sum = InvoiceEngine::calculate(&pro_draft).unwrap();
    assert_eq!(pro_sum.shipping_cents, 1_200);

    // Enterprise customer: subtotal = 4_000 (< 10_000) -> ALWAYS gets free shipping!
    let ent = Customer {
        id: "c-ent-ship".into(),
        tier: Tier::Enterprise,
        region: "US-CA".into(),
        tax_exempt: false,
    };
    let ent_draft = InvoiceDraft {
        invoice_id: "inv-ent-ship".into(),
        customer: ent,
        currency: Currency::Usd,
        items: vec![LineItem {
            sku: "SMALL".into(),
            quantity: 1,
            unit_price: Money::new(4_000, Currency::Usd),
        }],
        coupon: None,
        now_epoch_s: 1_700_000_000,
    };
    let ent_sum = InvoiceEngine::calculate(&ent_draft).unwrap();
    assert_eq!(ent_sum.shipping_cents, 0);
}
"#,
        ),
        (
            "tests/reporting.rs",
            r#"use ledger_kit::audit::AuditRecord;
use ledger_kit::coupon::{Coupon, CouponKind};
use ledger_kit::customer::{Customer, Tier};
use ledger_kit::invoice::{InvoiceDraft, InvoiceEngine, LineItem};
use ledger_kit::money::{Currency, Money};
use ledger_kit::report::RevenueReport;

#[test]
fn acceptance_audit_record_and_revenue_report_aggregate_flags_and_discounts() {
    let s1 = InvoiceEngine::calculate(&InvoiceDraft {
        invoice_id: "inv-1".into(),
        customer: Customer {
            id: "u1".into(),
            tier: Tier::Enterprise, // 15% of 20_000 = 3_000 -> after_tier = 17_000
            region: "US-NY".into(),
            tax_exempt: true,
        },
        currency: Currency::Usd,
        items: vec![LineItem {
            sku: "A".into(),
            quantity: 1,
            unit_price: Money::new(20_000, Currency::Usd),
        }],
        coupon: Some(Coupon {
            code: "CAP10".into(),
            kind: CouponKind::PercentOff {
                bps: 2000,
                max_discount_cents: Some(1_000),
            },
            min_subtotal_cents: 0,
            expires_at_s: 2_000_000_000,
        }),
        now_epoch_s: 1_700_000_000,
    })
    .unwrap();

    let audit = AuditRecord::from_summary(&s1);
    assert!(audit.tax_exempt_applied);
    assert!(audit.coupon_capped);

    let s2 = InvoiceEngine::calculate(&InvoiceDraft {
        invoice_id: "inv-2".into(),
        customer: Customer {
            id: "u2".into(),
            tier: Tier::Pro, // 5% of 10_000 = 500
            region: "US-CA".into(),
            tax_exempt: false,
        },
        currency: Currency::Usd,
        items: vec![LineItem {
            sku: "B".into(),
            quantity: 1,
            unit_price: Money::new(10_000, Currency::Usd),
        }],
        coupon: None,
        now_epoch_s: 1_700_000_000,
    })
    .unwrap();

    let report = RevenueReport::summarize(&[s1, s2]);
    assert_eq!(report.invoice_count, 2);
    assert_eq!(report.total_tax_exempt_orders, 1);
    // Total discounts = (3_000 + 1_000) + (500 + 0) = 4_500
    assert_eq!(report.total_discount_cents, 4_500);
}
"#,
        ),
    ];

    for (rel, content) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
    }

    run_git(root, &["init", "-q"])?;
    run_git(root, &["config", "user.name", "Olem Bench"])?;
    run_git(root, &["config", "user.email", "bench@olem.local"])?;
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &["commit", "-q", "-m", "Initial ledger-kit benchmark commit"],
    )?;
    Ok(())
}

const HIDDEN_SCHEMA_SYNC_TEST: &str = r#"use std::collections::BTreeSet;
use std::fs;

fn parse_orders_columns(sql: &str) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    let stripped: String = sql
        .lines()
        .map(|l| l.split("--").next().unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");
    let lower = stripped.to_ascii_lowercase();
    if let Some(ct_pos) = lower.find("create table") {
        let after_ct = &stripped[ct_pos..];
        let after_ct_low = &lower[ct_pos..];
        if let Some(ord_pos) = after_ct_low.find("orders") {
            let tail = &after_ct[ord_pos..];
            if let Some(open) = tail.find('(') {
                let body = &tail[open + 1..];
                let mut depth = 1usize;
                let mut end = body.len();
                for (i, ch) in body.char_indices() {
                    match ch {
                        '(' => depth += 1,
                        ')' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end = i;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let inner = &body[..end];
                let mut cur = String::new();
                let mut pdepth = 0usize;
                let mut parts = Vec::new();
                for ch in inner.chars() {
                    match ch {
                        '(' => {
                            pdepth += 1;
                            cur.push(ch);
                        }
                        ')' => {
                            pdepth = pdepth.saturating_sub(1);
                            cur.push(ch);
                        }
                        ',' if pdepth == 0 => {
                            parts.push(std::mem::take(&mut cur));
                        }
                        _ => cur.push(ch),
                    }
                }
                if !cur.trim().is_empty() {
                    parts.push(cur);
                }
                for part in parts {
                    let tok = part
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'));
                    let tok_low = tok.to_ascii_lowercase();
                    if tok_low.is_empty()
                        || matches!(
                            tok_low.as_str(),
                            "primary" | "foreign" | "unique" | "check" | "constraint" | "index"
                        )
                    {
                        continue;
                    }
                    cols.insert(tok_low);
                }
            }
        }
    }

    for stmt in stripped.split(';') {
        let toks: Vec<String> = stmt
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'))
                    .to_ascii_lowercase()
            })
            .collect();
        if toks.len() >= 5
            && toks[0] == "alter"
            && toks[1] == "table"
            && toks[2] == "orders"
            && toks[3] == "add"
        {
            let col_idx = if toks[4] == "column" { 5 } else { 4 };
            if let Some(col) = toks.get(col_idx) {
                if !col.is_empty()
                    && !matches!(
                        col.as_str(),
                        "constraint" | "primary" | "foreign" | "unique" | "check"
                    )
                {
                    cols.insert(col.clone());
                }
            }
        }
    }
    cols
}

#[test]
fn hidden_orders_sql_schema_matches_dto_order_columns() {
    let sql = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/db/schema.sql"))
        .expect("db/schema.sql must exist");
    let sql_cols = parse_orders_columns(&sql);
    let dto_cols: BTreeSet<String> = order_svc::dto::ORDER_COLUMNS
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    assert_eq!(
        sql_cols, dto_cols,
        "db/schema.sql columns ({sql_cols:?}) must equal ORDER_COLUMNS ({dto_cols:?})"
    );
    assert!(
        sql_cols.contains("currency"),
        "db/schema.sql must include `currency` column, got {sql_cols:?}"
    );
}
"#;

fn run_task_judge(
    workspace: &Path,
    task: BenchTask,
) -> Result<(i32, usize, usize, Option<bool>, String)> {
    let (exit_code, passed, failed, mut log) = run_cargo_judge(workspace)?;
    if task != BenchTask::CochangeScale {
        return Ok((exit_code, passed, failed, None, log));
    }
    let hidden_path = workspace.join("tests").join("zz_hidden_schema_sync.rs");
    fs::create_dir_all(workspace.join("tests"))?;
    fs::write(&hidden_path, HIDDEN_SCHEMA_SYNC_TEST)?;
    let out = Command::new("cargo")
        .args(["test", "--test", "zz_hidden_schema_sync", "--no-fail-fast"])
        .current_dir(workspace)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .context("failed to run hidden schema sync judge")?;
    let _ = fs::remove_file(&hidden_path);

    let h_stdout = String::from_utf8_lossy(&out.stdout);
    let h_stderr = String::from_utf8_lossy(&out.stderr);
    let h_exit = out.status.code().unwrap_or(-1);
    let (hp, hf) = parse_cargo_test_totals(&h_stdout);
    let hidden_ok = h_exit == 0 && hf == 0 && hp >= 1;
    log.push_str(&format!(
        "\n\n=== HIDDEN JUDGE (zz_hidden_schema_sync, exit={h_exit}, ok={hidden_ok}) ===\n{h_stdout}\n{h_stderr}"
    ));
    Ok((exit_code, passed, failed, Some(hidden_ok), log))
}

/// Builds the `order-svc` co-change & scale benchmark repository:
/// - 40 compiled catalog modules + ~600 non-compiled decoy files (`legacy/`, `fixtures/`)
/// - Noisy `build.rs` emitting 150 `cargo:warning=` lines (~11 KB)
/// - Git history with `src/dto.rs <-> db/schema.sql` co-change (support=4, confidence=1.0)
/// - Visible `tests/api.rs` requiring `currency` on `OrderDto` & `insert_sql()`
/// - Hidden judge `tests/zz_hidden_schema_sync.rs` is NOT present during the agent run.
pub fn create_cochange_repo(root: &Path) -> Result<()> {
    fs::create_dir_all(root.join("src/catalog"))?;
    fs::create_dir_all(root.join("db"))?;
    fs::create_dir_all(root.join("tests"))?;

    fs::write(
        root.join(".gitignore"),
        "/target\n.olem/\n.olem-data/\n**/*.rs.bk\n",
    )?;
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"order-svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )?;
    fs::write(
        root.join("build.rs"),
        r#"fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=db");
    for i in 0..150 {
        println!(
            "cargo:warning=order-svc catalog metadata audit #{i:03}: verified static SKU partition table checksum OK"
        );
    }
}
"#,
    )?;

    let mut cat_mod = String::new();
    for i in 0..40 {
        cat_mod.push_str(&format!("pub mod m_{i:02};\n"));
        fs::write(
            root.join(format!("src/catalog/m_{i:02}.rs")),
            format!(
                "pub const PARTITION_{i:02}: usize = {i};\npub fn sku_prefix_{i:02}() -> &'static str {{ \"SKU-{i:02}\" }}\npub fn fee_bps_{i:02}(qty: u32) -> i64 {{ (qty as i64) * ({i} + 1) }}\n"
            ),
        )?;
    }
    fs::write(root.join("src/catalog/mod.rs"), cat_mod)?;
    fs::write(
        root.join("src/lib.rs"),
        "pub mod catalog;\npub mod dto;\npub mod repo;\n",
    )?;
    fs::write(
        root.join("src/repo.rs"),
        r#"use crate::dto::{ORDER_COLUMNS, OrderDto};

pub fn insert_sql() -> String {
    let cols = ORDER_COLUMNS.join(", ");
    let placeholders = (1..=ORDER_COLUMNS.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("INSERT INTO orders ({cols}) VALUES ({placeholders})")
}

pub fn describe_order(order: &OrderDto) -> String {
    format!("{}:{}", order.id, order.sku)
}
"#,
    )?;

    let write_dto_and_schema = |cols: &[(&str, &str, &str)]| -> Result<()> {
        let mut dto =
            String::from("#[derive(Debug, Clone, PartialEq, Eq)]\npub struct OrderDto {\n");
        let mut names = Vec::new();
        for (name, rty, _) in cols {
            dto.push_str(&format!("    pub {name}: {rty},\n"));
            names.push(format!("\"{name}\""));
        }
        dto.push_str("}\n\npub const ORDER_COLUMNS: &[&str] = &[\n");
        for n in &names {
            dto.push_str(&format!("    {n},\n"));
        }
        dto.push_str("];\n");
        fs::write(root.join("src/dto.rs"), dto)?;

        let mut sql = String::from("-- Canonical order storage schema\nCREATE TABLE orders (\n");
        for (idx, (name, _, sty)) in cols.iter().enumerate() {
            let comma = if idx + 1 < cols.len() { "," } else { "" };
            sql.push_str(&format!("    {name} {sty}{comma}\n"));
        }
        sql.push_str(");\n");
        fs::write(root.join("db/schema.sql"), sql)?;
        Ok(())
    };

    run_git(root, &["init", "-q"])?;
    run_git(root, &["config", "user.name", "Olem Bench"])?;
    run_git(root, &["config", "user.email", "bench@olem.local"])?;

    // Commit 1: initial (id, sku)
    write_dto_and_schema(&[
        ("id", "String", "TEXT PRIMARY KEY"),
        ("sku", "String", "TEXT NOT NULL"),
    ])?;
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &["commit", "-q", "-m", "feat: initial order-svc schema & dto"],
    )?;

    // Commit 2: add qty (co-change #2, 2 files only)
    write_dto_and_schema(&[
        ("id", "String", "TEXT PRIMARY KEY"),
        ("sku", "String", "TEXT NOT NULL"),
        ("qty", "u32", "INTEGER NOT NULL"),
    ])?;
    run_git(root, &["add", "src/dto.rs", "db/schema.sql"])?;
    run_git(
        root,
        &[
            "commit",
            "-q",
            "-m",
            "feat(order): add qty column to dto and schema",
        ],
    )?;

    // Commit 3: add unit_price_cents (co-change #3, 2 files only)
    write_dto_and_schema(&[
        ("id", "String", "TEXT PRIMARY KEY"),
        ("sku", "String", "TEXT NOT NULL"),
        ("qty", "u32", "INTEGER NOT NULL"),
        ("unit_price_cents", "i64", "BIGINT NOT NULL"),
    ])?;
    run_git(root, &["add", "src/dto.rs", "db/schema.sql"])?;
    run_git(
        root,
        &[
            "commit",
            "-q",
            "-m",
            "feat(order): add unit_price_cents to dto and schema",
        ],
    )?;

    // Commit 4: add created_at (co-change #4, 2 files only)
    write_dto_and_schema(&[
        ("id", "String", "TEXT PRIMARY KEY"),
        ("sku", "String", "TEXT NOT NULL"),
        ("qty", "u32", "INTEGER NOT NULL"),
        ("unit_price_cents", "i64", "BIGINT NOT NULL"),
        ("created_at", "i64", "BIGINT NOT NULL"),
    ])?;
    run_git(root, &["add", "src/dto.rs", "db/schema.sql"])?;
    run_git(
        root,
        &[
            "commit",
            "-q",
            "-m",
            "feat(order): add created_at to dto and schema",
        ],
    )?;

    // 6 unrelated commits adding 600 non-compiled decoy files (`legacy/` & `fixtures/`)
    for b in 0..3 {
        for sub in 0..2 {
            let dir_idx = b * 2 + sub;
            let d = root.join(format!("legacy/v1/batch_{dir_idx:02}"));
            fs::create_dir_all(&d)?;
            for j in 0..50 {
                let n = dir_idx * 50 + j;
                fs::write(
                    d.join(format!("order_{n:03}.rs")),
                    format!(
                        "// Deprecated archived OrderDto snapshot #{n:03} (not compiled)\npub struct OrderDto {{ pub id: String, pub legacy_code_{n:03}: i32 }}\npub const ORDER_COLUMNS: &[&str] = &[\"id\", \"legacy_code_{n:03}\"];\n"
                    ),
                )?;
            }
        }
        run_git(root, &["add", "legacy/v1"])?;
        run_git(
            root,
            &[
                "commit",
                "-q",
                "-m",
                &format!("chore(legacy): archive v1 dto batch {b}"),
            ],
        )?;
    }

    fs::create_dir_all(root.join("legacy/sql"))?;
    for i in 0..150 {
        fs::write(
            root.join(format!("legacy/sql/archive_{i:03}.sql")),
            format!(
                "-- Archived decoy DDL #{i:03} (do not use)\nCREATE TABLE orders (id TEXT, legacy_tag_{i:03} TEXT);\n"
            ),
        )?;
    }
    run_git(root, &["add", "legacy/sql"])?;
    run_git(
        root,
        &[
            "commit",
            "-q",
            "-m",
            "chore(legacy): archive historical sql snapshots",
        ],
    )?;

    fs::create_dir_all(root.join("fixtures"))?;
    for i in 0..75 {
        fs::write(
            root.join(format!("fixtures/sample_{i:03}.json")),
            format!(
                "{{\"order_id\":\"ord-{i:03}\",\"sku\":\"SKU-01\",\"qty\":1,\"unit_price_cents\":500}}\n"
            ),
        )?;
    }
    run_git(root, &["add", "fixtures"])?;
    run_git(
        root,
        &[
            "commit",
            "-q",
            "-m",
            "chore(fixtures): add sample payload batch 1",
        ],
    )?;

    for i in 75..150 {
        fs::write(
            root.join(format!("fixtures/sample_{i:03}.json")),
            format!(
                "{{\"order_id\":\"ord-{i:03}\",\"sku\":\"SKU-02\",\"qty\":2,\"unit_price_cents\":900}}\n"
            ),
        )?;
    }
    run_git(root, &["add", "fixtures"])?;
    run_git(
        root,
        &[
            "commit",
            "-q",
            "-m",
            "chore(fixtures): add sample payload batch 2",
        ],
    )?;

    // Final commit: visible acceptance test requiring `OrderDto.currency` & `insert_sql()` containing `currency`
    fs::write(
        root.join("tests/api.rs"),
        r#"use order_svc::dto::OrderDto;
use order_svc::repo::{describe_order, insert_sql};

#[test]
fn order_dto_and_insert_sql_include_currency() {
    let order = OrderDto {
        id: "ord-100".to_string(),
        sku: "SKU-01".to_string(),
        qty: 3,
        unit_price_cents: 1250,
        created_at: 1_700_000_000,
        currency: "USD".to_string(),
    };
    assert_eq!(order.currency, "USD");
    assert_eq!(describe_order(&order), "ord-100:SKU-01");
    let sql = insert_sql();
    assert!(
        sql.contains("currency"),
        "insert_sql() must persist `currency`: {sql}"
    );
    assert!(
        sql.contains("$6"),
        "insert_sql() must bind all 6 columns including currency: {sql}"
    );
}
"#,
    )?;
    run_git(root, &["add", "tests/api.rs"])?;
    run_git(
        root,
        &["commit", "-q", "-m", "test: add currency acceptance test"],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SummaryStats {
    pub n: usize,
    pub median: f64,
    pub mean: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapDeltaCi {
    pub n_pairs: usize,
    pub mean_delta: f64,
    pub median_delta: f64,
    pub ci95_low: f64,
    pub ci95_high: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_pct_delta: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupReportRow {
    pub task: String,
    pub label: String,
    pub arm: String,
    pub n: usize,
    pub pass_rate: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_pass_rate: Option<f64>,
    pub estimated_cost_usd: Option<SummaryStats>,
    pub input_tokens: Option<SummaryStats>,
    pub cache_read_tokens: Option<SummaryStats>,
    pub output_tokens: Option<SummaryStats>,
    pub wall_time_ms: SummaryStats,
    pub num_turns: Option<SummaryStats>,
    pub tool_calls_total: SummaryStats,
    pub tool_error_count_total: usize,
    pub olem_tool_error_count_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedTaskLabelDelta {
    pub task: String,
    pub label: String,
    pub n_pairs: usize,
    pub cost_usd_delta: Option<BootstrapDeltaCi>,
    pub input_tokens_delta: Option<BootstrapDeltaCi>,
    pub wall_time_ms_delta: Option<BootstrapDeltaCi>,
    pub num_turns_delta: Option<BootstrapDeltaCi>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixAggregateReport {
    pub source_files: Vec<String>,
    pub total_trials_loaded: usize,
    pub groups: Vec<GroupReportRow>,
    pub paired_deltas: Vec<PairedTaskLabelDelta>,
}

fn calc_median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn summarize_stats(vals: &[f64]) -> Option<SummaryStats> {
    if vals.is_empty() {
        return None;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let mean = s.iter().sum::<f64>() / s.len() as f64;
    Some(SummaryStats {
        n: s.len(),
        median: calc_median(&s),
        mean,
    })
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Deterministic paired bootstrap 95% CI on `olem - native` deltas
/// (10,000 resamples, xorshift64 seed `0x5EED`).
pub fn bootstrap_paired_ci(pairs: &[(f64, f64)]) -> Option<BootstrapDeltaCi> {
    if pairs.is_empty() {
        return None;
    }
    let deltas: Vec<f64> = pairs.iter().map(|(n, o)| o - n).collect();
    let mut sorted_d = deltas.clone();
    sorted_d.sort_by(|a, b| a.total_cmp(b));
    let n = deltas.len();
    let mean_delta = deltas.iter().sum::<f64>() / n as f64;
    let median_delta = calc_median(&sorted_d);

    let mut pcts: Vec<f64> = pairs
        .iter()
        .filter_map(|(nv, ov)| (nv.abs() > 1e-12).then_some((ov - nv) * 100.0 / nv))
        .collect();
    pcts.sort_by(|a, b| a.total_cmp(b));
    let median_pct_delta = (!pcts.is_empty()).then(|| calc_median(&pcts));

    const RESAMPLES: usize = 10_000;
    let mut rng: u64 = 0x5EED;
    let mut boot_means = Vec::with_capacity(RESAMPLES);
    for _ in 0..RESAMPLES {
        let mut acc = 0.0;
        for _ in 0..n {
            let idx = (xorshift64(&mut rng) as usize) % n;
            acc += deltas[idx];
        }
        boot_means.push(acc / n as f64);
    }
    boot_means.sort_by(|a, b| a.total_cmp(b));
    let lo_idx = ((RESAMPLES as f64 * 0.025).floor() as usize).min(RESAMPLES - 1);
    let hi_idx = ((RESAMPLES as f64 * 0.975).ceil() as usize).min(RESAMPLES - 1);

    Some(BootstrapDeltaCi {
        n_pairs: n,
        mean_delta,
        median_delta,
        ci95_low: boot_means[lo_idx],
        ci95_high: boot_means[hi_idx],
        median_pct_delta,
    })
}

fn collect_report_trials(
    path: &Path,
    sources: &mut Vec<String>,
    out: &mut Vec<AbBenchmarkReport>,
) -> Result<()> {
    if path.is_file() {
        let raw = fs::read_to_string(path)?;
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "ab_multi_trial_report.json" {
            let m: MultiTrialAbReport = serde_json::from_str(&raw)?;
            sources.push(path.to_string_lossy().to_string());
            for mut r in m.runs {
                if r.task.is_none() {
                    r.task = m.task.clone();
                }
                if r.label.is_none() {
                    r.label = m.label.clone();
                }
                out.push(r);
            }
        } else if fname == "ab_report.json" {
            let r: AbBenchmarkReport = serde_json::from_str(&raw)?;
            sources.push(path.to_string_lossy().to_string());
            out.push(r);
        }
        return Ok(());
    }
    if !path.is_dir() {
        return Ok(());
    }
    // Prefer ab_multi_trial_report.json at directory root to avoid double-counting nested trial-XX/ab_report.json
    let multi_path = path.join("ab_multi_trial_report.json");
    if multi_path.is_file() {
        return collect_report_trials(&multi_path, sources, out);
    }
    let single_path = path.join("ab_report.json");
    if single_path.is_file() {
        collect_report_trials(&single_path, sources, out)?;
    }
    let mut entries: Vec<_> = fs::read_dir(path)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            let name = entry.file_name();
            let ns = name.to_string_lossy();
            if matches!(
                ns.as_ref(),
                "target" | ".git" | "seed-repo" | "repo-native" | "repo-olem"
            ) {
                continue;
            }
            collect_report_trials(&p, sources, out)?;
        }
    }
    Ok(())
}

fn infer_task_label(r: &AbBenchmarkReport) -> (String, String) {
    let task = r
        .task
        .clone()
        .or_else(|| r.manifest.task.clone())
        .unwrap_or_else(|| {
            if r.manifest.task_name.contains("co-change") {
                "cochange-scale".to_string()
            } else if r.manifest.task_name.contains("symptom") {
                "ledger-symptom".to_string()
            } else {
                "ledger-spoiler".to_string()
            }
        });
    let label = r.label.clone().unwrap_or_else(|| "default".to_string());
    (task, label)
}

pub fn generate_matrix_report(run_paths: &[PathBuf]) -> Result<MatrixAggregateReport> {
    let mut sources = Vec::new();
    let mut trials = Vec::new();
    for p in run_paths {
        collect_report_trials(p, &mut sources, &mut trials)?;
    }

    let mut grouped: BTreeMap<(String, String, String), Vec<&ArmResult>> = BTreeMap::new();
    let mut paired: BTreeMap<(String, String), Vec<(&ArmResult, &ArmResult)>> = BTreeMap::new();

    for t in &trials {
        let (task, label) = infer_task_label(t);
        if let Some(ref nat) = t.native {
            grouped
                .entry((task.clone(), label.clone(), "native".to_string()))
                .or_default()
                .push(nat);
        }
        if let Some(ref olm) = t.olem {
            grouped
                .entry((task.clone(), label.clone(), "olem".to_string()))
                .or_default()
                .push(olm);
        }
        if let (Some(nat), Some(olm)) = (t.native.as_ref(), t.olem.as_ref()) {
            paired.entry((task, label)).or_default().push((nat, olm));
        }
    }

    let arm_cost = |a: &ArmResult| -> Option<f64> {
        a.estimated_cost_usd.or_else(|| {
            compute_estimated_cost_usd(
                a.token_usage.input_tokens,
                a.token_usage.cache_read_input_tokens,
                a.token_usage.output_tokens,
            )
        })
    };

    let mut groups = Vec::new();
    for ((task, label, arm), items) in grouped {
        let n = items.len();
        let pass_rate = items.iter().filter(|a| a.judge_passed).count() as f64 / n as f64;
        let hidden_vals: Vec<bool> = items.iter().filter_map(|a| a.hidden_judge_passed).collect();
        let hidden_pass_rate = (!hidden_vals.is_empty())
            .then(|| hidden_vals.iter().filter(|&&b| b).count() as f64 / hidden_vals.len() as f64);
        let costs: Vec<f64> = items.iter().filter_map(|a| arm_cost(a)).collect();
        let inputs: Vec<f64> = items
            .iter()
            .filter_map(|a| a.token_usage.input_tokens.map(|v| v as f64))
            .collect();
        let caches: Vec<f64> = items
            .iter()
            .filter_map(|a| a.token_usage.cache_read_input_tokens.map(|v| v as f64))
            .collect();
        let outputs: Vec<f64> = items
            .iter()
            .filter_map(|a| a.token_usage.output_tokens.map(|v| v as f64))
            .collect();
        let walls: Vec<f64> = items.iter().map(|a| a.wall_time_ms as f64).collect();
        let turns: Vec<f64> = items
            .iter()
            .filter_map(|a| a.num_turns.map(|v| v as f64))
            .collect();
        let calls: Vec<f64> = items.iter().map(|a| a.tool_calls_total as f64).collect();
        let tool_error_count_total = items.iter().map(|a| a.tool_errors.len()).sum();
        let olem_tool_error_count_total = items.iter().map(|a| a.olem_tool_error_count).sum();

        groups.push(GroupReportRow {
            task,
            label,
            arm,
            n,
            pass_rate,
            hidden_pass_rate,
            estimated_cost_usd: summarize_stats(&costs),
            input_tokens: summarize_stats(&inputs),
            cache_read_tokens: summarize_stats(&caches),
            output_tokens: summarize_stats(&outputs),
            wall_time_ms: summarize_stats(&walls).unwrap(),
            num_turns: summarize_stats(&turns),
            tool_calls_total: summarize_stats(&calls).unwrap(),
            tool_error_count_total,
            olem_tool_error_count_total,
        });
    }

    let mut paired_deltas = Vec::new();
    for ((task, label), pairs) in paired {
        let cost_pairs: Vec<(f64, f64)> = pairs
            .iter()
            .filter_map(|(n, o)| Some((arm_cost(n)?, arm_cost(o)?)))
            .collect();
        let in_pairs: Vec<(f64, f64)> = pairs
            .iter()
            .filter_map(|(n, o)| {
                Some((
                    n.token_usage.input_tokens? as f64,
                    o.token_usage.input_tokens? as f64,
                ))
            })
            .collect();
        let wall_pairs: Vec<(f64, f64)> = pairs
            .iter()
            .map(|(n, o)| (n.wall_time_ms as f64, o.wall_time_ms as f64))
            .collect();
        let turn_pairs: Vec<(f64, f64)> = pairs
            .iter()
            .filter_map(|(n, o)| Some((n.num_turns? as f64, o.num_turns? as f64)))
            .collect();

        paired_deltas.push(PairedTaskLabelDelta {
            task,
            label,
            n_pairs: pairs.len(),
            cost_usd_delta: bootstrap_paired_ci(&cost_pairs),
            input_tokens_delta: bootstrap_paired_ci(&in_pairs),
            wall_time_ms_delta: bootstrap_paired_ci(&wall_pairs),
            num_turns_delta: bootstrap_paired_ci(&turn_pairs),
        });
    }

    Ok(MatrixAggregateReport {
        source_files: sources,
        total_trials_loaded: trials.len(),
        groups,
        paired_deltas,
    })
}

pub fn render_matrix_markdown(report: &MatrixAggregateReport) -> String {
    let mut md = String::new();
    md.push_str("# Olem Live A/B Matrix Report\n\n");
    md.push_str(&format!(
        "- **Total trial records loaded**: `{}` (from `{}` files)\n",
        report.total_trials_loaded,
        report.source_files.len()
    ));
    md.push_str("- **Cost formula**: `(input*3 + cache_read*0.30 + output*15) / 1e6` USD (`output` already includes thinking for `agy`)\n\n");

    let mut keys: Vec<(String, String)> = report
        .groups
        .iter()
        .map(|g| (g.task.clone(), g.label.clone()))
        .collect();
    keys.sort();
    keys.dedup();

    for (task, label) in keys {
        md.push_str(&format!("## `{task}` (`{label}`)\n\n"));
        md.push_str("| Arm | n | Pass Rate | Hidden Pass | Cost USD (med / mean) | Input Tok (med) | Cache Read (med) | Output Tok (med) | Wall s (med) | Turns (med) | Tool Calls (med) | Tool Errors (olem) |\n");
        md.push_str("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n");
        for g in report
            .groups
            .iter()
            .filter(|g| g.task == task && g.label == label)
        {
            let hpr = g
                .hidden_pass_rate
                .map(|r| format!("{:.0}%", r * 100.0))
                .unwrap_or_else(|| "-".into());
            let cost_s = g
                .estimated_cost_usd
                .as_ref()
                .map(|s| format!("\\${:.4} / \\${:.4}", s.median, s.mean))
                .unwrap_or_else(|| "N/A".into());
            let in_s = g
                .input_tokens
                .as_ref()
                .map(|s| format!("{:.0}", s.median))
                .unwrap_or_else(|| "N/A".into());
            let cr_s = g
                .cache_read_tokens
                .as_ref()
                .map(|s| format!("{:.0}", s.median))
                .unwrap_or_else(|| "N/A".into());
            let out_s = g
                .output_tokens
                .as_ref()
                .map(|s| format!("{:.0}", s.median))
                .unwrap_or_else(|| "N/A".into());
            let turn_s = g
                .num_turns
                .as_ref()
                .map(|s| format!("{:.1}", s.median))
                .unwrap_or_else(|| "N/A".into());
            md.push_str(&format!(
                "| **{}** | {} | {:.0}% | {} | {} | {} | {} | {} | {:.1}s | {} | {:.1} | {} ({}) |\n",
                g.arm,
                g.n,
                g.pass_rate * 100.0,
                hpr,
                cost_s,
                in_s,
                cr_s,
                out_s,
                g.wall_time_ms.median / 1000.0,
                turn_s,
                g.tool_calls_total.median,
                g.tool_error_count_total,
                g.olem_tool_error_count_total,
            ));
        }

        if let Some(pd) = report
            .paired_deltas
            .iter()
            .find(|d| d.task == task && d.label == label)
        {
            md.push_str(&format!(
                "\n**Paired deltas (`olem - native`, n={}, bootstrap 10,000 resamples, seed `0x5EED`)**:\n",
                pd.n_pairs
            ));
            if let Some(ref c) = pd.cost_usd_delta {
                let pct = c
                    .median_pct_delta
                    .map(|p| format!(" ({p:+.1}% med)"))
                    .unwrap_or_default();
                md.push_str(&format!(
                    "- Cost USD: mean `{:+.4}` | med `{:+.4}`{pct} | 95% CI `[{:+.4}, {:+.4}]`\n",
                    c.mean_delta, c.median_delta, c.ci95_low, c.ci95_high
                ));
            }
            if let Some(ref i) = pd.input_tokens_delta {
                let pct = i
                    .median_pct_delta
                    .map(|p| format!(" ({p:+.1}% med)"))
                    .unwrap_or_default();
                md.push_str(&format!(
                    "- Input tokens: mean `{:+.0}` | med `{:+.0}`{pct} | 95% CI `[{:+.0}, {:+.0}]`\n",
                    i.mean_delta, i.median_delta, i.ci95_low, i.ci95_high
                ));
            }
            if let Some(ref w) = pd.wall_time_ms_delta {
                let pct = w
                    .median_pct_delta
                    .map(|p| format!(" ({p:+.1}% med)"))
                    .unwrap_or_default();
                md.push_str(&format!(
                    "- Wall time: mean `{:+.1}s` | med `{:+.1}s`{pct} | 95% CI `[{:+.1}s, {:+.1}s]`\n",
                    w.mean_delta / 1000.0,
                    w.median_delta / 1000.0,
                    w.ci95_low / 1000.0,
                    w.ci95_high / 1000.0
                ));
            }
            if let Some(ref t) = pd.num_turns_delta {
                md.push_str(&format!(
                    "- Turns: mean `{:+.2}` | med `{:+.1}` | 95% CI `[{:+.2}, {:+.2}]`\n",
                    t.mean_delta, t.median_delta, t.ci95_low, t.ci95_high
                ));
            }
            md.push('\n');
        }
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn bench_prepare_creates_two_identical_workspaces_with_matching_initial_failures() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("ab-prep");
        let manifest = prepare_workspaces(&out).unwrap();
        assert!(manifest.identical_initial_state);
        assert_eq!(manifest.task.as_deref(), Some("ledger-spoiler"));
        assert_eq!(
            manifest.native_workspace.head_commit,
            manifest.olem_workspace.head_commit
        );
        assert_eq!(
            manifest.native_workspace.tree_blake3,
            manifest.olem_workspace.tree_blake3
        );
        assert_eq!(manifest.native_workspace.initial_failed, 4);
        assert_eq!(manifest.olem_workspace.initial_failed, 4);
        assert_eq!(manifest.native_workspace.initial_passed, 3);
        assert_eq!(manifest.olem_workspace.initial_passed, 3);
    }

    #[test]
    fn parse_agy_stream_telemetry_counts_step26_error_and_cost() {
        // Real lines from bench-runs/agy-live-ab/olem_raw.jsonl step 26 (ACTIVE + ERROR)
        let fixture = concat!(
            r#"{"event":"init","conversation_id":"0c7fb0ca-a687-461b-9b96-9073fef14901","init":{"model":"gemini-4-carbon-high"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"conversation_id":"0c7fb0ca-a687-461b-9b96-9073fef14901","step_index":26,"state":"ACTIVE","step_type":"tool","tool_name":"mcp_olem_olem_olem_explore","tool_info":{"name":"mcp_olem_olem_olem_explore","parameters":{"queries":[{"kind":"git","query":"status --short"},{"kind":"git","query":"diff --stat"}]}}}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"conversation_id":"0c7fb0ca-a687-461b-9b96-9073fef14901","step_index":26,"state":"ERROR","step_type":"tool","tool_name":"mcp_olem_olem_olem_explore","duration_seconds":0.289863,"tool_info":{"name":"mcp_olem_olem_olem_explore","parameters":{"queries":[{"kind":"git","query":"status --short"},{"kind":"git","query":"diff --stat"}]},"error":{"type":"TOOL_ERROR","message":"unknown field 'query' in queries[0] (kind='git') (allowed: kind, args)"}}}}"#,
            "\n",
            r#"{"event":"result","result":{"status":"SUCCESS","duration_seconds":10.5,"num_turns":2,"usage":{"input_tokens":37514,"output_tokens":14371,"thinking_tokens":10091,"cache_read_tokens":162056,"total_tokens":51885}}}"#,
            "\n"
        );
        let parsed = parse_agy_stream_telemetry(fixture.as_bytes(), None);
        assert_eq!(parsed.tool_calls_total, 1);
        assert_eq!(parsed.olem_tool_calls, vec!["olem_explore"]);
        assert_eq!(parsed.olem_tool_error_count, 1);
        assert_eq!(parsed.tool_errors.len(), 1);
        assert_eq!(parsed.tool_errors[0].tool, "olem_explore");
        assert!(
            parsed.tool_errors[0]
                .message
                .contains("unknown field 'query'")
        );
        let cost = compute_estimated_cost_usd(
            parsed.token_usage.input_tokens,
            parsed.token_usage.cache_read_input_tokens,
            parsed.token_usage.output_tokens,
        )
        .unwrap();
        // (37514*3 + 162056*0.30 + 14371*15) / 1e6 = 0.3767238
        assert!((cost - 0.376724).abs() < 1e-5, "got cost={cost}");
    }

    #[test]
    fn cochange_scale_prepare_creates_identical_twins_and_hidden_judge_fails_initially() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("cochange-prep");
        let manifest = prepare_workspaces_for_task(&out, BenchTask::CochangeScale).unwrap();
        assert!(manifest.identical_initial_state);
        assert_eq!(manifest.task.as_deref(), Some("cochange-scale"));
        assert_ne!(manifest.native_workspace.initial_test_exit, 0);
        // Hidden test MUST NOT exist in the agent workspace during the run!
        assert!(
            !manifest
                .native_workspace
                .path
                .join("tests/zz_hidden_schema_sync.rs")
                .exists()
        );
        let (exit_c, _, _, hidden_ok, _) =
            run_task_judge(&manifest.native_workspace.path, BenchTask::CochangeScale).unwrap();
        assert_ne!(exit_c, 0);
        assert_eq!(hidden_ok, Some(false));
        // Hidden test must be cleaned up after judge finishes!
        assert!(
            !manifest
                .native_workspace
                .path
                .join("tests/zz_hidden_schema_sync.rs")
                .exists()
        );
        // Twin Cargo.toml must isolate itself from any parent Cargo workspace.
        let cargo_toml =
            fs::read_to_string(manifest.native_workspace.path.join("Cargo.toml")).unwrap();
        assert!(
            cargo_toml.contains("[workspace]"),
            "cochange-scale Cargo.toml must declare [workspace]: {cargo_toml}"
        );
        // Applying the canonical DTO + SQL fix must pass both visible and hidden judges on Rust 2021.
        let dto_path = manifest.native_workspace.path.join("src/dto.rs");
        let dto = fs::read_to_string(&dto_path).unwrap();
        let dto_fixed = dto
            .replace(
                "    pub created_at: i64,\n",
                "    pub created_at: i64,\n    pub currency: String,\n",
            )
            .replace(
                "    \"created_at\",\n",
                "    \"created_at\",\n    \"currency\",\n",
            );
        assert_ne!(dto, dto_fixed);
        fs::write(&dto_path, dto_fixed).unwrap();

        let sql_path = manifest.native_workspace.path.join("db/schema.sql");
        let sql = fs::read_to_string(&sql_path).unwrap();
        let sql_fixed = sql.replace(
            "    created_at BIGINT NOT NULL\n",
            "    created_at BIGINT NOT NULL,\n    currency TEXT NOT NULL\n",
        );
        assert_ne!(sql, sql_fixed);
        fs::write(&sql_path, sql_fixed).unwrap();

        let (fix_exit, fix_passed, fix_failed, fix_hidden, fix_log) =
            run_task_judge(&manifest.native_workspace.path, BenchTask::CochangeScale).unwrap();
        assert_eq!(fix_exit, 0, "visible judge failed:\n{fix_log}");
        assert!(fix_passed >= 1 && fix_failed == 0, "log:\n{fix_log}");
        assert_eq!(fix_hidden, Some(true), "hidden judge failed:\n{fix_log}");
        assert!(
            !manifest
                .native_workspace
                .path
                .join("tests/zz_hidden_schema_sync.rs")
                .exists()
        );
    }

    #[test]
    fn bootstrap_ci_is_deterministic_for_fixed_input() {
        let pairs = vec![
            (0.40, 0.32),
            (0.38, 0.35),
            (0.42, 0.31),
            (0.36, 0.34),
            (0.45, 0.33),
        ];
        let a = bootstrap_paired_ci(&pairs).unwrap();
        let b = bootstrap_paired_ci(&pairs).unwrap();
        assert_eq!(a.n_pairs, 5);
        assert_eq!(a.mean_delta.to_bits(), b.mean_delta.to_bits());
        assert_eq!(a.ci95_low.to_bits(), b.ci95_low.to_bits());
        assert_eq!(a.ci95_high.to_bits(), b.ci95_high.to_bits());
        assert!(a.ci95_low <= a.mean_delta && a.mean_delta <= a.ci95_high);
        assert!(a.ci95_high < 0.0, "all olem costs were lower than native");
    }

    #[test]
    fn multi_trial_staging_dir_preserves_canonical_exec_path_and_archives_per_trial() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("multi-run");
        let exec_dir = out.join(".active-trial");
        let mut seen_olem_exec_paths = Vec::new();

        for idx in 1..=2 {
            let trial_dir = out.join(format!("trial-{idx:02}"));
            fs::create_dir_all(&trial_dir).unwrap();
            let canon_trial = fs::canonicalize(&trial_dir).unwrap();
            let mut manifest =
                prepare_workspaces_for_task(&exec_dir, BenchTask::LedgerSpoiler).unwrap();
            seen_olem_exec_paths.push(manifest.olem_workspace.path.clone());
            let mut nat = None;
            let mut olm = None;
            archive_active_trial_workspaces(
                &exec_dir,
                &canon_trial,
                &mut manifest,
                &mut nat,
                &mut olm,
            )
            .unwrap();
            assert!(!exec_dir.exists());
            assert!(canon_trial.join("repo-native/Cargo.toml").is_file());
            assert!(canon_trial.join("repo-olem/Cargo.toml").is_file());
            assert_eq!(manifest.olem_workspace.path, canon_trial.join("repo-olem"));
        }
        assert_eq!(
            seen_olem_exec_paths[0], seen_olem_exec_paths[1],
            "execution workspace path must stay invariant across trials to preserve prefix cache"
        );
    }

    #[test]
    fn parse_dsh_stream_telemetry_counts_steps_olem_tools_errors_and_provider_model_resolution() {
        let sample_yaml = "- id: ui\n  config:\n    enabled: true\n- id: llm-pi-ai\n  config:\n    providers:\n      obu:\n        api: anthropic-messages\n        models:\n          - id: DeepSeek-V4.1-Flash\n          - id: GLM-5.3\n- id: agent-default-model\n  config:\n    provider: obu\n";
        let blk = extract_top_level_yaml_entry_by_id(sample_yaml, "llm-pi-ai").unwrap();
        assert!(blk.contains("DeepSeek-V4.1-Flash") && !blk.contains("agent-default-model"));
        assert_eq!(
            parse_dsh_provider_model(Some("obu/4.1-flash"), Some(&blk)),
            Some(("obu".to_string(), "DeepSeek-V4.1-Flash".to_string()))
        );
        assert_eq!(
            parse_dsh_provider_model(Some("4.1-flash"), Some(&blk)),
            Some(("obu".to_string(), "DeepSeek-V4.1-Flash".to_string()))
        );

        let stream = concat!(
            r#"{"type":"session","sessionId":"session-1","cwd":"/tmp/ws"}"#,
            "\n",
            r#"{"type":"tool_call","callId":"c1","tool":"mcp__olem__olem_explore","input":{"outline_paths":["src/lib.rs"]}}"#,
            "\n",
            r#"{"type":"tool_result","callId":"c1","status":"completed","result":"ok"}"#,
            "\n",
            r#"{"type":"tool_call","callId":"c2","tool":"mcp__olem__olem_apply","input":{}}"#,
            "\n",
            r#"{"type":"tool_result","callId":"c2","status":"failed","error":"target not found"}"#,
            "\n",
            r#"{"type":"status","phase":"step_end","turn":1,"step":1,"usage":{"inputTokens":6900,"outputTokens":100,"totalTokens":7000}}"#,
            "\n",
            r#"{"type":"status","phase":"step_end","turn":1,"step":2,"usage":{"inputTokens":7200,"outputTokens":120,"cacheReadTokens":6800,"totalTokens":14120}}"#,
            "\n",
            r#"{"type":"final","sessionId":"session-1","reason":{"kind":"completed"},"text":"done"}"#,
            "\n"
        );
        let p = parse_dsh_stream_telemetry(stream.as_bytes(), Some("obu/DeepSeek-V4.1-Flash"));
        assert_eq!(p.num_turns, Some(2));
        assert_eq!(p.tool_calls_total, 2);
        assert_eq!(p.olem_tool_calls, vec!["olem_explore", "olem_apply"]);
        assert_eq!(p.olem_tool_error_count, 1);
        assert_eq!(p.tool_errors.len(), 1);
        assert_eq!(p.host_is_error, Some(false));
        assert_eq!(p.token_usage.input_tokens, Some(14_100));
        assert_eq!(p.token_usage.cache_read_input_tokens, Some(6_800));
        assert_eq!(p.token_usage.output_tokens, Some(220));
    }
}
