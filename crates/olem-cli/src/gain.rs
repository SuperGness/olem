use anyhow::Result;
use olem_proto::discover_repo;
use olem_store::{LogWatermark, StoreHandle, TelemetryEvent};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const CHECKPOINT_CONTEXT_OVERHEAD_TOKENS: u64 = 12_800;
const CACHE_DROP_MIN_PREV_TOKENS: u64 = 4_096;
const IDLE_TTL_SECS: i64 = 300;
const BYTES_PER_TOKEN_ESTIMATE: u64 = 4;
const DEFAULT_INPUT_USD_PER_MTOK: f64 = 3.0;
const DEFAULT_CACHE_READ_USD_PER_MTOK: f64 = 0.30;
const DEFAULT_CACHE_WRITE_USD_PER_MTOK: f64 = 3.75;
const DEFAULT_OUTPUT_USD_PER_MTOK: f64 = 15.0;

#[derive(Debug, Clone)]
pub struct GainOptions {
    pub root: PathBuf,
    pub claude_dir: Option<PathBuf>,
    pub codex_dir: Option<PathBuf>,
    pub agy_dir: Option<PathBuf>,
    pub dsh_dir: Option<PathBuf>,
    pub pi_dir: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricProvenance {
    Measured,
    Estimated,
    Missing,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolTelemetryTotals {
    pub events: usize,
    pub saved_read_bytes: u64,
    pub raw_bytes: u64,
    pub folded_bytes: u64,
    pub saved_log_bytes: u64,
    pub redaction_count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalOlemGain {
    pub db_path: Option<String>,
    pub event_count: usize,
    pub duplicate_read_saved_bytes: u64,
    pub raw_log_bytes: u64,
    pub folded_log_bytes: u64,
    pub log_saved_bytes: u64,
    pub total_saved_bytes: u64,
    pub redaction_count: u64,
    pub by_tool: BTreeMap<String, ToolTelemetryTotals>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstimatedLocalSavings {
    pub provenance: MetricProvenance,
    pub bytes_per_token: u64,
    pub saved_tokens_duplicate_reads: u64,
    pub saved_tokens_log_folding: u64,
    pub total_saved_tokens: u64,
    pub estimated_cost_saved_usd: f64,
    pub formula: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasuredHostUsage {
    pub host: String,
    pub provenance: MetricProvenance,
    pub files_scanned: usize,
    pub entries_measured: usize,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_creation_tokens: u64,
    pub output_tokens: u64,
    pub cache_hit_ratio: f64,
    pub estimated_spend_usd: f64,
    pub estimated_cache_savings_usd: f64,
    pub cost_formula: String,
    pub sample_source_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingUsageReport {
    pub host: String,
    pub provenance: MetricProvenance,
    pub files_without_usage: usize,
    pub entries_missing_cache_fields: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheDropCause {
    ModelSwitch,
    IdleTtl,
    PrefixBreak,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheDropEvent {
    pub conversation_id: String,
    pub step_index: u64,
    pub cause: CacheDropCause,
    pub prev_cache_tokens: u64,
    pub curr_cache_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curr_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap_secs: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheDropSummary {
    pub model_switch: usize,
    pub idle_ttl: usize,
    pub prefix_break: usize,
    pub events: Vec<CacheDropEvent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgyLayer2Enrichment {
    pub conversations_enriched: usize,
    pub fallback_to_layer1_only: usize,
    pub ttft_samples: usize,
    pub avg_ttft_ms: Option<f64>,
    pub p95_ttft_ms: Option<u64>,
    pub total_thinking_tokens: u64,
    pub total_visible_output_tokens: u64,
    pub upstream_models: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgyDualLayerReport {
    pub transcripts_scanned: usize,
    pub incremental_watermark_hits: usize,
    pub incremental_bytes_read: u64,
    pub active_steps_kept: usize,
    pub rewound_steps_pruned: usize,
    pub checkpoint_events: usize,
    pub checkpoint_spike_tokens_excluded: u64,
    pub post_checkpoint_effective_context_tokens: Vec<u64>,
    pub cache_drops: CacheDropSummary,
    pub layer2_enrichment: AgyLayer2Enrichment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GainReport {
    pub worktree_root: String,
    pub local_olem: LocalOlemGain,
    pub estimated: EstimatedLocalSavings,
    pub measured: Vec<MeasuredHostUsage>,
    pub missing: Vec<MissingUsageReport>,
    pub antigravity_dual_layer: AgyDualLayerReport,
}

pub async fn run_gain(opts: &GainOptions) -> Result<GainReport> {
    let canon_root = olem_proto::normalize_canon_path(&opts.root);
    let repo = discover_repo(&canon_root);
    let db_path = repo.db_path();

    let store = if db_path.exists() {
        StoreHandle::open(&db_path).ok()
    } else {
        None
    };

    let report = compute_gain_report(&canon_root, opts, store.as_ref()).await?;
    if let Some(s) = store {
        s.shutdown().await;
    }
    Ok(report)
}

pub async fn compute_gain_report(
    canon_root: &Path,
    opts: &GainOptions,
    store: Option<&StoreHandle>,
) -> Result<GainReport> {
    // 1. Local Olem telemetry (100% traceable to `telemetry_events` rows in SQLite, scoped to this worktree)
    let worktree_id = discover_repo(canon_root).worktree_id;
    let local_olem = if let Some(s) = store {
        match load_local_telemetry(s.db_path(), Some(&worktree_id)) {
            Ok(totals) => totals,
            Err(_) => {
                let events = s
                    .load_telemetry_events(Some(worktree_id.clone()), 50_000)
                    .await
                    .unwrap_or_default();
                aggregate_local_telemetry(Some(s.db_path().to_string_lossy().to_string()), &events)
            }
        }
    } else {
        LocalOlemGain::default()
    };

    // 2. Estimated local byte->token savings (explicitly labeled `Estimated`, never mixed into `Measured`)
    let saved_tokens_dedup = local_olem
        .duplicate_read_saved_bytes
        .div_ceil(BYTES_PER_TOKEN_ESTIMATE);
    let saved_tokens_fold = local_olem
        .log_saved_bytes
        .div_ceil(BYTES_PER_TOKEN_ESTIMATE);
    let total_saved_tokens = saved_tokens_dedup + saved_tokens_fold;
    let estimated_cost_saved_usd =
        round_usd(total_saved_tokens as f64 * DEFAULT_INPUT_USD_PER_MTOK / 1_000_000.0);

    let estimated = EstimatedLocalSavings {
        provenance: MetricProvenance::Estimated,
        bytes_per_token: BYTES_PER_TOKEN_ESTIMATE,
        saved_tokens_duplicate_reads: saved_tokens_dedup,
        saved_tokens_log_folding: saved_tokens_fold,
        total_saved_tokens,
        estimated_cost_saved_usd,
        formula: format!(
            "ceil(saved_bytes / {BYTES_PER_TOKEN_ESTIMATE}) * ${DEFAULT_INPUT_USD_PER_MTOK:.2}/1M input tokens"
        ),
    };

    // 3. Resolve host log directories (explicit flags override default home paths)
    let home = olem_proto::user_home_dir();
    let env_dir = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let claude_dir = opts
        .claude_dir
        .clone()
        .or_else(|| {
            env_dir("CLAUDE_CONFIG_DIR")
                .map(|d| d.join("projects"))
                .filter(|p| p.exists())
        })
        .or_else(|| {
            home.as_ref()
                .map(|h| h.join(".claude").join("projects"))
                .filter(|p| p.exists())
        });
    let codex_dir = opts
        .codex_dir
        .clone()
        .or_else(|| {
            env_dir("CODEX_HOME").and_then(|d| {
                let sessions = d.join("sessions");
                if sessions.exists() {
                    Some(sessions)
                } else if d.exists() {
                    Some(d)
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            home.as_ref()
                .map(|h| h.join(".codex").join("sessions"))
                .filter(|p| p.exists())
                .or_else(|| {
                    home.as_ref()
                        .map(|h| h.join(".codex"))
                        .filter(|p| p.exists())
                })
        });
    let agy_dirs: Vec<PathBuf> = if let Some(ref dir) = opts.agy_dir {
        vec![dir.clone()]
    } else if let Some(gemini_root) = env_dir("GEMINI_HOME") {
        ["antigravity", "antigravity-cli", "antigravity-ide"]
            .into_iter()
            .map(|sub| gemini_root.join(sub))
            .filter(|p| p.exists())
            .collect()
    } else if let Some(ref h) = home {
        ["antigravity", "antigravity-cli", "antigravity-ide"]
            .into_iter()
            .map(|sub| h.join(".gemini").join(sub))
            .filter(|p| p.exists())
            .collect()
    } else {
        Vec::new()
    };

    let dsh_dir = opts
        .dsh_dir
        .clone()
        .or_else(|| env_dir("DSH_HOME").filter(|p| p.exists()))
        .or_else(|| home.as_ref().map(|h| h.join(".dsh")).filter(|p| p.exists()));

    let pi_dir = opts
        .pi_dir
        .clone()
        .or_else(|| env_dir("PI_CODING_AGENT_DIR").filter(|p| p.exists()))
        .or_else(|| {
            home.as_ref()
                .map(|h| h.join(".pi").join("agent"))
                .filter(|p| p.exists())
        });

    let mut measured = Vec::new();
    let mut missing = Vec::new();

    if let Some(dir) = claude_dir {
        let (m, miss) = parse_claude_logs(&dir, store).await;
        if m.entries_measured > 0 || m.files_scanned > 0 {
            measured.push(m);
        }
        if miss.files_without_usage > 0 || miss.entries_missing_cache_fields > 0 {
            missing.push(miss);
        }
    }

    if let Some(dir) = codex_dir {
        let (m, miss) = parse_codex_logs(&dir, store).await;
        if m.entries_measured > 0 || m.files_scanned > 0 {
            measured.push(m);
        }
        if miss.files_without_usage > 0 || miss.entries_missing_cache_fields > 0 {
            missing.push(miss);
        }
    }

    if let Some(dir) = dsh_dir {
        let (m, miss) = parse_dsh_logs_cached(&dir, store).await;
        if m.entries_measured > 0 || m.files_scanned > 0 {
            measured.push(m);
        }
        if miss.files_without_usage > 0 || miss.entries_missing_cache_fields > 0 {
            missing.push(miss);
        }
    }

    if let Some(dir) = pi_dir {
        let (m, miss) = parse_pi_logs(&dir, store).await;
        if m.entries_measured > 0 || m.files_scanned > 0 {
            measured.push(m);
        }
        if miss.files_without_usage > 0 || miss.entries_missing_cache_fields > 0 {
            missing.push(miss);
        }
    }

    let agy_report = if !agy_dirs.is_empty() {
        let (m, miss, dual) = parse_antigravity_dual_layer(&agy_dirs, store).await;
        if m.entries_measured > 0 || m.files_scanned > 0 {
            measured.push(m);
        }
        if miss.files_without_usage > 0 || miss.entries_missing_cache_fields > 0 {
            missing.push(miss);
        }
        dual
    } else {
        AgyDualLayerReport::default()
    };

    Ok(GainReport {
        worktree_root: canon_root.to_string_lossy().to_string(),
        local_olem,
        estimated,
        measured,
        missing,
        antigravity_dual_layer: agy_report,
    })
}

fn load_local_telemetry(db_path: &Path, worktree_id: Option<&str>) -> Result<LocalOlemGain> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    let mut out = LocalOlemGain {
        db_path: Some(db_path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let mut process_rows = |mut rows: rusqlite::Rows<'_>| -> Result<()> {
        while let Some(row) = rows.next()? {
            anyhow::ensure!(row.get::<_, i64>(7)? == 0, "malformed telemetry row");
            let entry = ToolTelemetryTotals {
                events: row.get::<_, i64>(1)? as usize,
                saved_read_bytes: row.get::<_, i64>(2)? as u64,
                raw_bytes: row.get::<_, i64>(3)? as u64,
                folded_bytes: row.get::<_, i64>(4)? as u64,
                saved_log_bytes: row.get::<_, i64>(5)? as u64,
                redaction_count: row.get::<_, i64>(6)? as u64,
            };
            out.event_count += entry.events;
            out.duplicate_read_saved_bytes += entry.saved_read_bytes;
            out.raw_log_bytes += entry.raw_bytes;
            out.folded_log_bytes += entry.folded_bytes;
            out.log_saved_bytes += entry.saved_log_bytes;
            out.redaction_count += entry.redaction_count;
            out.by_tool.insert(row.get(0)?, entry);
        }
        Ok(())
    };
    if let Some(wt_id) = worktree_id {
        let mut stmt = conn.prepare(
            "SELECT tool, COUNT(*), SUM(MAX(saved_read_bytes, 0)), SUM(MAX(raw_bytes, 0)),
                    SUM(MAX(folded_bytes, 0)), SUM(MAX(MAX(raw_bytes, 0) - MAX(folded_bytes, 0), 0)),
                    SUM(MAX(redaction_count, 0)), SUM(malformed)
             FROM (SELECT tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count,
                          typeof(ts_ms) != 'integer' OR typeof(worktree_id) != 'text'
                          OR typeof(tool) != 'text' OR typeof(detail) != 'text'
                          OR typeof(saved_read_bytes) != 'integer' OR typeof(raw_bytes) != 'integer'
                          OR typeof(folded_bytes) != 'integer'
                          OR typeof(redaction_count) != 'integer' AS malformed
                   FROM telemetry_events
                   WHERE worktree_id = ?1
                   ORDER BY ts_ms DESC, id DESC LIMIT 50000)
             GROUP BY tool",
        )?;
        process_rows(stmt.query([wt_id])?)?;
    } else {
        let mut stmt = conn.prepare(
            "SELECT tool, COUNT(*), SUM(MAX(saved_read_bytes, 0)), SUM(MAX(raw_bytes, 0)),
                    SUM(MAX(folded_bytes, 0)), SUM(MAX(MAX(raw_bytes, 0) - MAX(folded_bytes, 0), 0)),
                    SUM(MAX(redaction_count, 0)), SUM(malformed)
             FROM (SELECT tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count,
                          typeof(ts_ms) != 'integer' OR typeof(worktree_id) != 'text'
                          OR typeof(tool) != 'text' OR typeof(detail) != 'text'
                          OR typeof(saved_read_bytes) != 'integer' OR typeof(raw_bytes) != 'integer'
                          OR typeof(folded_bytes) != 'integer'
                          OR typeof(redaction_count) != 'integer' AS malformed
                   FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT 50000)
             GROUP BY tool",
        )?;
        process_rows(stmt.query([])?)?;
    }
    out.total_saved_bytes = out.duplicate_read_saved_bytes + out.log_saved_bytes;
    Ok(out)
}

fn aggregate_local_telemetry(db_path: Option<String>, events: &[TelemetryEvent]) -> LocalOlemGain {
    let mut out = LocalOlemGain {
        db_path,
        event_count: events.len(),
        ..Default::default()
    };
    for ev in events {
        let saved_log = ev.raw_bytes.saturating_sub(ev.folded_bytes);
        out.duplicate_read_saved_bytes += ev.saved_read_bytes;
        out.raw_log_bytes += ev.raw_bytes;
        out.folded_log_bytes += ev.folded_bytes;
        out.log_saved_bytes += saved_log;
        out.redaction_count += ev.redaction_count;

        let entry = out.by_tool.entry(ev.tool.clone()).or_default();
        entry.events += 1;
        entry.saved_read_bytes += ev.saved_read_bytes;
        entry.raw_bytes += ev.raw_bytes;
        entry.folded_bytes += ev.folded_bytes;
        entry.saved_log_bytes += saved_log;
        entry.redaction_count += ev.redaction_count;
    }
    out.total_saved_bytes = out.duplicate_read_saved_bytes + out.log_saved_bytes;
    out
}

fn collect_files_matching(
    root: &Path,
    max_depth: usize,
    pred: &dyn Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() && pred(&p) {
                out.push(p);
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct JsonlUsage {
    entries: usize,
    missing: usize,
    input: u64,
    cache_read: u64,
    cache_create: u64,
    output: u64,
}

impl JsonlUsage {
    fn add(&mut self, other: &Self) {
        self.entries += other.entries;
        self.missing += other.missing;
        self.input += other.input;
        self.cache_read += other.cache_read;
        self.cache_create += other.cache_create;
        self.output += other.output;
    }

    fn record(&mut self, bytes: &[u8], host: &str) -> Result<()> {
        let line = std::str::from_utf8(bytes)?.trim();
        if !line.starts_with('{') {
            return Ok(());
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return Ok(());
        };
        if host == "pi" {
            if v.get("type").and_then(Value::as_str) != Some("message")
                || v.pointer("/message/role").and_then(Value::as_str) != Some("assistant")
            {
                return Ok(());
            }
            let Some(u) = v.pointer("/message/usage") else {
                self.missing += 1;
                return Ok(());
            };
            if u.get("cacheRead").is_none() && u.get("cacheWrite").is_none() {
                self.missing += 1;
                return Ok(());
            }
            let number = |key: &str| u.get(key).and_then(Value::as_u64).unwrap_or(0);
            // Pi normalizes `usage.input` to non-cached input tokens (totalTokens = input + output + cacheRead + cacheWrite).
            self.input += number("input");
            self.cache_read += number("cacheRead");
            self.cache_create += number("cacheWrite");
            self.output += number("output");
            self.entries += 1;
            return Ok(());
        }
        let usage = if host == "claude" {
            v.pointer("/message/usage").or_else(|| v.get("usage"))
        } else {
            v.pointer("/payload/info/last_token_usage")
                .or_else(|| v.get("usage"))
        };
        let Some(u) = usage else {
            if v.get("type").and_then(Value::as_str)
                == Some(if host == "claude" {
                    "assistant"
                } else {
                    "token_count"
                })
            {
                self.missing += 1;
            }
            return Ok(());
        };
        let number = |key: &str| u.get(key).and_then(Value::as_u64).unwrap_or(0);
        if host == "claude" {
            if u.get("cache_read_input_tokens").is_none()
                && u.get("cache_creation_input_tokens").is_none()
            {
                self.missing += 1;
                return Ok(());
            }
            self.input += number("input_tokens");
            self.cache_read += number("cache_read_input_tokens");
            self.cache_create += number("cache_creation_input_tokens");
        } else {
            let cached = u
                .get("cached_input_tokens")
                .or_else(|| u.get("cached_tokens"))
                .or_else(|| u.pointer("/input_tokens_details/cached_tokens"))
                .and_then(Value::as_u64);
            let Some(cached) = cached else {
                self.missing += 1;
                return Ok(());
            };
            self.input += number("input_tokens").saturating_sub(cached);
            self.cache_read += cached;
        }
        self.entries += 1;
        self.output += number("output_tokens");
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JsonlStamp {
    identity: String,
    modified_ns: u64,
    size: u64,
}

fn jsonl_stamp(path: &Path, meta: &fs::Metadata) -> JsonlStamp {
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        format!("{}:{}", meta.dev(), meta.ino())
    };
    #[cfg(windows)]
    let identity = {
        if let Some((dev, ino, ctime_secs, ctime_nanos)) = olem_proto::query_file_os_identity(path) {
            format!("{dev}:{ino}:{ctime_secs}:{ctime_nanos}")
        } else {
            format!("{:?}", meta.created().ok())
        }
    };
    #[cfg(not(any(unix, windows)))]
    let identity = {
        let _ = path;
        format!("{:?}", meta.created().ok())
    };
    JsonlStamp {
        identity,
        modified_ns: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or(0),
        size: meta.len(),
    }
}

fn file_content_guards(path: &Path, size: u64) -> Option<[String; 2]> {
    let mut file = File::open(path).ok()?;
    jsonl_guards(&mut file, size).ok()
}

#[derive(Serialize, Deserialize)]
struct JsonlCache {
    stamp: JsonlStamp,
    guards: [String; 2],
    committed: JsonlUsage,
    terminal: JsonlUsage,
}

fn jsonl_guards(file: &mut File, size: u64) -> std::io::Result<[String; 2]> {
    let mut buf = [0u8; 4096];
    let len = size.min(buf.len() as u64) as usize;
    let mut hashes = [String::new(), String::new()];
    for (idx, offset) in [0, size.saturating_sub(len as u64)].into_iter().enumerate() {
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut buf[..len])?;
        hashes[idx] = olem_store::blake3_hex(&buf[..len]);
    }
    Ok(hashes)
}

fn read_head_blake3(path: &Path, len: usize) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        file.read_exact(&mut buf).ok()?;
    }
    Some(olem_store::blake3_hex(&buf))
}

async fn cached_jsonl_usage(
    path: &Path,
    host: &str,
    store: Option<&StoreHandle>,
) -> Result<JsonlUsage> {
    let path = olem_proto::try_normalize_canon_path(path)?;
    let source_key = format!("gain-jsonl-v2:{host}:{}", path.to_string_lossy());
    let previous = match store {
        Some(store) => store.load_log_watermark(&source_key).await.ok().flatten(),
        None => None,
    };
    let mut file = File::open(&path)?;
    let stamp = jsonl_stamp(&path, &file.metadata()?);
    let mut offset = 0;
    let mut committed = JsonlUsage::default();
    if let Some(wm) = previous
        && let Ok(cache) = serde_json::from_str::<JsonlCache>(&wm.state_json)
        && cache.stamp.identity == stamp.identity
        && wm.byte_offset <= cache.stamp.size
        && cache.stamp.size <= stamp.size
        && jsonl_guards(&mut file, cache.stamp.size)? == cache.guards
    {
        if cache.stamp == stamp {
            let mut totals = cache.committed;
            totals.add(&cache.terminal);
            return Ok(totals);
        }
        if stamp.size > cache.stamp.size {
            offset = wm.byte_offset;
            committed = cache.committed;
        }
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new((&mut file).take(stamp.size - offset));
    let mut line = Vec::new();
    let mut terminal = JsonlUsage::default();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            committed.record(&line, host)?;
            offset += n as u64;
        } else {
            terminal.record(&line, host)?;
            break;
        }
    }
    drop(reader);
    let mut totals = committed.clone();
    totals.add(&terminal);
    if let Some(store) = store
        && jsonl_stamp(&path, &file.metadata()?) == stamp
    {
        let guards = jsonl_guards(&mut file, stamp.size)?;
        if jsonl_stamp(&path, &file.metadata()?) == stamp {
            let cache = JsonlCache {
                stamp: stamp.clone(),
                guards,
                committed,
                terminal,
            };
            let _ = store
                .save_log_watermark(LogWatermark {
                    source_path: source_key,
                    byte_offset: offset,
                    file_size: stamp.size,
                    mtime_ms: (stamp.modified_ns / 1_000_000) as i64,
                    state_json: serde_json::to_string(&cache)?,
                    updated_at: 0,
                })
                .await;
        }
    }
    Ok(totals)
}

async fn parse_claude_logs(
    dir: &Path,
    store: Option<&StoreHandle>,
) -> (MeasuredHostUsage, MissingUsageReport) {
    let files = collect_files_matching(dir, 4, &|p| {
        p.extension().and_then(|s| s.to_str()) == Some("jsonl")
    });
    let mut input_tokens = 0u64;
    let mut cache_read_tokens = 0u64;
    let mut cache_creation_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut entries_measured = 0usize;
    let mut entries_missing = 0usize;
    let mut files_without_usage = 0usize;
    let mut sample_files = Vec::new();

    for path in &files {
        let Ok(totals) = cached_jsonl_usage(path, "claude", store).await else {
            continue;
        };
        entries_missing += totals.missing;
        entries_measured += totals.entries;
        input_tokens += totals.input;
        cache_read_tokens += totals.cache_read;
        cache_creation_tokens += totals.cache_create;
        output_tokens += totals.output;
        if totals.entries > 0 {
            if sample_files.len() < 10 {
                sample_files.push(path.to_string_lossy().to_string());
            }
        } else {
            files_without_usage += 1;
        }
    }

    (
        build_measured_host_usage(
            "claude",
            files.len(),
            entries_measured,
            input_tokens,
            cache_read_tokens,
            cache_creation_tokens,
            output_tokens,
            sample_files,
        ),
        MissingUsageReport {
            host: "claude".to_string(),
            provenance: MetricProvenance::Missing,
            files_without_usage,
            entries_missing_cache_fields: entries_missing,
            reason:
                "JSONL entries without provider cache_read_input_tokens/cache_creation_input_tokens"
                    .to_string(),
        },
    )
}

async fn parse_codex_logs(
    dir: &Path,
    store: Option<&StoreHandle>,
) -> (MeasuredHostUsage, MissingUsageReport) {
    let files = collect_files_matching(dir, 5, &|p| {
        p.extension().and_then(|s| s.to_str()) == Some("jsonl")
    });
    let mut input_tokens = 0u64;
    let mut cache_read_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut entries_measured = 0usize;
    let mut entries_missing = 0usize;
    let mut files_without_usage = 0usize;
    let mut sample_files = Vec::new();

    for path in &files {
        let Ok(totals) = cached_jsonl_usage(path, "codex", store).await else {
            continue;
        };
        entries_missing += totals.missing;
        entries_measured += totals.entries;
        input_tokens += totals.input;
        cache_read_tokens += totals.cache_read;
        output_tokens += totals.output;
        if totals.entries > 0 {
            if sample_files.len() < 10 {
                sample_files.push(path.to_string_lossy().to_string());
            }
        } else {
            files_without_usage += 1;
        }
    }

    (
        build_measured_host_usage(
            "codex",
            files.len(),
            entries_measured,
            input_tokens,
            cache_read_tokens,
            0,
            output_tokens,
            sample_files,
        ),
        MissingUsageReport {
            host: "codex".to_string(),
            provenance: MetricProvenance::Missing,
            files_without_usage,
            entries_missing_cache_fields: entries_missing,
            reason: "Codex JSONL entries without cached_input_tokens/cached_tokens".to_string(),
        },
    )
}

async fn parse_pi_logs(
    dir: &Path,
    store: Option<&StoreHandle>,
) -> (MeasuredHostUsage, MissingUsageReport) {
    let sessions_root = dir.join("sessions");
    let scan_root = if sessions_root.is_dir() {
        sessions_root.as_path()
    } else {
        dir
    };
    let files = collect_files_matching(scan_root, 5, &|p| {
        p.extension().and_then(|s| s.to_str()) == Some("jsonl")
    });
    let mut input_tokens = 0u64;
    let mut cache_read_tokens = 0u64;
    let mut cache_creation_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut entries_measured = 0usize;
    let mut entries_missing = 0usize;
    let mut files_without_usage = 0usize;
    let mut sample_files = Vec::new();

    for path in &files {
        let Ok(totals) = cached_jsonl_usage(path, "pi", store).await else {
            continue;
        };
        entries_missing += totals.missing;
        entries_measured += totals.entries;
        input_tokens += totals.input;
        cache_read_tokens += totals.cache_read;
        cache_creation_tokens += totals.cache_create;
        output_tokens += totals.output;
        if totals.entries > 0 {
            if sample_files.len() < 10 {
                sample_files.push(path.to_string_lossy().to_string());
            }
        } else {
            files_without_usage += 1;
        }
    }

    (
        build_measured_host_usage(
            "pi",
            files.len(),
            entries_measured,
            input_tokens,
            cache_read_tokens,
            cache_creation_tokens,
            output_tokens,
            sample_files,
        ),
        MissingUsageReport {
            host: "pi".to_string(),
            provenance: MetricProvenance::Missing,
            files_without_usage,
            entries_missing_cache_fields: entries_missing,
            reason: "Pi JSONL assistant entries without usage.cacheRead/cacheWrite".to_string(),
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum DshFileOutcome {
    Measured {
        input: u64,
        cache_read: u64,
        cache_create: u64,
        output: u64,
    },
    MissingCacheField,
    WithoutUsage,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DshFileCache {
    stamp: JsonlStamp,
    #[serde(default)]
    guards: Option<[String; 2]>,
    outcome: DshFileOutcome,
}

fn parse_dsh_file(path: &Path) -> DshFileOutcome {
    let Ok(raw) = fs::read_to_string(path) else {
        return DshFileOutcome::Skipped;
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return DshFileOutcome::WithoutUsage;
    };
    let Some(totals) = v.pointer("/record/rows/tokenUsage/val/totals") else {
        return DshFileOutcome::WithoutUsage;
    };
    let uncached = totals
        .get("uncachedInputTokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let out_tok = totals
        .get("outputTokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_write = totals
        .get("cacheWriteTokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let Some(cache_read) = totals.get("cacheReadTokens").and_then(Value::as_u64) else {
        return if uncached + out_tok > 0 {
            DshFileOutcome::MissingCacheField
        } else {
            DshFileOutcome::WithoutUsage
        };
    };
    if uncached + cache_read + cache_write + out_tok == 0 {
        return DshFileOutcome::WithoutUsage;
    }
    DshFileOutcome::Measured {
        input: uncached,
        cache_read,
        cache_create: cache_write,
        output: out_tok,
    }
}

fn collect_dsh_session_files(dsh_dir: &Path) -> Vec<PathBuf> {
    let proj_sessions = dsh_dir
        .join("storages")
        .join("session_projcache")
        .join("sessions");
    let scan_root = if proj_sessions.is_dir() {
        proj_sessions.as_path()
    } else {
        dsh_dir
    };
    collect_files_matching(scan_root, 3, &|p| {
        p.extension().and_then(|s| s.to_str()) == Some("json")
            && p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("session-") || n.len() >= 20)
    })
}

#[cfg(test)]
fn parse_dsh_logs(dsh_dir: &Path) -> (MeasuredHostUsage, MissingUsageReport) {
    let files = collect_dsh_session_files(dsh_dir);
    let outcomes: Vec<(&PathBuf, DshFileOutcome)> =
        files.iter().map(|p| (p, parse_dsh_file(p))).collect();
    aggregate_dsh_outcomes(files.len(), outcomes)
}

async fn parse_dsh_logs_cached(
    dsh_dir: &Path,
    store: Option<&StoreHandle>,
) -> (MeasuredHostUsage, MissingUsageReport) {
    let files = collect_dsh_session_files(dsh_dir);
    let mut outcomes: Vec<(&PathBuf, DshFileOutcome)> = Vec::with_capacity(files.len());

    for path in &files {
        let canon = olem_proto::normalize_canon_path(path);
        let stamp_opt = fs::metadata(&canon)
            .ok()
            .map(|m| jsonl_stamp(&canon, &m));
        let guards_opt = stamp_opt
            .as_ref()
            .and_then(|s| file_content_guards(&canon, s.size));
        let wm_key = format!("gain-dsh-v1:{}", canon.to_string_lossy());
        if let (Some(store), Some(stamp)) = (store, stamp_opt.as_ref())
            && let Some(wm) = store.load_log_watermark(&wm_key).await.ok().flatten()
            && let Ok(cached) = serde_json::from_str::<DshFileCache>(&wm.state_json)
            && &cached.stamp == stamp
            && cached.guards == guards_opt
        {
            outcomes.push((path, cached.outcome));
            continue;
        }
        let outcome = parse_dsh_file(&canon);
        if let (Some(store), Some(stamp)) = (store, stamp_opt)
            && fs::metadata(&canon)
                .ok()
                .is_some_and(|m| jsonl_stamp(&canon, &m) == stamp)
            && file_content_guards(&canon, stamp.size) == guards_opt
            && let Ok(state_json) = serde_json::to_string(&DshFileCache {
                stamp: stamp.clone(),
                guards: guards_opt,
                outcome: outcome.clone(),
            })
        {
            let _ = store
                .save_log_watermark(LogWatermark {
                    source_path: wm_key,
                    byte_offset: stamp.size,
                    file_size: stamp.size,
                    mtime_ms: (stamp.modified_ns / 1_000_000) as i64,
                    state_json,
                    updated_at: 0,
                })
                .await;
        }
        outcomes.push((path, outcome));
    }

    aggregate_dsh_outcomes(files.len(), outcomes)
}

fn aggregate_dsh_outcomes(
    files_scanned: usize,
    outcomes: Vec<(&PathBuf, DshFileOutcome)>,
) -> (MeasuredHostUsage, MissingUsageReport) {
    let mut input_tokens = 0u64;
    let mut cache_read_tokens = 0u64;
    let mut cache_create_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut entries_measured = 0usize;
    let mut entries_missing = 0usize;
    let mut files_without_usage = 0usize;
    let mut sample_files = Vec::new();

    for (path, outcome) in outcomes {
        match outcome {
            DshFileOutcome::Measured {
                input,
                cache_read,
                cache_create,
                output,
            } => {
                entries_measured += 1;
                input_tokens += input;
                cache_read_tokens += cache_read;
                cache_create_tokens += cache_create;
                output_tokens += output;
                if sample_files.len() < 10 {
                    sample_files.push(path.to_string_lossy().to_string());
                }
            }
            DshFileOutcome::MissingCacheField => entries_missing += 1,
            DshFileOutcome::WithoutUsage => files_without_usage += 1,
            DshFileOutcome::Skipped => {}
        }
    }

    (
        build_measured_host_usage(
            "dsh",
            files_scanned,
            entries_measured,
            input_tokens,
            cache_read_tokens,
            cache_create_tokens,
            output_tokens,
            sample_files,
        ),
        MissingUsageReport {
            host: "dsh".to_string(),
            provenance: MetricProvenance::Missing,
            files_without_usage,
            entries_missing_cache_fields: entries_missing,
            reason: "DSH session projection JSON files without tokenUsage totals".to_string(),
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgyActiveStep {
    step_index: u64,
    source: String,
    step_type: String,
    created_at_epoch_secs: Option<i64>,
    model: Option<String>,
    input_tokens: u64,
    cache_read_tokens: u64,
    cache_creation_tokens: u64,
    output_tokens: u64,
    has_measured_cache: bool,
    is_checkpoint: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AgyTranscriptState {
    active_steps: Vec<AgyActiveStep>,
    rewound_steps_pruned: usize,
    entries_missing_cache: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgyTranscriptWatermark {
    stamp: JsonlStamp,
    head_len: usize,
    head_hash: String,
    state: AgyTranscriptState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AgyLayer2Stamp {
    db_stamp: JsonlStamp,
    wal_stamp: Option<JsonlStamp>,
    #[serde(default)]
    db_guards: Option<[String; 2]>,
    #[serde(default)]
    wal_guards: Option<[String; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgyLayer2Cache {
    stamp: AgyLayer2Stamp,
    enrichment: Option<SingleConvEnrichment>,
}

fn agy_db_wal_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn agy_layer2_stamp(db_path: &Path) -> Option<AgyLayer2Stamp> {
    let db_meta = fs::metadata(db_path).ok()?;
    let db_stamp = jsonl_stamp(db_path, &db_meta);
    let db_guards = file_content_guards(db_path, db_stamp.size);
    let wal_path = agy_db_wal_path(db_path);
    let wal_stamp = fs::metadata(&wal_path)
        .ok()
        .map(|m| jsonl_stamp(&wal_path, &m));
    let wal_guards = wal_stamp
        .as_ref()
        .and_then(|ws| file_content_guards(&wal_path, ws.size));
    Some(AgyLayer2Stamp {
        db_stamp,
        wal_stamp,
        db_guards,
        wal_guards,
    })
}

async fn enrich_agy_conversation_db_cached(
    db_path: &Path,
    store: Option<&StoreHandle>,
) -> Option<SingleConvEnrichment> {
    if !db_path.is_file() {
        return None;
    }
    let canon = olem_proto::normalize_canon_path(db_path);
    let stamp_opt = agy_layer2_stamp(&canon);
    let wm_key = format!("gain-agy-l2-v2:{}", canon.to_string_lossy());
    if let (Some(store), Some(stamp)) = (store, stamp_opt.as_ref())
        && let Some(wm) = store.load_log_watermark(&wm_key).await.ok().flatten()
        && let Ok(cached) = serde_json::from_str::<AgyLayer2Cache>(&wm.state_json)
        && &cached.stamp == stamp
    {
        return cached.enrichment;
    }

    let enrichment = enrich_agy_conversation_db_readonly(&canon);
    if let (Some(store), Some(stamp)) = (store, stamp_opt)
        && agy_layer2_stamp(&canon).as_ref() == Some(&stamp)
        && let Ok(state_json) = serde_json::to_string(&AgyLayer2Cache {
            stamp: stamp.clone(),
            enrichment: enrichment.clone(),
        })
    {
        let _ = store
            .save_log_watermark(LogWatermark {
                source_path: wm_key,
                byte_offset: stamp.db_stamp.size,
                file_size: stamp.db_stamp.size,
                mtime_ms: (stamp.db_stamp.modified_ns / 1_000_000) as i64,
                state_json,
                updated_at: 0,
            })
            .await;
    }
    enrichment
}

async fn parse_antigravity_dual_layer(
    agy_dirs: &[PathBuf],
    store: Option<&StoreHandle>,
) -> (MeasuredHostUsage, MissingUsageReport, AgyDualLayerReport) {
    let mut seen_canon = std::collections::HashSet::new();
    let mut transcripts: Vec<(PathBuf, PathBuf)> = Vec::new();
    for agy_dir in agy_dirs {
        for p in collect_files_matching(agy_dir, 5, &|p| {
            p.file_name().and_then(|s| s.to_str()) == Some("transcript.jsonl")
        }) {
            let key = olem_proto::normalize_canon_path(&p);
            if seen_canon.insert(key) {
                transcripts.push((agy_dir.clone(), p));
            }
        }
    }

    let mut dual = AgyDualLayerReport {
        transcripts_scanned: transcripts.len(),
        ..Default::default()
    };

    let mut total_input = 0u64;
    let mut total_cache_read = 0u64;
    let mut total_cache_create = 0u64;
    let mut total_output = 0u64;
    let mut entries_measured = 0usize;
    let mut entries_missing = 0usize;
    let mut files_without_usage = 0usize;
    let mut sample_files = Vec::new();
    let mut all_ttft_ms: Vec<u64> = Vec::new();

    for (agy_dir, path) in &transcripts {
        let display_path = path.to_string_lossy().to_string();
        let canon = olem_proto::normalize_canon_path(path);
        let wm_key = format!("gain-agy-l1-v2:{}", canon.to_string_lossy());
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        let stamp = jsonl_stamp(&canon, &meta);
        let file_size = stamp.size;
        let mtime_ms = (stamp.modified_ns / 1_000_000) as i64;

        let prev_wm = match store {
            Some(s) => s.load_log_watermark(&wm_key).await.ok().flatten(),
            None => None,
        };

        let (mut state, new_offset, bytes_read, was_hit) = if let Some(ref wm) = prev_wm
            && let Ok(prev) = serde_json::from_str::<AgyTranscriptWatermark>(&wm.state_json)
            && prev.stamp.identity == stamp.identity
            && wm.byte_offset <= prev.stamp.size
            && prev.stamp.size <= file_size
            && prev.head_len <= prev.stamp.size as usize
            && read_head_blake3(&canon, prev.head_len).as_deref() == Some(prev.head_hash.as_str())
        {
            if prev.stamp == stamp {
                (prev.state, wm.byte_offset, 0u64, true)
            } else {
                scan_agy_transcript_incremental(&canon, wm.byte_offset, prev.state)
            }
        } else {
            // Missing watermark, inode/dev rotation, truncation, or rewritten head -> full rescan from 0.
            scan_agy_transcript_incremental(&canon, 0, AgyTranscriptState::default())
        };

        if was_hit {
            dual.incremental_watermark_hits += 1;
        }
        dual.incremental_bytes_read += bytes_read;

        if let Some(s) = store
            && !was_hit
            && fs::metadata(&canon)
                .ok()
                .is_some_and(|m| jsonl_stamp(&canon, &m) == stamp)
        {
            let head_len = file_size.min(4096) as usize;
            if let Some(head_hash) = read_head_blake3(&canon, head_len)
                && fs::metadata(&canon)
                    .ok()
                    .is_some_and(|m| jsonl_stamp(&canon, &m) == stamp)
                && let Ok(state_json) = serde_json::to_string(&AgyTranscriptWatermark {
                    stamp: stamp.clone(),
                    head_len,
                    head_hash,
                    state: state.clone(),
                })
            {
                let _ = s
                    .save_log_watermark(LogWatermark {
                        source_path: wm_key,
                        byte_offset: new_offset,
                        file_size,
                        mtime_ms,
                        state_json,
                        updated_at: 0,
                    })
                    .await;
            }
        }

        // Aggregate Layer 1 metrics over active (non-rewound) steps!
        dual.rewound_steps_pruned += state.rewound_steps_pruned;
        dual.active_steps_kept += state.active_steps.len();
        entries_missing += state.entries_missing_cache;

        let conv_id = extract_agy_conversation_id(path);
        let mut file_had_usage = false;
        let mut prev_model_step: Option<&AgyActiveStep> = None;

        // Sort sanity not needed since monotonic stack guarantees strictly increasing step_index
        let _ = &mut state;
        for step in &state.active_steps {
            if step.is_checkpoint {
                dual.checkpoint_events += 1;
                // Exclude CHECKPOINT summarizer's cache_read_tokens spike from live context!
                dual.checkpoint_spike_tokens_excluded += step.cache_read_tokens;
                dual.post_checkpoint_effective_context_tokens
                    .push(step.output_tokens + CHECKPOINT_CONTEXT_OVERHEAD_TOKENS);
                // Reset previous model step across compaction checkpoint (expected context reset)
                prev_model_step = None;
                continue;
            }
            if step.has_measured_cache {
                file_had_usage = true;
                entries_measured += 1;
                total_input += step.input_tokens;
                total_cache_read += step.cache_read_tokens;
                total_cache_create += step.cache_creation_tokens;
                total_output += step.output_tokens;

                if step.source.eq_ignore_ascii_case("MODEL") {
                    if let Some(prev) = prev_model_step
                        && prev.cache_read_tokens >= CACHE_DROP_MIN_PREV_TOKENS
                        && step.cache_read_tokens * 2 < prev.cache_read_tokens
                    {
                        let gap_secs = prev
                            .created_at_epoch_secs
                            .zip(step.created_at_epoch_secs)
                            .map(|(a, b)| b - a);
                        let cause = if prev.model.is_some()
                            && step.model.is_some()
                            && prev.model != step.model
                        {
                            dual.cache_drops.model_switch += 1;
                            CacheDropCause::ModelSwitch
                        } else if gap_secs.is_some_and(|g| g > IDLE_TTL_SECS) {
                            dual.cache_drops.idle_ttl += 1;
                            CacheDropCause::IdleTtl
                        } else {
                            dual.cache_drops.prefix_break += 1;
                            CacheDropCause::PrefixBreak
                        };
                        if dual.cache_drops.events.len() < 32 {
                            dual.cache_drops.events.push(CacheDropEvent {
                                conversation_id: conv_id.clone(),
                                step_index: step.step_index,
                                cause,
                                prev_cache_tokens: prev.cache_read_tokens,
                                curr_cache_tokens: step.cache_read_tokens,
                                prev_model: prev.model.clone(),
                                curr_model: step.model.clone(),
                                gap_secs,
                            });
                        }
                    }
                    prev_model_step = Some(step);
                }
            }
        }

        if file_had_usage {
            if sample_files.len() < 10 {
                sample_files.push(display_path);
            }
        } else {
            files_without_usage += 1;
        }

        // Layer 2: Fault-tolerant read-only `conversations/<id>.db` Protobuf enricher (watermark-cached)
        let conv_db = agy_dir.join("conversations").join(format!("{conv_id}.db"));
        if let Some(enr) = enrich_agy_conversation_db_cached(&conv_db, store).await {
            dual.layer2_enrichment.conversations_enriched += 1;
            dual.layer2_enrichment.total_thinking_tokens += enr.thinking_tokens;
            dual.layer2_enrichment.total_visible_output_tokens += enr.visible_output_tokens;
            all_ttft_ms.extend(enr.ttft_ms_samples);
            for (model, count) in enr.upstream_models {
                *dual
                    .layer2_enrichment
                    .upstream_models
                    .entry(model)
                    .or_insert(0) += count;
            }
        } else {
            dual.layer2_enrichment.fallback_to_layer1_only += 1;
        }
    }

    if !all_ttft_ms.is_empty() {
        all_ttft_ms.sort_unstable();
        let sum: u64 = all_ttft_ms.iter().sum();
        dual.layer2_enrichment.ttft_samples = all_ttft_ms.len();
        dual.layer2_enrichment.avg_ttft_ms =
            Some((sum as f64 / all_ttft_ms.len() as f64 * 10.0).round() / 10.0);
        let p95_idx = ((all_ttft_ms.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(all_ttft_ms.len() - 1);
        dual.layer2_enrichment.p95_ttft_ms = Some(all_ttft_ms[p95_idx]);
    }

    (
        build_measured_host_usage(
            "antigravity",
            transcripts.len(),
            entries_measured,
            total_input,
            total_cache_read,
            total_cache_create,
            total_output,
            sample_files,
        ),
        MissingUsageReport {
            host: "antigravity".to_string(),
            provenance: MetricProvenance::Missing,
            files_without_usage,
            entries_missing_cache_fields: entries_missing,
            reason: "transcript.jsonl MODEL steps without provider cache_read_tokens".to_string(),
        },
        dual,
    )
}

fn scan_agy_transcript_incremental(
    path: &Path,
    start_offset: u64,
    mut state: AgyTranscriptState,
) -> (AgyTranscriptState, u64, u64, bool) {
    let Ok(mut file) = File::open(path) else {
        return (state, start_offset, 0, false);
    };
    if file.seek(SeekFrom::Start(start_offset)).is_err() {
        return (state, start_offset, 0, false);
    }
    let mut raw = Vec::new();
    if file.read_to_end(&mut raw).is_err() {
        return (state, start_offset, 0, false);
    }
    // Only consume up to the last complete newline so partial concurrent writes wait for next scan!
    let Some(last_nl) = raw.iter().rposition(|&b| b == b'\n') else {
        return (state, start_offset, 0, false);
    };
    let complete_slice = &raw[..=last_nl];
    let consumed = complete_slice.len() as u64;
    let text = String::from_utf8_lossy(complete_slice);

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let step_index = match v.get("step_index").and_then(Value::as_u64) {
            Some(idx) => idx,
            None => state
                .active_steps
                .last()
                .map(|s| s.step_index + 1)
                .unwrap_or(0),
        };
        let source = v
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let step_type = v
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let is_checkpoint = step_type.eq_ignore_ascii_case("CHECKPOINT");
        let model = v
            .get("model")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let created_at_epoch_secs = v
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_iso8601_utc_secs);

        let cache_read_opt = v.get("cache_read_tokens").and_then(Value::as_u64);
        let has_measured_cache = cache_read_opt.is_some();
        if !has_measured_cache && source.eq_ignore_ascii_case("MODEL") && !is_checkpoint {
            state.entries_missing_cache += 1;
        }

        // Monotonic step_index stack: prune any rewound dead-branch steps (`top.step_index >= step_index`)!
        while state
            .active_steps
            .last()
            .is_some_and(|top| top.step_index >= step_index)
        {
            state.active_steps.pop();
            state.rewound_steps_pruned += 1;
        }

        state.active_steps.push(AgyActiveStep {
            step_index,
            source,
            step_type,
            created_at_epoch_secs,
            model,
            input_tokens: v.get("input_tokens").and_then(Value::as_u64).unwrap_or(0),
            cache_read_tokens: cache_read_opt.unwrap_or(0),
            cache_creation_tokens: v
                .get("cache_creation_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: v.get("output_tokens").and_then(Value::as_u64).unwrap_or(0),
            has_measured_cache,
            is_checkpoint,
        });
    }

    (state, start_offset + consumed, consumed, false)
}

fn extract_agy_conversation_id(transcript_path: &Path) -> String {
    // Expected: `<agy_dir>/brain/<id>/.system_generated/logs/transcript.jsonl`
    let comps: Vec<String> = transcript_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    for i in 0..comps.len() {
        if comps[i] == "brain" && i + 1 < comps.len() {
            return comps[i + 1].clone();
        }
    }
    transcript_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SingleConvEnrichment {
    ttft_ms_samples: Vec<u64>,
    thinking_tokens: u64,
    visible_output_tokens: u64,
    upstream_models: BTreeMap<String, usize>,
}

/// Layer 2 fault-tolerant read-only SQLite + zero-dep Protobuf wire decoder for
/// Antigravity `conversations/<id>.db`. Any error returns `None` silently.
fn enrich_agy_conversation_db_readonly(db_path: &Path) -> Option<SingleConvEnrichment> {
    if !db_path.is_file() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let _ = conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA cache_size = -1000; PRAGMA busy_timeout = 200;",
    );

    let mut model_by_step: HashMap<i64, String> = HashMap::new();
    let mut model_by_gen: HashMap<i64, String> = HashMap::new();
    let mut upstream_models: BTreeMap<String, usize> = BTreeMap::new();

    if let Ok(mut stmt) = conn.prepare("SELECT idx, data FROM gen_metadata")
        && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
    {
        for row in rows.flatten() {
            let (gen_idx, blob) = row;
            let parsed = decode_gen_metadata_proto(&blob);
            if let Some(model) = parsed.upstream_model {
                if !agy_model_name_plausible(&model) {
                    return None;
                }
                model_by_gen.insert(gen_idx, model.clone());
                for sid in parsed.step_indices {
                    model_by_step.insert(sid, model.clone());
                }
                *upstream_models.entry(model).or_insert(0) += 1;
            }
        }
    }

    let mut ttft_ms_samples = Vec::new();
    let mut thinking_tokens = 0u64;
    let mut visible_output_tokens = 0u64;
    let mut steps_seen = 0usize;

    let mut stmt = conn.prepare("SELECT idx, metadata FROM steps").ok()?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .ok()?;
    for row in rows.flatten() {
        steps_seen += 1;
        let (step_idx, blob) = row;
        let meta = decode_step_metadata_proto(&blob);
        if !agy_step_meta_plausible(&meta) {
            return None;
        }
        thinking_tokens += meta.thinking_tokens;
        visible_output_tokens += meta.visible_output_tokens;
        if let (Some(created), Some(first_tok)) = (meta.created_ms, meta.first_token_ms)
            && first_tok > created
        {
            let delta = (first_tok - created) as u64;
            if delta <= 600_000 {
                ttft_ms_samples.push(delta);
            }
        }
        // Cross-check gen_idx mapping if upstream_models didn't already count via gen_metadata
        if !model_by_step.contains_key(&step_idx)
            && let Some(gidx) = meta.gen_idx
            && let Some(m) = model_by_gen.get(&gidx)
            && !upstream_models.contains_key(m)
        {
            *upstream_models.entry(m.clone()).or_insert(0) += 1;
        }
    }

    if steps_seen == 0 && upstream_models.is_empty() {
        return None;
    }

    Some(SingleConvEnrichment {
        ttft_ms_samples,
        thinking_tokens,
        visible_output_tokens,
        upstream_models,
    })
}

const AGY_MIN_PLAUSIBLE_MS: i64 = 1_577_836_800_000;
const AGY_MAX_PLAUSIBLE_MS: i64 = 4_102_444_800_000;
const AGY_MAX_PLAUSIBLE_TOKENS: u64 = 10_000_000;
const AGY_MAX_MODEL_NAME_BYTES: usize = 128;

fn agy_model_name_plausible(model: &str) -> bool {
    model.len() <= AGY_MAX_MODEL_NAME_BYTES && !model.chars().any(char::is_control)
}

fn agy_step_meta_plausible(meta: &ProtoStepMeta) -> bool {
    let ts_ok = |t: Option<i64>| {
        t.is_none_or(|ms| (AGY_MIN_PLAUSIBLE_MS..=AGY_MAX_PLAUSIBLE_MS).contains(&ms))
    };
    ts_ok(meta.created_ms)
        && ts_ok(meta.first_token_ms)
        && meta.thinking_tokens <= AGY_MAX_PLAUSIBLE_TOKENS
        && meta.visible_output_tokens <= AGY_MAX_PLAUSIBLE_TOKENS
}

// --- Zero-dependency Protobuf wire decoder for Antigravity conversations/<id>.db ---

struct ProtoStepMeta {
    created_ms: Option<i64>,
    first_token_ms: Option<i64>,
    thinking_tokens: u64,
    visible_output_tokens: u64,
    gen_idx: Option<i64>,
}

struct ProtoGenMeta {
    step_indices: Vec<i64>,
    upstream_model: Option<String>,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let byte = buf[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

enum WireVal<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed64,
    Fixed32,
}

fn decode_proto_fields(buf: &[u8]) -> Vec<(u32, WireVal<'_>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x7) as u8;
        if field_num == 0 {
            break;
        }
        match wire_type {
            0 => {
                let Some(v) = read_varint(buf, &mut pos) else {
                    break;
                };
                out.push((field_num, WireVal::Varint(v)));
            }
            1 => {
                if pos + 8 > buf.len() {
                    break;
                }
                pos += 8;
                out.push((field_num, WireVal::Fixed64));
            }
            2 => {
                let Some(len) = read_varint(buf, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > buf.len() {
                    break;
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                out.push((field_num, WireVal::Bytes(slice)));
            }
            5 => {
                if pos + 4 > buf.len() {
                    break;
                }
                pos += 4;
                out.push((field_num, WireVal::Fixed32));
            }
            _ => break,
        }
    }
    out
}

fn decode_timestamp_ms(buf: &[u8]) -> Option<i64> {
    let mut sec: Option<i64> = None;
    let mut nanos: i64 = 0;
    for (f, v) in decode_proto_fields(buf) {
        match (f, v) {
            (1, WireVal::Varint(s)) => sec = Some(s as i64),
            (2, WireVal::Varint(n)) => nanos = n as i64,
            _ => {}
        }
    }
    sec.map(|s| s * 1000 + nanos / 1_000_000)
}

fn decode_step_metadata_proto(buf: &[u8]) -> ProtoStepMeta {
    let mut meta = ProtoStepMeta {
        created_ms: None,
        first_token_ms: None,
        thinking_tokens: 0,
        visible_output_tokens: 0,
        gen_idx: None,
    };
    let mut status8_ms: Option<i64> = None;

    for (f, v) in decode_proto_fields(buf) {
        match (f, v) {
            (1, WireVal::Bytes(b)) => meta.created_ms = decode_timestamp_ms(b),
            (6, WireVal::Bytes(b)) => meta.first_token_ms = decode_timestamp_ms(b),
            (9, WireVal::Bytes(b)) => {
                for (uf, uv) in decode_proto_fields(b) {
                    match (uf, uv) {
                        (9, WireVal::Varint(t)) => meta.thinking_tokens = t,
                        (10, WireVal::Varint(vo)) => meta.visible_output_tokens = vo,
                        _ => {}
                    }
                }
            }
            (20, WireVal::Bytes(b)) => {
                for (gf, gv) in decode_proto_fields(b) {
                    if let (3, WireVal::Varint(idx)) = (gf, gv) {
                        meta.gen_idx = Some(idx as i64);
                    }
                }
            }
            (26, WireVal::Bytes(b)) => {
                // Status transition wrapper `#26 -> #1 -> { #1 statusCode (8 = first_token), #2 Timestamp }`
                for (tf, tv) in decode_proto_fields(b) {
                    if let (1, WireVal::Bytes(inner)) = (tf, tv) {
                        let mut code = None;
                        let mut ts = None;
                        for (sf, sv) in decode_proto_fields(inner) {
                            match (sf, sv) {
                                (1, WireVal::Varint(c)) => code = Some(c),
                                (2, WireVal::Bytes(tb)) => ts = decode_timestamp_ms(tb),
                                _ => {}
                            }
                        }
                        if code == Some(8) && ts.is_some() {
                            status8_ms = ts;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if meta.first_token_ms.is_none() {
        meta.first_token_ms = status8_ms;
    }
    meta
}

fn decode_gen_metadata_proto(buf: &[u8]) -> ProtoGenMeta {
    let mut step_indices = Vec::new();
    let mut response_model: Option<String> = None;
    let mut display_label: Option<String> = None;

    for (f, v) in decode_proto_fields(buf) {
        match (f, v) {
            (2, WireVal::Varint(idx)) => step_indices.push(idx as i64),
            (2, WireVal::Bytes(packed)) => {
                let mut pos = 0;
                while pos < packed.len() {
                    if let Some(idx) = read_varint(packed, &mut pos) {
                        step_indices.push(idx as i64);
                    } else {
                        break;
                    }
                }
            }
            (1, WireVal::Bytes(chat_model)) => {
                for (cf, cv) in decode_proto_fields(chat_model) {
                    match (cf, cv) {
                        (19, WireVal::Bytes(s)) => {
                            if let Ok(txt) = std::str::from_utf8(s)
                                && !txt.trim().is_empty()
                            {
                                response_model = Some(txt.trim().to_string());
                            }
                        }
                        (21, WireVal::Bytes(s)) => {
                            if let Ok(txt) = std::str::from_utf8(s)
                                && !txt.trim().is_empty()
                            {
                                display_label = Some(txt.trim().to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    ProtoGenMeta {
        step_indices,
        upstream_model: response_model.or(display_label),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_measured_host_usage(
    host: &str,
    files_scanned: usize,
    entries_measured: usize,
    input_tokens: u64,
    cache_read_tokens: u64,
    cache_creation_tokens: u64,
    output_tokens: u64,
    sample_source_files: Vec<String>,
) -> MeasuredHostUsage {
    let total_in_all = input_tokens + cache_read_tokens + cache_creation_tokens;
    let cache_hit_ratio = if total_in_all > 0 {
        ((cache_read_tokens as f64 / total_in_all as f64) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };
    let spend = (input_tokens as f64 * DEFAULT_INPUT_USD_PER_MTOK
        + cache_read_tokens as f64 * DEFAULT_CACHE_READ_USD_PER_MTOK
        + cache_creation_tokens as f64 * DEFAULT_CACHE_WRITE_USD_PER_MTOK
        + output_tokens as f64 * DEFAULT_OUTPUT_USD_PER_MTOK)
        / 1_000_000.0;
    let cache_savings = cache_read_tokens as f64
        * (DEFAULT_INPUT_USD_PER_MTOK - DEFAULT_CACHE_READ_USD_PER_MTOK)
        / 1_000_000.0;

    MeasuredHostUsage {
        host: host.to_string(),
        provenance: MetricProvenance::Measured,
        files_scanned,
        entries_measured,
        input_tokens,
        cache_read_tokens,
        cache_creation_tokens,
        output_tokens,
        cache_hit_ratio,
        estimated_spend_usd: round_usd(spend),
        estimated_cache_savings_usd: round_usd(cache_savings),
        cost_formula: format!(
            "in=${DEFAULT_INPUT_USD_PER_MTOK:.2}/M, cache_read=${DEFAULT_CACHE_READ_USD_PER_MTOK:.2}/M, cache_write=${DEFAULT_CACHE_WRITE_USD_PER_MTOK:.2}/M, out=${DEFAULT_OUTPUT_USD_PER_MTOK:.2}/M"
        ),
        sample_source_files,
    }
}

fn round_usd(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

/// Zero-dependency RFC3339 / ISO-8601 timestamp parser returning Unix epoch seconds.
pub fn parse_iso8601_utc_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let mut epoch = days * 86_400 + hour * 3_600 + min * 60 + sec;

    // Parse optional timezone suffix (`+HH:MM` / `-HH:MM`) after optional fractional seconds
    let rest = &s[19..];
    let tz = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if let Some(sign_rest) = tz.strip_prefix('+').or_else(|| tz.strip_prefix('-')) {
        let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
        let (hh_s, mm_s) = sign_rest.split_once(':').unwrap_or((sign_rest, "0"));
        if let (Ok(hh), Ok(mm)) = (hh_s.parse::<i64>(), mm_s.parse::<i64>()) {
            epoch -= sign * (hh * 3_600 + mm * 60);
        }
    }
    Some(epoch)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn render_gain_terminal(report: &GainReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Olem Gain Panel ({})\n", report.worktree_root));
    out.push_str("========================================================================\n");
    out.push_str(&format!(
        "[Local Olem Telemetry] events={} | db={}\n",
        report.local_olem.event_count,
        report.local_olem.db_path.as_deref().unwrap_or("(none)")
    ));
    out.push_str(&format!(
        "  Duplicate-read saved : {} B\n",
        report.local_olem.duplicate_read_saved_bytes
    ));
    out.push_str(&format!(
        "  Log folding saved    : {} B (raw={} B -> folded={} B)\n",
        report.local_olem.log_saved_bytes,
        report.local_olem.raw_log_bytes,
        report.local_olem.folded_log_bytes
    ));
    out.push_str(&format!(
        "  Secret redactions    : {}\n",
        report.local_olem.redaction_count
    ));
    out.push_str(&format!(
        "[Estimated Local Savings | provenance=estimated] {} tok (~${:.4}) [{}]\n",
        report.estimated.total_saved_tokens,
        report.estimated.estimated_cost_saved_usd,
        report.estimated.formula
    ));

    out.push_str("\n[Measured Provider Cache & Token Usage | provenance=measured]\n");
    if report.measured.is_empty() {
        out.push_str("  (no host logs found)\n");
    } else {
        for m in &report.measured {
            out.push_str(&format!(
                "  - {:<12} files={} entries={} in={} cache_read={} cache_create={} out={} hit={:.1}% spend=${:.4} cache_saved=${:.4}\n",
                m.host,
                m.files_scanned,
                m.entries_measured,
                m.input_tokens,
                m.cache_read_tokens,
                m.cache_creation_tokens,
                m.output_tokens,
                m.cache_hit_ratio * 100.0,
                m.estimated_spend_usd,
                m.estimated_cache_savings_usd
            ));
        }
    }

    if !report.missing.is_empty() {
        out.push_str("\n[Missing / Uninstrumented Entries | provenance=missing]\n");
        for miss in &report.missing {
            out.push_str(&format!(
                "  - {:<12} files_without_usage={} entries_missing_cache={} ({})\n",
                miss.host, miss.files_without_usage, miss.entries_missing_cache_fields, miss.reason
            ));
        }
    }

    let agy = &report.antigravity_dual_layer;
    if agy.transcripts_scanned > 0 {
        out.push_str("\n[Antigravity Dual-Layer Analytics]\n");
        out.push_str(&format!(
            "  Layer 1 (transcript.jsonl): transcripts={} watermark_hits={} active_steps={} rewound_pruned={} checkpoints={} spike_excluded={}\n",
            agy.transcripts_scanned,
            agy.incremental_watermark_hits,
            agy.active_steps_kept,
            agy.rewound_steps_pruned,
            agy.checkpoint_events,
            agy.checkpoint_spike_tokens_excluded
        ));
        out.push_str(&format!(
            "  Cache-drop attribution    : model_switch={} idle_ttl={} prefix_break={}\n",
            agy.cache_drops.model_switch, agy.cache_drops.idle_ttl, agy.cache_drops.prefix_break
        ));
        out.push_str(&format!(
            "  Layer 2 (conversations.db): enriched={} fallback_layer1_only={} ttft_avg_ms={:?} ttft_p95_ms={:?} thinking_tok={} visible_out_tok={}\n",
            agy.layer2_enrichment.conversations_enriched,
            agy.layer2_enrichment.fallback_to_layer1_only,
            agy.layer2_enrichment.avg_ttft_ms,
            agy.layer2_enrichment.p95_ttft_ms,
            agy.layer2_enrichment.total_thinking_tokens,
            agy.layer2_enrichment.total_visible_output_tokens
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_field_varint(field: u32, v: u64, out: &mut Vec<u8>) {
        encode_varint((field as u64) << 3, out);
        encode_varint(v, out);
    }

    fn encode_field_bytes(field: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn encode_timestamp(sec: u64, nanos: u64) -> Vec<u8> {
        let mut b = Vec::new();
        encode_field_varint(1, sec, &mut b);
        encode_field_varint(2, nanos, &mut b);
        b
    }

    #[tokio::test]
    async fn gain_separates_measured_estimated_missing_and_traces_local_telemetry() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join(".olem")).unwrap();
        let db_path = root.join(".olem/olem.db");
        let store = StoreHandle::open(&db_path).unwrap();
        let wt_id = discover_repo(&root).worktree_id;
        store
            .record_telemetry(&wt_id, "olem_explore", 8_000, 20_000, 4_000, 3, "spill")
            .await
            .unwrap();
        store
            .record_telemetry(&wt_id, "olem_verify", 0, 12_000, 2_000, 1, "cargo")
            .await
            .unwrap();
        // Telemetry from a different worktree sharing the same DB must be filtered out.
        store
            .record_telemetry("other-wt", "olem_explore", 99_999, 99_999, 0, 9, "other")
            .await
            .unwrap();

        let claude_dir = dir.path().join("claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join("sess1.jsonl"),
            concat!(
                r#"{"type":"assistant","message":{"usage":{"input_tokens":1000,"cache_read_input_tokens":9000,"cache_creation_input_tokens":500,"output_tokens":300}}}"#,
                "\n",
                r#"{"type":"assistant","message":{"usage":{"input_tokens":200,"output_tokens":50}}}"#,
                "\n"
            ),
        )
        .unwrap();

        let codex_dir = dir.path().join("codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("rollout.jsonl"),
            r#"{"type":"event_msg","payload":{"info":{"last_token_usage":{"input_tokens":5000,"cached_input_tokens":4000,"output_tokens":250}}}}"#,
        )
        .unwrap();

        let dsh_dir = dir.path().join("dsh");
        let dsh_sessions = dsh_dir.join("storages/session_projcache/sessions");
        fs::create_dir_all(&dsh_sessions).unwrap();
        fs::write(
            dsh_sessions.join("session-11111111-2222-3333-4444-555555555555.json"),
            r#"{"version":1,"record":{"rows":{"tokenUsage":{"ver":1,"seq":2,"val":{"totals":{"uncachedInputTokens":1200,"outputTokens":300,"cacheReadTokens":6000,"cacheWriteTokens":0}}}}}}"#,
        )
        .unwrap();

        let opts = GainOptions {
            root: root.clone(),
            claude_dir: Some(claude_dir),
            codex_dir: Some(codex_dir),
            agy_dir: None,
            dsh_dir: Some(dsh_dir),
            pi_dir: None,
            json: true,
        };
        let report = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        store.shutdown().await;

        assert_eq!(report.local_olem.event_count, 2);
        assert_eq!(report.local_olem.duplicate_read_saved_bytes, 8_000);
        assert_eq!(report.local_olem.raw_log_bytes, 32_000);
        assert_eq!(report.local_olem.folded_log_bytes, 6_000);
        assert_eq!(report.local_olem.log_saved_bytes, 26_000);
        assert_eq!(report.local_olem.total_saved_bytes, 34_000);
        assert_eq!(report.local_olem.redaction_count, 4);

        // Estimated strictly separated from Measured
        assert_eq!(report.estimated.provenance, MetricProvenance::Estimated);
        assert_eq!(report.estimated.total_saved_tokens, 34_000 / 4);

        let claude_m = report.measured.iter().find(|m| m.host == "claude").unwrap();
        assert_eq!(claude_m.provenance, MetricProvenance::Measured);
        assert_eq!(claude_m.cache_read_tokens, 9_000);
        assert_eq!(claude_m.entries_measured, 1);

        let claude_miss = report.missing.iter().find(|m| m.host == "claude").unwrap();
        assert_eq!(claude_miss.provenance, MetricProvenance::Missing);
        assert_eq!(claude_miss.entries_missing_cache_fields, 1);

        let codex_m = report.measured.iter().find(|m| m.host == "codex").unwrap();
        assert_eq!(codex_m.cache_read_tokens, 4_000);
        assert_eq!(codex_m.input_tokens, 1_000);

        let dsh_m = report.measured.iter().find(|m| m.host == "dsh").unwrap();
        assert_eq!(dsh_m.provenance, MetricProvenance::Measured);
        assert_eq!(dsh_m.input_tokens, 1_200);
        assert_eq!(dsh_m.cache_read_tokens, 6_000);
        assert_eq!(dsh_m.output_tokens, 300);

        let rendered = render_gain_terminal(&report);
        assert!(rendered.contains("provenance=estimated"));
        assert!(rendered.contains("provenance=measured"));
        assert!(rendered.contains("provenance=missing"));
    }

    fn write_agy_l2_db(path: &Path, created_s: u64, thinking: u64, model: &[u8]) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        let mut usage_pb = Vec::new();
        encode_field_varint(9, thinking, &mut usage_pb);
        encode_field_varint(10, 222, &mut usage_pb);
        let mut step_pb = Vec::new();
        encode_field_bytes(1, &encode_timestamp(created_s, 0), &mut step_pb);
        encode_field_bytes(9, &usage_pb, &mut step_pb);
        conn.execute("INSERT INTO steps(idx, metadata) VALUES (1, ?1)", [step_pb])
            .unwrap();
        let mut chat_pb = Vec::new();
        encode_field_bytes(19, model, &mut chat_pb);
        let mut gen_pb = Vec::new();
        encode_field_bytes(1, &chat_pb, &mut gen_pb);
        encode_field_varint(2, 1, &mut gen_pb);
        conn.execute(
            "INSERT INTO gen_metadata(idx, data) VALUES (0, ?1)",
            [gen_pb],
        )
        .unwrap();
    }

    #[test]
    fn agy_layer2_rejects_implausible_decoded_values() {
        let dir = tempdir().unwrap();
        let ok = dir.path().join("ok.db");
        write_agy_l2_db(&ok, 1_700_000_000, 777, b"gemini-3.5-pro-upstream");
        let enriched = enrich_agy_conversation_db_readonly(&ok).expect("valid fixture enriches");
        assert_eq!(enriched.thinking_tokens, 777);

        for (name, created_s, thinking, model) in [
            ("tokens", 1_700_000_000, 50_000_000, &b"gemini"[..]),
            ("seconds_ts", 1, 777, &b"gemini"[..]),
            ("model_ctrl", 1_700_000_000, 777, &b"gem\x01ini"[..]),
            ("model_long", 1_700_000_000, 777, &[b'a'; 129][..]),
        ] {
            let db = dir.path().join(format!("{name}.db"));
            write_agy_l2_db(&db, created_s, thinking, model);
            assert!(
                enrich_agy_conversation_db_readonly(&db).is_none(),
                "{name} must fall back to layer 1"
            );
        }
    }

    #[test]
    fn agy_plausibility_predicates_enforce_bounds() {
        assert!(agy_model_name_plausible("gemini-3.5-pro"));
        assert!(agy_model_name_plausible("Gemini 3.5 Pro (高速)"));
        assert!(!agy_model_name_plausible("bad\x01name"));
        assert!(!agy_model_name_plausible(&"a".repeat(129)));
        let meta = |created_ms, thinking_tokens| ProtoStepMeta {
            created_ms,
            first_token_ms: None,
            thinking_tokens,
            visible_output_tokens: 0,
            gen_idx: None,
        };
        assert!(agy_step_meta_plausible(&meta(None, 10_000_000)));
        assert!(!agy_step_meta_plausible(&meta(None, 10_000_001)));
        assert!(agy_step_meta_plausible(&meta(Some(1_577_836_800_000), 0)));
        assert!(!agy_step_meta_plausible(&meta(Some(1_577_836_799_999), 0)));
        assert!(!agy_step_meta_plausible(&meta(Some(4_102_444_800_001), 0)));
    }

    #[tokio::test]
    async fn agy_dual_layer_handles_rewind_checkpoint_drops_watermark_and_protobuf_enrichment() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join(".olem")).unwrap();
        let store = StoreHandle::open(root.join(".olem/olem.db")).unwrap();

        let agy_dir = dir.path().join("agy");
        let conv_id = "conv-alpha-1";
        let log_dir = agy_dir
            .join("brain")
            .join(conv_id)
            .join(".system_generated/logs");
        fs::create_dir_all(&log_dir).unwrap();
        fs::create_dir_all(agy_dir.join("conversations")).unwrap();

        let transcript = log_dir.join("transcript.jsonl");
        // Sequence tests:
        // - step 1 (MODEL, model-a, cache=100000)
        // - step 2 (MODEL, model-a, cache=90000) -> later REWOUND when a regenerated step 2 arrives!
        // - step 2 (regenerated, model-b, cache=20000) -> prunes dead step 2, triggers `model_switch` drop!
        // - step 3 (MODEL, model-b, cache=80000, t=+20s)
        // - step 4 (MODEL, model-b, cache=10000, t=+400s) -> triggers `idle_ttl` (>300s)!
        // - step 5 (MODEL, model-b, cache=60000, t=+410s)
        // - step 6 (MODEL, model-b, cache=5000, t=+420s) -> triggers `prefix_break` (same model, 10s gap)!
        // - step 7 (SYSTEM, CHECKPOINT, cache_read=500000, output=3200) -> spike excluded, eff ctx = 3200+12800 = 16000!
        let lines = concat!(
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:00:00Z","model":"model-a","input_tokens":500,"cache_read_tokens":100000,"output_tokens":400}"#,
            "\n",
            r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:00:10Z","model":"model-a","input_tokens":9999,"cache_read_tokens":90000,"output_tokens":999}"#,
            "\n",
            r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:00:15Z","model":"model-b","input_tokens":600,"cache_read_tokens":20000,"output_tokens":300}"#,
            "\n",
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:00:35Z","model":"model-b","input_tokens":400,"cache_read_tokens":80000,"output_tokens":250}"#,
            "\n",
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:07:15Z","model":"model-b","input_tokens":700,"cache_read_tokens":10000,"output_tokens":200}"#,
            "\n",
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:07:25Z","model":"model-b","input_tokens":300,"cache_read_tokens":60000,"output_tokens":150}"#,
            "\n",
            r#"{"step_index":6,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:07:35Z","model":"model-b","input_tokens":800,"cache_read_tokens":5000,"output_tokens":180}"#,
            "\n",
            r#"{"step_index":7,"source":"SYSTEM","type":"CHECKPOINT","created_at":"2026-12-03T10:08:00Z","input_tokens":1000,"cache_read_tokens":500000,"output_tokens":3200}"#,
            "\n"
        );
        fs::write(&transcript, lines).unwrap();

        // Build Layer 2 SQLite + Protobuf conversation DB for `conv-alpha-1`
        let conv_db = agy_dir.join("conversations").join(format!("{conv_id}.db"));
        {
            let conn = Connection::open(&conv_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
            // Step metadata: created=1700000000.000s, first_token=1700000001.250s (ttft=1250ms),
            // usage: thinking_tokens=777, visible_output_tokens=222
            let mut usage_pb = Vec::new();
            encode_field_varint(9, 777, &mut usage_pb);
            encode_field_varint(10, 222, &mut usage_pb);
            let mut step_pb = Vec::new();
            encode_field_bytes(1, &encode_timestamp(1_700_000_000, 0), &mut step_pb);
            encode_field_bytes(
                6,
                &encode_timestamp(1_700_000_001, 250_000_000),
                &mut step_pb,
            );
            encode_field_bytes(9, &usage_pb, &mut step_pb);
            conn.execute("INSERT INTO steps(idx, metadata) VALUES (1, ?1)", [step_pb])
                .unwrap();

            // gen_metadata: #2 = step_idx 1, #1 -> #19 = "gemini-3.5-pro-upstream"
            let mut chat_pb = Vec::new();
            encode_field_bytes(19, b"gemini-3.5-pro-upstream", &mut chat_pb);
            let mut gen_pb = Vec::new();
            encode_field_bytes(1, &chat_pb, &mut gen_pb);
            encode_field_varint(2, 1, &mut gen_pb);
            conn.execute(
                "INSERT INTO gen_metadata(idx, data) VALUES (0, ?1)",
                [gen_pb],
            )
            .unwrap();
        }

        // Also add a second conversation with a CORRUPT .db to verify silent Layer 1 fallback!
        let conv_bad = "conv-corrupt-2";
        let log_dir2 = agy_dir
            .join("brain")
            .join(conv_bad)
            .join(".system_generated/logs");
        fs::create_dir_all(&log_dir2).unwrap();
        fs::write(
            log_dir2.join("transcript.jsonl"),
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T11:00:00Z","model":"model-x","input_tokens":100,"cache_read_tokens":5000,"output_tokens":50}"#.to_string() + "\n",
        )
        .unwrap();
        fs::write(
            agy_dir.join("conversations").join(format!("{conv_bad}.db")),
            b"NOT A VALID SQLITE DATABASE AT ALL!",
        )
        .unwrap();

        let opts = GainOptions {
            root: root.clone(),
            claude_dir: None,
            codex_dir: None,
            agy_dir: Some(agy_dir.clone()),
            dsh_dir: None,
            pi_dir: None,
            json: true,
        };

        // Pass 1: full initial scan
        let r1 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        let agy1 = &r1.antigravity_dual_layer;
        assert_eq!(agy1.transcripts_scanned, 2);
        assert_eq!(agy1.rewound_steps_pruned, 1, "dead step 2 must be pruned");
        assert_eq!(agy1.checkpoint_events, 1);
        assert_eq!(agy1.checkpoint_spike_tokens_excluded, 500_000);
        assert_eq!(agy1.post_checkpoint_effective_context_tokens, vec![16_000]);
        assert_eq!(agy1.cache_drops.model_switch, 1);
        assert_eq!(agy1.cache_drops.idle_ttl, 1);
        assert_eq!(agy1.cache_drops.prefix_break, 1);

        // Layer 2 enriched conv-alpha-1 AND silently fell back on conv-corrupt-2!
        assert_eq!(agy1.layer2_enrichment.conversations_enriched, 1);
        assert_eq!(agy1.layer2_enrichment.fallback_to_layer1_only, 1);
        assert_eq!(agy1.layer2_enrichment.total_thinking_tokens, 777);
        assert_eq!(agy1.layer2_enrichment.total_visible_output_tokens, 222);
        assert_eq!(agy1.layer2_enrichment.avg_ttft_ms, Some(1250.0));
        assert_eq!(
            agy1.layer2_enrichment
                .upstream_models
                .get("gemini-3.5-pro-upstream"),
            Some(&1)
        );

        // Measured total excludes both rewound step (90000) and CHECKPOINT spike (500000)!
        let agy_m1 = r1
            .measured
            .iter()
            .find(|m| m.host == "antigravity")
            .unwrap();
        // conv-alpha-1 active non-checkpoint cache_read = 100000 + 20000 + 80000 + 10000 + 60000 + 5000 = 275000
        // conv-corrupt-2 = 5000 => total 280000
        assert_eq!(agy_m1.cache_read_tokens, 280_000);

        // Pass 2 (unchanged files): hits persisted watermark with 0 incremental bytes read!
        let r2 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert_eq!(r2.antigravity_dual_layer.incremental_watermark_hits, 2);
        assert_eq!(r2.antigravity_dual_layer.incremental_bytes_read, 0);

        // Pass 3 (append one complete line + one incomplete partial line): reads ONLY the complete line!
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&transcript)
                .unwrap();
            writeln!(
                f,
                r#"{{"step_index":8,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:08:10Z","model":"model-b","input_tokens":100,"cache_read_tokens":12000,"output_tokens":90}}"#
            )
            .unwrap();
            write!(f, r#"{{"step_index":9,"partial_unterminated":true"#).unwrap();
        }
        let r3 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert!(r3.antigravity_dual_layer.incremental_bytes_read > 0);
        let agy_m3 = r3
            .measured
            .iter()
            .find(|m| m.host == "antigravity")
            .unwrap();
        assert_eq!(agy_m3.cache_read_tokens, 292_000);

        store.shutdown().await;
    }

    #[tokio::test]
    async fn local_telemetry_sql_matches_event_aggregation() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("olem.db");
        let store = StoreHandle::open(&db_path).unwrap();
        for (tool, saved, raw, folded, redactions) in [
            ("olem_explore", 8_000, 20_000, 4_000, 3),
            ("olem_verify", 0, 12_000, 2_000, 1),
            ("olem_explore", 5, 100, 900, 0),
        ] {
            store
                .record_telemetry("wt1", tool, saved, raw, folded, redactions, "d")
                .await
                .unwrap();
        }
        let conn = Connection::open(&db_path).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let insert = "INSERT INTO telemetry_events(ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail) VALUES ";
        conn.execute(
            &format!("{insert}(1, 'wt1', 'olem_verify', -7, -5, 40, -1, '')"),
            [],
        )
        .unwrap();

        let expected = |events: &[TelemetryEvent]| {
            serde_json::to_value(aggregate_local_telemetry(
                Some(store.db_path().to_string_lossy().to_string()),
                events,
            ))
            .unwrap()
        };
        let events = store.load_telemetry_events(None, 50_000).await.unwrap();
        assert_eq!(events.len(), 4);
        let sql = load_local_telemetry(store.db_path(), None).unwrap();
        assert_eq!(sql.by_tool["olem_explore"].saved_log_bytes, 16_000);
        assert_eq!(serde_json::to_value(&sql).unwrap(), expected(&events));

        let wt1_sql = load_local_telemetry(store.db_path(), Some("wt1")).unwrap();
        assert_eq!(wt1_sql.event_count, 4);
        let wt2_sql = load_local_telemetry(store.db_path(), Some("wt2")).unwrap();
        assert_eq!(wt2_sql.event_count, 0);

        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let root_wt = discover_repo(&root).worktree_id;
        conn.execute(
            &format!("{insert}(2, 'wt1', 'olem_verify', 1, 'abc', 1, 1, '')"),
            [],
        )
        .unwrap();
        conn.execute(
            &format!("{insert}(3, ?1, 'olem_verify', 1, 'abc', 1, 1, '')"),
            [&root_wt],
        )
        .unwrap();
        assert!(store.load_telemetry_events(None, 50_000).await.is_err());
        assert!(load_local_telemetry(store.db_path(), None).is_err());
        assert!(load_local_telemetry(store.db_path(), Some(&root_wt)).is_err());
        let opts = GainOptions {
            root: root.clone(),
            claude_dir: Some(root.clone()),
            codex_dir: Some(root.clone()),
            agy_dir: Some(root.clone()),
            dsh_dir: Some(root.clone()),
            pi_dir: Some(root.clone()),
            json: true,
        };
        let report = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&report.local_olem).unwrap(),
            expected(&[])
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn jsonl_usage_cache_matches_full_scan_and_head_line_rules() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let logs = dir.path().join("claude");
        fs::create_dir_all(&logs).unwrap();
        let path = logs.join("sess.jsonl");
        let usage = |input: u64, read: u64, create: u64, output: u64| {
            format!(
                r#"{{"type":"assistant","message":{{"usage":{{"input_tokens":{input},"cache_read_input_tokens":{read},"cache_creation_input_tokens":{create},"output_tokens":{output}}}}}}}"#
            )
        };
        let split = usage(7, 70, 0, 1);
        let (split_head, split_tail) = split.split_at(40);
        fs::write(
            &path,
            format!(
                "{}\r\n\u{c}{}\u{a0}\nnot json\n[1]\n{}\n{split_head}",
                usage(1000, 9000, 500, 300),
                usage(10, 20, 0, 5),
                r#"{"type":"assistant","message":{"usage":{"input_tokens":200}}}"#,
            ),
        )
        .unwrap();

        async fn scan(dir: &Path, store: Option<&StoreHandle>) -> [u64; 8] {
            let (m, miss) = parse_claude_logs(dir, store).await;
            [
                m.files_scanned as u64,
                m.entries_measured as u64,
                m.input_tokens,
                m.cache_read_tokens,
                m.cache_creation_tokens,
                m.output_tokens,
                miss.entries_missing_cache_fields as u64,
                miss.files_without_usage as u64,
            ]
        }
        let append = |bytes: &[u8]| {
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(bytes).unwrap();
        };

        for expected in [
            [1, 2, 1010, 9020, 500, 305, 1, 0],
            [1, 4, 1018, 9092, 500, 309, 1, 0],
            [1, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(scan(&logs, None).await, expected);
            assert_eq!(scan(&logs, Some(&store)).await, expected);
            assert_eq!(scan(&logs, Some(&store)).await, expected);
            if expected[1] == 2 {
                append(format!("{split_tail}\n{}", usage(1, 2, 0, 3)).as_bytes());
            } else {
                append(b"\n{\"note\":\"\xff\"}\n");
            }
        }
        store.shutdown().await;
    }

    #[test]
    fn dsh_file_with_invalid_utf8_is_skipped_like_an_unreadable_file() {
        let dir = tempdir().unwrap();
        let mut body = br#"{"record":{"rows":{"tokenUsage":{"val":{"totals":{"uncachedInputTokens":5,"cacheReadTokens":9}}}}},"note":""#.to_vec();
        body.extend_from_slice(b"\xff\"}");
        fs::write(dir.path().join("session-0001.json"), body).unwrap();
        fs::write(
            dir.path().join("session-0002.json"),
            r#"{"record":{"rows":{"tokenUsage":{"val":{"totals":{"cacheReadTokens":1}}}}},"record":{"rows":{"tokenUsage":{"val":{"totals":{"uncachedInputTokens":3,"cacheReadTokens":4}}}}}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("session-0003.json"),
            r#"{"record":{"rows":[]}}"#,
        )
        .unwrap();
        let (m, miss) = parse_dsh_logs(dir.path());
        assert_eq!(m.files_scanned, 3);
        assert_eq!(m.entries_measured, 1);
        assert_eq!((m.input_tokens, m.cache_read_tokens), (3, 4));
        assert_eq!(miss.files_without_usage, 1);
    }

    #[tokio::test]
    async fn agy_transcript_watermark_detects_rotation_and_in_place_head_rewrite() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join(".olem")).unwrap();
        let store = StoreHandle::open(root.join(".olem/olem.db")).unwrap();

        let agy_dir = dir.path().join("agy");
        let log_dir = agy_dir
            .join("brain")
            .join("conv-rot-1")
            .join(".system_generated/logs");
        fs::create_dir_all(&log_dir).unwrap();
        let transcript = log_dir.join("transcript.jsonl");

        let line_v1 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:00:00Z","model":"m1","input_tokens":100,"cache_read_tokens":5000,"output_tokens":50}"#;
        fs::write(&transcript, format!("{line_v1}\n")).unwrap();

        let empty_dir = dir.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        let opts = GainOptions {
            root: root.clone(),
            claude_dir: Some(empty_dir.clone()),
            codex_dir: Some(empty_dir.clone()),
            agy_dir: Some(agy_dir.clone()),
            dsh_dir: Some(empty_dir.clone()),
            pi_dir: Some(empty_dir),
            json: true,
        };

        let agy_cache_read = |r: &GainReport| {
            r.measured
                .iter()
                .find(|m| m.host == "antigravity")
                .unwrap()
                .cache_read_tokens
        };

        let r1 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert_eq!(agy_cache_read(&r1), 5_000);
        assert_eq!(r1.antigravity_dual_layer.incremental_watermark_hits, 0);

        // Pass 2: unchanged -> exact watermark hit.
        let r2 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert_eq!(r2.antigravity_dual_layer.incremental_watermark_hits, 1);
        assert_eq!(r2.antigravity_dual_layer.incremental_bytes_read, 0);

        // Pass 3: atomic rename rotation (new inode/dev, larger file so byte_offset <= file_size).
        let line_v2 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:05:00Z","model":"m2","input_tokens":200,"cache_read_tokens":12345,"output_tokens":60}"#;
        let tmp = log_dir.join("transcript.jsonl.new");
        fs::write(&tmp, format!("{line_v2}\n{line_v2}\n")).unwrap();
        fs::rename(&tmp, &transcript).unwrap();

        let r3 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert_eq!(r3.antigravity_dual_layer.incremental_watermark_hits, 0);
        assert_eq!(agy_cache_read(&r3), 12_345);

        // Pass 4: in-place overwrite (same inode, same or larger size, changed head blake3 hash).
        let line_v3 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:06:00Z","model":"m3","input_tokens":300,"cache_read_tokens":54321,"output_tokens":70}"#;
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(false)
                .open(&transcript)
                .unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            let payload = format!("{line_v3}\n{line_v3}\n");
            f.write_all(payload.as_bytes()).unwrap();
            f.set_len(payload.len() as u64).unwrap();
        }

        let r4 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        assert_eq!(r4.antigravity_dual_layer.incremental_watermark_hits, 0);
        assert_eq!(agy_cache_read(&r4), 54_321);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn dsh_and_agy_layer2_cache_watermarks_and_invalidate_on_wal_updates() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join(".olem")).unwrap();
        let store = StoreHandle::open(root.join(".olem/olem.db")).unwrap();

        // 1. DSH session watermark caching & invalidation
        let dsh_dir = dir.path().join("dsh");
        let sessions = dsh_dir.join("storages/session_projcache/sessions");
        fs::create_dir_all(&sessions).unwrap();
        let sess_path = sessions.join("session-aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee.json");
        fs::write(
            &sess_path,
            r#"{"version":1,"record":{"rows":{"tokenUsage":{"val":{"totals":{"uncachedInputTokens":100,"outputTokens":20,"cacheReadTokens":900,"cacheWriteTokens":10}}}}}}"#,
        )
        .unwrap();

        let (m1, _) = parse_dsh_logs_cached(&dsh_dir, Some(&store)).await;
        assert_eq!((m1.input_tokens, m1.cache_read_tokens), (100, 900));
        let canon_sess = olem_proto::normalize_canon_path(&sess_path);
        let dsh_wm_key = format!("gain-dsh-v1:{}", canon_sess.to_string_lossy());
        assert!(
            store
                .load_log_watermark(&dsh_wm_key)
                .await
                .unwrap()
                .is_some(),
            "DSH session watermark must be persisted in log_watermarks"
        );
        let (m2, _) = parse_dsh_logs_cached(&dsh_dir, Some(&store)).await;
        assert_eq!((m2.input_tokens, m2.cache_read_tokens), (100, 900));

        // Update DSH file -> watermark invalidates and picks up new totals.
        fs::write(
            &sess_path,
            r#"{"version":1,"record":{"rows":{"tokenUsage":{"val":{"totals":{"uncachedInputTokens":250,"outputTokens":40,"cacheReadTokens":1800,"cacheWriteTokens":15}}}}}}"#,
        )
        .unwrap();
        let (m3, _) = parse_dsh_logs_cached(&dsh_dir, Some(&store)).await;
        assert_eq!((m3.input_tokens, m3.cache_read_tokens), (250, 1_800));

        // 2. Antigravity Layer-2 `.db` + `-wal` watermark caching & WAL-write invalidation
        let conv_db = dir.path().join("conv-wal.db");
        let conn = Connection::open(&conv_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        let make_step = |thinking: u64, visible: u64| {
            let mut usage_pb = Vec::new();
            encode_field_varint(9, thinking, &mut usage_pb);
            encode_field_varint(10, visible, &mut usage_pb);
            let mut step_pb = Vec::new();
            encode_field_bytes(9, &usage_pb, &mut step_pb);
            step_pb
        };
        conn.execute(
            "INSERT INTO steps(idx, metadata) VALUES (1, ?1)",
            [make_step(111, 222)],
        )
        .unwrap();

        let enr1 = enrich_agy_conversation_db_cached(&conv_db, Some(&store))
            .await
            .unwrap();
        assert_eq!(
            (enr1.thinking_tokens, enr1.visible_output_tokens),
            (111, 222)
        );
        let canon_db = olem_proto::normalize_canon_path(&conv_db);
        let l2_wm_key = format!("gain-agy-l2-v2:{}", canon_db.to_string_lossy());
        assert!(
            store
                .load_log_watermark(&l2_wm_key)
                .await
                .unwrap()
                .is_some(),
            "Layer-2 conversation DB watermark must be persisted in log_watermarks"
        );
        let enr2 = enrich_agy_conversation_db_cached(&conv_db, Some(&store))
            .await
            .unwrap();
        assert_eq!(enr2, enr1);

        // Append a second row in WAL mode (updates `-wal` without checkpointing `.db`).
        conn.execute(
            "INSERT INTO steps(idx, metadata) VALUES (2, ?1)",
            [make_step(333, 444)],
        )
        .unwrap();
        let enr3 = enrich_agy_conversation_db_cached(&conv_db, Some(&store))
            .await
            .unwrap();
        assert_eq!(
            (enr3.thinking_tokens, enr3.visible_output_tokens),
            (444, 666)
        );
        drop(conn);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn parse_pi_logs_handles_tree_jsonl_camel_case_usage_and_watermarks() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let store = StoreHandle::open(root.join("olem.db")).unwrap();

        let pi_dir = dir.path().join("pi-agent");
        let sess_dir = pi_dir.join("sessions").join("--Users-dev-repo--");
        fs::create_dir_all(&sess_dir).unwrap();
        let session_file = sess_dir.join("2026-12-17T09-00-00Z_abc123.jsonl");

        // Tree JSONL with header, model_change, user, assistant (with usage), toolResult,
        // compaction, a branched assistant (same parentId as /tree), and an assistant missing cache fields.
        let initial_lines = [
            r#"{"type":"session","version":3,"id":"abc123","timestamp":"2026-12-17T09:00:00Z","cwd":"/Users/dev/repo"}"#,
            r#"{"type":"model_change","id":"m1","parentId":null,"provider":"anthropic","model":"claude-sonnet"}"#,
            r#"{"type":"message","id":"u1","parentId":"m1","message":{"role":"user","content":"Inspect lib.rs"}}"#,
            r#"{"type":"message","id":"a1","parentId":"u1","message":{"role":"assistant","content":[{"type":"text","text":"ok"}],"usage":{"input":459,"output":53,"cacheRead":1728,"cacheWrite":120,"totalTokens":2360}}}"#,
            r#"{"type":"message","id":"t1","parentId":"a1","message":{"role":"toolResult","content":"done"}}"#,
            r#"{"type":"compaction","id":"c1","parentId":"t1","summary":"condensed"}"#,
            r#"{"type":"message","id":"a2","parentId":"u1","message":{"role":"assistant","content":[{"type":"text","text":"branch"}],"usage":{"input":200,"output":40,"cacheRead":1000,"cacheWrite":0,"totalTokens":1240}}}"#,
            r#"{"type":"message","id":"a3","parentId":"a2","message":{"role":"assistant","content":[{"type":"text","text":"no cache"}],"usage":{"input":100,"output":20}}}"#,
        ]
        .join("\n")
            + "\n";
        fs::write(&session_file, &initial_lines).unwrap();

        let empty_dir = dir.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        let opts = GainOptions {
            root: root.clone(),
            claude_dir: Some(empty_dir.clone()),
            codex_dir: Some(empty_dir.clone()),
            agy_dir: Some(empty_dir.clone()),
            dsh_dir: Some(empty_dir),
            pi_dir: Some(pi_dir.clone()),
            json: true,
        };

        let r1 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        let pi1 = r1
            .measured
            .iter()
            .find(|m| m.host == "pi")
            .expect("expected measured pi usage");
        assert_eq!(pi1.files_scanned, 1);
        assert_eq!(pi1.entries_measured, 2);
        // Must NOT double-subtract cacheRead from Pi's already-normalized input field
        assert_eq!(pi1.input_tokens, 659);
        assert_eq!(pi1.cache_read_tokens, 2728);
        assert_eq!(pi1.cache_creation_tokens, 120);
        assert_eq!(pi1.output_tokens, 93);

        let miss1 = r1
            .missing
            .iter()
            .find(|m| m.host == "pi")
            .expect("expected missing cache field count for a3 only");
        assert_eq!(miss1.entries_missing_cache_fields, 1);
        assert_eq!(miss1.files_without_usage, 0);

        // Append another assistant turn and confirm incremental watermark picks up only the delta
        let appended = format!(
            "{initial_lines}{}\n",
            r#"{"type":"message","id":"a4","parentId":"a3","message":{"role":"assistant","content":[{"type":"text","text":"more"}],"usage":{"input":100,"output":10,"cacheRead":500,"cacheWrite":50,"totalTokens":660}}}"#
        );
        fs::write(&session_file, appended).unwrap();

        let r2 = compute_gain_report(&root, &opts, Some(&store))
            .await
            .unwrap();
        let pi2 = r2.measured.iter().find(|m| m.host == "pi").unwrap();
        assert_eq!(pi2.entries_measured, 3);
        assert_eq!(pi2.input_tokens, 759);
        assert_eq!(pi2.cache_read_tokens, 3228);
        assert_eq!(pi2.cache_creation_tokens, 170);
        assert_eq!(pi2.output_tokens, 103);

        store.shutdown().await;
    }
}
