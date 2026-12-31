mod discover;
mod global;
pub use global::run_global_gain;

use anyhow::{Context, Result};
use discover::Discovery;
use olem_cli::statistics::sessions::{Source, dsh_frames};
use olem_cli::statistics::{
    BYTES_PER_TOKEN_ESTIMATE, JsonlHost, LocalOlemGain, TokenUsage, local_totals, net_saved_tokens,
};
use olem_proto::discover_repo;
use olem_proto::protobuf::{
    Field::{Bytes, Number},
    read_field,
};
use olem_store::{LogWatermark, StoreHandle};
#[cfg(test)]
use olem_store::{TelemetryEvent, ToolTelemetryTotals};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const CHECKPOINT_CONTEXT_OVERHEAD_TOKENS: u64 = 12_800;
const CACHE_DROP_MIN_PREV_TOKENS: u64 = 4_096;
const IDLE_TTL_SECS: i64 = 300;
const EVENTS_PER_PROJECT: usize = 50_000;
const DEFAULT_INPUT_USD_PER_MTOK: f64 = 3.0;
const DEFAULT_CACHE_READ_USD_PER_MTOK: f64 = 0.30;
const DEFAULT_CACHE_WRITE_USD_PER_MTOK: f64 = 3.75;
const DEFAULT_OUTPUT_USD_PER_MTOK: f64 = 15.0;

#[derive(Debug, Clone)]
pub struct GainOptions {
    pub root: PathBuf,
    pub discover: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstimatedLocalSavings {
    pub provenance: MetricProvenance,
    pub bytes_per_token: u64,
    pub saved_tokens_duplicate_reads: u64,
    pub saved_tokens_log_folding: u64,
    pub total_saved_tokens: u64,
    pub estimated_cost_saved_usd: f64,
    pub net_saved_tokens: i128,
    pub net_cost_saved_usd: f64,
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

#[derive(Debug, Clone, Serialize)]
pub struct GainReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overview: Option<global::Overview>,
    pub local_olem: LocalOlemGain,
    pub estimated: EstimatedLocalSavings,
    pub measured: Vec<MeasuredHostUsage>,
    pub missing: Vec<MissingUsageReport>,
    pub antigravity_dual_layer: AgyDualLayerReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<Discovery>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<olem_cli::statistics::ToolUsage>>,
}

pub async fn run_gain(opts: &GainOptions, extra: Vec<PathBuf>) -> Result<GainReport> {
    let canon_root = olem_proto::normalize_canon_path(&opts.root);
    let repo = discover_repo(&canon_root);
    let db_path = repo.db_path();

    let store = match db_path.try_exists() {
        Ok(true) => StoreHandle::open(&db_path).map(|store| {
            repo.remember_project();
            Some(store)
        }),
        Ok(false) => Ok(None),
        Err(error) => Err(error.into()),
    };
    let handle = store.as_ref().ok().and_then(Option::as_ref);
    let report = compute_gain_report(&canon_root, opts, handle, extra).await;
    if let Some(s) = handle {
        s.shutdown().await;
    }
    let mut report = report?;
    if let Err(error) = store {
        report.missing.push(missing_telemetry(&db_path, &error));
    }
    Ok(report)
}

fn missing_telemetry(db: &Path, error: &anyhow::Error) -> MissingUsageReport {
    MissingUsageReport {
        host: "olem".into(),
        provenance: MetricProvenance::Missing,
        files_without_usage: 1,
        entries_missing_cache_fields: 0,
        reason: format!(
            "telemetry_events unavailable in {}: {error:#}",
            db.display()
        ),
    }
}

async fn compute_gain_report(
    canon_root: &Path,
    opts: &GainOptions,
    store: Option<&StoreHandle>,
    extra: Vec<PathBuf>,
) -> Result<GainReport> {
    // 1. Local Olem telemetry (100% traceable to `telemetry_events` rows in SQLite, scoped to this worktree)
    let repo = discover_repo(canon_root);
    let discovery = if opts.discover {
        let now = now_secs()?;
        Some(if repo.is_git_repo {
            Discovery::new(&repo, now)
        } else {
            // Non-Git projects have no marker to distinguish registered subprojects.
            let known = crate::projects::Projects::known(extra);
            Discovery::project(&repo, &known.repos, now)
        })
    } else {
        None
    };
    let mut missing = Vec::new();
    let local_olem = if let Some(store) = store {
        match load_local_telemetry(store, Some(&repo.worktree_id)).await {
            Ok(totals) => totals,
            Err(error) => {
                let path = store.db_path();
                missing.push(missing_telemetry(path, &error));
                LocalOlemGain {
                    db_path: Some(path.to_string_lossy().into_owned()),
                    ..Default::default()
                }
            }
        }
    } else {
        LocalOlemGain::default()
    };

    let mut report = GainReport::new(local_olem, discovery);
    report.worktree_root = Some(canon_root.to_owned());
    report.missing = missing;
    report.scan_hosts(opts, store).await?;
    Ok(report)
}

fn now_secs() -> Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs() as i64)
}

fn estimate(local_olem: &LocalOlemGain) -> EstimatedLocalSavings {
    let saved_tokens_dedup = local_olem
        .duplicate_read_saved_bytes
        .div_ceil(BYTES_PER_TOKEN_ESTIMATE);
    let saved_tokens_fold = local_olem
        .log_saved_bytes
        .div_ceil(BYTES_PER_TOKEN_ESTIMATE);
    let total_saved_tokens = saved_tokens_dedup + saved_tokens_fold;
    let estimated_cost_saved_usd =
        round_usd(total_saved_tokens as f64 * DEFAULT_INPUT_USD_PER_MTOK / 1_000_000.0);

    let net = local_olem.net_saved_bytes;
    let unit = i128::from(BYTES_PER_TOKEN_ESTIMATE);
    let net_saved_tokens = net_saved_tokens(net);
    EstimatedLocalSavings {
        provenance: MetricProvenance::Estimated,
        bytes_per_token: BYTES_PER_TOKEN_ESTIMATE,
        saved_tokens_duplicate_reads: saved_tokens_dedup,
        saved_tokens_log_folding: saved_tokens_fold,
        total_saved_tokens,
        estimated_cost_saved_usd,
        net_saved_tokens,
        net_cost_saved_usd: round_usd(
            net_saved_tokens as f64 * DEFAULT_INPUT_USD_PER_MTOK / 1_000_000.0,
        ),
        formula: format!(
            "gross sums ceil(bytes / {unit}) per category, net uses signed ceil(abs(gross_bytes - expanded_log_bytes - spill_read_bytes) / {unit}), ${DEFAULT_INPUT_USD_PER_MTOK:.2}/1M input tokens"
        ),
    }
}

impl GainReport {
    fn new(local_olem: LocalOlemGain, discovery: Option<Discovery>) -> Self {
        Self {
            estimated: estimate(&local_olem),
            local_olem,
            discovery,
            worktree_root: None,
            overview: None,
            tools: None,
            measured: Vec::new(),
            missing: Vec::new(),
            antigravity_dual_layer: AgyDualLayerReport::default(),
        }
    }

    async fn scan_hosts(&mut self, opts: &GainOptions, store: Option<&StoreHandle>) -> Result<()> {
        let discovery = &mut self.discovery;
        let home = olem_proto::user_home_dir();
        let env_dir = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let home_path = |suffix: &str| home.as_ref().map(|base| base.join(suffix));
        let claude_dir = opts
            .claude_dir
            .clone()
            .or_else(|| {
                env_dir("CLAUDE_CONFIG_DIR")
                    .map(|d| d.join("projects"))
                    .filter(|p| p.exists())
            })
            .or_else(|| home_path(".claude/projects").filter(|p| p.exists()));
        let codex_dir = opts
            .codex_dir
            .clone()
            .or_else(|| env_dir("CODEX_HOME").filter(|p| p.exists()))
            .or_else(|| home_path(".codex").filter(|p| p.exists()));
        let dsh_dir = opts
            .dsh_dir
            .clone()
            .or_else(|| env_dir("DSH_HOME").filter(|p| p.exists()))
            .or_else(|| home_path(".dsh").filter(|p| p.exists()));
        let pi_dir = opts
            .pi_dir
            .clone()
            .or_else(|| env_dir("PI_CODING_AGENT_DIR").filter(|p| p.exists()))
            .or_else(|| home_path(".pi/agent").filter(|p| p.exists()));

        let measured = &mut self.measured;
        let missing = &mut self.missing;
        let mut record = |(usage, gap): (MeasuredHostUsage, MissingUsageReport)| {
            if usage.entries_measured > 0 || usage.files_scanned > 0 {
                measured.push(usage);
            }
            if gap.files_without_usage > 0 || gap.entries_missing_cache_fields > 0 {
                missing.push(gap);
            }
        };
        if let Some(dir) = claude_dir {
            record(parse_jsonl_logs(&[&dir], JsonlHost::Claude, store, discovery.as_mut()).await?);
        }
        if let Some(dir) = codex_dir {
            let sessions = dir.join("sessions");
            let archived = dir.join("archived_sessions");
            let dirs: &[&Path] =
                if opts.codex_dir.is_none() && (sessions.is_dir() || archived.is_dir()) {
                    &[&sessions, &archived]
                } else {
                    &[&dir]
                };
            record(parse_jsonl_logs(dirs, JsonlHost::Codex, store, discovery.as_mut()).await?);
        }
        if let Some(dir) = dsh_dir {
            record(parse_dsh_logs_cached(&dir, store).await?);
            if let Some(report) = discovery.as_mut() {
                let sessions = dir.join("sessions");
                let root = if opts.dsh_dir.is_some() && !sessions.is_dir() {
                    &dir
                } else {
                    &sessions
                };
                for path in collect_files_matching(root, 5, &|p| Source::Dsh.accepts(p)) {
                    if let Err(error) = discover_dsh_session(&path, store, report).await {
                        olem_proto::log_daemon_event(
                            "warn",
                            "gain_log_skipped",
                            &format!("path={} error={error:#}", path.display()),
                        );
                    }
                }
            }
        }
        if let Some(dir) = pi_dir {
            let sessions = dir.join("sessions");
            let root = if sessions.is_dir() { &sessions } else { &dir };
            record(parse_jsonl_logs(&[root], JsonlHost::Pi, store, discovery.as_mut()).await?);
        }
        let agy_dirs = if let Some(dir) = &opts.agy_dir {
            vec![dir.clone()]
        } else if let Some(base) = env_dir("GEMINI_HOME").or_else(|| home_path(".gemini")) {
            ["antigravity", "antigravity-cli", "antigravity-ide"]
                .map(|sub| base.join(sub))
                .into_iter()
                .filter(|p| p.exists())
                .collect()
        } else {
            Vec::new()
        };
        let (agy_usage, agy_report) =
            parse_antigravity_dual_layer(&agy_dirs, store, discovery.as_mut()).await?;
        record(agy_usage);

        if let Some(report) = discovery {
            report.finish();
            self.tools = Some(discover::tools(&report.hosts, Some(&self.local_olem))?);
        }
        self.antigravity_dual_layer = agy_report;
        Ok(())
    }
}

async fn load_local_telemetry(
    store: &StoreHandle,
    worktree_id: Option<&str>,
) -> Result<LocalOlemGain> {
    let by_tool = store
        .load_telemetry_totals(worktree_id.map(str::to_owned), EVENTS_PER_PROJECT)
        .await?;
    local_totals(
        by_tool,
        Some(store.db_path().to_string_lossy().into_owned()),
    )
}

#[cfg(test)]
fn aggregate_local_telemetry(db_path: Option<String>, events: &[TelemetryEvent]) -> LocalOlemGain {
    let mut out = LocalOlemGain {
        db_path,
        event_count: events.len(),
        ..Default::default()
    };
    for ev in events {
        let entry = out.by_tool.entry(ev.tool.clone()).or_default();
        entry.events += 1;
        entry.saved_read_bytes += ev.saved_read_bytes;
        entry.raw_bytes += ev.raw_bytes;
        entry.folded_bytes += ev.folded_bytes;
        entry.redaction_count += ev.redaction_count;
        if ev.tool == olem_store::SPILL_READ_TOOL {
            out.spill_reads += 1;
            out.spill_read_bytes += ev.folded_bytes;
            out.net_saved_bytes -= i128::from(ev.folded_bytes);
            continue;
        }
        out.duplicate_read_saved_bytes += ev.saved_read_bytes;
        out.raw_log_bytes += ev.raw_bytes;
        out.folded_log_bytes += ev.folded_bytes;
        out.redaction_count += ev.redaction_count;
        out.net_saved_bytes += i128::from(ev.saved_read_bytes) + i128::from(ev.raw_bytes)
            - i128::from(ev.folded_bytes);
        if ev.raw_bytes < ev.folded_bytes {
            let added = ev.folded_bytes - ev.raw_bytes;
            out.expanded_log_events += 1;
            out.expanded_log_bytes += added;
            entry.expanded_log_events += 1;
            entry.expanded_log_bytes += added;
        } else {
            let saved = ev.raw_bytes - ev.folded_bytes;
            out.log_saved_bytes += saved;
            entry.saved_log_bytes += saved;
        }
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

fn record_jsonl(
    usage: &mut TokenUsage,
    bytes: &[u8],
    host: JsonlHost,
    session: Option<&mut discover::Session<'_>>,
) -> Result<()> {
    let line = std::str::from_utf8(bytes)?.trim();
    if !line.starts_with('{') {
        return Ok(());
    }
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        return Ok(());
    };
    if let Some(session) = session {
        session.observe(&v);
    }
    usage.observe(host, &v)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JsonlStamp {
    identity: String,
    // Windows 追加写入也会更新 ChangeTime。它只参与完整缓存校验，不用于判断是否为同一文件。
    #[cfg(windows)]
    change_time: Option<(i64, i64)>,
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
    let (identity, change_time) = match olem_proto::query_file_os_identity(path) {
        Some((dev, ino, secs, nanos)) => (format!("{dev}:{ino}"), Some((secs, nanos))),
        None => (format!("{:?}", meta.created().ok()), None),
    };
    #[cfg(not(any(unix, windows)))]
    let identity = {
        let _ = path;
        format!("{:?}", meta.created().ok())
    };
    JsonlStamp {
        identity,
        #[cfg(windows)]
        change_time,
        modified_ns: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or(0),
        size: meta.len(),
    }
}

async fn load_usage_state<T: serde::de::DeserializeOwned>(
    store: Option<&StoreHandle>,
    key: &str,
) -> Option<(u64, T)> {
    let saved = match store?.load_log_watermark(key).await {
        Ok(mark) => mark?,
        Err(error) => {
            olem_proto::log_daemon_event(
                "warn",
                "gain_watermark_read_failed",
                &format!("source={key} error={error:#}"),
            );
            return None;
        }
    };
    match serde_json::from_str(&saved.state_json) {
        Ok(state) => Some((saved.byte_offset, state)),
        Err(error) => {
            olem_proto::log_daemon_event(
                "warn",
                "gain_watermark_invalid",
                &format!("source={key} error={error}"),
            );
            None
        }
    }
}

async fn save_usage_state(
    store: &StoreHandle,
    key: String,
    stamp: &JsonlStamp,
    byte_offset: u64,
    state: &impl Serialize,
) {
    let result = async {
        store
            .save_log_watermark(LogWatermark {
                source_path: key.clone(),
                byte_offset,
                file_size: stamp.size,
                mtime_ms: (stamp.modified_ns / 1_000_000) as i64,
                state_json: serde_json::to_string(state)?,
                updated_at: 0,
            })
            .await
    }
    .await;
    if let Err(error) = result {
        olem_proto::log_daemon_event(
            "warn",
            "gain_watermark_write_failed",
            &format!("source={key} error={error:#}"),
        );
    }
}

fn file_content_guards(path: &Path, size: u64) -> Option<[String; 2]> {
    let mut file = File::open(path).ok()?;
    jsonl_guards(&mut file, size).ok()
}

#[derive(Serialize, Deserialize)]
struct JsonlCache {
    // 旧缓存未标记用量统计规则。版本 0 仍适用于 Codex。
    #[serde(default)]
    usage_version: u8,
    stamp: JsonlStamp,
    guards: [String; 2],
    committed: TokenUsage,
    terminal: TokenUsage,
    // v3 未统计 Codex 的工具完成事件。保留宿主用量，重新计算调用次数。
    #[serde(
        default,
        rename = "discovery_v4",
        skip_serializing_if = "Option::is_none"
    )]
    discovery: Option<discover::CachedCoverage>,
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
    host: JsonlHost,
    store: Option<&StoreHandle>,
    discovery: Option<&mut Discovery>,
) -> Result<TokenUsage> {
    let path = olem_proto::try_normalize_canon_path(path)?;
    let source_key = format!("gain-jsonl-v2:{}:{}", host.name(), path.to_string_lossy());
    // 按宿主更新缓存。Pi 旧版的调用统计缺少 pi-mcp-adapter 转发的请求。
    let usage_version = match host {
        JsonlHost::Claude => 1,
        JsonlHost::Pi => 2,
        JsonlHost::Codex => 0,
    };
    let mut file = File::open(&path)?;
    let stamp = jsonl_stamp(&path, &file.metadata()?);
    let mut offset = 0;
    let mut committed = TokenUsage::default();
    // Changed discovery inputs need a full pass. The directory context and call IDs
    // used for deduplication are deliberately not persisted.
    let mut session =
        discovery.and_then(|report| report.session(Source::Jsonl(host), stamp.modified_ns));
    if let Some((saved_offset, cache)) = load_usage_state::<JsonlCache>(store, &source_key).await
        && cache.usage_version == usage_version
        && (session.is_none() || (cache.stamp == stamp && cache.discovery.is_some()))
        && cache.stamp.identity == stamp.identity
        && saved_offset <= cache.stamp.size
        && cache.stamp.size <= stamp.size
        && jsonl_guards(&mut file, cache.stamp.size)? == cache.guards
    {
        if cache.stamp == stamp && session.as_mut().is_none_or(|s| s.restore(cache.discovery)) {
            let mut totals = cache.committed;
            totals.add(&cache.terminal)?;
            if let Some(session) = session {
                session.commit();
            }
            return Ok(totals);
        }
        if stamp.size > cache.stamp.size {
            offset = saved_offset;
            committed = cache.committed;
        }
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new((&mut file).take(stamp.size - offset));
    let mut line = Vec::new();
    let mut terminal = TokenUsage::default();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            record_jsonl(&mut committed, &line, host, session.as_mut())?;
            offset += n as u64;
        } else {
            record_jsonl(&mut terminal, &line, host, session.as_mut())?;
            break;
        }
    }
    drop(reader);
    let mut totals = committed.clone();
    totals.add(&terminal)?;
    if let Some(store) = store
        && jsonl_stamp(&path, &file.metadata()?) == stamp
    {
        let guards = jsonl_guards(&mut file, stamp.size)?;
        if jsonl_stamp(&path, &file.metadata()?) == stamp {
            let cache = JsonlCache {
                usage_version,
                stamp: stamp.clone(),
                guards,
                committed,
                terminal,
                discovery: session.as_mut().and_then(discover::Session::cache),
            };
            save_usage_state(store, source_key, &cache.stamp, offset, &cache).await;
        }
    }
    if let Some(session) = session {
        session.commit();
    }
    Ok(totals)
}

#[derive(Default)]
struct UsageScan {
    totals: TokenUsage,
    files_without_usage: usize,
    samples: Vec<String>,
}

impl UsageScan {
    fn add_file(&mut self, path: &Path, usage: &TokenUsage) -> Result<()> {
        self.totals
            .add(usage)
            .with_context(|| format!("aggregating {}", path.display()))?;
        if usage.entries == 0 {
            self.files_without_usage += 1;
        } else if self.samples.len() < 10 {
            self.samples.push(path.to_string_lossy().into_owned());
        }
        Ok(())
    }

    fn finish(
        self,
        host: &str,
        files_scanned: usize,
        reason: &str,
    ) -> (MeasuredHostUsage, MissingUsageReport) {
        let missing = MissingUsageReport {
            host: host.into(),
            provenance: MetricProvenance::Missing,
            files_without_usage: self.files_without_usage,
            entries_missing_cache_fields: self.totals.missing,
            reason: reason.into(),
        };
        (
            build_measured_host_usage(host, files_scanned, self.totals, self.samples),
            missing,
        )
    }
}

async fn parse_jsonl_logs(
    dirs: &[&Path],
    host: JsonlHost,
    store: Option<&StoreHandle>,
    mut discovery: Option<&mut Discovery>,
) -> Result<(MeasuredHostUsage, MissingUsageReport)> {
    let (depth, reason) = match host {
        JsonlHost::Claude => (
            4,
            "JSONL entries without provider cache_read_input_tokens/cache_creation_input_tokens",
        ),
        JsonlHost::Codex => (
            5,
            "Codex JSONL entries without cached_input_tokens/cached_tokens",
        ),
        JsonlHost::Pi => (
            5,
            "Pi JSONL assistant entries without usage.cacheRead/cacheWrite",
        ),
    };
    let source = Source::Jsonl(host);
    let mut files: Vec<_> = dirs
        .iter()
        .flat_map(|dir| collect_files_matching(dir, depth, &|p| source.accepts(p)))
        .collect();
    source.dedup_rollouts(&mut files);
    let mut scan = UsageScan::default();
    for path in &files {
        match cached_jsonl_usage(path, host, store, discovery.as_deref_mut()).await {
            Ok(usage) => scan.add_file(path, &usage)?,
            Err(error) if error.is::<std::io::Error>() || error.is::<std::str::Utf8Error>() => {
                olem_proto::log_daemon_event(
                    "warn",
                    "gain_log_skipped",
                    &format!("path={} error={error:#}", path.display()),
                );
            }
            Err(error) => return Err(error.context(format!("reading {}", path.display()))),
        }
    }
    Ok(scan.finish(host.name(), files.len(), reason))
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
        return if uncached != 0 || out_tok != 0 {
            DshFileOutcome::MissingCacheField
        } else {
            DshFileOutcome::WithoutUsage
        };
    };
    if [uncached, cache_read, cache_write, out_tok] == [0; 4] {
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

impl UsageScan {
    fn add_dsh(&mut self, path: &Path, outcome: DshFileOutcome) -> Result<()> {
        match outcome {
            DshFileOutcome::Measured {
                input,
                cache_read,
                cache_create,
                output,
            } => {
                self.add_file(
                    path,
                    &TokenUsage {
                        entries: 1,
                        missing: 0,
                        input,
                        cache_read,
                        cache_create,
                        output,
                    },
                )?;
            }
            DshFileOutcome::MissingCacheField => self.totals.missing += 1,
            DshFileOutcome::WithoutUsage => self.files_without_usage += 1,
            DshFileOutcome::Skipped => {}
        }
        Ok(())
    }
}

const DSH_MISSING: &str = "DSH session projection JSON files without tokenUsage totals";

#[cfg(test)]
fn parse_dsh_logs(dsh_dir: &Path) -> (MeasuredHostUsage, MissingUsageReport) {
    let files = collect_dsh_session_files(dsh_dir);
    let mut scan = UsageScan::default();
    for path in &files {
        scan.add_dsh(path, parse_dsh_file(path)).unwrap();
    }
    scan.finish("dsh", files.len(), DSH_MISSING)
}

async fn parse_dsh_logs_cached(
    dsh_dir: &Path,
    store: Option<&StoreHandle>,
) -> Result<(MeasuredHostUsage, MissingUsageReport)> {
    let files = collect_dsh_session_files(dsh_dir);
    let mut scan = UsageScan::default();
    for path in &files {
        let canon = olem_proto::normalize_canon_path(path);
        let Some(store) = store else {
            scan.add_dsh(path, parse_dsh_file(&canon))?;
            continue;
        };
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        let stamp = jsonl_stamp(&canon, &meta);
        let guards = file_content_guards(&canon, stamp.size);
        let key = format!("gain-dsh-v1:{}", canon.to_string_lossy());
        if let Some((_, cached)) = load_usage_state::<DshFileCache>(Some(store), &key).await
            && cached.stamp == stamp
            && guards.is_some()
            && cached.guards == guards
        {
            scan.add_dsh(path, cached.outcome)?;
            continue;
        }
        let state = DshFileCache {
            stamp,
            guards,
            outcome: parse_dsh_file(&canon),
        };
        if state.guards.is_some()
            && fs::metadata(&canon).is_ok_and(|m| jsonl_stamp(&canon, &m) == state.stamp)
            && file_content_guards(&canon, state.stamp.size) == state.guards
        {
            save_usage_state(store, key, &state.stamp, state.stamp.size, &state).await;
        }
        scan.add_dsh(path, state.outcome)?;
    }
    Ok(scan.finish("dsh", files.len(), DSH_MISSING))
}

// DSH 的工具请求在会话日志中，与统计 Token 用量的投影文件分开。
#[derive(Serialize, Deserialize)]
struct DshCallCache {
    stamp: JsonlStamp,
    guards: [String; 2],
    counts: discover::CachedCoverage,
}

async fn discover_dsh_session(
    path: &Path,
    store: Option<&StoreHandle>,
    report: &mut Discovery,
) -> Result<()> {
    let path = olem_proto::try_normalize_canon_path(path)?;
    let mut file = File::open(&path)?;
    let stamp = jsonl_stamp(&path, &file.metadata()?);
    let Some(mut session) = report.session(Source::Dsh, stamp.modified_ns) else {
        return Ok(());
    };
    let key = format!("gain-dsh-calls:{}", path.display());
    if let Some((_, cache)) = load_usage_state::<DshCallCache>(store, &key).await
        && cache.stamp == stamp
        && jsonl_guards(&mut file, stamp.size)? == cache.guards
        && session.restore(Some(cache.counts))
    {
        session.commit();
        return Ok(());
    }
    file.rewind()?;
    let input = (&mut file).take(stamp.size);
    let reader: Box<dyn Read + '_> = if path.extension().is_some_and(|ext| ext == "zstd") {
        Box::new(dsh_frames(input)?)
    } else {
        Box::new(input)
    };
    for line in BufReader::new(reader).lines() {
        if let Ok(event) = serde_json::from_str::<Value>(&line?) {
            session.observe(&event);
        }
    }
    if let Some(store) = store
        && let Some(counts) = session.cache()
        && jsonl_stamp(&path, &file.metadata()?) == stamp
    {
        let guards = jsonl_guards(&mut file, stamp.size)?;
        if jsonl_stamp(&path, &file.metadata()?) == stamp {
            let cache = DshCallCache {
                stamp,
                guards,
                counts,
            };
            save_usage_state(store, key, &cache.stamp, cache.stamp.size, &cache).await;
        }
    }
    session.commit();
    Ok(())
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
    // 回退时一起丢弃旧步骤的调用。缓存只保存汇总，不保存请求或调用 ID。
    #[serde(skip)]
    requests: Vec<discover::Request>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<discover::CachedCoverage>,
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
    let Some(store) = store else {
        return enrich_agy_conversation_db_readonly(&canon);
    };
    let stamp = agy_layer2_stamp(&canon)?;
    let key = format!("gain-agy-l2-v2:{}", canon.to_string_lossy());
    if let Some((_, state)) = load_usage_state::<AgyLayer2Cache>(Some(store), &key).await
        && state.stamp == stamp
        && state.enrichment.is_some()
    {
        return state.enrichment;
    }
    let enrichment = enrich_agy_conversation_db_readonly(&canon)?;
    let state = AgyLayer2Cache {
        stamp,
        enrichment: Some(enrichment),
    };
    if agy_layer2_stamp(&canon).as_ref() == Some(&state.stamp) {
        let db = &state.stamp.db_stamp;
        save_usage_state(store, key, db, db.size, &state).await;
    }
    state.enrichment
}

async fn parse_antigravity_dual_layer(
    agy_dirs: &[PathBuf],
    store: Option<&StoreHandle>,
    mut discovery: Option<&mut Discovery>,
) -> Result<((MeasuredHostUsage, MissingUsageReport), AgyDualLayerReport)> {
    let mut seen_canon = std::collections::HashSet::new();
    let mut transcripts: Vec<(PathBuf, PathBuf)> = Vec::new();
    for agy_dir in agy_dirs {
        for p in collect_files_matching(agy_dir, 5, &|p| Source::Antigravity.accepts(p)) {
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

    let mut scan = UsageScan::default();
    let mut all_ttft_ms: Vec<u64> = Vec::new();

    for (agy_dir, path) in &transcripts {
        let canon = olem_proto::normalize_canon_path(path);
        let wm_key = format!("gain-agy-l1-v2:{}", canon.to_string_lossy());
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        let stamp = jsonl_stamp(&canon, &meta);
        let mut session = discovery
            .as_deref_mut()
            .and_then(|report| report.session(Source::Antigravity, stamp.modified_ns));
        let saved = load_usage_state::<AgyTranscriptWatermark>(store, &wm_key).await;
        let (offset, mut state, hit) = if let Some((offset, prev)) = saved
            && prev.stamp.identity == stamp.identity
            && offset <= prev.stamp.size
            && (prev.stamp == stamp || prev.stamp.size < stamp.size)
            && prev.head_len <= prev.stamp.size as usize
            && read_head_blake3(&canon, prev.head_len).as_deref() == Some(&prev.head_hash)
            // 有新步骤时可能回退。旧缓存没有逐步调用信息，必须从头确认有效分支。
            && session.as_mut().is_none_or(|s| prev.stamp == stamp && s.restore(prev.discovery))
        {
            (offset, prev.state, prev.stamp == stamp)
        } else {
            (0, AgyTranscriptState::default(), false)
        };
        let consumed = if hit {
            dual.incremental_watermark_hits += 1;
            0
        } else {
            scan_agy_transcript_incremental(
                &canon,
                offset,
                stamp.size,
                &mut state,
                session.as_mut(),
            )
            .with_context(|| format!("reading transcript {}", canon.display()))?
        };
        dual.incremental_bytes_read += consumed;
        if let Some(session) = session.as_mut() {
            for step in &mut state.active_steps {
                for request in step.requests.drain(..) {
                    session.record(request);
                }
            }
        }

        // Aggregate Layer 1 metrics over active (non-rewound) steps!
        dual.rewound_steps_pruned += state.rewound_steps_pruned;
        dual.active_steps_kept += state.active_steps.len();
        let mut usage = TokenUsage::default();

        let conv_id = extract_agy_conversation_id(path);
        let mut prev_model_step: Option<&AgyActiveStep> = None;

        for step in &state.active_steps {
            if step.is_checkpoint {
                dual.checkpoint_events += 1;
                // Exclude CHECKPOINT summarizer's cache_read_tokens spike from live context!
                dual.checkpoint_spike_tokens_excluded = dual
                    .checkpoint_spike_tokens_excluded
                    .checked_add(step.cache_read_tokens)
                    .context("checkpoint token total overflow")?;
                dual.post_checkpoint_effective_context_tokens.push(
                    step.output_tokens
                        .checked_add(CHECKPOINT_CONTEXT_OVERHEAD_TOKENS)
                        .context("checkpoint context overflow")?,
                );
                // Reset previous model step across compaction checkpoint (expected context reset)
                prev_model_step = None;
                continue;
            }
            if !step.has_measured_cache {
                usage.missing += usize::from(step.source.eq_ignore_ascii_case("MODEL"));
                continue;
            }
            usage.add(&TokenUsage {
                entries: 1,
                missing: 0,
                input: step.input_tokens,
                cache_read: step.cache_read_tokens,
                cache_create: step.cache_creation_tokens,
                output: step.output_tokens,
            })?;

            if step.source.eq_ignore_ascii_case("MODEL") {
                if let Some(prev) = prev_model_step
                    && prev.cache_read_tokens >= CACHE_DROP_MIN_PREV_TOKENS
                    && step.cache_read_tokens < prev.cache_read_tokens.div_ceil(2)
                {
                    let gap_secs = prev
                        .created_at_epoch_secs
                        .zip(step.created_at_epoch_secs)
                        .map(|(a, b)| b - a);
                    let cause =
                        if prev.model.is_some() && step.model.is_some() && prev.model != step.model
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

        scan.add_file(path, &usage)?;
        if let Some(store) = store
            && !hit
        {
            let head_len = stamp.size.min(4096) as usize;
            if let Some(head_hash) = read_head_blake3(&canon, head_len)
                && fs::metadata(&canon).is_ok_and(|m| jsonl_stamp(&canon, &m) == stamp)
            {
                state.entries_missing_cache = usage.missing;
                let mark = AgyTranscriptWatermark {
                    stamp,
                    head_len,
                    head_hash,
                    state,
                    discovery: session.as_mut().and_then(discover::Session::cache),
                };
                save_usage_state(store, wm_key, &mark.stamp, offset + consumed, &mark).await;
            }
        }

        if let Some(session) = session {
            session.commit();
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

    let reports = scan.finish(
        "antigravity",
        transcripts.len(),
        "transcript.jsonl MODEL steps without provider cache_read_tokens",
    );
    Ok((reports, dual))
}

fn scan_agy_transcript_incremental(
    path: &Path,
    start_offset: u64,
    size: u64,
    state: &mut AgyTranscriptState,
    mut session: Option<&mut discover::Session<'_>>,
) -> Result<u64> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start_offset))?;
    let mut reader = BufReader::new(file.take(size - start_offset));
    let mut raw = Vec::new();
    let mut consumed = 0;
    loop {
        raw.clear();
        if reader.read_until(b'\n', &mut raw)? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&raw);
        let event = serde_json::from_str::<Value>(line.trim());
        // 末行可以没有换行符。只在 JSON 还没写完时保留原偏移量，等下次追加。
        if !raw.ends_with(b"\n") && event.is_err() {
            break;
        }
        consumed += raw.len() as u64;
        let Ok(v @ Value::Object(_)) = event else {
            continue;
        };
        let step_index = match v.get("step_index").and_then(Value::as_u64) {
            Some(idx) => idx,
            None => match state.active_steps.last() {
                Some(step) => step
                    .step_index
                    .checked_add(1)
                    .context("step index overflow")?,
                None => 0,
            },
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
            requests: session
                .as_deref_mut()
                .map_or_else(Vec::new, |s| s.step_requests(&v)),
        });
    }

    Ok(consumed)
}

fn extract_agy_conversation_id(transcript_path: &Path) -> String {
    // Expected: `<agy_dir>/brain/<id>/.system_generated/logs/transcript.jsonl`
    let mut components = transcript_path.iter();
    if components.any(|part| part == "brain")
        && let Some(id) = components.next()
    {
        return id.to_string_lossy().into_owned();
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

// A damaged optional database cannot supply a partial total. The transcript
// is still usable independently, and no failed read is saved as a watermark.
fn enrich_agy_conversation_db_readonly(db_path: &Path) -> Option<SingleConvEnrichment> {
    match read_conversation_db(db_path) {
        Ok(enrichment) => enrichment,
        Err(error) => {
            olem_proto::log_daemon_event(
                "warn",
                "gain_conversation_read_failed",
                &format!("path={} error={error:#}", db_path.display()),
            );
            None
        }
    }
}

fn read_conversation_db(db_path: &Path) -> Result<Option<SingleConvEnrichment>> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA cache_size = -1000; PRAGMA busy_timeout = 200;",
    )?;

    let mut upstream_models = BTreeMap::new();
    if conn.table_exists(None, "gen_metadata")? {
        let mut stmt = conn.prepare("SELECT data FROM gen_metadata WHERE data IS NOT NULL")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if let Some(model) = decode_gen_model(row.get_ref(0)?.as_blob()?)? {
                anyhow::ensure!(
                    agy_model_name_plausible(&model),
                    "invalid upstream model name"
                );
                *upstream_models.entry(model).or_insert(0) += 1;
            }
        }
    }

    let mut ttft_ms_samples = Vec::new();
    let mut thinking_tokens = 0;
    let mut visible_output_tokens = 0;
    let mut steps_seen = false;
    let mut stmt = conn.prepare("SELECT metadata FROM steps WHERE metadata IS NOT NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let meta = decode_step_metadata_proto(row.get_ref(0)?.as_blob()?)?;
        anyhow::ensure!(
            agy_step_meta_plausible(&meta),
            "invalid step timestamp or token count"
        );
        steps_seen = true;
        thinking_tokens += meta.thinking_tokens;
        visible_output_tokens += meta.visible_output_tokens;
        if let (Some(created), Some(first)) = (meta.created_ms, meta.first_token_ms)
            && (1..=600_000).contains(&(first - created))
        {
            ttft_ms_samples.push((first - created) as u64);
        }
    }
    Ok(
        (steps_seen || !upstream_models.is_empty()).then_some(SingleConvEnrichment {
            ttft_ms_samples,
            thinking_tokens,
            visible_output_tokens,
            upstream_models,
        }),
    )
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

#[derive(Default)]
struct ProtoStepMeta {
    created_ms: Option<i64>,
    first_token_ms: Option<i64>,
    thinking_tokens: u64,
    visible_output_tokens: u64,
}

fn decode_timestamp_ms(mut buf: &[u8]) -> Result<Option<i64>> {
    let mut sec = None;
    let mut nanos = 0;
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Number(s)) => sec = Some(s as i64),
            (2, Number(n)) => nanos = n,
            _ => {}
        }
    }
    anyhow::ensure!(nanos < 1_000_000_000, "invalid timestamp nanoseconds");
    sec.map(|s| {
        s.checked_mul(1000)
            .and_then(|ms| ms.checked_add((nanos / 1_000_000) as i64))
            .context("timestamp is outside the millisecond range")
    })
    .transpose()
}

fn first_token_transition(mut buf: &[u8]) -> Result<Option<i64>> {
    let mut last = None;
    while !buf.is_empty() {
        let (1, Bytes(mut record)) = read_field(&mut buf)? else {
            continue;
        };
        let mut code = None;
        let mut timestamp = None;
        while !record.is_empty() {
            match read_field(&mut record)? {
                (1, Number(v)) => code = Some(v),
                (2, Bytes(ts)) => timestamp = decode_timestamp_ms(ts)?,
                _ => {}
            }
        }
        if code == Some(8) && timestamp.is_some() {
            last = timestamp;
        }
    }
    Ok(last)
}

fn decode_step_metadata_proto(mut buf: &[u8]) -> Result<ProtoStepMeta> {
    let mut meta = ProtoStepMeta::default();
    let mut transition = None;
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Bytes(ts)) => meta.created_ms = decode_timestamp_ms(ts)?,
            (6, Bytes(ts)) => meta.first_token_ms = decode_timestamp_ms(ts)?,
            (9, Bytes(mut usage)) => {
                while !usage.is_empty() {
                    match read_field(&mut usage)? {
                        (9, Number(t)) => meta.thinking_tokens = t,
                        (10, Number(t)) => meta.visible_output_tokens = t,
                        _ => {}
                    }
                }
            }
            (26, Bytes(data)) => transition = first_token_transition(data)?.or(transition),
            _ => {}
        }
    }
    meta.first_token_ms = meta.first_token_ms.or(transition);
    Ok(meta)
}

fn decode_gen_model(mut buf: &[u8]) -> Result<Option<String>> {
    let (mut response, mut label) = (None, None);
    while !buf.is_empty() {
        let (1, Bytes(mut model)) = read_field(&mut buf)? else {
            continue;
        };
        while !model.is_empty() {
            let (field @ (19 | 21), Bytes(raw)) = read_field(&mut model)? else {
                continue;
            };
            let name = std::str::from_utf8(raw)?.trim();
            if !name.is_empty() {
                if field == 19 {
                    response = Some(name)
                } else {
                    label = Some(name)
                }
            }
        }
    }
    Ok(response.or(label).map(str::to_owned))
}

fn build_measured_host_usage(
    host: &str,
    files_scanned: usize,
    totals: TokenUsage,
    sample_source_files: Vec<String>,
) -> MeasuredHostUsage {
    let TokenUsage {
        entries: entries_measured,
        input: input_tokens,
        cache_read: cache_read_tokens,
        cache_create: cache_creation_tokens,
        output: output_tokens,
        ..
    } = totals;
    let total_in_all = u128::from(input_tokens)
        + u128::from(cache_read_tokens)
        + u128::from(cache_creation_tokens);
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

/// Host timestamps use ISO 8601 with optional fractions and a UTC offset.
pub fn parse_iso8601_utc_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let number = |part: &str| {
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<i64>().ok()
    };
    if s.get(4..5)? != "-"
        || s.get(7..8)? != "-"
        || !matches!(s.get(10..11)?, "T" | "t" | " ")
        || s.get(13..14)? != ":"
        || s.get(16..17)? != ":"
    {
        return None;
    }
    let year = number(s.get(0..4)?)?;
    let month = number(s.get(5..7)?)?;
    let day = number(s.get(8..10)?)?;
    let hour = number(s.get(11..13)?)?;
    let min = number(s.get(14..16)?)?;
    let sec = number(s.get(17..19)?)?;
    let max_day = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=max_day).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut tz = &s[19..];
    if let Some(fraction) = tz.strip_prefix('.') {
        tz = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
        if tz.len() == fraction.len() {
            return None;
        }
    }
    let epoch = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + min * 60 + sec;
    let sign = match tz.as_bytes() {
        b"" | b"Z" | b"z" => return Some(epoch),
        [b'+', ..] => 1,
        [b'-', ..] => -1,
        _ => return None,
    };
    let hours = number(tz.get(1..3)?)?;
    let minutes = match tz.len() {
        3 => 0,
        5 => number(tz.get(3..)?)?,
        6 => number(tz.get(3..)?.strip_prefix(':')?)?,
        _ => return None,
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(epoch - sign * (hours * 3_600 + minutes * 60))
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
    if let Some(overview) = &report.overview {
        overview.render(&mut out);
    } else if let Some(root) = &report.worktree_root {
        out.push_str(&format!("Olem Gain Panel ({})\n", root.display()));
    }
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
        "  Output growth        : {} B ({} events)\n  Spill payload read   : {} B ({} pages)\n  Gross / net saved    : {} B / {} B\n  Secret redactions    : {}\n",
        report.local_olem.expanded_log_bytes,
        report.local_olem.expanded_log_events,
        report.local_olem.spill_read_bytes,
        report.local_olem.spill_reads,
        report.local_olem.total_saved_bytes,
        report.local_olem.net_saved_bytes,
        report.local_olem.redaction_count
    ));
    out.push_str(&format!(
        "[Estimated Local Savings | provenance=estimated] net {} tok (~${:.4}), gross {} tok (~${:.4}) [{}]\n",
        report.estimated.net_saved_tokens,
        report.estimated.net_cost_saved_usd,
        report.estimated.total_saved_tokens,
        report.estimated.estimated_cost_saved_usd,
        report.estimated.formula
    ));

    if let Some(discovery) = &report.discovery {
        discovery.render(&mut out);
    }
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
            discover: false,
            root: root.clone(),
            claude_dir: Some(claude_dir),
            codex_dir: Some(codex_dir),
            agy_dir: Some(dir.path().join("agy")),
            dsh_dir: Some(dsh_dir),
            pi_dir: Some(dir.path().join("pi")),
            json: true,
        };
        let report = compute_gain_report(&root, &opts, Some(&store), vec![])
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
    fn incomplete_usage_record_does_not_publish_a_partial_conversation_total() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("partial.db");
        write_agy_l2_db(&db, 1_700_000_000, 777, b"gemini");
        let conn = Connection::open(&db).unwrap();
        conn.execute("INSERT INTO steps(idx,metadata) VALUES(2, x'4a0380')", [])
            .unwrap();
        assert!(enrich_agy_conversation_db_readonly(&db).is_none());
        assert!(decode_timestamp_ms(&encode_timestamp(i64::MAX as u64, 0)).is_err());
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
            discover: false,
            root: root.clone(),
            claude_dir: Some(dir.path().join("claude")),
            codex_dir: Some(dir.path().join("codex")),
            agy_dir: Some(agy_dir.clone()),
            dsh_dir: Some(dir.path().join("dsh")),
            pi_dir: Some(dir.path().join("pi")),
            json: true,
        };

        // Pass 1: full initial scan
        let r1 = compute_gain_report(&root, &opts, Some(&store), vec![])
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
        let r2 = compute_gain_report(&root, &opts, Some(&store), vec![])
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
        let r3 = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        assert!(r3.antigravity_dual_layer.incremental_bytes_read > 0);
        let agy_m3 = r3
            .measured
            .iter()
            .find(|m| m.host == "antigravity")
            .unwrap();
        assert_eq!(agy_m3.cache_read_tokens, 292_000);

        // 补全上次的半行。随后单独写入的换行符不能让这条记录再计一次。
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&transcript)
            .unwrap();
        write!(f, r#","source":"MODEL","cache_read_tokens":700}}"#).unwrap();
        let r4 = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        assert_eq!(
            r4.antigravity_dual_layer.active_steps_kept,
            r3.antigravity_dual_layer.active_steps_kept + 1
        );
        let agy_m4 = r4
            .measured
            .iter()
            .find(|m| m.host == "antigravity")
            .unwrap();
        assert_eq!(agy_m4.cache_read_tokens, 292_700);
        writeln!(f).unwrap();
        let r5 = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        assert_eq!(r5.antigravity_dual_layer.incremental_bytes_read, 1);
        assert_eq!(
            r5.antigravity_dual_layer.rewound_steps_pruned,
            r4.antigravity_dual_layer.rewound_steps_pruned
        );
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
        let sql = load_local_telemetry(&store, None).await.unwrap();
        assert_eq!(sql.by_tool["olem_explore"].saved_log_bytes, 16_000);
        assert_eq!(sql.duplicate_read_saved_bytes, 8_005);
        assert_eq!(sql.raw_log_bytes, 32_100);
        assert_eq!(sql.folded_log_bytes, 6_940);
        assert_eq!(sql.redaction_count, 4);
        assert_eq!(sql.total_saved_bytes, 34_005);
        assert_eq!(sql.expanded_log_events, 2);
        assert_eq!(sql.expanded_log_bytes, 840);
        assert_eq!(sql.net_saved_bytes, 33_165);
        assert_eq!(serde_json::to_value(&sql).unwrap(), expected(&events));

        let wt1_sql = load_local_telemetry(&store, Some("wt1")).await.unwrap();
        assert_eq!(wt1_sql.event_count, 4);
        let wt2_sql = load_local_telemetry(&store, Some("wt2")).await.unwrap();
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
        assert!(load_local_telemetry(&store, None).await.is_err());
        assert!(load_local_telemetry(&store, Some(&root_wt)).await.is_err());
        let opts = GainOptions {
            discover: false,
            root: root.clone(),
            claude_dir: Some(root.clone()),
            codex_dir: Some(root.clone()),
            agy_dir: Some(root.clone()),
            dsh_dir: Some(root.clone()),
            pi_dir: Some(root.clone()),
            json: true,
        };
        let report = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&report.local_olem).unwrap(),
            expected(&[])
        );
        assert!(
            report
                .missing
                .iter()
                .any(|entry| entry.host == "olem" && entry.reason.contains("telemetry_events"))
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn repeated_spill_reads_can_make_net_savings_negative() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_owned();
        let store = StoreHandle::open(root.join("test.db")).unwrap();
        let wt = discover_repo(&root).worktree_id;
        for (tool, raw, folded) in [
            ("olem_verify", 120, 20),
            ("olem_exec", 15, 20),
            (olem_store::SPILL_READ_TOOL, 51, 51),
            (olem_store::SPILL_READ_TOOL, 51, 51),
            (olem_store::SPILL_READ_TOOL, 0, 0),
        ] {
            store
                .record_telemetry(&wt, tool, 0, raw, folded, 0, "")
                .await
                .unwrap();
        }
        let opts = GainOptions {
            discover: false,
            root: root.clone(),
            claude_dir: Some(root.clone()),
            codex_dir: Some(root.clone()),
            agy_dir: Some(root.clone()),
            dsh_dir: Some(root.clone()),
            pi_dir: Some(root.clone()),
            json: true,
        };
        let report = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        let gain = &report.local_olem;
        assert_eq!((gain.raw_log_bytes, gain.folded_log_bytes), (135, 40));
        assert_eq!((gain.spill_reads, gain.spill_read_bytes), (3, 102));
        assert_eq!(gain.expanded_log_bytes, 5);
        assert_eq!(gain.total_saved_bytes, 100);
        assert_eq!(gain.net_saved_bytes, -7);
        assert_eq!(report.estimated.net_saved_tokens, -2);
        assert_eq!(
            serde_json::to_value(&report).unwrap()["local_olem"]["net_saved_bytes"],
            -7
        );
        assert!(render_gain_terminal(&report).contains("100 B / -7 B"));
        store.shutdown().await;
    }

    #[tokio::test]
    async fn telemetry_totals_preserve_the_unsigned_range_across_tools() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("olem.db");
        let store = StoreHandle::open(&db_path).unwrap();
        let max = i64::MAX as u64;
        for tool in ["a", "b"] {
            store
                .record_telemetry("wt", tool, max, 0, 0, 0, "")
                .await
                .unwrap();
        }
        let gain = load_local_telemetry(&store, Some("wt")).await.unwrap();
        assert_eq!(gain.total_saved_bytes, max * 2);
        store
            .record_telemetry("wt", "c", 2, 0, 0, 0, "")
            .await
            .unwrap();
        let err = load_local_telemetry(&store, Some("wt")).await.unwrap_err();
        assert!(format!("{err:#}").contains("overflow"));
        let tools = store
            .load_telemetry_totals(Some("wt".into()), 3)
            .await
            .unwrap();
        let mut total = ToolTelemetryTotals::default();
        total.add(&tools["a"]).unwrap();
        total.add(&tools["b"]).unwrap();
        assert!(total.add(&tools["c"]).is_err());
        store.shutdown().await;
    }

    #[tokio::test]
    async fn token_totals_never_wrap_when_combining_valid_log_files() {
        let logs = tempdir().unwrap();
        for (name, count) in [("a.jsonl", u64::MAX), ("b.jsonl", 1)] {
            let usage = serde_json::json!({"usage":{"cache_read_input_tokens":count}});
            fs::write(logs.path().join(name), usage.to_string()).unwrap();
        }
        let error = parse_jsonl_logs(&[logs.path()], JsonlHost::Claude, None, None)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("cache read token total overflow"));
    }

    #[tokio::test]
    async fn stale_usage_totals_are_rebuilt_before_reuse_or_append() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        for (host, valid, ignored) in [
            (
                JsonlHost::Claude,
                r#"{"type":"assistant","message":{"usage":{"input_tokens":100,"cache_read_input_tokens":5}}}"#,
                r#"{"type":"result","usage":{"input_tokens":100,"cache_read_input_tokens":5}}"#,
            ),
            (
                JsonlHost::Pi,
                r#"{"type":"message","message":{"role":"assistant","usage":{"input":100,"cacheRead":5}}}"#,
                r#"{"type":"message","message":{"role":"assistant","usage":{"input":100,"cacheRead":null}}}"#,
            ),
        ] {
            for append in [false, true] {
                let path = dir.path().join(format!("{}-{append}.jsonl", host.name()));
                fs::write(&path, format!("{valid}\n{ignored}\n{ignored}")).unwrap();
                let path = olem_proto::try_normalize_canon_path(&path).unwrap();
                let key = format!("gain-jsonl-v2:{}:{}", host.name(), path.display());
                cached_jsonl_usage(&path, host, Some(&store), None)
                    .await
                    .unwrap();
                let mut old = store.load_log_watermark(&key).await.unwrap().unwrap();
                let mut data: Value = serde_json::from_str(&old.state_json).unwrap();
                data.as_object_mut().unwrap().remove("usage_version");
                data["committed"]["input"] = Value::from(200);
                data["terminal"]["input"] = Value::from(100);
                old.state_json = data.to_string();
                store.save_log_watermark(old).await.unwrap();
                if append {
                    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
                    writeln!(file, "\n{valid}").unwrap();
                }
                let expected = cached_jsonl_usage(&path, host, None, None).await.unwrap();
                assert_eq!(expected.input, if append { 200 } else { 100 });
                let actual = cached_jsonl_usage(&path, host, Some(&store), None)
                    .await
                    .unwrap();
                assert_eq!(actual, expected, "{host:?} append={append}");
                let saved = store.load_log_watermark(&key).await.unwrap().unwrap();
                let state: Value = serde_json::from_str(&saved.state_json).unwrap();
                assert_eq!(state["committed"]["input"], expected.input);
                assert_eq!(state["terminal"]["input"], 0);
            }
        }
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
            let (m, miss) = parse_jsonl_logs(&[dir], JsonlHost::Claude, store, None)
                .await
                .unwrap();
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
            discover: false,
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

        let r1 = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        assert_eq!(agy_cache_read(&r1), 5_000);
        assert_eq!(r1.antigravity_dual_layer.incremental_watermark_hits, 0);

        // Pass 2: unchanged -> exact watermark hit.
        let r2 = compute_gain_report(&root, &opts, Some(&store), vec![])
            .await
            .unwrap();
        assert_eq!(r2.antigravity_dual_layer.incremental_watermark_hits, 1);
        assert_eq!(r2.antigravity_dual_layer.incremental_bytes_read, 0);

        // Pass 3: atomic rename rotation (new inode/dev, larger file so byte_offset <= file_size).
        let line_v2 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-03T10:05:00Z","model":"m2","input_tokens":200,"cache_read_tokens":12345,"output_tokens":60}"#;
        let tmp = log_dir.join("transcript.jsonl.new");
        fs::write(&tmp, format!("{line_v2}\n{line_v2}\n")).unwrap();
        fs::rename(&tmp, &transcript).unwrap();

        let r3 = compute_gain_report(&root, &opts, Some(&store), vec![])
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

        let r4 = compute_gain_report(&root, &opts, Some(&store), vec![])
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

        let (m1, _) = parse_dsh_logs_cached(&dsh_dir, Some(&store)).await.unwrap();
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
        let (m2, _) = parse_dsh_logs_cached(&dsh_dir, Some(&store)).await.unwrap();
        assert_eq!((m2.input_tokens, m2.cache_read_tokens), (100, 900));

        // Update DSH file -> watermark invalidates and picks up new totals.
        fs::write(
            &sess_path,
            r#"{"version":1,"record":{"rows":{"tokenUsage":{"val":{"totals":{"uncachedInputTokens":250,"outputTokens":40,"cacheReadTokens":1800,"cacheWriteTokens":15}}}}}}"#,
        )
        .unwrap();
        let (m3, _) = parse_dsh_logs_cached(&dsh_dir, Some(&store)).await.unwrap();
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
            discover: false,
            root: root.clone(),
            claude_dir: Some(empty_dir.clone()),
            codex_dir: Some(empty_dir.clone()),
            agy_dir: Some(empty_dir.clone()),
            dsh_dir: Some(empty_dir),
            pi_dir: Some(pi_dir.clone()),
            json: true,
        };

        let r1 = compute_gain_report(&root, &opts, Some(&store), vec![])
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

        let r2 = compute_gain_report(&root, &opts, Some(&store), vec![])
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
