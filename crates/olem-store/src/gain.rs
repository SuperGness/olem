//! Worktree-scoped savings. The desktop never opens a writer or runs schema maintenance.
use super::{CachedConn, ToolTelemetryTotals, read_telemetry};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const EVENT_LIMIT: usize = 50_000;
const BYTES_PER_TOKEN_ESTIMATE: u64 = 4;
pub const DEFAULT_INPUT_USD_PER_MTOK: f64 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricProvenance {
    Measured,
    Estimated,
    Missing,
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

pub fn estimated_cost_usd(tokens: u128) -> f64 {
    let cost = tokens as f64 * DEFAULT_INPUT_USD_PER_MTOK / 1_000_000.0;
    (cost * 10_000.0).round() / 10_000.0
}

impl LocalOlemGain {
    pub fn from_totals(
        path: &Path,
        by_tool: BTreeMap<String, ToolTelemetryTotals>,
    ) -> Result<Self> {
        let mut total = ToolTelemetryTotals::default();
        for tool in by_tool.values() {
            total.add(tool)?;
        }
        Ok(LocalOlemGain {
            db_path: Some(path.to_string_lossy().into_owned()),
            event_count: total.events,
            duplicate_read_saved_bytes: total.saved_read_bytes,
            raw_log_bytes: total.raw_bytes,
            folded_log_bytes: total.folded_bytes,
            log_saved_bytes: total.saved_log_bytes,
            redaction_count: total.redaction_count,
            total_saved_bytes: total
                .saved_read_bytes
                .checked_add(total.saved_log_bytes)
                .context("telemetry_events total saved bytes overflow")?,
            by_tool,
        })
    }

    pub fn estimate(&self) -> EstimatedLocalSavings {
        let saved_tokens_dedup = self
            .duplicate_read_saved_bytes
            .div_ceil(BYTES_PER_TOKEN_ESTIMATE);
        let saved_tokens_fold = self.log_saved_bytes.div_ceil(BYTES_PER_TOKEN_ESTIMATE);
        let total_saved_tokens = saved_tokens_dedup + saved_tokens_fold;
        let estimated_cost_saved_usd = estimated_cost_usd(total_saved_tokens.into());

        EstimatedLocalSavings {
            provenance: MetricProvenance::Estimated,
            bytes_per_token: BYTES_PER_TOKEN_ESTIMATE,
            saved_tokens_duplicate_reads: saved_tokens_dedup,
            saved_tokens_log_folding: saved_tokens_fold,
            total_saved_tokens,
            estimated_cost_saved_usd,
            formula: format!(
                "ceil(saved_bytes / {BYTES_PER_TOKEN_ESTIMATE}) * ${DEFAULT_INPUT_USD_PER_MTOK:.2}/1M input tokens"
            ),
        }
    }
}

pub(super) fn telemetry_totals(
    c: &CachedConn,
    worktree_id: Option<String>,
    limit: usize,
) -> Result<BTreeMap<String, ToolTelemetryTotals>> {
    let mut totals = BTreeMap::<String, ToolTelemetryTotals>::new();
    read_telemetry(c, worktree_id, limit, |event| {
        totals
            .entry(event.tool)
            .or_default()
            .add(&ToolTelemetryTotals {
                events: 1,
                saved_read_bytes: event.saved_read_bytes,
                raw_bytes: event.raw_bytes,
                folded_bytes: event.folded_bytes,
                saved_log_bytes: event.raw_bytes.saturating_sub(event.folded_bytes),
                redaction_count: event.redaction_count,
            })
    })?;
    Ok(totals)
}

/// One read-only connection can serve all worktrees sharing a Git common directory.
pub struct GainReader {
    conn: CachedConn,
    path: PathBuf,
}

impl GainReader {
    pub fn open(path: &Path) -> Result<Option<Self>> {
        if !path.try_exists()? {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_millis(250))?;
        Ok(Some(Self {
            conn: CachedConn::new(conn),
            path: path.to_owned(),
        }))
    }

    pub fn read(&self, worktree_id: &str) -> Result<LocalOlemGain> {
        let totals = telemetry_totals(&self.conn, Some(worktree_id.to_owned()), EVENT_LIMIT)?;
        LocalOlemGain::from_totals(&self.path, totals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreHandle;

    #[tokio::test]
    async fn reader_never_creates_or_migrates_and_matches_live_totals() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("olem.db");
        assert!(GainReader::open(&path)?.is_none());
        assert!(!path.exists());
        let store = StoreHandle::open(&path)?;
        store
            .record_telemetry("a", "explore", 5, 0, 0, 0, "")
            .await?;
        store.record_telemetry("a", "exec", 0, 6, 5, 0, "").await?;
        store.record_telemetry("b", "exec", 0, 5, 7, 0, "").await?;
        let reader = GainReader::open(&path)?.unwrap();
        let a = reader.read("a")?;
        let live = store
            .load_telemetry_totals(Some("a".into()), EVENT_LIMIT)
            .await?;
        assert_eq!(
            serde_json::to_value(&a)?,
            serde_json::to_value(LocalOlemGain::from_totals(&path, live)?)?
        );
        assert_eq!(a.estimate().total_saved_tokens, 3);
        assert_eq!(a.total_saved_bytes, 6);
        assert_eq!(reader.read("b")?.event_count, 1);
        assert_eq!(reader.read("b")?.total_saved_bytes, 0);
        assert_eq!(reader.read("missing")?.event_count, 0);
        assert!(
            reader
                .conn
                .execute("DELETE FROM telemetry_events", [])
                .is_err()
        );
        drop(reader);
        store.shutdown().await;
        let legacy = dir.path().join("legacy.db");
        Connection::open(&legacy)?.execute_batch("CREATE TABLE old(x); PRAGMA user_version=1;")?;
        let original = std::fs::read(&legacy)?;
        assert!(GainReader::open(&legacy)?.unwrap().read("a").is_err());
        assert_eq!(std::fs::read(legacy)?, original);
        Ok(())
    }
}
