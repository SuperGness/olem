//! Local calendar days, including both endpoints. Run History on a background worker.
mod history;
mod logs;
mod report;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use chrono::{Days, NaiveDate};
pub use olem_cli::statistics::LocalOlemGain;
use olem_cli::statistics::{JsonlHost, local_totals, net_saved_tokens};
use olem_store::ToolTelemetryTotals;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub use history::History;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateRange {
    All,
    Between { start: NaiveDate, end: NaiveDate },
}

impl DateRange {
    pub fn last_days(today: NaiveDate, days: u32) -> Result<Self> {
        ensure!(days > 0, "日期范围至少需要一天");
        let start = today
            .checked_sub_days(Days::new(u64::from(days - 1)))
            .context("日期超出范围")?;
        Ok(Self::Between { start, end: today })
    }

    fn bounds(self, first: NaiveDate, today: NaiveDate) -> Result<(NaiveDate, NaiveDate)> {
        let (start, end) = match self {
            Self::All => (first, today),
            Self::Between { start, end } => (start, end),
        };
        ensure!(start <= end, "开始日期不能晚于结束日期");
        Ok((start, end))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Coverage {
    #[default]
    Missing,
    Partial,
    Complete,
}

#[derive(Debug, Clone, Default)]
pub struct Totals {
    /// Gross, signed net, expansion, spill and per-tool counters from Olem's own store.
    pub local: Option<LocalOlemGain>,
    pub net_saved_tokens: Option<i128>,
    pub savings_coverage: Coverage,
    /// Explicit structured requests only. No native candidates or possible hook rewrites.
    pub calls: Option<usize>,
    pub by_host: BTreeMap<String, usize>,
    pub calls_coverage: Coverage,
}

#[derive(Debug, Clone)]
pub struct Day {
    pub date: NaiveDate,
    pub totals: Totals,
    /// Machine-wide days only; never attributed to a worktree.
    pub unassigned_calls: usize,
}

impl Totals {
    fn with_unassigned(&self, extra: usize) -> Option<usize> {
        match (self.calls, extra) {
            (None, 0) => None,
            (calls, extra) => Some(calls.unwrap_or_default() + extra),
        }
    }
}

impl Day {
    pub fn observed_calls(&self) -> Option<usize> {
        self.totals.with_unassigned(self.unassigned_calls)
    }
}

impl Report {
    pub fn observed_calls(&self) -> Option<usize> {
        self.totals
            .with_unassigned(self.hosts.iter().map(|h| h.unassigned).sum())
    }
}

#[derive(Debug, Clone)]
pub struct Project {
    pub worktree_id: String,
    pub repo_id: String,
    pub worktree_root: PathBuf,
    pub online: bool,
    pub totals: Totals,
    pub previous: Option<Totals>,
    pub daily: Vec<Day>,
}

#[derive(Debug, Clone)]
pub struct HostUsage {
    pub host: String,
    /// Dated requests with no known worktree, included only in machine-wide host totals.
    pub unassigned: usize,
    pub calls: Option<usize>,
    /// Fraction of observed Olem requests over all hosts, in [0, 1].
    pub share: Option<f64>,
    pub coverage: Coverage,
    pub files_read: usize,
    pub files_unavailable: usize,
    pub malformed: usize,
    pub missing_timestamp: usize,
    pub missing_workspace: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issue {
    pub path: Option<PathBuf>,
    pub kind: String,
    pub message: String,
}

pub use olem_cli::statistics::ToolUsage;

#[derive(Debug, Clone)]
pub struct Report {
    pub tools: Vec<ToolUsage>,
    pub start: NaiveDate,
    pub end: NaiveDate,
    pub totals: Totals,
    /// Only metrics with full coverage in both periods are populated.
    pub previous: Option<Totals>,
    /// Sparse, oldest first. An absent date is not a measured zero.
    pub daily: Vec<Day>,
    pub projects: Vec<Project>,
    pub hosts: Vec<HostUsage>,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Clone, Default)]
struct Bucket {
    tools: BTreeMap<String, ToolTelemetryTotals>,
    calls: BTreeMap<String, usize>,
}

#[derive(Debug, Clone)]
struct ProjectData {
    id: String,
    repo: String,
    path: PathBuf,
    online: bool,
    complete_from: Option<NaiveDate>,
    through: Option<NaiveDate>,
    days: BTreeMap<NaiveDate, Bucket>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LogStatus {
    files_read: usize,
    files_unavailable: usize,
    malformed: usize,
    missing_timestamp: usize,
    missing_workspace: usize,
}

#[derive(Debug, Clone, Default)]
struct HostData {
    status: LogStatus,
    /// Dates with any dated log record, including those without Olem requests.
    days: BTreeSet<NaiveDate>,
    unassigned: BTreeMap<NaiveDate, usize>,
    tool_calls: BTreeMap<NaiveDate, BTreeMap<String, usize>>,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub issues: Vec<Issue>,
    pub refreshed_at: Option<chrono::DateTime<chrono::Local>>,
    projects: BTreeMap<String, ProjectData>,
    hosts: BTreeMap<String, HostData>,
    cleared: Vec<(NaiveDate, NaiveDate)>,
}
