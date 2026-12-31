use super::{
    Discovery, EVENTS_PER_PROJECT, GainOptions, GainReport, LocalOlemGain, discover::Coverage,
    estimate, local_totals, now_secs,
};
use crate::projects::{ProjectIssue, Projects};
use anyhow::Result;
use olem_store::{StoreHandle, TelemetryReader, ToolTelemetryTotals};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub(super) struct Overview {
    projects: Vec<ProjectUsage>,
    issues: Vec<ProjectIssue>,
}

#[derive(Debug, Clone, Serialize)]
struct ProjectUsage {
    worktree_root: PathBuf,
    local_olem: Option<LocalOlemGain>,
    net_saved_tokens: Option<i128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage: Option<BTreeMap<String, Coverage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<olem_cli::statistics::ToolUsage>>,
}

impl Overview {
    pub(super) fn render(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "Olem Gain Panel (global, {} projects, up to {EVENTS_PER_PROJECT} events each)",
            self.projects.len()
        );
        for p in &self.projects {
            let _ = write!(out, "  {}", p.worktree_root.display());
            if let (Some(local), Some(tokens)) = (&p.local_olem, p.net_saved_tokens) {
                let _ = write!(out, "  events={} net={tokens} tokens", local.event_count);
            } else {
                out.push_str("  telemetry unavailable");
            }
            if let Some(hosts) = &p.coverage {
                let calls: usize = hosts.values().map(Coverage::calls).sum();
                let _ = write!(out, "  direct={calls}");
            }
            out.push('\n');
        }
        for issue in &self.issues {
            let path = issue
                .worktree_root
                .as_deref()
                .map_or_else(String::new, |p| p.display().to_string());
            let _ = writeln!(out, "  Warning [{}] {} {}", issue.kind, path, issue.message);
        }
    }
}

// Keep machine-wide log watermarks out of every repository, including untrusted
// paths supplied by an editor. The existing per-project caches remain independent.
fn open_log_cache(dir: &Path) -> Result<StoreHandle> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    StoreHandle::open(dir.join("usage.db"))
}

pub async fn run_global_gain(opts: &GainOptions, projects: Projects) -> Result<GainReport> {
    let Projects { repos, mut issues } = projects;
    let mut rows = Vec::new();
    let mut databases = BTreeMap::<PathBuf, Vec<usize>>::new();
    for (index, repo) in repos.iter().enumerate() {
        databases.entry(repo.db_path()).or_default().push(index);
        rows.push(ProjectUsage {
            worktree_root: repo.worktree_root.clone(),
            local_olem: None,
            net_saved_tokens: None,
            coverage: None,
            tools: None,
        });
    }
    // One read-only handle per shared DB. Retain the single-project event limit
    // for each worktree, then combine bytes before rounding the token estimate.
    let mut totals = BTreeMap::<String, ToolTelemetryTotals>::new();
    for (path, indices) in databases {
        let reader = path
            .try_exists()
            .map_err(anyhow::Error::from)
            .and_then(|exists| exists.then(|| TelemetryReader::open(&path)).transpose());
        for i in indices {
            let result = match &reader {
                Ok(Some(db)) => db
                    .totals(&repos[i].worktree_id, EVENTS_PER_PROJECT)
                    .and_then(|tools| local_totals(tools, None)),
                Ok(None) => Ok(LocalOlemGain::default()),
                Err(error) => Err(anyhow::anyhow!("{error:#}")),
            };
            match result {
                Ok(local) => {
                    for (tool, counts) in &local.by_tool {
                        totals.entry(tool.clone()).or_default().add(counts)?;
                    }
                    rows[i].net_saved_tokens = Some(estimate(&local).net_saved_tokens);
                    rows[i].local_olem = Some(local);
                }
                Err(error) => issues.push(ProjectIssue {
                    worktree_root: Some(rows[i].worktree_root.clone()),
                    kind: "telemetry",
                    message: format!("{error:#}"),
                }),
            }
        }
    }
    let discovery = if opts.discover {
        Some(Discovery::global(&repos, now_secs()?))
    } else {
        None
    };
    let mut report = GainReport::new(local_totals(totals, None)?, discovery);
    let cache_dir = olem_proto::olem_cache_root().join("overview");
    let cache = match open_log_cache(&cache_dir) {
        Ok(store) => Some(store),
        Err(error) => {
            issues.push(ProjectIssue {
                worktree_root: None,
                kind: "log_cache",
                message: format!("{}: {error:#}", cache_dir.display()),
            });
            None
        }
    };
    let result = report.scan_hosts(opts, cache.as_ref()).await;
    if let Some(store) = cache {
        store.shutdown().await;
    }
    result?;
    if let Some(scan) = &mut report.discovery {
        for (row, hosts) in rows.iter_mut().zip(scan.by_project.drain(..)) {
            row.tools = Some(super::discover::tools(&hosts, row.local_olem.as_ref())?);
            row.coverage = Some(hosts);
        }
    }
    report.overview = Some(Overview {
        projects: rows,
        issues,
    });
    Ok(report)
}
