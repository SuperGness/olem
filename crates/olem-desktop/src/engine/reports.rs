use super::{Change, Engine};
use anyhow::{Result, ensure};
use olem_proto::installation::InstallOrigin;
use olem_proto::{HostKind, paths_eq_platform};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
pub struct Doctor {
    pub version: String,
    pub healthy: bool,
    #[serde(default)]
    pub supports_project_registry: bool,
    pub hosts: Vec<HostHealth>,
    pub repository: DaemonHealth,
    #[serde(default)]
    pub recommendations: Vec<String>,
}

impl Doctor {
    pub fn host(&self, host: HostKind) -> Option<&HostHealth> {
        self.hosts.iter().find(|h| h.host == host.as_str())
    }
}

#[derive(Debug, Deserialize)]
pub struct HostHealth {
    pub host: String,
    pub detected: bool,
    pub global_configured: bool,
    pub workspace_configured: bool,
    pub rules_version: Option<String>,
    pub rules_up_to_date: bool,
    #[serde(default)]
    pub advisories: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Deserialize)]
pub struct DaemonHealth {
    pub daemon_running: bool,
    pub daemon_pid: Option<u32>,
    pub daemon_version: Option<String>,
    pub daemon_up_to_date: bool,
}

#[derive(Debug, Deserialize)]
pub struct Status {
    pub status: String,
    pub pid: u32,
    pub repo_id: String,
    pub active_sessions: usize,
    pub uptime_ms: u64,
    pub diagnostics: Option<Diagnostics>,
}

#[derive(Debug, Deserialize)]
pub struct Diagnostics {
    pub tx_lock_held: bool,
    pub active_explore_scans: usize,
}

#[derive(Debug)]
pub struct Preview {
    pub(super) engine: Engine,
    pub host: HostKind,
    pub change: Change,
    pub report: HostReport,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct HostReport {
    pub scope: String,
    pub dry_run: bool,
    pub reports: Vec<HostAction>,
    #[serde(default)]
    pub detected_hard_conflicts: Vec<Conflict>,
}

impl HostReport {
    pub(super) fn validate(&self, host: HostKind, preview: bool) -> Result<()> {
        ensure!(
            self.scope == "global" && self.dry_run == preview,
            "引擎返回的操作范围或预览状态不符"
        );
        ensure!(
            self.reports.len() == 1 && self.reports[0].host == host.as_str(),
            "引擎未返回所选宿主的结果"
        );
        for item in &self.reports[0].actions {
            ensure!(
                !preview || !item.applied,
                "引擎在预览阶段报告了写入，请检查配置"
            );
            ensure!(
                !item.action.starts_with("stage permanent"),
                "引擎将复制到另一位置，请选择稳定安装路径"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct HostAction {
    pub host: String,
    pub mode: String,
    pub actions: Vec<FileChange>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct FileChange {
    pub path: PathBuf,
    pub action: String,
    pub applied: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Conflict {
    pub scope: String,
    pub plugin_id: String,
    pub config_path: PathBuf,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Update {
    pub status: String,
    pub current_version: String,
    pub target_version: Option<String>,
    pub install_origin: String,
    pub binary_path: Option<PathBuf>,
    pub upgrade_command: Option<String>,
    #[serde(default)]
    pub refreshed_hosts: Vec<HostRefresh>,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl Update {
    pub fn can_replace(&self, engine: &Engine) -> bool {
        engine.origin == InstallOrigin::Standalone
            && self.install_origin == "standalone"
            && self.upgrade_command.is_none()
            && matches!(
                self.status.as_str(),
                "update_available" | "downgrade_available"
            )
            && self.current_version == engine.version
            && self
                .binary_path
                .as_ref()
                .is_some_and(|p| paths_eq_platform(p, &engine.canonical))
            && self
                .target_version
                .as_deref()
                .is_some_and(|version| super::parse_version(version).is_ok())
    }

    pub fn replaced(&self) -> bool {
        matches!(
            self.status.as_str(),
            "updated" | "downgraded" | "reinstalled"
        )
    }

    pub fn partial_failure(&self) -> bool {
        self.refreshed_hosts
            .iter()
            .any(|entry| !entry.refreshed || entry.error.is_some())
            || self
                .notes
                .iter()
                .any(|note| note.starts_with("Could not check host configuration"))
    }

    pub fn message(&self) -> &str {
        match self.status.as_str() {
            "up_to_date" => "已是指定版本",
            "update_available" => "发现新版本",
            "newer_than_release" => "本机版本较新",
            "downgrade_available" => "目标版本低于当前版本",
            "managed_externally" => "请使用原安装渠道更新",
            _ if self.partial_failure() => "引擎已替换，部分宿主需要修复",
            "updated" => "更新完成",
            "downgraded" => "版本已回退",
            "reinstalled" => "已重新安装",
            _ => "未能确认更新结果",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostRefresh {
    pub host: String,
    pub refreshed: bool,
    pub error: Option<String>,
}

/// Keep only aggregates. Source files, conversation IDs and log contents are
/// intentionally absent from the model and never persisted by the desktop.
#[derive(Debug, Deserialize)]
pub struct UsageReport {
    pub measured: Vec<Usage>,
    pub missing: Vec<Missing>,
}

#[derive(Debug, Deserialize)]
pub struct Usage {
    pub host: String,
    pub entries_measured: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_creation_tokens: u64,
}

#[derive(Debug, Deserialize)]
pub struct Missing {
    pub host: String,
    pub files_without_usage: usize,
    pub entries_missing_cache_fields: usize,
}
