//! Migrate existing integrations after a package manager or a manual binary replacement.
use crate::update::{HostRefreshOutcome, SemVer};
use anyhow::{Context, Result};
use olem_host::GlobalHostPaths;
use olem_host::installer::{
    managed::{Inventory, Operation, Options},
    migration::{Candidate, HOSTS, matching_command},
};
use olem_proto::{HostKind, OlemMode, TxLock};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Default)]
pub struct Report {
    pub refreshed: Vec<HostRefreshOutcome>,
    pub issues: Vec<String>,
}

#[derive(Default)]
struct Pending<'a> {
    hosts: Vec<Candidate<'a>>,
    clients: BTreeMap<PathBuf, Vec<Operation>>,
    issues: Vec<String>,
}

impl<'a> Pending<'a> {
    fn scan(
        paths: &GlobalHostPaths,
        binary: &Path,
        workspace: Option<(&'a Path, HostKind)>,
        mode: Option<OlemMode>,
    ) -> Self {
        let mut pending = Self::default();
        let current = SemVer::parse(VERSION).expect("Cargo package version");
        let mut inspect = |host: HostKind, root| -> Result<()> {
            if let Some(mut item) = Candidate::detect(paths, root, host, binary, Some(VERSION))? {
                if let Some(version) = &item.version
                    && SemVer::parse(version)? >= current
                {
                    return Ok(());
                }
                if let Some(mode) = mode {
                    item.mode = mode;
                }
                pending.hosts.push(item);
            }
            Ok(())
        };
        for host in HOSTS {
            if let Err(e) = inspect(host, None) {
                pending
                    .issues
                    .push(format!("{} (global): {e:#}", host.as_str()));
            }
            if let Some((root, selected)) = workspace
                && (selected == host || selected == HostKind::Auto)
                && !olem_proto::is_user_home_dir(root)
                && let Err(e) = inspect(host, Some(root))
            {
                pending
                    .issues
                    .push(format!("{} ({}): {e:#}", host.as_str(), root.display()));
            }
        }
        if let Err(e) = pending.scan_clients(paths, binary, &current, mode) {
            pending.issues.push(format!("global client records: {e:#}"));
        }
        pending
    }

    fn scan_clients(
        &mut self,
        paths: &GlobalHostPaths,
        binary: &Path,
        current: &SemVer,
        mode: Option<OlemMode>,
    ) -> Result<()> {
        for (id, target) in Inventory::registered_targets(paths)? {
            if target.version != VERSION
                && SemVer::parse(&target.version)? < *current
                && let Some(command) = matching_command(paths, &target.binary, binary)?
            {
                self.clients
                    .entry(command)
                    .or_default()
                    .push(Operation::Configure {
                        id,
                        options: Options {
                            mode,
                            ..Default::default()
                        },
                    });
            }
        }
        Ok(())
    }
}

pub fn run(
    binary: &Path,
    workspace: Option<(&Path, HostKind)>,
    mode: Option<OlemMode>,
    dry_run: bool,
) -> Result<Report> {
    let paths = GlobalHostPaths::from_env()?;
    let scan = || Pending::scan(&paths, binary, workspace, mode);
    let mut pending = scan();
    // SessionStart and MCP often start together. Recheck under the lock before writing.
    let _lock = if !dry_run && (!pending.hosts.is_empty() || !pending.clients.is_empty()) {
        let lock = TxLock::acquire(
            Inventory::registry_path(&paths).with_file_name("migration.lock"),
            Duration::from_secs(2),
        )?;
        pending = scan();
        Some(lock)
    } else {
        None
    };
    let mut report = Report {
        issues: pending.issues,
        ..Default::default()
    };
    for item in pending.hosts {
        let host = item.host.as_str();
        let mode = item.mode;
        let result = item.apply(dry_run);
        report.refreshed.push(HostRefreshOutcome {
            host: host.into(),
            mode: mode.as_str().into(),
            refreshed: !dry_run && result.is_ok(),
            error: result.err().map(|e| format!("{e:#}")),
        });
    }
    for (command, changes) in pending.clients {
        // Clients can share a single MCP field. Validate and publish all its owners together.
        let apply = || -> Result<_> {
            let plan = Inventory::load(&paths)?.plan(&command, VERSION, &changes)?;
            if !dry_run {
                plan.commit()?;
            }
            Ok(plan.reports(dry_run))
        };
        match apply() {
            Ok(clients) => {
                for client in clients {
                    report.refreshed.push(HostRefreshOutcome {
                        host: client.host,
                        mode: client.mode.as_str().into(),
                        refreshed: !dry_run,
                        error: None,
                    });
                }
            }
            Err(e) => report
                .issues
                .push(format!("global clients ({}): {e:#}", command.display())),
        }
    }
    Ok(report)
}

pub fn migrate(workspace: Option<(&Path, HostKind)>, dry_run: bool) -> Result<()> {
    let binary = std::env::current_exe().context("cannot locate Olem for host migration")?;
    let mut report = run(&binary, workspace, None, dry_run)?;
    for entry in report.refreshed {
        let label = entry.host;
        if let Some(error) = entry.error {
            report.issues.push(format!("{label}: {error}"));
        } else {
            let action = if dry_run { "would migrate" } else { "migrated" };
            let _ = writeln!(
                std::io::stderr().lock(),
                "[olem] {action} {label} configuration to v{VERSION} (mode={})",
                entry.mode
            );
        }
    }
    anyhow::ensure!(
        report.issues.is_empty(),
        "host migration failed: {}",
        report.issues.join("\n")
    );
    Ok(())
}

pub fn on_start(workspace: Option<(&Path, HostKind)>) {
    if let Err(error) = migrate(workspace, false) {
        let _ = writeln!(
            std::io::stderr().lock(),
            "[olem] {error:#}. Check `olem doctor` and retry with `olem migrate`."
        );
    }
}
