//! Global host selection and CLI adapters for the managed configuration planner.
use crate::setup_ui::{self, HostRow, PromptActionMode, PromptOutcome};
use crate::{PolicyArgs, choices, parse_choice};
use anyhow::{Context, Result, ensure};
use olem_host::installer::clients::PRODUCTS;
use olem_host::installer::managed::{self, ChangePlan, Inventory, Operation, Options};
use olem_host::installer::mcp_config::{ConfigFormat, parse_pointer};
use olem_host::installer::{self, GlobalSetup, InstallReport};
use olem_host::{
    DetectedHostInfo, GlobalHostPaths, RulePolicy, find_olem_in_path, is_ephemeral_exec_path,
};
use olem_proto::{HostKind, OlemMode};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(clap::Args, Debug, Default)]
pub struct ManagedArgs {
    /// Configure SessionStart on CodeBuddy, Kimi or Qoder.
    #[arg(long, value_parser = ["auto", "off"])]
    hooks: Option<String>,
    /// Install the Olem skill on CodeBuddy, Kimi or Qoder.
    #[arg(long, value_parser = ["auto", "off"])]
    skills: Option<String>,
    /// Take over an existing Olem entry on a single selected host, preserving its original value.
    #[arg(long)]
    adopt: bool,
}

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Print {
    Mcp,
    Rules,
    Skill,
}

#[derive(clap::Args, Debug, Default)]
pub struct OtherArgs {
    /// Register or change a global custom MCP host by ID.
    #[arg(long, conflicts_with_all = ["all", "host", "hooks", "skills", "rules", "no_rules", "rewrite", "no_rewrite", "disable_conflicts", "dsh_profile", "dsh_home"])]
    pub custom: Option<String>,
    /// Absolute path to the custom host's global MCP file.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Display name of the custom host.
    #[arg(long, requires = "custom")]
    pub name: Option<String>,
    /// Print content for manual use without installing or registering anything.
    #[arg(long, value_enum, conflicts_with_all = ["all", "host", "custom", "config", "hooks", "skills", "adopt", "rewrite", "no_rewrite", "disable_conflicts", "dsh_profile", "dsh_home", "json"])]
    pub print: Option<Print>,
    /// Configuration syntax for --custom or --print mcp.
    #[arg(long, value_parser = choices::<ConfigFormat>(["json", "jsonc", "toml"]))]
    pub format: Option<ConfigFormat>,
    /// RFC 6901 pointer to the MCP server map, for example /tools/mcpServers.
    #[arg(long)]
    pub mcp_path: Option<String>,
}

fn rules(policy: &PolicyArgs) -> Option<RulePolicy> {
    if policy.no_rules {
        Some(RulePolicy::Off)
    } else {
        policy.rules
    }
}

fn copy_binary(binary: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = binary {
        let path = std::path::absolute(path)?;
        ensure!(
            !is_ephemeral_exec_path(&path),
            "--binary must point to a permanent Olem executable"
        );
        return Ok(path);
    }
    let exe = std::env::current_exe()?;
    if let Some(path) = find_olem_in_path()
        && (is_ephemeral_exec_path(&exe)
            || olem_proto::normalize_canon_path(&path) == olem_proto::normalize_canon_path(&exe))
    {
        return Ok(std::path::absolute(path)?);
    }
    if !is_ephemeral_exec_path(&exe) {
        return Ok(exe);
    }
    let staged = GlobalHostPaths::from_env()?
        .bin_install_dir
        .join(format!("olem{}", std::env::consts::EXE_SUFFIX));
    ensure!(
        staged.is_file() && !is_ephemeral_exec_path(&staged),
        "No permanent Olem executable found. Install Olem first or specify --binary."
    );
    Ok(std::path::absolute(staged)?)
}

impl OtherArgs {
    pub fn print_content(
        &self,
        what: Print,
        binary: Option<&Path>,
        mode: OlemMode,
        policy: &PolicyArgs,
    ) -> Result<()> {
        ensure!(
            what == Print::Mcp || (self.format.is_none() && self.mcp_path.is_none()),
            "--format and --mcp-path require --print mcp or --custom"
        );
        ensure!(
            what == Print::Rules || rules(policy).is_none(),
            "--rules applies only to --print rules"
        );
        let content = match what {
            Print::Mcp => {
                let format = self.format.unwrap_or(ConfigFormat::Json);
                let segments = self
                    .mcp_path
                    .as_deref()
                    .map(parse_pointer)
                    .transpose()?
                    .unwrap_or_else(|| managed::default_segments(format));
                managed::snippet(&copy_binary(binary)?, format, &segments, mode)?
            }
            Print::Rules => installer::workflow(
                "custom",
                mode,
                rules(policy).unwrap_or(RulePolicy::Prefer),
                true,
            ),
            Print::Skill => managed::skill(mode),
        };
        print!("{content}");
        Ok(())
    }
}

pub fn product(host: HostKind) -> bool {
    PRODUCTS.contains(&host.as_str())
}

impl ManagedArgs {
    pub fn validate(
        &self,
        hosts: &[HostKind],
        custom: Option<&str>,
        all: bool,
        policy: &PolicyArgs,
    ) -> Result<()> {
        ensure!(
            !self.adopt || custom.is_some() || (!all && matches!(hosts, [host] if product(*host))),
            "--adopt requires --custom or a single --host codebuddy, kimi or qoder"
        );
        if !hosts.is_empty() && !hosts.iter().copied().any(product) {
            ensure!(
                self.hooks.is_none() && self.skills.is_none(),
                "--hooks and --skills require CodeBuddy, Kimi or Qoder"
            );
        }
        if !hosts.is_empty() && hosts.iter().copied().all(product) {
            ensure!(
                !policy.rewrite,
                "CodeBuddy, Kimi and Qoder do not support --rewrite"
            );
        }
        Ok(())
    }
}

pub struct Request<'a> {
    pub hosts: Vec<HostKind>,
    pub custom: Option<&'a str>,
    pub all: bool,
    pub managed_only: bool,
    pub interactive: bool,
    pub action: PromptActionMode,
}

#[derive(Default)]
pub struct Selection {
    pub hosts: Vec<HostKind>,
    pub ids: Vec<String>,
    pub other: bool,
    pub notes: Vec<String>,
    inventory: Option<Inventory>,
}

impl Request<'_> {
    pub fn select(
        self,
        paths: Option<&GlobalHostPaths>,
        statuses: &[DetectedHostInfo],
        subtitle: &str,
    ) -> Result<Option<Selection>> {
        let install = self.action == PromptActionMode::Install;
        let mut selected = Selection::default();
        let automatic = self.hosts.is_empty();
        let managed = automatic || self.hosts.iter().copied().any(product);
        if managed {
            selected.inventory = paths.map(Inventory::load).transpose()?;
        }
        let inventory = selected.inventory.as_ref();
        if self.managed_only {
            selected.ids.extend(
                inventory
                    .context("managed hosts require --global")?
                    .targets()
                    .keys()
                    .cloned(),
            );
        } else if let Some(id) = self.custom {
            selected.ids.push(managed::custom_id(id)?);
        } else if !automatic {
            for host in self.hosts {
                if !product(host) {
                    if !selected.hosts.contains(&host) {
                        selected.hosts.push(host);
                    }
                    continue;
                }
                let inventory = inventory.context("CodeBuddy, Kimi and Qoder require --global")?;
                let id = host.as_str();
                if (install || inventory.targets().contains_key(id))
                    && !selected.ids.iter().any(|selected| selected == id)
                {
                    selected.ids.push(id.to_owned());
                }
            }
        } else {
            let mut rows: Vec<HostRow> = statuses.iter().cloned().map(HostRow::from).collect();
            let prompt = self.interactive && !self.all;
            if let Some(inventory) = inventory {
                if install {
                    for spec in &inventory.clients {
                        let saved = inventory.targets().get(spec.product);
                        let manual = saved.is_none() && spec.mcp.is_none();
                        if !prompt
                            && (spec.detected() || self.all || saved.is_some())
                            && let Some(note) = &spec.note
                        {
                            selected.notes.push(format!("{}: {note}", spec.name));
                        }
                        rows.push(HostRow {
                            id: spec.product.to_owned(),
                            display_name: spec.name.into(),
                            detected: spec.detected() || saved.is_some(),
                            configured: saved.is_some(),
                            configured_version: saved.map(|t| t.version.clone()),
                            signals: spec.note.iter().cloned().collect(),
                            manual,
                        });
                    }
                }
                for (id, t) in inventory.targets() {
                    if !install || (prompt && id.starts_with("custom:")) {
                        rows.push(HostRow {
                            id: id.clone(),
                            display_name: t.name.clone(),
                            detected: true,
                            configured: true,
                            configured_version: Some(t.version.clone()),
                            signals: vec![id.clone()],
                            manual: install,
                        });
                    }
                }
                if install && prompt {
                    rows.push(HostRow {
                        id: "other".into(),
                        display_name: "Other host".into(),
                        detected: false,
                        configured: false,
                        configured_version: None,
                        signals: vec!["copy or manage MCP".into()],
                        manual: true,
                    });
                }
            }
            let ids = if prompt {
                match setup_ui::prompt_host_selection(rows, subtitle, self.action)? {
                    PromptOutcome::Cancelled => return Ok(None),
                    PromptOutcome::Confirmed(ids) => ids,
                }
            } else {
                rows.into_iter()
                    .filter(|row| (self.all && !row.manual) || self.action.preselect(row))
                    .map(|row| row.id)
                    .collect()
            };
            for id in ids {
                if id == "other" {
                    selected.other = true;
                } else if PRODUCTS.contains(&id.as_str()) || id.starts_with("custom:") {
                    selected.ids.push(id);
                } else {
                    selected.hosts.push(parse_choice(&id)?);
                }
            }
        }
        Ok(Some(selected))
    }
}

impl Selection {
    pub fn changes(
        &self,
        managed: &ManagedArgs,
        other: &OtherArgs,
        policy: &PolicyArgs,
        mode: Option<OlemMode>,
    ) -> Result<Vec<Operation>> {
        let mut changes = Vec::new();
        for id in &self.ids {
            let mut options = Options {
                mode,
                adopt: managed.adopt,
                ..Options::default()
            };
            if id.starts_with("custom:") {
                if other.custom.as_deref() == id.strip_prefix("custom:") {
                    options.config.clone_from(&other.config);
                    options.name.clone_from(&other.name);
                    options.format = other.format;
                    options.segments = other.mcp_path.as_deref().map(parse_pointer).transpose()?;
                }
            } else {
                options.rules = rules(policy);
                options.hooks = managed.hooks.as_deref().map(|value| value == "auto");
                options.skills = managed.skills.as_deref().map(|value| value == "auto");
            }
            changes.push(Operation::Configure {
                id: id.clone(),
                options,
            });
        }
        Ok(changes)
    }

    pub fn plan(&self, command: &Path, changes: &[Operation]) -> Result<Option<ChangePlan>> {
        if changes.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            self.inventory
                .as_ref()
                .context("missing global inventory")?
                .plan(command, env!("CARGO_PKG_VERSION"), changes)?,
        ))
    }

    pub fn prepare<'a>(
        &self,
        paths: &'a GlobalHostPaths,
        binary: &Path,
        dry_run: bool,
        changes: &[Operation],
    ) -> Result<(GlobalSetup<'a>, Option<ChangePlan>)> {
        if changes.is_empty() {
            return Ok((GlobalSetup::prepare(paths, binary, dry_run)?, None));
        }
        // Validate paths, ownership and the complete sharing group before installing a binary.
        let preview = GlobalSetup::prepare(paths, binary, true)?;
        let plan = self.plan(Path::new(preview.command()), changes)?;
        if dry_run {
            return Ok((preview, plan));
        }
        let setup = GlobalSetup::prepare(paths, binary, false)?;
        ensure!(
            preview.command() == setup.command(),
            "Olem executable changed during setup. Run setup again."
        );
        Ok((setup, plan))
    }
}

pub fn finish(
    plan: Option<&ChangePlan>,
    reports: &mut Vec<InstallReport>,
    dry_run: bool,
    setup: Option<&GlobalSetup<'_>>,
) -> Result<()> {
    if let Some(plan) = plan {
        if !dry_run {
            plan.commit()?;
        }
        let mut managed = plan.reports(dry_run);
        if let Some(setup) = setup {
            for report in &mut managed {
                setup.include_staging(report);
            }
        }
        reports.extend(managed);
    }
    Ok(())
}

pub fn report_json(mut value: Value, plan: Option<&ChangePlan>) -> Value {
    if let Some(plan) = plan {
        value["shared"] = serde_json::json!(plan.shared);
        value["files"] = serde_json::json!(plan.files());
    }
    value
}
