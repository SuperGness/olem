//! Global client registrations. Each file field has one value and one or more users.
use super::clients::{ClientSpec, catalog};
use super::mcp_config::{self as config, ConfigFormat};
use super::{ConfigTransaction, GlobalHostPaths, InstallReport, RulePolicy, skill_md};
use anyhow::{Context, Result, bail, ensure};
use olem_proto::OlemMode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

mod files;
use files::{Entry, FileSet, Item};
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLocation {
    pub file: PathBuf,
    pub format: ConfigFormat,
    pub segments: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub name: String,
    pub location: McpLocation,
    pub mode: OlemMode,
    pub rules: RulePolicy,
    pub hooks: bool,
    pub skills: bool,
    pub binary: PathBuf,
    pub version: String,
    hook_file: Option<PathBuf>,
    skill_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub mode: Option<OlemMode>,
    pub rules: Option<RulePolicy>,
    pub hooks: Option<bool>,
    pub skills: Option<bool>,
    pub name: Option<String>,
    pub config: Option<PathBuf>,
    pub format: Option<ConfigFormat>,
    pub segments: Option<Vec<String>>,
    pub adopt: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Configure { id: String, options: Options },
    Remove { id: String, forget: bool },
}

impl Operation {
    pub fn id(&self) -> &str {
        match self {
            Self::Configure { id, .. } | Self::Remove { id, .. } => id,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Status {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub note: Option<String>,
    pub target: Option<Target>,
    pub issues: Vec<String>,
    pub siblings: Vec<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Registry {
    targets: BTreeMap<String, Target>,
    entries: Vec<Entry>,
}

pub struct Inventory {
    pub clients: Vec<ClientSpec>,
    pub registry_path: PathBuf,
    raw: Option<String>,
    state: Registry,
}

pub fn custom_id(id: &str) -> Result<String> {
    ensure!(
        !id.is_empty()
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')),
        "custom ID must contain only letters, digits, '.', '_' or '-'"
    );
    Ok(format!("custom:{id}"))
}

fn text(path: &Path) -> Result<Option<String>> {
    let file = super::ConfigFile::read(path.to_owned())?;
    Ok(file.text()?.map(str::to_owned))
}

pub fn default_segments(format: ConfigFormat) -> Vec<String> {
    vec![
        if format == ConfigFormat::Toml {
            "mcp_servers"
        } else {
            "mcpServers"
        }
        .into(),
    ]
}

pub fn infer_format(path: &Path) -> Result<ConfigFormat> {
    match path
        .extension()
        .and_then(|v| v.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => Ok(ConfigFormat::Json),
        Some("jsonc") => Ok(ConfigFormat::Jsonc),
        Some("toml") => Ok(ConfigFormat::Toml),
        _ => bail!(
            "{}: select JSON, JSONC or TOML, or copy the MCP command and arguments",
            path.display()
        ),
    }
}

fn service(
    binary: &Path,
    product: &str,
    mode: OlemMode,
    rules: Option<RulePolicy>,
) -> Result<Value> {
    let cmd = binary
        .to_str()
        .context("the Olem executable path must be UTF-8")?;
    let mut args = super::mcp_args(product, None, mode);
    if let Some(policy) = rules {
        args.extend(["--rules", policy.as_str()]);
    }
    Ok(json!({"command": cmd, "args": args}))
}

/// Generation is deliberately independent of GlobalSetup and never stages an executable.
pub fn snippet(
    binary: &Path,
    format: ConfigFormat,
    segments: &[String],
    mode: OlemMode,
) -> Result<String> {
    let value = service(binary, "custom", mode, None)?;
    config::edit_server(format, "", segments, Some(&value))
}

pub fn skill(mode: OlemMode) -> String {
    skill_md(mode, false)
}

fn actual_path(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "expected an absolute global configuration path: {}",
        path.display()
    );
    // Resolve existing ancestors too: aliases of a shared settings file must be staged once.
    let mut ancestor = path;
    while !ancestor.try_exists()? {
        ancestor = ancestor
            .parent()
            .context("configuration has no existing parent")?;
    }
    let mut resolved = olem_proto::normalize_canon_path(ancestor);
    if ancestor != path {
        resolved.push(path.strip_prefix(ancestor)?);
    }
    Ok(resolved)
}

fn location(
    file: &Path,
    format: ConfigFormat,
    segments: Option<Vec<String>>,
) -> Result<McpLocation> {
    let file = actual_path(file)?;
    let segments = if let Some(keys) = segments {
        keys
    } else {
        let raw = text(&file)?.unwrap_or_default();
        let mut candidates = config::candidates(format, &raw)
            .with_context(|| format!("{}: cannot locate an MCP service map", file.display()))?;
        match candidates.len() {
            0 if matches!(raw.trim(), "" | "{}") => default_segments(format),
            0 => bail!(
                "{}: no MCP service map found. Specify --mcp-path or copy the configuration",
                file.display()
            ),
            1 => candidates.pop().unwrap(),
            _ => bail!(
                "{}: choose --mcp-path from {}",
                file.display(),
                candidates
                    .iter()
                    .map(|k| config::pointer(k))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    };
    Ok(McpLocation {
        file,
        format,
        segments,
    })
}

impl Inventory {
    pub fn registry_path(paths: &GlobalHostPaths) -> PathBuf {
        let root = if Some(&paths.home_dir) == olem_proto::user_home_dir().as_ref() {
            olem_proto::user_config_candidates()
                .into_iter()
                .next()
                .map(|p| p.with_file_name("hosts.json"))
        } else {
            None
        };
        root.unwrap_or_else(|| paths.home_dir.join(".config/olem/hosts.json"))
    }

    pub fn load(paths: &GlobalHostPaths) -> Result<Self> {
        Self::open(catalog(paths)?, Self::registry_path(paths))
    }

    /// Check saved versions at startup without scanning installed editors and extensions.
    pub fn registered_targets(paths: &GlobalHostPaths) -> Result<BTreeMap<String, Target>> {
        Ok(Self::open(Vec::new(), Self::registry_path(paths))?
            .state
            .targets)
    }

    fn open(clients: Vec<ClientSpec>, registry_path: PathBuf) -> Result<Self> {
        let raw = text(&registry_path)?;
        let state: Registry = match &raw {
            Some(data) => serde_json::from_str(data).with_context(|| {
                format!("invalid global host records in {}", registry_path.display())
            })?,
            None => Registry::default(),
        };
        Ok(Self {
            clients,
            registry_path,
            raw,
            state,
        })
    }

    pub fn targets(&self) -> &BTreeMap<String, Target> {
        &self.state.targets
    }

    pub fn client(&self, id: &str) -> Option<&ClientSpec> {
        self.clients.iter().find(|c| c.product == id)
    }

    pub fn statuses(&self) -> Vec<Status> {
        let mut ids = self
            .clients
            .iter()
            .map(|c| c.product.to_owned())
            .collect::<Vec<_>>();
        ids.extend(
            self.state
                .targets
                .keys()
                .filter(|id| id.starts_with("custom:"))
                .cloned(),
        );
        ids.into_iter()
            .map(|id| {
                let spec = self.client(&id);
                let target = self.targets().get(&id).cloned();
                let name = target
                    .as_ref()
                    .map(|t| t.name.clone())
                    .unwrap_or_else(|| spec.unwrap().name.to_owned());
                let mut issues = Vec::new();
                let mut siblings = BTreeSet::new();
                for entry in self
                    .state
                    .entries
                    .iter()
                    .filter(|entry| entry.owners.contains(&id))
                {
                    if let Err(e) = entry.validate() {
                        issues.push(format!("{e:#}"));
                    }
                    siblings.extend(entry.owners.iter().filter(|other| **other != id).cloned());
                }
                Status {
                    id,
                    name,
                    detected: spec.is_some_and(ClientSpec::detected) || target.is_some(),
                    target,
                    issues,
                    siblings: siblings.into_iter().collect(),
                    note: spec.and_then(|c| c.note.clone()),
                }
            })
            .collect()
    }

    fn target(&self, id: &str, options: &Options, binary: &Path, version: &str) -> Result<Target> {
        let old = self.targets().get(id);
        let spec = self.client(id);
        let custom = id.strip_prefix("custom:");
        let (name, mcp, hook_file, skill_file) = if let Some(key) = custom {
            custom_id(key)?;
            ensure!(
                options.rules.is_none() && options.hooks.is_none() && options.skills.is_none(),
                "custom hosts only manage MCP"
            );
            let name = options
                .name
                .clone()
                .or_else(|| old.map(|t| t.name.clone()))
                .unwrap_or_else(|| key.to_owned());
            ensure!(
                !name.trim().is_empty() && !name.chars().any(char::is_control),
                "invalid custom host name"
            );
            let previous = old.map(|t| &t.location);
            let file = options
                .config
                .as_deref()
                .or_else(|| previous.map(|loc| loc.file.as_path()))
                .context("a new custom host requires a global configuration file (--config)")?;
            let same = previous.filter(|loc| options.config.is_none() || loc.file == file);
            let format = match options.format.or_else(|| same.map(|loc| loc.format)) {
                Some(format) => format,
                None => infer_format(file)?,
            };
            let keys = options
                .segments
                .clone()
                .or_else(|| same.map(|loc| loc.segments.clone()));
            (name, location(file, format, keys)?, None, None)
        } else {
            let client = spec.with_context(|| format!("unknown host {id}"))?;
            ensure!(
                options.name.is_none()
                    && options.format.is_none()
                    && options.segments.is_none()
                    && options.config.is_none(),
                "custom configuration, format and field options require a custom host"
            );
            let mcp = if let Some(t) = old {
                t.location.clone()
            } else {
                let file = client.mcp.as_ref().with_context(|| {
                    format!(
                        "{}: {}",
                        client.name,
                        client
                            .note
                            .as_deref()
                            .unwrap_or("invalid configuration directory")
                    )
                })?;
                location(file, client.format, Some(vec!["mcpServers".into()]))?
            };
            let resolve = |path: &Option<PathBuf>| path.as_deref().map(actual_path).transpose();
            let (h, s) = if let Some(t) = old {
                (t.hook_file.clone(), t.skill_file.clone())
            } else {
                (resolve(&client.hooks)?, resolve(&client.skill)?)
            };
            (client.name.to_owned(), mcp, h, s)
        };
        ensure!(
            mcp.file != self.registry_path,
            "cannot register Olem's own host records as a client configuration"
        );
        let hooks = options
            .hooks
            .or_else(|| old.map(|t| t.hooks))
            .unwrap_or(hook_file.is_some());
        let skills = options
            .skills
            .or_else(|| old.map(|t| t.skills))
            .unwrap_or(skill_file.is_some());
        ensure!(!hooks || hook_file.is_some(), "{id} does not support hooks");
        ensure!(
            !skills || skill_file.is_some(),
            "{id} does not support skills"
        );
        let rules = if custom.is_some() {
            RulePolicy::Off
        } else {
            options
                .rules
                .or_else(|| old.map(|t| t.rules))
                .unwrap_or(RulePolicy::Prefer)
        };
        Ok(Target {
            name,
            location: mcp,
            mode: options
                .mode
                .or_else(|| old.map(|t| t.mode))
                .unwrap_or_default(),
            rules,
            hooks,
            skills,
            binary: binary.to_owned(),
            version: version.to_owned(),
            hook_file,
            skill_file,
        })
    }

    /// Compute the final set of owners before touching any shared file. Upgrades can
    /// then move all clients to the new executable in one operation.
    pub fn plan(&self, binary: &Path, version: &str, changes: &[Operation]) -> Result<ChangePlan> {
        let mut next = self.state.clone();
        let mut selected = BTreeSet::new();
        let mut forgotten = BTreeSet::new();
        let mut adopt = BTreeSet::new();
        let mut reports = BTreeMap::new();
        for change in changes {
            let id = change.id().to_owned();
            ensure!(selected.insert(id.clone()), "duplicate target {id}");
            let saved = next.targets.remove(&id);
            let mut warnings = Vec::new();
            let mode = match change {
                Operation::Remove { forget, .. } => {
                    if *forget {
                        forgotten.insert(id.clone());
                    }
                    saved
                        .with_context(|| format!("{id} is not managed by Olem"))?
                        .mode
                }
                Operation::Configure { options, .. } => {
                    if options.adopt {
                        adopt.insert(id.clone());
                    }
                    if let Some(note) = self.client(&id).and_then(|c| c.note.as_ref()) {
                        warnings.push(note.clone());
                    }
                    let target = self.target(&id, options, binary, version)?;
                    let mode = target.mode;
                    next.targets.insert(id.clone(), target);
                    mode
                }
            };
            reports.insert(
                id.clone(),
                InstallReport {
                    host: id,
                    mode,
                    dry_run: true,
                    actions: Vec::new(),
                    warnings,
                },
            );
        }
        for entry in &mut next.entries {
            entry.owners.retain(|id| !selected.contains(id));
        }
        for id in &selected {
            if let Some(t) = next.targets.get(id) {
                for (file, item) in t.items(id)? {
                    let new = Entry {
                        created: self
                            .state
                            .entries
                            .iter()
                            .any(|e| e.file == file && e.created),
                        file,
                        item,
                        owners: BTreeSet::from([id.clone()]),
                        keep_depth: 0,
                        original: None,
                    };
                    if let Some(e) = next.entries.iter_mut().find(|e| e.same_field(&new)) {
                        if e.owners.is_empty() {
                            e.item = new.item;
                        } else {
                            ensure!(
                                e.item == new.item,
                                "{}: {} shared with {} has different settings; change the sharing clients together",
                                e.file.display(),
                                e.label(),
                                e.owners.iter().cloned().collect::<Vec<_>>().join(", ")
                            );
                        }
                        e.owners.insert(id.clone());
                    } else {
                        next.entries.push(new);
                    }
                }
            }
        }
        let mut files = FileSet::default();
        let mut shared = BTreeSet::new();
        for entry in &mut next.entries {
            let old = self.state.entries.iter().find(|e| e.same_field(entry));
            let affected = entry
                .owners
                .iter()
                .chain(old.into_iter().flat_map(|e| e.owners.iter()))
                .cloned()
                .collect::<BTreeSet<_>>();
            if affected.is_disjoint(&selected) {
                continue;
            }
            let removing = entry.owners.is_empty();
            let leave = removing && !affected.is_disjoint(&forgotten);
            let changed = removing || old.is_none_or(|e| e.item != entry.item);
            if !leave && (changed || !entry.owners.is_disjoint(&selected)) {
                files
                    .apply(old, entry, !affected.is_disjoint(&adopt))
                    .with_context(|| format!("{} ({})", entry.file.display(), entry.label()))?;
            }
            let action = if leave {
                "forget"
            } else if removing && entry.original.is_some() {
                "restore"
            } else if removing {
                "remove"
            } else if !changed {
                "keep"
            } else if entry.original.is_some() && old.is_none() {
                "adopt"
            } else {
                "configure"
            };
            for id in affected.intersection(&selected) {
                let report = reports.get_mut(id).unwrap();
                report.actions.push(super::plan(
                    entry.file.clone(),
                    format!("{action} {}", entry.label()),
                    true,
                ));
                if affected.len() > 1 {
                    let note = format!(
                        "{} shared by {}",
                        entry.file.display(),
                        affected.iter().cloned().collect::<Vec<_>>().join(", ")
                    );
                    if !report.warnings.contains(&note) {
                        report.warnings.push(note.clone());
                    }
                    shared.insert(note);
                }
            }
        }
        next.entries.retain(|e| !e.owners.is_empty());
        let raw = if next.targets.is_empty() {
            None
        } else {
            Some(format!("{}\n", serde_json::to_string_pretty(&next)?))
        };
        files.registry(&self.registry_path, self.raw.clone(), raw)?;
        Ok(ChangePlan {
            registry: self.registry_path.clone(),
            files,
            reports: reports.into_values().collect(),
            shared: shared.into_iter().collect(),
        })
    }
}

impl Target {
    fn items(&self, id: &str) -> Result<Vec<(PathBuf, Item)>> {
        let product = if id.starts_with("custom:") {
            "custom"
        } else {
            id
        };
        let transmit_rules = (product != "custom" && !self.hooks).then_some(self.rules);
        let value = service(&self.binary, product, self.mode, transmit_rules)?;
        let mut items = vec![(
            self.location.file.clone(),
            Item::Mcp {
                format: self.location.format,
                segments: self.location.segments.clone(),
                value,
            },
        )];
        if self.hooks {
            let file = self
                .hook_file
                .as_ref()
                .context("missing hook destination")?;
            let args = format!(
                "hook session-start --host {product} --mode {} --rules {}",
                self.mode.as_str(),
                self.rules.as_str()
            );
            let command = super::format_shell_hook_cmd(
                self.binary.to_str().context("invalid binary path")?,
                &args,
            );
            items.push((
                file.clone(),
                Item::Hook {
                    event: "SessionStart".into(),
                    command,
                    toml: product == "kimi",
                },
            ));
        }
        if self.skills {
            items.push((
                self.skill_file
                    .clone()
                    .context("missing skill destination")?,
                Item::Skill {
                    body: skill(self.mode),
                },
            ));
        }
        Ok(items)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ChangePlan {
    files: FileSet,
    registry: PathBuf,
    reports: Vec<InstallReport>,
    pub shared: Vec<String>,
}

impl ChangePlan {
    pub fn files(&self) -> Vec<PathBuf> {
        self.files.changed()
    }
    pub fn reports(&self, dry_run: bool) -> Vec<InstallReport> {
        let mut reports = self.reports.clone();
        for r in &mut reports {
            r.dry_run = dry_run;
            for a in &mut r.actions {
                a.applied = !dry_run && !a.action.starts_with("keep ");
            }
        }
        reports
    }
    pub fn stage(&self, tx: &mut ConfigTransaction) -> Result<()> {
        self.files.stage(tx, &self.registry)
    }
    pub fn validate(&self) -> Result<()> {
        self.files.validate()
    }
    pub fn commit(&self) -> Result<()> {
        let mut tx = ConfigTransaction::default();
        self.stage(&mut tx)?;
        tx.commit_then(|| self.validate())
    }
}
