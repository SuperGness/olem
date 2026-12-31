use crate::projects::{ProjectIssue, Projects};
use anyhow::{Context, Result};
use olem_host::{
    ConflictSeverity, DaemonClient, DetectedConflict, GlobalHostPaths, detect_host_statuses,
    extract_managed_block_version, find_olem_in_path, installer, scan_host_conflicts,
    tool_definitions_with_options,
};
use olem_proto::RepoIdentity;
use olem_proto::{DAEMON_PROTOCOL_VERSION, DaemonRequest, DaemonResponse, OlemMode, discover_repo};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct SchemaHealth {
    pub full_bytes: usize,
    pub full_sidecar_bytes: usize,
    pub lite_bytes: usize,
    pub max_budget_bytes: usize,
    pub array_items_valid: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagedHealth {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hooks: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skills: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shared_with: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostHealth {
    pub host: String,
    #[serde(flatten)]
    pub managed: Option<ManagedHealth>,
    pub detected: bool,
    pub global_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_policy: Option<olem_host::InstallPolicy>,
    pub workspace_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<olem_host::InstallPolicy>,
    pub rules_up_to_date: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<DetectedConflict>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoDaemonHealth {
    pub is_git_repo: bool,
    pub worktree_root: PathBuf,
    pub daemon_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_protocol_version: Option<u32>,
    pub daemon_up_to_date: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalHealth {
    pub projects: Vec<RepoDaemonHealth>,
    pub running_daemons: usize,
    pub issues: Vec<ProjectIssue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub version: String,
    pub target_os: String,
    pub target_arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_exe: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_exe: Option<PathBuf>,
    pub in_path: bool,
    pub schema: SchemaHealth,
    pub hosts: Vec<HostHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoDaemonHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overview: Option<GlobalHealth>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recommendations: Vec<String>,
}

fn check_arrays_have_items(v: &Value) -> bool {
    match v {
        Value::Object(obj) => {
            if obj.get("type").and_then(Value::as_str) == Some("array")
                && !obj.contains_key("items")
            {
                return false;
            }
            obj.values().all(check_arrays_have_items)
        }
        Value::Array(arr) => arr.iter().all(check_arrays_have_items),
        _ => true,
    }
}

fn inspect_schema_health() -> SchemaHealth {
    let max_budget_bytes = 3_000;
    let mut lite_bytes = 0;
    let mut full_bytes = 0;
    let mut full_sidecar_bytes = 0;
    let mut all_within_budget = true;
    let mut array_items_valid = true;
    for mode in [OlemMode::Lite, OlemMode::Full] {
        let is_lite = matches!(mode, OlemMode::Lite);
        for (sidecar, global) in [(false, false), (true, false), (false, true), (true, true)] {
            let defs = tool_definitions_with_options(mode, sidecar, global);
            let size = olem_proto::json_frame::encoded_len(&defs)
                .expect("tool schemas contain only JSON values");
            all_within_budget &= size <= max_budget_bytes;
            array_items_valid &= defs
                .iter()
                .all(|t| check_arrays_have_items(&t.schema_as_json_value()));
            match (is_lite, sidecar, global) {
                (true, false, false) => lite_bytes = size,
                (false, false, false) => full_bytes = size,
                (false, true, false) => full_sidecar_bytes = size,
                _ => {}
            }
        }
    }
    let passed = full_bytes > 0 && all_within_budget && array_items_valid;

    SchemaHealth {
        full_bytes,
        full_sidecar_bytes,
        lite_bytes,
        max_budget_bytes,
        array_items_valid,
        passed,
    }
}

fn read_rules_version(paths: &[PathBuf]) -> Option<String> {
    for p in paths {
        if let Ok(raw) = fs::read_to_string(p)
            && let Some(v) = extract_managed_block_version(&raw)
        {
            return Some(v);
        }
    }
    None
}

fn shared_rules_version(ws: Option<&Path>, global: &Path, host: &str) -> Option<String> {
    ws.into_iter().chain([global]).find_map(|dir| {
        let text = fs::read_to_string(dir.join("AGENTS.md")).ok()?;
        olem_host::installer::managed_version_for_host(&text, host)
    })
}

// 各宿主实际读取规则的位置不同，安装版本一致也可能缺少运行时文件。
fn check_workflow_files(
    id: &str,
    dir: &Path,
    configured: bool,
    saved: Option<&installer::Installation>,
) -> Result<()> {
    match (id, configured, saved) {
        ("claude" | "codex" | "dsh", true, None) => {
            anyhow::bail!(
                "Missing workflow settings at {}",
                dir.join("olem-install.json").display()
            );
        }
        ("agy", true, Some(state)) if state.policy.rules != olem_host::RulePolicy::Off => {
            let path = dir.join("rules/AGENTS.md");
            let text = fs::read_to_string(&path)
                .with_context(|| format!("Cannot read {}", path.display()))?;
            anyhow::ensure!(
                installer::managed_version_for_host(&text, id).is_some(),
                "Missing Antigravity workflow in {}",
                path.display()
            );
        }
        ("pi", false, Some(_)) => {
            anyhow::bail!(
                "No Pi MCP server or managed extension at {}",
                dir.join("extensions/olem.ts").display()
            );
        }
        _ => {}
    }
    Ok(())
}

pub async fn run_doctor(root: &Path, gpaths: Option<GlobalHostPaths>) -> Result<DoctorReport> {
    let repo = discover_repo(root);
    let mut report = host_report(Some(&repo.worktree_root), gpaths)?;
    let daemon = probe(&repo, &report.version).await;
    if let Some(error) = &daemon.daemon_error {
        report.recommendations.push(error.clone());
    } else if !daemon.daemon_up_to_date {
        report.recommendations.push(format!(
            "Running daemon (v{}, proto={}) differs from binary (v{}, proto={}). Close older clients and retry the MCP request to upgrade an idle daemon, or run `olem stop` in this repository.",
            daemon.daemon_version.as_deref().unwrap_or_default(), daemon.daemon_protocol_version.unwrap_or_default(), report.version, DAEMON_PROTOCOL_VERSION
        ));
    }
    report.healthy &= daemon.daemon_up_to_date;
    report.repository = Some(daemon);
    Ok(report)
}

async fn probe(repo: &RepoIdentity, cli_version: &str) -> RepoDaemonHealth {
    let mut status = RepoDaemonHealth {
        is_git_repo: repo.is_git_repo,
        worktree_root: repo.worktree_root.clone(),
        daemon_running: false,
        daemon_pid: None,
        daemon_version: None,
        daemon_protocol_version: None,
        daemon_up_to_date: true,
        daemon_error: None,
    };
    let sock = repo.socket_path();
    let response = match DaemonClient::send(&sock, &DaemonRequest::Ping).await {
        Ok(reply) => Some(reply),
        Err(error) => {
            let legacy = DaemonClient::probe_legacy_daemon(repo).await;
            if legacy.is_none() && repo.read_any_live_daemon_discovery().is_some() {
                status.daemon_error =
                    Some(format!("Cannot reach the repository daemon: {error:#}"));
            }
            legacy
        }
    };
    match response {
        Some(DaemonResponse::Pong {
            pid,
            repo_id,
            version,
            protocol_version,
            ..
        }) if repo_id == repo.repo_id => {
            status.daemon_running = true;
            status.daemon_pid = Some(pid);
            status.daemon_up_to_date =
                version == cli_version && protocol_version == DAEMON_PROTOCOL_VERSION;
            status.daemon_version = Some(version);
            status.daemon_protocol_version = Some(protocol_version);
        }
        Some(_) => {
            status.daemon_error = Some("Unexpected response to the repository daemon probe".into())
        }
        None => (),
    }
    status.daemon_up_to_date &= status.daemon_error.is_none();
    status
}

/// Probe each repository once, comparing with the CLI selected by the caller.
pub async fn check_daemons(projects: Projects, cli_version: &str) -> GlobalHealth {
    let Projects { repos, issues } = projects;
    let mut daemons = BTreeMap::new();
    let mut rows = Vec::new();
    for repo in repos {
        // Linked worktrees have distinct telemetry, but one repository daemon.
        let daemon = match daemons.entry(repo.repo_id.clone()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(probe(&repo, cli_version).await)
            }
            std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
        };
        rows.push(RepoDaemonHealth {
            worktree_root: repo.worktree_root,
            ..daemon.clone()
        });
    }
    GlobalHealth {
        projects: rows,
        running_daemons: daemons.values().filter(|d| d.daemon_running).count(),
        issues,
    }
}

pub async fn run_global_doctor(projects: Projects) -> Result<DoctorReport> {
    let mut report = host_report(None, None)?;
    let overview = check_daemons(projects, &report.version).await;
    report.healthy &=
        overview.issues.is_empty() && overview.projects.iter().all(|p| p.daemon_up_to_date);
    report.overview = Some(overview);
    Ok(report)
}

fn host_report(ws: Option<&Path>, gpaths: Option<GlobalHostPaths>) -> Result<DoctorReport> {
    let cur_ver = env!("CARGO_PKG_VERSION").to_string();
    let current_exe = std::env::current_exe().ok();
    let path_exe = find_olem_in_path();
    let in_path = path_exe.is_some();
    let schema = inspect_schema_health();

    let gp = match gpaths {
        Some(p) => p,
        None => GlobalHostPaths::from_env()?,
    };
    let all_conflicts = match ws {
        Some(root) => scan_host_conflicts(&gp, root),
        None => olem_host::conflicts::scan_global_host_conflicts(&gp),
    };
    let collect_host_conflicts =
        |host_id: &str, advisories: &mut Vec<String>| -> Vec<DetectedConflict> {
            let host_conflicts: Vec<DetectedConflict> = all_conflicts
                .iter()
                .filter(|c| c.host == host_id)
                .cloned()
                .collect();
            for c in &host_conflicts {
                let sev = match c.severity {
                    ConflictSeverity::HardConflict => "conflict",
                    ConflictSeverity::SoftOverlap => "overlap",
                };
                advisories.push(format!(
                    "[{sev}] '{}' ({}, {}) in '{}': {}",
                    c.plugin_id,
                    c.scope,
                    c.kind,
                    c.config_path.display(),
                    c.summary
                ));
            }
            host_conflicts
        };

    let mut integrations_healthy = true;
    let mut hosts = Vec::new();
    let mut recommendations = Vec::new();

    if !in_path {
        #[cfg(windows)]
        {
            if olem_host::is_dir_in_windows_user_path(&gp.bin_install_dir) {
                recommendations.push(format!(
                    "'{}' is in Windows User PATH, but not active in this terminal. Open a new terminal (CMD / PowerShell) to run `olem` directly.",
                    gp.bin_install_dir.display()
                ));
            } else {
                recommendations.push(format!(
                    "Add '{}' to your Windows User PATH (or run `olem setup`, then open a new terminal) so `olem` works directly in CMD and PowerShell.",
                    gp.bin_install_dir.display()
                ));
            }
        }
        #[cfg(not(windows))]
        {
            let dir = gp.bin_install_dir.display();
            recommendations.push(format!(
                "Add '{dir}' to your shell PATH (e.g. `export PATH=\"{dir}:$PATH\"` in ~/.zshrc or ~/.bashrc) so CLI and portable hooks resolve `olem` directly."
            ));
        }
    }

    let global_mcp = gp.pi_agent_dir.join("mcp.json");
    let ws_mcp = ws.map(|root| root.join(".pi/mcp.json"));
    let global_server = installer::json_olem_server(&global_mcp);
    let ws_server = ws_mcp.as_deref().and_then(installer::json_olem_server);
    let global_ext =
        installer::is_managed_pi_extension(&gp.pi_agent_dir.join("extensions/olem.ts"));
    let ws_ext = ws.is_some_and(|root| {
        installer::is_managed_pi_extension(&root.join(".pi/extensions/olem.ts"))
    });
    for info in detect_host_statuses(&gp) {
        let id = info.id;
        let global_dir = gp.config_dir(id);
        let ws_dir = ws.map(|root| installer::workspace_config_dir(root, id));
        let rules = |base: Option<&Path>, local: &str, global: &str| {
            base.and_then(|p| read_rules_version(&[p.join(local)]))
                .or_else(|| read_rules_version(&[global_dir.join(global)]))
        };
        let global_cfg = info.configured;
        // A legacy skill or rules file alone does not provide an MCP connection.
        let (label, ws_cfg, mut version) = match id {
            "agy" => (
                "Antigravity",
                ws_dir.as_deref().is_some_and(installer::has_agy_plugin),
                rules(ws_dir.as_deref(), "rules/AGENTS.md", "rules/AGENTS.md"),
            ),
            "claude" => (
                "Claude",
                ws.is_some_and(|root| {
                    installer::json_olem_server(&root.join(".mcp.json")).is_some()
                }),
                rules(ws, "CLAUDE.md", "CLAUDE.md"),
            ),
            "codex" => (
                "Codex",
                ws_dir
                    .as_ref()
                    .is_some_and(|dir| olem_host::codex_config_has_olem(&dir.join("config.toml"))),
                shared_rules_version(ws, &global_dir, id),
            ),
            "dsh" => (
                "DSH",
                ws_dir
                    .as_ref()
                    .is_some_and(|dir| installer::has_dsh_patch(&dir.join("olem.patch.yml"))),
                shared_rules_version(ws, &global_dir, id),
            ),
            "pi" => (
                "Pi",
                ws_ext || ws_server.is_some(),
                rules(ws_dir.as_deref(), "APPEND_SYSTEM.md", "AGENTS.md"),
            ),
            _ => unreachable!(),
        };
        let detected = info.detected || ws_cfg;
        let mut advisories = Vec::new();
        let mut policy = None;
        let mut global_policy = None;
        let mut files_healthy = true;
        let workspace = ws_dir
            .as_ref()
            .map(|dir| (true, ws_cfg, "workspace", dir, "install"));
        for (local, configured, scope, dir, repair) in
            workspace
                .into_iter()
                .chain([(false, global_cfg, "global", &global_dir, "setup")])
        {
            let (selected, files) = match installer::installation(dir) {
                Ok(state) => {
                    let files = check_workflow_files(id, dir, configured, state.as_ref());
                    (state, files)
                }
                Err(err) => (
                    None,
                    Err(err.context(format!("Cannot read {id} preferences"))),
                ),
            };
            if let Err(err) = files {
                files_healthy = false;
                advisories.push(format!(
                    "{label} {scope} configuration: {err:#}. Review your options and run `olem {repair} --host {id}`."
                ));
            }
            if let Some(state) = &selected {
                if !local && global_cfg {
                    global_policy = Some(state.policy);
                }
                if local == ws_cfg {
                    version = Some(state.version.clone());
                    policy = Some(state.policy);
                }
            }
            if !configured {
                continue;
            }
            let issue = match id {
                "claude" => {
                    let (mcp, settings) = if local {
                        (
                            dir.with_file_name(".mcp.json"),
                            dir.join("settings.local.json"),
                        )
                    } else {
                        (gp.claude_json_path.clone(), dir.join("settings.json"))
                    };
                    let rewrite = selected.is_some_and(|s| s.policy.rewrite);
                    match installer::missing_claude_hooks(&mcp, &settings, rewrite) {
                        Ok(missing) if missing.is_empty() => continue,
                        Ok(missing) => format!(
                            "Claude {scope} Olem hooks are missing or restricted ({}) in '{}'. Check matchers or run `olem {repair} --host claude` and restart Claude Code.",
                            missing.join(", "),
                            settings.display()
                        ),
                        Err(err) => format!("Claude {scope} hooks: {err:#}"),
                    }
                }
                "codex" => match installer::missing_codex_hooks(dir) {
                    Ok(missing) if missing.is_empty() => continue,
                    Ok(missing) => format!(
                        "Codex {scope} Olem hooks are missing or restricted ({}) in '{}'. Review matchers in /hooks. Restore missing hooks with `olem {repair} --host codex`.",
                        missing.join(", "),
                        dir.display()
                    ),
                    Err(err) => format!("Codex {scope} hooks: {err:#}"),
                },
                _ => continue,
            };
            integrations_healthy = false;
            advisories.push(issue);
        }
        let up_to_date = version.as_deref().is_none_or(|v| v == cur_ver);
        if !up_to_date {
            let repair = if ws_cfg { "install" } else { "setup" };
            advisories.push(format!(
                "Managed {label} rules version ({}) differs from binary v{cur_ver}. Run `olem {repair} --host {id}` to refresh.",
                version.as_deref().unwrap_or("legacy")
            ));
        }
        if id == "pi" {
            if global_cfg || ws_cfg {
                let session_server = global_server.is_none() && ws_server.is_none();
                match installer::pi::mcp_issue(&gp.pi_agent_dir, ws_dir.as_deref(), session_server)
                {
                    Ok(Some(issue)) => {
                        if issue == installer::pi::McpIssue::BuiltinDisabled {
                            integrations_healthy = false;
                        }
                        advisories.push(issue.advice().to_owned());
                    }
                    Ok(None) => {}
                    Err(error) => {
                        integrations_healthy = false;
                        advisories.push(format!("Cannot inspect Pi MCP settings: {error:#}"));
                    }
                }
            }
            let exposure =
                |server: &Value| server.get("exposure").and_then(Value::as_str) == Some("direct");
            if (global_ext || ws_ext) && (global_server.is_some() || ws_server.is_some()) {
                advisories.push("A static mcpServers.olem overrides Pi session binding. Inspect the custom registration in mcp.json.".to_owned());
            }
            if global_server.as_ref().is_some_and(|s| !exposure(s)) {
                advisories.push(format!(
                    "Pi '{}' mcpServers.olem is not set to exposure=\"direct\" (Pi 1.0 defaults to codemode sandbox); run `olem setup --host pi` so Olem tools are exposed directly.",
                    global_mcp.display()
                ));
            }
            if let Some(ws_mcp) = &ws_mcp
                && ws_server.as_ref().is_some_and(|s| !exposure(s))
            {
                advisories.push(format!(
                    "Pi '{}' mcpServers.olem is not set to exposure=\"direct\"; re-run `olem install --host pi`.",
                    ws_mcp.display()
                ));
            }
            for (configured, managed, dir) in
                std::iter::once((global_cfg, global_ext, &gp.pi_agent_dir))
                    .chain(ws_dir.as_ref().map(|dir| (ws_cfg, ws_ext, dir)))
            {
                if configured && !managed {
                    advisories.push(format!("Pi has a static Olem server without a managed extension at {}. Session hooks and per-session registration are unavailable in this scope.", dir.join("extensions/olem.ts").display()));
                }
            }
            if ws_cfg {
                advisories.push(
                    "Pi workspace config (.pi/extensions/olem.ts) requires Project Trust in Pi (approve the directory or run `pi -a`)."
                        .to_string(),
                );
            }
            if detected && let Some(ws) = ws {
                let has_root_claude = read_rules_version(&[ws.join("CLAUDE.md")]).is_some();
                let has_root_agents = read_rules_version(&[ws.join("AGENTS.md")]).is_some();
                if has_root_claude && has_root_agents {
                    advisories.push(
                        "Workspace has Olem managed blocks in both CLAUDE.md and AGENTS.md; Pi loads and concatenates both files, which may duplicate or mix host-specific tool syntax."
                            .to_string(),
                    );
                }
            }
        }
        let conflicts = if detected {
            collect_host_conflicts(id, &mut advisories)
        } else {
            Vec::new()
        };
        hosts.push(HostHealth {
            host: id.into(),
            managed: None,
            detected,
            global_configured: global_cfg,
            global_mode: info.configured_mode,
            global_policy,
            workspace_configured: ws_cfg,
            policy,
            rules_version: version,
            rules_up_to_date: up_to_date && files_healthy,
            conflicts,
            advisories,
        });
    }

    if ws.is_none() {
        let inventory = installer::managed::Inventory::load(&gp)?;
        for status in inventory.statuses() {
            let target = status.target.as_ref();
            let built_in = target.filter(|_| !status.id.starts_with("custom:"));
            let policy = built_in.map(|t| olem_host::InstallPolicy {
                rules: t.rules,
                rewrite: false,
            });
            let mut advisories = status.issues;
            if let Some(t) = target {
                if t.version != cur_ver {
                    advisories.push(format!(
                        "Configured with Olem v{}. Refresh using `olem setup`.",
                        t.version
                    ));
                }
                if t.binary.is_absolute() && !t.binary.is_file() {
                    advisories.push(format!("Olem executable missing at {}", t.binary.display()));
                }
            }
            let healthy = advisories.is_empty();
            if status.detected
                && let Some(note) = status.note
            {
                advisories.push(note);
            }
            hosts.push(HostHealth {
                host: status.id,
                managed: Some(ManagedHealth {
                    name: status.name,
                    config: target.map(|t| t.location.file.clone()),
                    hooks: built_in.map(|t| t.hooks),
                    skills: built_in.map(|t| t.skills),
                    shared_with: status.siblings,
                }),
                detected: status.detected,
                global_configured: target.is_some(),
                global_mode: target.map(|t| t.mode.as_str().to_owned()),
                global_policy: policy,
                workspace_configured: false,
                rules_version: built_in.map(|t| t.version.clone()),
                policy,
                rules_up_to_date: healthy,
                conflicts: Vec::new(),
                advisories,
            });
        }
    }
    let hard_conflict_tokens: usize = hosts
        .iter()
        .flat_map(|h| h.conflicts.iter())
        .filter(|c| c.severity == ConflictSeverity::HardConflict)
        .map(|c| c.estimated_turn1_tokens)
        .sum();
    if hard_conflict_tokens > 0 {
        recommendations.push(format!(
            "Detected overlapping hard-conflict plugins/rules across configured hosts (~{hard_conflict_tokens} Turn-1 tokens). Run `olem setup` (or `olem setup --disable-conflicts`) to back up and disable them safely."
        ));
    }

    let any_configured = hosts
        .iter()
        .any(|h| h.global_configured || h.workspace_configured);
    if !any_configured {
        recommendations.push(
            "No host has Olem configured yet. Run `olem setup` to activate globally.".to_string(),
        );
    }

    if ws.is_some_and(|root| root.join("Cargo.toml").is_file())
        && olem_verify::dap::macos_developer_mode_enabled() == Some(false)
    {
        recommendations.push(
            "macOS developer mode is disabled, so olem_verify falls back to static backtraces for failing Rust tests. Enable live stack-frame capture once with `sudo DevToolsSecurity -enable`.".to_string(),
        );
    }

    if ws.is_some() {
        let _ = olem_proto::gc_stale_non_git_workspaces(256, 30 * 86_400);
    }

    let healthy = schema.passed && hosts.iter().all(|h| h.rules_up_to_date) && integrations_healthy;

    Ok(DoctorReport {
        healthy,
        version: cur_ver,
        target_os: std::env::consts::OS.to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        current_exe,
        path_exe,
        in_path,
        schema,
        hosts,
        repository: None,
        overview: None,
        recommendations,
    })
}

pub fn render_doctor_terminal(r: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Olem Doctor v{} ({}-{})\n",
        r.version, r.target_os, r.target_arch
    ));
    out.push_str("============================================================\n");
    out.push_str(&format!(
        "[{}] Binary: {}\n",
        if r.in_path { "OK" } else { "WARN" },
        r.current_exe
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<unknown>".to_string())
    ));
    out.push_str(&format!(
        "     PATH  : {}\n",
        r.path_exe
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "not found in PATH".to_string())
    ));
    out.push_str(&format!(
        "[{}] MCP Schema: full={} B | sidecar={} B | lite={} B (budget <= {} B, array items={})\n",
        if r.schema.passed { "OK" } else { "FAIL" },
        r.schema.full_bytes,
        r.schema.full_sidecar_bytes,
        r.schema.lite_bytes,
        r.schema.max_budget_bytes,
        if r.schema.array_items_valid {
            "valid"
        } else {
            "INVALID"
        }
    ));

    out.push_str("\nHost Integrations:\n");
    for h in &r.hosts {
        let status = if h.global_configured && h.workspace_configured {
            "global + workspace"
        } else if h.global_configured {
            "global"
        } else if h.workspace_configured {
            "workspace"
        } else if h.detected {
            "detected (not configured)"
        } else {
            "not detected"
        };
        let name = h
            .managed
            .as_ref()
            .map_or(h.host.as_str(), |c| c.name.as_str());
        out.push_str(&format!("  - {name:<7}: {status}\n"));
        if let Some(managed) = &h.managed
            && !managed.shared_with.is_empty()
        {
            out.push_str(&format!(
                "      shared with {}\n",
                managed.shared_with.join(", ")
            ));
        }
        if let Some(policy) = h.policy {
            out.push_str(&format!(
                "      rules={}, rewrite={}\n",
                policy.rules.as_str(),
                policy.rewrite
            ));
        }
        for adv in &h.advisories {
            out.push_str(&format!("      note: {adv}\n"));
        }
    }

    if let Some(overview) = &r.overview {
        out.push_str(&format!(
            "\nGlobal overview: {} projects, {} running daemons\n",
            overview.projects.len(),
            overview.running_daemons
        ));
        for issue in &overview.issues {
            let path = issue
                .worktree_root
                .as_deref()
                .map_or_else(String::new, |p| p.display().to_string());
            out.push_str(&format!(
                "  Warning [{}] {} {}\n",
                issue.kind, path, issue.message
            ));
        }
    } else {
        out.push_str("\nRepository & Daemon:\n");
    }
    for repo in r
        .repository
        .iter()
        .chain(r.overview.iter().flat_map(|o| &o.projects))
    {
        out.push_str(&format!(
            "  - root  : {} (git={})\n",
            repo.worktree_root.display(),
            repo.is_git_repo
        ));
        if let Some(error) = &repo.daemon_error {
            out.push_str(&format!("  - daemon: {error}\n"));
        } else if repo.daemon_running {
            out.push_str(&format!(
                "  - daemon: running (pid={}, v{}, proto={}){}\n",
                repo.daemon_pid.unwrap_or(0),
                repo.daemon_version.as_deref().unwrap_or("?"),
                repo.daemon_protocol_version.unwrap_or(0),
                if repo.daemon_up_to_date {
                    ""
                } else {
                    " [version mismatch]"
                }
            ));
        } else {
            out.push_str("  - daemon: idle (spawns on demand)\n");
        }
    }

    if !r.recommendations.is_empty() {
        out.push_str("\nRecommendations:\n");
        for rec in &r.recommendations {
            out.push_str(&format!("  * {rec}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_host::{InstallOptions, install_claude, install_codex, install_pi_global};
    use olem_proto::OlemMode;
    use tempfile::tempdir;

    #[test]
    fn schema_health_checks_every_mode_variant_within_budget() {
        let health = inspect_schema_health();
        assert!(health.passed, "{health:?}");
        assert!(health.array_items_valid);
        assert_eq!(health.max_budget_bytes, 3_000);
        assert!(health.lite_bytes > 0 && health.lite_bytes <= health.max_budget_bytes);
        assert!(health.full_bytes > health.lite_bytes && health.full_bytes <= health.max_budget_bytes);
        assert!(
            health.full_sidecar_bytes >= health.full_bytes
                && health.full_sidecar_bytes <= health.max_budget_bytes
        );
    }

    #[tokio::test]
    async fn doctor_flags_missing_claude_clear_hook_and_reports_preferences_errors_separately() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(&dir.path().join("home"));
        let ws = dir.path().join("repo");
        fs::create_dir_all(&ws).unwrap();
        let opts = InstallOptions {
            target_dir: ws.clone(),
            olem_binary: ws.join("custom-olem"),
            repo_root: ws.clone(),
            mode: OlemMode::Lite,
            policy: Default::default(),
            dry_run: false,
        };
        fs::write(&opts.olem_binary, b"fixture").unwrap();
        install_claude(&opts).unwrap();
        let settings = ws.join(".claude/settings.local.json");
        let mut contents: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
        assert_eq!(contents["hooks"]["SessionEnd"][0]["matcher"], "clear");
        let before = run_doctor(&ws, Some(gp.clone())).await.unwrap();
        let claude = before.hosts.iter().find(|h| h.host == "claude").unwrap();
        assert!(claude.advisories.is_empty(), "{:?}", claude.advisories);
        for event in ["SessionStart", "PreCompact"] {
            let mut broken = contents.clone();
            broken["hooks"].as_object_mut().unwrap().remove(event);
            fs::write(&settings, broken.to_string()).unwrap();
            let report = run_doctor(&ws, Some(gp.clone())).await.unwrap();
            let claude = report.hosts.iter().find(|h| h.host == "claude").unwrap();
            assert!(!report.healthy, "missing {event}");
            assert!(claude.advisories.iter().any(|a| a.contains(event)));
        }
        contents["hooks"]
            .as_object_mut()
            .unwrap()
            .remove("SessionEnd");
        fs::write(&settings, contents.to_string()).unwrap();
        fs::create_dir_all(&gp.claude_dir).unwrap();
        fs::write(gp.claude_dir.join("olem-install.json"), "{").unwrap();
        let report = run_doctor(&ws, Some(gp)).await.unwrap();
        let claude = report.hosts.iter().find(|h| h.host == "claude").unwrap();
        assert!(!report.healthy);
        assert!(
            claude
                .advisories
                .iter()
                .any(|a| a.contains("SessionEnd") && a.contains("olem install --host claude"))
        );
        assert!(
            claude
                .advisories
                .iter()
                .any(|a| a.contains("olem-install.json") && a.contains("olem setup --host claude"))
        );
        assert_eq!(claude.policy, Some(opts.policy));
    }

    #[tokio::test]
    async fn doctor_checks_claude_bash_only_for_rewrite_and_respects_disabled_hooks() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(&dir.path().join("home"));
        let ws = dir.path().join("repo");
        fs::create_dir_all(&ws).unwrap();
        let opts = InstallOptions {
            target_dir: ws.clone(),
            olem_binary: ws.join("olem"),
            repo_root: ws.clone(),
            mode: OlemMode::Lite,
            policy: olem_host::InstallPolicy {
                rules: olem_host::RulePolicy::Off,
                rewrite: true,
            },
            dry_run: false,
        };
        install_claude(&opts).unwrap();
        let path = ws.join(".claude/settings.local.json");
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for (field, expected) in [
            ("PreToolUse", "PreToolUse"),
            ("SessionStart", "SessionStart"),
            ("disabled", "disableAllHooks"),
        ] {
            let mut value = original.clone();
            if field == "disabled" {
                value["disableAllHooks"] = Value::Bool(true);
            } else {
                value["hooks"][field][0]["matcher"] = Value::from("unrelated");
            }
            fs::write(&path, value.to_string()).unwrap();
            let report = run_doctor(&ws, Some(gp.clone())).await.unwrap();
            let claude = report.hosts.iter().find(|h| h.host == "claude").unwrap();
            assert!(!report.healthy);
            assert!(
                claude.advisories.iter().any(|a| a.contains(expected)),
                "{:?}",
                claude.advisories
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), value.to_string());
        }
    }

    #[tokio::test]
    async fn doctor_reports_missing_codex_hooks_per_scope_and_accepts_mixed_sources() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(&dir.path().join("home"));
        let ws = dir.path().join("repo");
        let local = ws.join(".codex");
        let mcp = "[mcp_servers.olem]\ncommand = 'olem'\n";
        for codex in [&gp.codex_dir, &local] {
            fs::create_dir_all(codex).unwrap();
            fs::write(codex.join("config.toml"), mcp).unwrap();
        }
        for (dir, mode, rules) in [
            (&gp.codex_dir, "lite", "prefer"),
            (&local, "ultra", "strict"),
        ] {
            fs::write(
                dir.join("olem-install.json"),
                serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "mode": mode, "rules": rules, "rewrite": false}).to_string(),
            )
            .unwrap();
        }
        let session = r#"[[hooks.SessionStart]]
[[hooks.SessionStart.hooks]]
type = "command"
command = "olem hook session-start --host codex"
"#;
        fs::write(local.join("config.toml"), format!("{mcp}{session}")).unwrap();
        let report = run_doctor(&ws, Some(gp.clone())).await.unwrap();
        let codex = report.hosts.iter().find(|h| h.host == "codex").unwrap();
        assert!(codex.global_configured && codex.workspace_configured);
        assert_eq!(codex.global_mode.as_deref(), Some("lite"));
        assert_eq!(codex.global_policy.unwrap().rules.as_str(), "prefer");
        assert_eq!(codex.policy.unwrap().rules.as_str(), "strict");
        assert!(!report.healthy);
        assert!(
            codex
                .advisories
                .iter()
                .any(|a| a.contains("olem setup --host codex")
                    && a.contains("SessionStart")
                    && a.contains("PreCompact"))
        );
        assert!(
            codex
                .advisories
                .iter()
                .any(|a| a.contains("olem install --host codex")
                    && !a.contains("SessionStart")
                    && a.contains("PreCompact"))
        );

        fs::remove_file(gp.codex_dir.join("config.toml")).unwrap();
        let hooks = local.join("hooks.json");
        fs::write(
            &hooks,
            r#"{"hooks":{"PreCompact":[{"hooks":[
                {"type":"command","command":"olem hook pre-compact --host codex"}
            ]}]}}"#,
        )
        .unwrap();
        let report = run_doctor(&ws, Some(gp.clone())).await.unwrap();
        let codex = report.hosts.iter().find(|h| h.host == "codex").unwrap();
        assert!(codex.advisories.is_empty(), "{:?}", codex.advisories);
        let config = local.join("config.toml");
        let disabled = format!("[features]\nhooks = false\n{mcp}{session}");
        fs::write(&config, &disabled).unwrap();
        let report = run_doctor(&ws, Some(gp.clone())).await.unwrap();
        assert!(!report.healthy);
        assert!(render_doctor_terminal(&report).contains("features.hooks=false"));
        assert_eq!(fs::read_to_string(&config).unwrap(), disabled);
        fs::write(&config, format!("{mcp}{session}")).unwrap();
        fs::write(hooks, "{invalid").unwrap();
        let report = run_doctor(&ws, Some(gp)).await.unwrap();
        assert!(!report.healthy);
        assert!(render_doctor_terminal(&report).contains("hooks.json"));
    }

    #[tokio::test]
    async fn pi_advisories_distinguish_proxy_from_a_disabled_builtin_and_respect_scope()
    -> Result<()> {
        let tmp = tempdir()?;
        let gp = GlobalHostPaths::under_home(&tmp.path().join("home"));
        let ws = tmp.path().join("repo");
        fs::create_dir_all(ws.join(".pi"))?;
        fs::create_dir_all(&gp.pi_agent_dir)?;
        fs::create_dir_all(&gp.bin_install_dir)?;
        let binary = gp
            .bin_install_dir
            .join(if cfg!(windows) { "olem.exe" } else { "olem" });
        fs::write(&binary, b"test")?;
        let settings = gp.pi_agent_dir.join("settings.json");
        let local = ws.join(".pi/settings.json");
        let original = r#"{"extensions":["-builtin:mcp"],"packages":["npm:pi-hashline","npm:pi-mcp-adapter@7.0.1"]}"#;
        fs::write(&settings, original)?;
        let installed = install_pi_global(&gp, &binary, OlemMode::Full, Default::default(), false)?;
        assert!(
            installed
                .warnings
                .iter()
                .any(|w| w.contains("pi-mcp-adapter"))
        );
        assert!(!gp.pi_agent_dir.join("mcp.json").exists());
        let inspect = |report: DoctorReport| {
            report
                .hosts
                .into_iter()
                .find(|h| h.host == "pi")
                .unwrap()
                .advisories
                .join("\n")
        };
        let proxy = run_doctor(&ws, Some(gp.clone())).await?;
        assert!(proxy.healthy, "{proxy:?}");
        assert!(inspect(proxy).contains("pi-mcp-adapter"));
        fs::write(
            &local,
            r#"{"packages":[{"source":"npm:pi-mcp-adapter","extensions":[]}]}"#,
        )?;
        let missing = run_doctor(&ws, Some(gp.clone())).await?;
        assert!(!missing.healthy);
        assert!(inspect(missing).contains("-builtin:mcp"));
        fs::write(
            &local,
            r#"{"extensions":["+builtin:mcp"],"packages":[{"source":"npm:pi-mcp-adapter","autoload":false,"extensions":["-index.ts"]}]}"#,
        )?;
        assert!(inspect(run_doctor(&ws, Some(gp.clone())).await?).is_empty());
        assert!(inspect(host_report(None, Some(gp.clone()))?).contains("pi-mcp-adapter"));
        fs::write(&local, "{invalid")?;
        assert!(inspect(run_doctor(&ws, Some(gp)).await?).contains("settings.json"));
        assert_eq!(fs::read_to_string(settings)?, original);
        Ok(())
    }

    #[tokio::test]
    async fn doctor_reports_pi_health_exposure_and_dual_rules_advisories() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let ws = dir.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let gp = GlobalHostPaths::under_home(&home);
        fs::create_dir_all(&gp.bin_install_dir).unwrap();
        let bin = gp
            .bin_install_dir
            .join(if cfg!(windows) { "olem.exe" } else { "olem" });
        fs::write(&bin, b"fake").unwrap();

        // 1. Clean global Pi install -> no exposure/extension advisories
        install_pi_global(&gp, &bin, OlemMode::Full, Default::default(), false).unwrap();
        let rep1 = run_doctor(&ws, Some(gp.clone())).await.unwrap();
        let pi1 = rep1.hosts.iter().find(|h| h.host == "pi").unwrap();
        assert!(pi1.detected);
        assert!(pi1.global_configured);
        assert!(pi1.rules_up_to_date);
        assert!(
            pi1.advisories.is_empty(),
            "clean global Pi install should have no advisories: {:?}",
            pi1.advisories
        );

        // 2. Drop exposure="direct" & remove extension + add both CLAUDE.md and AGENTS.md Olem blocks
        fs::write(
            gp.pi_agent_dir.join("mcp.json"),
            r#"{"mcpServers":{"olem":{"command":"olem","args":["mcp","--global","--host","pi"]}}}"#,
        )
        .unwrap();
        fs::remove_file(
            gp.pi_agent_dir
                .join("extensions")
                .join(olem_host::PI_EXTENSION_FILENAME),
        )
        .unwrap();
        let ws_opts = InstallOptions {
            target_dir: ws.clone(),
            olem_binary: bin.clone(),
            repo_root: ws.clone(),
            mode: OlemMode::Full,
            policy: Default::default(),
            dry_run: false,
        };
        install_claude(&ws_opts).unwrap();
        install_codex(&ws_opts).unwrap();
        for path in ["CLAUDE.md", "AGENTS.md"] {
            fs::write(ws.join(path),"<!-- OLEM_MANAGED_START -->\n## Olem Workflow (mode=full, v0.1.12)\n<!-- OLEM_MANAGED_END -->\n").unwrap();
        }

        let rep2 = run_doctor(&ws, Some(gp)).await.unwrap();
        let pi2 = rep2.hosts.iter().find(|h| h.host == "pi").unwrap();
        assert!(
            pi2.advisories
                .iter()
                .any(|a| a.contains("exposure=\"direct\"")),
            "expected exposure advisory: {:?}",
            pi2.advisories
        );
        assert!(
            pi2.advisories.iter().any(|a| a.contains("olem.ts")),
            "expected missing extension advisory: {:?}",
            pi2.advisories
        );
        assert!(
            pi2.advisories
                .iter()
                .any(|a| a.contains("CLAUDE.md") && a.contains("AGENTS.md")),
            "expected dual-rules concatenation advisory: {:?}",
            pi2.advisories
        );
    }
}
