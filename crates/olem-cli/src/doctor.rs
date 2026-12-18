use anyhow::Result;
use olem_host::{
    ConflictSeverity, DaemonClient, DetectedConflict, GlobalHostPaths, detect_installed_hosts,
    extract_managed_block_version, find_olem_in_path, scan_host_conflicts,
    tool_definitions_for_mode, tool_definitions_with_options, tool_definitions_with_sidecar,
};
use olem_proto::{DAEMON_PROTOCOL_VERSION, DaemonRequest, DaemonResponse, OlemMode, discover_repo};
use serde::Serialize;
use serde_json::Value;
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
pub struct HostHealth {
    pub host: String,
    pub detected: bool,
    pub global_configured: bool,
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
    pub repository: RepoDaemonHealth,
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
    let lite = tool_definitions_for_mode(OlemMode::Lite);
    let full = tool_definitions_for_mode(OlemMode::Full);
    let full_sc = tool_definitions_with_sidecar(OlemMode::Full, true);
    let global_full_sc = tool_definitions_with_options(OlemMode::Full, true, true);

    let lite_bytes = serde_json::to_string(&lite).map(|s| s.len()).unwrap_or(0);
    let full_bytes = serde_json::to_string(&full).map(|s| s.len()).unwrap_or(0);
    let full_sidecar_bytes = serde_json::to_string(&full_sc)
        .map(|s| s.len())
        .unwrap_or(0);
    let global_full_sidecar_bytes = serde_json::to_string(&global_full_sc)
        .map(|s| s.len())
        .unwrap_or(0);
    let array_items_valid = full
        .iter()
        .chain(full_sc.iter())
        .chain(global_full_sc.iter())
        .all(|t| check_arrays_have_items(&t.schema_as_json_value()));
    let max_budget_bytes = 2700;
    let passed = full_bytes > 0
        && full_bytes <= max_budget_bytes
        && full_sidecar_bytes <= max_budget_bytes
        && global_full_sidecar_bytes <= max_budget_bytes
        && array_items_valid;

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

fn shared_rules_version(ws: &Path, global: &Path, host: &str) -> Option<String> {
    [ws, global].into_iter().find_map(|dir| {
        let text = fs::read_to_string(dir.join("AGENTS.md")).ok()?;
        olem_host::installer::managed_version_for_host(&text, host)
    })
}

fn json_has_olem_mcp(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("mcpServers")?.get("olem").cloned())
        .is_some()
}

fn pi_mcp_exposure(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| {
            v.get("mcpServers")?
                .get("olem")?
                .get("exposure")?
                .as_str()
                .map(str::to_string)
        })
}

fn toml_has_olem_mcp(path: &Path) -> bool {
    olem_host::codex_config_has_olem(path)
}

fn dsh_has_olem_patch(dsh_dir: &Path) -> bool {
    let profiles_dir = dsh_dir.join("profiles");
    if let Ok(entries) = fs::read_dir(profiles_dir) {
        for entry in entries.flatten() {
            if !entry.path().is_dir() {
                continue;
            }
            if !entry
                .file_name()
                .to_str()
                .is_some_and(|n| !n.starts_with('.') && n != "node_modules")
            {
                continue;
            }
            let patch = entry.path().join("cordis.patch.yml");
            if fs::read_to_string(&patch)
                .ok()
                .is_some_and(|s| s.contains("mcp-olem"))
            {
                return true;
            }
        }
    }
    false
}

pub async fn run_doctor(root: &Path, gpaths: Option<GlobalHostPaths>) -> Result<DoctorReport> {
    let cur_ver = env!("CARGO_PKG_VERSION").to_string();
    let current_exe = std::env::current_exe().ok();
    let path_exe = find_olem_in_path();
    let in_path = path_exe.is_some();
    let schema = inspect_schema_health();

    let gp = match gpaths {
        Some(p) => p,
        None => GlobalHostPaths::from_env()?,
    };
    let detected_set = detect_installed_hosts(&gp);
    let repo = discover_repo(root);
    let ws = &repo.worktree_root;
    let all_conflicts = scan_host_conflicts(&gp, ws);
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

    let mut settings_healthy = true;
    let mut settings = |host: &str, workspace: bool, legacy: Option<String>| {
        let mut advisories = Vec::new();
        let mut version = legacy;
        let mut policy = None;
        for (local, dir, repair) in [
            (
                true,
                olem_host::installer::workspace_config_dir(ws, host),
                "install",
            ),
            (false, gp.config_dir(host), "setup"),
        ] {
            match olem_host::installer::installation(&dir) {
                Ok(Some(saved)) if local == workspace => {
                    version = Some(saved.version);
                    policy = Some(saved.policy);
                }
                Ok(_) => {}
                Err(err) => {
                    settings_healthy = false;
                    advisories.push(format!(
                        "Cannot read {host} preferences: {err:#}. Review your options and run `olem {repair} --host {host}`."
                    ));
                }
            }
        }
        let current = version.as_deref().is_none_or(|v| v == cur_ver);
        (version, policy, current, advisories)
    };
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

    // 1. Google Antigravity
    {
        let global_dir = gp.agy_config_dir.join("plugins").join("olem");
        let ws_dir = ws.join(".agents").join("plugins").join("olem");
        let global_cfg = global_dir.join("plugin.json").is_file()
            && json_has_olem_mcp(&global_dir.join("mcp_config.json"));
        let ws_cfg = ws_dir.join("plugin.json").is_file()
            && json_has_olem_mcp(&ws_dir.join("mcp_config.json"));
        let rver = read_rules_version(&[
            ws_dir.join("rules").join("AGENTS.md"),
            global_dir.join("rules").join("AGENTS.md"),
        ]);
        let (rver, policy, up_to_date, mut advisories) = settings("agy", ws_cfg, rver);
        if !up_to_date {
            advisories.push(format!(
                "Managed Antigravity rules version ({}) differs from binary v{}; run `olem setup` to refresh.",
                rver.as_deref().unwrap_or("legacy"),
                cur_ver
            ));
        }
        let is_detected = detected_set.contains(&"agy") || global_cfg || ws_cfg;
        let conflicts = if is_detected {
            collect_host_conflicts("agy", &mut advisories)
        } else {
            Vec::new()
        };
        hosts.push(HostHealth {
            host: "agy".to_string(),
            detected: is_detected,
            global_configured: global_cfg,
            workspace_configured: ws_cfg,
            policy,
            rules_version: rver,
            rules_up_to_date: up_to_date,
            conflicts,
            advisories,
        });
    }

    let mut hooks_healthy = true;
    // 2. Claude Code
    {
        let global_cfg = json_has_olem_mcp(&gp.claude_json_path);
        let ws_cfg = json_has_olem_mcp(&ws.join(".mcp.json"));
        let rver = read_rules_version(&[ws.join("CLAUDE.md"), gp.claude_dir.join("CLAUDE.md")]);
        let (rver, policy, up_to_date, mut advisories) = settings("claude", ws_cfg, rver);
        for (configured, scope, mcp, settings, repair) in [
            (
                global_cfg,
                "global",
                gp.claude_json_path.clone(),
                gp.claude_dir.join("settings.json"),
                "setup",
            ),
            (
                ws_cfg,
                "workspace",
                ws.join(".mcp.json"),
                ws.join(".claude/settings.local.json"),
                "install",
            ),
        ] {
            if !configured {
                continue;
            }
            match olem_host::installer::has_claude_clear_hook(&mcp, &settings) {
                Ok(true) => continue,
                Ok(false) => advisories.push(format!(
                    "Claude {scope} is missing the Olem SessionEnd hook for /clear in '{}'. Run `olem {repair} --host claude` and restart Claude Code to avoid stale cache hits.",
                    settings.display()
                )),
                Err(err) => advisories.push(format!("Cannot check Claude {scope} hooks: {err:#}")),
            }
            hooks_healthy = false;
        }
        if !up_to_date {
            advisories.push(format!(
                "Managed Claude rules version ({}) differs from binary v{}; run `olem setup` to refresh.",
                rver.as_deref().unwrap_or("legacy"),
                cur_ver
            ));
        }
        let is_detected = detected_set.contains(&"claude") || global_cfg || ws_cfg;
        let conflicts = if is_detected {
            collect_host_conflicts("claude", &mut advisories)
        } else {
            Vec::new()
        };
        hosts.push(HostHealth {
            host: "claude".to_string(),
            detected: is_detected,
            global_configured: global_cfg,
            workspace_configured: ws_cfg,
            policy,
            rules_version: rver,
            rules_up_to_date: up_to_date,
            conflicts,
            advisories,
        });
    }

    // 3. Codex CLI
    {
        let ws_dir = ws.join(".codex");
        let global_cfg = toml_has_olem_mcp(&gp.codex_dir.join("config.toml"));
        let ws_cfg = toml_has_olem_mcp(&ws_dir.join("config.toml"));
        let rver = shared_rules_version(ws, &gp.codex_dir, "codex");
        let (rver, policy, up_to_date, mut advisories) = settings("codex", ws_cfg, rver);
        for (configured, scope, dir, repair) in [
            (
                global_cfg,
                "global",
                &gp.codex_dir,
                "olem setup --host codex",
            ),
            (ws_cfg, "workspace", &ws_dir, "olem install --host codex"),
        ] {
            if !configured {
                continue;
            }
            match olem_host::installer::missing_codex_hooks(dir) {
                Ok(missing) if missing.is_empty() => continue,
                Ok(missing) => advisories.push(format!(
                    "Codex {scope} is missing Olem hooks ({}) in '{}'. Run `{repair}` and review them in /hooks.",
                    missing.join(", "), dir.display()
                )),
                Err(err) => advisories.push(format!("Cannot check Codex {scope} hooks: {err:#}")),
            }
            hooks_healthy = false;
        }
        if !up_to_date {
            advisories.push(format!(
                "Managed Codex rules version ({}) differs from binary v{}; run `olem setup` to refresh.",
                rver.as_deref().unwrap_or("legacy"),
                cur_ver
            ));
        }
        let is_detected = detected_set.contains(&"codex") || global_cfg || ws_cfg;
        let conflicts = if is_detected {
            collect_host_conflicts("codex", &mut advisories)
        } else {
            Vec::new()
        };
        hosts.push(HostHealth {
            host: "codex".to_string(),
            detected: is_detected,
            global_configured: global_cfg,
            workspace_configured: ws_cfg,
            policy,
            rules_version: rver,
            rules_up_to_date: up_to_date,
            conflicts,
            advisories,
        });
    }

    // 4. DeepSeek Harness (dsh)
    {
        let global_cfg = dsh_has_olem_patch(&gp.dsh_dir);
        let ws_cfg = fs::read_to_string(ws.join(".dsh").join("olem.patch.yml"))
            .ok()
            .is_some_and(|s| s.contains("mcp-olem"));
        let rver = shared_rules_version(ws, &gp.dsh_dir, "dsh");
        let (rver, policy, up_to_date, mut advisories) = settings("dsh", ws_cfg, rver);
        if !up_to_date {
            advisories.push(format!(
                "Managed DSH rules version ({}) differs from binary v{}; run `olem setup` to refresh.",
                rver.as_deref().unwrap_or("legacy"),
                cur_ver
            ));
        }
        let is_detected = detected_set.contains(&"dsh") || global_cfg || ws_cfg;
        let conflicts = if is_detected {
            collect_host_conflicts("dsh", &mut advisories)
        } else {
            Vec::new()
        };
        hosts.push(HostHealth {
            host: "dsh".to_string(),
            detected: is_detected,
            global_configured: global_cfg,
            workspace_configured: ws_cfg,
            policy,
            rules_version: rver,
            rules_up_to_date: up_to_date,
            conflicts,
            advisories,
        });
    }

    // 5. Pi Coding Agent
    {
        let global_mcp = gp.pi_agent_dir.join("mcp.json");
        let ws_mcp = ws.join(".pi").join("mcp.json");
        let global_ext = olem_host::installer::is_managed_pi_extension(
            &gp.pi_agent_dir.join("extensions/olem.ts"),
        );
        let ws_ext =
            olem_host::installer::is_managed_pi_extension(&ws.join(".pi/extensions/olem.ts"));
        let global_static = json_has_olem_mcp(&global_mcp);
        let local_static = json_has_olem_mcp(&ws_mcp);
        let global_cfg = global_ext || global_static;
        let ws_cfg = ws_ext || local_static;
        let rver = read_rules_version(&[
            ws.join(".pi").join("APPEND_SYSTEM.md"),
            gp.pi_agent_dir.join("AGENTS.md"),
        ]);
        let (rver, policy, up_to_date, mut advisories) = settings("pi", ws_cfg, rver);
        if !up_to_date {
            advisories.push(format!(
                "Managed Pi rules version ({}) differs from binary v{}; run `olem setup --host pi` to refresh.",
                rver.as_deref().unwrap_or("legacy"),
                cur_ver
            ));
        }
        if (global_ext || ws_ext) && (global_static || local_static) {
            advisories.push("A static mcpServers.olem overrides Pi session binding. Inspect the custom registration in mcp.json.".to_owned());
        }
        if global_static && pi_mcp_exposure(&global_mcp).as_deref() != Some("direct") {
            advisories.push(format!(
                "Pi '{}' mcpServers.olem is not set to exposure=\"direct\" (Pi 1.0 defaults to codemode sandbox); run `olem setup --host pi` so Olem tools are exposed directly.",
                global_mcp.display()
            ));
        }
        if local_static && pi_mcp_exposure(&ws_mcp).as_deref() != Some("direct") {
            advisories.push(format!(
                "Pi '{}' mcpServers.olem is not set to exposure=\"direct\"; re-run `olem install --host pi`.",
                ws_mcp.display()
            ));
        }
        for (configured, managed, dir) in [
            (global_cfg, global_ext, &gp.pi_agent_dir),
            (ws_cfg, ws_ext, &ws.join(".pi")),
        ] {
            if configured && !managed {
                advisories.push(format!("Pi has a static Olem server without a managed extension at {}. Session hooks and per-session registration are unavailable in this scope.",dir.join("extensions/olem.ts").display()));
            }
        }
        if ws_cfg {
            advisories.push(
                "Pi workspace config (.pi/extensions/olem.ts) requires Project Trust in Pi (approve the directory or run `pi -a`)."
                    .to_string(),
            );
        }
        let is_detected = detected_set.contains(&"pi") || global_cfg || ws_cfg;
        if is_detected {
            let has_root_claude = read_rules_version(&[ws.join("CLAUDE.md")]).is_some();
            let has_root_agents = read_rules_version(&[ws.join("AGENTS.md")]).is_some();
            if has_root_claude && has_root_agents {
                advisories.push(
                    "Workspace has Olem managed blocks in both CLAUDE.md and AGENTS.md; Pi loads and concatenates both files, which may duplicate or mix host-specific tool syntax."
                        .to_string(),
                );
            }
        }
        let conflicts = if is_detected {
            collect_host_conflicts("pi", &mut advisories)
        } else {
            Vec::new()
        };
        hosts.push(HostHealth {
            host: "pi".to_string(),
            detected: is_detected,
            global_configured: global_cfg,
            workspace_configured: ws_cfg,
            policy,
            rules_version: rver,
            rules_up_to_date: up_to_date,
            conflicts,
            advisories,
        });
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

    let sock = repo.socket_path();
    let probe_res = match DaemonClient::send(&sock, &DaemonRequest::Ping).await {
        Ok(resp) => Some(resp),
        Err(_) => DaemonClient::probe_legacy_daemon(&repo).await,
    };
    let (daemon_running, daemon_pid, daemon_version, daemon_protocol_version, daemon_up_to_date) =
        match probe_res {
            Some(DaemonResponse::Pong {
                pid,
                version,
                protocol_version,
                ..
            }) => {
                let matches = version == cur_ver && protocol_version == DAEMON_PROTOCOL_VERSION;
                if !matches {
                    recommendations.push(format!(
                        "Running daemon (v{}, proto={}) differs from binary (v{}, proto={}); it will auto-retire on the next MCP session or via `olem stop`.",
                        version, protocol_version, cur_ver, DAEMON_PROTOCOL_VERSION
                    ));
                }
                (
                    true,
                    Some(pid),
                    Some(version),
                    Some(protocol_version),
                    matches,
                )
            }
            _ => (false, None, None, None, true),
        };

    if olem_verify::dap::macos_developer_mode_enabled() == Some(false)
        && repo.worktree_root.join("Cargo.toml").is_file()
    {
        recommendations.push(
            "macOS developer mode is disabled, so olem_verify falls back to static backtraces for failing Rust tests. Enable live stack-frame capture once with `sudo DevToolsSecurity -enable`.".to_string(),
        );
    }

    let _ = olem_proto::gc_stale_non_git_workspaces(256, 30 * 86_400);

    let healthy = schema.passed
        && settings_healthy
        && hosts.iter().all(|h| h.rules_up_to_date)
        && hooks_healthy
        && daemon_up_to_date;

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
        repository: RepoDaemonHealth {
            is_git_repo: repo.is_git_repo,
            worktree_root: repo.worktree_root,
            daemon_running,
            daemon_pid,
            daemon_version,
            daemon_protocol_version,
            daemon_up_to_date,
        },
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
        out.push_str(&format!("  - {:<7}: {status}\n", h.host));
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

    out.push_str("\nRepository & Daemon:\n");
    out.push_str(&format!(
        "  - root  : {} (git={})\n",
        r.repository.worktree_root.display(),
        r.repository.is_git_repo
    ));
    if r.repository.daemon_running {
        out.push_str(&format!(
            "  - daemon: running (pid={}, v{}, proto={})\n",
            r.repository.daemon_pid.unwrap_or(0),
            r.repository.daemon_version.as_deref().unwrap_or("?"),
            r.repository.daemon_protocol_version.unwrap_or(0)
        ));
    } else {
        out.push_str("  - daemon: idle (spawns on demand)\n");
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
        let session = r#"[[hooks.SessionStart]]
[[hooks.SessionStart.hooks]]
type = "command"
command = "olem hook session-start --host codex"
"#;
        fs::write(local.join("config.toml"), format!("{mcp}{session}")).unwrap();
        let report = run_doctor(&ws, Some(gp.clone())).await.unwrap();
        let codex = report.hosts.iter().find(|h| h.host == "codex").unwrap();
        assert!(codex.global_configured && codex.workspace_configured);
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
        fs::write(hooks, "{invalid").unwrap();
        let report = run_doctor(&ws, Some(gp)).await.unwrap();
        assert!(!report.healthy);
        assert!(render_doctor_terminal(&report).contains("hooks.json"));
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
