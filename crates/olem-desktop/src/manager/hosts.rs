use super::*;
use serde_json::Value;
use std::collections::BTreeSet;

fn binary_name(command: &str) -> &str {
    command.rsplit(['/', '\\']).next().unwrap_or_default()
}

fn uses_olem(command: &str, args: &[String]) -> bool {
    let command = binary_name(command).to_ascii_lowercase();
    let package = args
        .iter()
        .any(|arg| arg == "@olemer/cli" || arg.starts_with("@olemer/cli@"));
    args.iter().any(|arg| arg == "mcp")
        && (matches!(command.as_str(), "olem" | "olem.exe" | "olem.cmd") || package)
}

#[derive(Deserialize)]
struct Library {
    // Magpie 会把尚未设置的列表写成 null。
    mcp: Option<Vec<Assignment>>,
    projects: Option<Vec<MagpieProject>>,
}

#[derive(Deserialize)]
struct MagpieProject {
    servers: Option<std::collections::BTreeMap<String, Vec<String>>>,
}
#[derive(Default)]
pub(super) struct Assignments {
    global: BTreeSet<String>,
    projects: BTreeSet<String>,
}

impl Assignments {
    pub(super) fn manages(&self, id: &str) -> bool {
        [id, clients::product(id)]
            .iter()
            .any(|&key| self.global.contains(key) || self.projects.contains(key))
    }
}
fn host_id(id: &str) -> String {
    if id == "antigravity" {
        "agy".into()
    } else {
        id.to_owned()
    }
}

#[derive(Deserialize)]
struct Assignment {
    name: String,
    command: Option<String>,
    args: Option<Vec<String>>,
    agents: Option<Vec<String>>,
    #[serde(default)]
    hidden: bool,
}

pub(super) fn magpie_hosts(libraries: &[PathBuf]) -> Result<Assignments> {
    let mut ids = Assignments::default();
    for path in libraries {
        let Some(data) = read(path)? else { continue };
        let library: Library = serde_json::from_slice(&data)
            .with_context(|| format!("请检查 Magpie 资源库 {} 的格式", path.display()))?;
        for entry in library.mcp.into_iter().flatten() {
            if entry.hidden
                || (entry.name != "olem"
                    && !uses_olem(
                        entry.command.as_deref().unwrap_or_default(),
                        entry.args.as_deref().unwrap_or_default(),
                    ))
            {
                continue;
            }
            for id in entry.agents.into_iter().flatten() {
                ids.global.insert(host_id(&id));
            }
            for project in library.projects.iter().flatten() {
                if let Some(agents) = project.servers.as_ref().and_then(|s| s.get(&entry.name)) {
                    ids.projects.extend(agents.iter().map(|id| host_id(id)));
                }
            }
        }
    }
    Ok(ids)
}

pub(super) fn profiles(dir: &Path) -> Result<Vec<PathBuf>> {
    let root = dir.join("profiles");
    let mut result = Vec::new();
    if root.try_exists()? {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with('.') && name != "node_modules" && entry.path().is_dir() {
                result.push(
                    PathBuf::from("profiles")
                        .join(name)
                        .join("cordis.patch.yml"),
                );
            }
        }
    }
    result.sort();
    Ok(result)
}

#[derive(Deserialize)]
struct Server {
    command: String,
    args: Vec<String>,
}

fn dsh_servers(dir: &Path) -> Result<Vec<Server>> {
    let mut servers = Vec::new();
    for profile in profiles(dir)? {
        let path = dir.join(profile);
        let Some(bytes) = read(&path)? else { continue };
        let text = std::str::from_utf8(&bytes)?;
        let Some((_, rest)) = text.split_once(installer::DSH_YAML_BLOCK_START) else {
            ensure!(
                !text.contains("mcp-olem"),
                "{} 中有手动配置的 mcp-olem",
                path.display()
            );
            continue;
        };
        let (block, _) = rest
            .split_once(installer::DSH_YAML_BLOCK_END)
            .context("Olem 配置块缺少结束标记")?;
        let command = block
            .lines()
            .find_map(|s| s.trim().strip_prefix("command: "))
            .context("DSH 配置缺少 command")?;
        let args = block
            .lines()
            .filter_map(|s| s.trim().strip_prefix("- \"")?.strip_suffix('"'))
            .map(String::from)
            .collect();
        servers.push(Server {
            command: serde_json::from_str(command)?,
            args,
        });
    }
    Ok(servers)
}

fn check_agy_plugin(dir: &Path) -> Result<()> {
    if let Some(data) = read(&dir.join("plugin.json"))? {
        let manifest: Value = serde_json::from_slice(&data)?;
        ensure!(
            manifest["name"] == "olem",
            "插件目录已被其他 Antigravity 插件占用"
        );
    }
    if let Some(data) = read(&dir.join("hooks.json"))? {
        let hooks: Value = serde_json::from_slice(&data)?;
        ensure!(
            hooks
                .as_object()
                .is_some_and(|map| map.keys().all(|key| key == "olem-l0-map")),
            "插件目录中包含其他 Antigravity 钩子，已保留原配置"
        );
    }
    Ok(())
}

fn servers(paths: &GlobalHostPaths, id: &str) -> Result<Vec<Server>> {
    let dir = paths.config_dir(id);
    if id == "dsh" {
        return dsh_servers(&dir);
    }
    if id == "codex" {
        let path = dir.join("config.toml");
        let Some(data) = read(&path)? else {
            return Ok(vec![]);
        };
        let raw = std::str::from_utf8(&data)?;
        let doc = raw
            .parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("请检查 {} 的 TOML 格式", path.display()))?;
        if doc
            .get("mcp_servers")
            .and_then(|servers| servers.get("olem"))
            .is_none()
        {
            return Ok(vec![]);
        }
        let (command, args) = installer::codex_toml_extract_olem_cmd_args(raw)
            .context("Codex 中有同名服务，无法识别启动命令")?;
        return Ok(vec![Server { command, args }]);
    }
    let config = match id {
        "claude" => paths.claude_json_path.clone(),
        "pi" => dir.join("mcp.json"),
        "agy" => {
            check_agy_plugin(&dir)?;
            dir.join("mcp_config.json")
        }
        _ => unreachable!(),
    };
    if let Some(data) = read(&config)? {
        let json: Value = serde_json::from_slice(&data)
            .with_context(|| format!("无法读取 {}", config.display()))?;
        if id == "agy" {
            ensure!(
                json["mcpServers"]
                    .as_object()
                    .is_some_and(|s| s.keys().all(|k| k == "olem")),
                "Antigravity 的 Olem 插件目录包含其他 MCP 服务"
            );
        }
        if let Some(entry) = json.pointer("/mcpServers/olem") {
            return Ok(vec![
                serde_json::from_value(entry.clone()).context("同名服务缺少 Olem 命令或参数")?,
            ]);
        }
    }
    if id == "pi" {
        let extension = dir.join("extensions/olem.ts");
        if installer::is_managed_pi_extension(&extension) {
            let code = fs::read_to_string(extension)?;
            let config = code
                .lines()
                .find_map(|s| s.strip_prefix("const CONFIG = ")?.strip_suffix(';'))
                .context("无法识别 Pi 的 Olem 扩展配置")?;
            let value: Value = serde_json::from_str(config)?;
            return Ok(vec![serde_json::from_value(value["server"].clone())?]);
        }
    }
    Ok(vec![])
}

fn settings(paths: &GlobalHostPaths, info: &olem_host::DetectedHostInfo) -> Result<Settings> {
    let dir = paths.config_dir(info.id);
    if let Some(saved) = installer::installation(&dir)? {
        return Ok(Settings {
            mode: saved.mode,
            rules: saved.policy.rules,
            rewrite: saved.policy.rewrite,
        });
    }
    if !info.configured {
        return Ok(Settings::default());
    }
    let mode = match info.configured_mode.as_deref() {
        Some("lite") => OlemMode::Lite,
        _ => OlemMode::Full,
    };
    let rewrite = match info.id {
        "claude" => installer::has_claude_bash_hook(&dir, &paths.claude_json_path)?,
        "pi" => installer::is_managed_pi_extension(&dir.join("extensions/olem.ts")),
        _ => false,
    };
    let standalone =
        matches!(info.id, "claude" | "pi") && !rewrite && info.configured_version.is_none();
    Ok(Settings {
        mode,
        rules: if standalone {
            RulePolicy::Prefer
        } else {
            RulePolicy::Strict
        },
        rewrite,
    })
}

fn check_hooks(paths: &GlobalHostPaths, host: &Host) -> Result<()> {
    let dir = paths.config_dir(host.id);
    if installer::installation(&dir)?.is_none() {
        return Ok(());
    }
    let missing = match host.id {
        "codex" => installer::missing_codex_hooks(&dir)?,
        "claude" => installer::missing_claude_hooks(
            &paths.claude_json_path,
            &dir.join("settings.json"),
            host.settings.rewrite,
        )?,
        "agy" => {
            ensure!(
                dir.join("hooks.json").is_file(),
                "Antigravity 缺少 hooks.json"
            );
            vec![]
        }
        _ => vec![],
    };
    ensure!(missing.is_empty(), "缺少钩子 {}", missing.join(", "));
    Ok(())
}

impl Manager {
    pub(super) fn hosts(&self) -> Result<Vec<Host>> {
        let magpie = magpie_hosts(&self.libraries)?;
        let mut hosts = Vec::new();
        for info in olem_host::detect_host_statuses(&self.paths) {
            let mut host = Host {
                id: info.id,
                name: if info.id == "dsh" {
                    "DeepSeek Harness"
                } else {
                    info.display_name
                },
                detected: info.detected,
                configured: info.configured,
                magpie: magpie.global.contains(info.id),
                magpie_project: false,
                read_only: magpie.global.contains(info.id),
                settings: Settings::default(),
                installation: None,
                olem_version: info.configured_version.clone(),
                command: None,
                issues: Vec::new(),
                conflicts: BTreeMap::new(),
            };
            if host.magpie {
                host.detected = true;
                host.configured = true;
            } else {
                let inspect = || -> Result<(Settings, Vec<Server>)> {
                    Ok((
                        settings(&self.paths, &info)?,
                        servers(&self.paths, host.id)?,
                    ))
                };
                match inspect() {
                    Err(err) => {
                        host.read_only = true;
                        host.issues.push(format!("{err:#}"));
                    }
                    Ok((settings, entries)) => {
                        host.settings = settings;
                        for entry in entries {
                            host.configured = true;
                            host.detected = true;
                            if binary_name(&entry.command)
                                .to_ascii_lowercase()
                                .starts_with("magpie")
                            {
                                host.read_only = true;
                                host.magpie = true;
                            } else if !uses_olem(&entry.command, &entry.args)
                                || !matches!(
                                    binary_name(&entry.command)
                                        .to_ascii_lowercase()
                                        .trim_end_matches(".exe")
                                        .trim_end_matches(".cmd"),
                                    "olem" | "npx" | "npm" | "pnpm" | "bun" | "bunx" | "yarn"
                                )
                                || !entry.args.iter().any(|s| s == "--global")
                                || entry.args.iter().any(|s| s == "--root")
                            {
                                host.read_only = true;
                                host.issues
                                    .push("同名服务未使用全局 Olem 命令，已保留原配置".into());
                            }
                            if let Some(pair) = entry.args.windows(2).find(|arg| arg[0] == "--mode")
                                && pair[1] != settings.mode.as_str()
                                && !(pair[1] == "ultra" && settings.mode == OlemMode::Full)
                            {
                                host.issues.push("启动命令与保存的工具模式不一致".into());
                            }
                            let command = PathBuf::from(entry.command);
                            if command.is_absolute() && !command.is_file() {
                                host.issues
                                    .push(format!("找不到程序 {}", command.display()));
                            }
                            if host
                                .command
                                .as_ref()
                                .is_some_and(|previous| previous != &command)
                            {
                                host.issues.push("多个配置使用了不同的 Olem 程序".into());
                            }
                            host.command = Some(command);
                        }
                        if host.configured
                            && !host.read_only
                            && let Err(err) = check_hooks(&self.paths, &host)
                        {
                            host.issues.push(format!("{err:#}"));
                        }
                    }
                }
            }
            if magpie.projects.contains(host.id) && !host.configured && !host.read_only {
                host.magpie_project = true;
                host.read_only = true;
                host.issues.push(
                    "部分项目已通过 Magpie 分配 Olem。为避免重复接入，保留原有项目分配。".into(),
                );
            }
            hosts.push(host);
        }
        Ok(hosts)
    }

    pub fn health(&self, id: &str) -> Result<Host> {
        let state = self.state()?;
        let host = state
            .hosts
            .into_iter()
            .find(|h| h.id == id)
            .context("未知的编程助手")?;
        Ok(host)
    }
}
