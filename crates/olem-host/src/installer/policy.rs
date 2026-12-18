use super::*;

const FILE: &str = "olem-install.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Installation {
    pub version: String,
    pub mode: OlemMode,
    #[serde(flatten)]
    pub policy: InstallPolicy,
}

impl GlobalHostPaths {
    pub fn config_dir(&self, host: &str) -> PathBuf {
        match host {
            "agy" => self.agy_config_dir.join("plugins/olem"),
            "claude" => self.claude_dir.clone(),
            "codex" => self.codex_dir.clone(),
            "dsh" => self.dsh_dir.clone(),
            "pi" => self.pi_agent_dir.clone(),
            _ => unreachable!("unknown host {host}"),
        }
    }
}

pub fn workspace_config_dir(root: &Path, host: &str) -> PathBuf {
    match host {
        "agy" => root.join(".agents/plugins/olem"),
        _ => root.join(format!(".{host}")),
    }
}

pub fn installation(dir: &Path) -> Result<Option<Installation>> {
    let path = dir.join(FILE);
    match fs::read(&path) {
        Ok(data) => serde_json::from_slice(&data)
            .map(Some)
            .with_context(|| format!("invalid installation settings in {}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

pub fn effective_installation(root: &Path, host: &str) -> Result<Option<(Installation, bool)>> {
    if let Some(local) = installation(&workspace_config_dir(root, host))? {
        return Ok(Some((local, false)));
    }
    Ok(installation(&GlobalHostPaths::from_env()?.config_dir(host))?.map(|g| (g, true)))
}

pub fn workflow(host: &str, mode: OlemMode, rules: RulePolicy, global: bool) -> String {
    match rules {
        RulePolicy::Off => String::new(),
        RulePolicy::Prefer => {
            let cwd = if global {
                " Pass cwd for the current workspace."
            } else {
                ""
            };
            format!(
                "Prefer Olem for code search, editing and isolated verification when suitable.{cwd} Follow project instructions. Use native tools, inspect the diff and run independent checks whenever needed."
            )
        }
        RulePolicy::Strict => {
            let block = match host {
                "codex" => codex_managed_rules_scoped(mode, global),
                "claude" => claude_managed_rules_scoped(mode, global),
                "dsh" => dsh_managed_rules_scoped(mode, global),
                "pi" => pi_managed_rules_scoped(mode, global),
                "agy" => agy_managed_rules_scoped(mode, global),
                _ => unreachable!(),
            };
            block
                .trim_start_matches(CLAUDE_BLOCK_START)
                .trim_end_matches(CLAUDE_BLOCK_END)
                .trim()
                .to_owned()
        }
    }
}

pub(super) fn save_installation(
    tx: &mut ConfigTransaction,
    dir: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry: bool,
) -> Result<FilePlanAction> {
    let settings = Installation {
        version: env!("CARGO_PKG_VERSION").into(),
        mode,
        policy,
    };
    let file = ConfigFile::read(dir.join(FILE))?;
    let content = format!("{}\n", serde_json::to_string_pretty(&settings)?);
    let path = file.path.clone();
    if file.text()? != Some(&content) {
        tx.write_managed(file, content);
    }
    Ok(plan(
        path,
        format!(
            "save installation (mode={}, rules={}, rewrite={})",
            mode.as_str(),
            policy.rules.as_str(),
            policy.rewrite
        ),
        dry,
    ))
}

pub(super) fn remove_installation(dir: &Path, dry_run: bool) -> Result<Option<FilePlanAction>> {
    let path = dir.join(FILE);
    if !path.try_exists()? {
        return Ok(None);
    }
    if !dry_run {
        fs::remove_file(&path)?;
    }
    Ok(Some(plan(
        path,
        "remove Olem installation preferences",
        dry_run,
    )))
}

pub(super) fn owns_legacy_rules(text: &str, host: &str) -> bool {
    managed_heading(text).is_some_and(|h| match host {
        "codex" => h.contains("(Codex,"),
        "dsh" => h.contains("(DeepSeek Harness,"),
        "pi" => h.contains("(Pi,"),
        "claude" => h.starts_with("## Olem Workflow (mode="),
        "agy" => h.contains("(Antigravity,"),
        _ => false,
    })
}

pub(super) fn retire_rules(
    tx: &mut ConfigTransaction,
    path: PathBuf,
    host: &str,
    dry: bool,
) -> Result<Option<FilePlanAction>> {
    let file = ConfigFile::read(path.clone())?;
    let Some(text) = file.text()? else {
        return Ok(None);
    };
    if !owns_legacy_rules(text, host) {
        return Ok(None);
    }
    let stripped = remove_delimited_block(text, CLAUDE_BLOCK_START, CLAUDE_BLOCK_END, false);
    if stripped.is_empty() && host == "pi" && path.ends_with("APPEND_SYSTEM.md") {
        tx.delete(file)?;
    } else {
        tx.write(file, stripped)?;
    }
    Ok(Some(plan(
        path,
        format!("remove legacy {host} workflow block"),
        dry,
    )))
}

pub(super) fn managed_skill(text: &str) -> bool {
    text.lines().any(|line| {
        line.starts_with("# Olem Skill (mode=") || line.starts_with("# Olem CLI Fallback (mode=")
    })
}

pub(super) fn remove_skill(dir: &Path, dry: bool) -> Result<Option<FilePlanAction>> {
    let path = dir.join("SKILL.md");
    if dir.is_symlink() || !path.try_exists()? || !managed_skill(&fs::read_to_string(&path)?) {
        return Ok(None);
    }
    if !dry {
        fs::remove_file(&path)?;
        if fs::read_dir(dir)?.next().is_none() {
            fs::remove_dir(dir)?;
        }
    }
    Ok(Some(plan(path, "remove managed Olem skill", dry)))
}

pub(super) fn plan_skill(
    tx: &mut ConfigTransaction,
    path: PathBuf,
    mode: OlemMode,
    policy: InstallPolicy,
    dsh: bool,
    dry: bool,
) -> Result<Option<FilePlanAction>> {
    let file = ConfigFile::read(path.clone())?;
    if let Some(text) = file.text()? {
        if !managed_skill(text) {
            return Ok(None);
        }
    } else if policy.rules != RulePolicy::Strict {
        return Ok(None);
    }
    if policy.rules == RulePolicy::Strict {
        tx.write(file, skill_md(mode, dsh))?;
    } else {
        tx.delete(file)?;
    }
    Ok(Some(plan(path, "update Olem CLI fallback skill", dry)))
}

// v0.1.12 used a shared markdown block. Another host may have replaced it.
// Recover the mode from the executable configuration when upgrading that installation.
pub(super) fn apply_installation_metadata(
    info: &mut DetectedHostInfo,
    dir: &Path,
    claude_json: &Path,
    global: bool,
) {
    if !info.configured {
        return;
    }
    match installation(dir) {
        Ok(Some(saved)) => {
            info.configured_version = Some(saved.version);
            info.configured_mode = Some(saved.mode.as_str().into());
        }
        Ok(None) => {
            if let Some(mode) = legacy_mode(info.id, dir, claude_json, global) {
                info.configured_mode = Some(mode);
            }
        }
        Err(error) => eprintln!("olem: {error:#}"),
    }
}

fn legacy_mode(host: &str, dir: &Path, claude_json: &Path, global: bool) -> Option<String> {
    let args: Vec<String> = match host {
        "codex" => {
            codex_toml_extract_olem_cmd_args(&fs::read_to_string(dir.join("config.toml")).ok()?)?.1
        }
        "dsh" => {
            let from_patch = |path| {
                let text = fs::read_to_string(path).ok()?;
                let block = text
                    .split_once(DSH_YAML_BLOCK_START)?
                    .1
                    .split_once(DSH_YAML_BLOCK_END)?
                    .0;
                Some(
                    block
                        .lines()
                        .filter_map(|line| line.trim().strip_prefix("- "))
                        .map(|a| a.trim_matches('"').to_owned())
                        .collect(),
                )
            };
            if global {
                let profiles = dir.join("profiles");
                collect_dsh_profiles(&profiles, None)
                    .into_iter()
                    .find_map(|p| from_patch(profiles.join(p).join("cordis.patch.yml")))?
            } else {
                from_patch(dir.join("olem.patch.yml"))?
            }
        }
        _ => {
            let path = match host {
                "claude" => claude_json.to_owned(),
                "pi" => dir.join("mcp.json"),
                "agy" => dir.join("mcp_config.json"),
                _ => unreachable!(),
            };
            let obj: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
            serde_json::from_value(obj["mcpServers"]["olem"]["args"].clone()).ok()?
        }
    };
    args.windows(2)
        .find(|a| a[0] == "--mode" && matches!(a[1].as_str(), "lite" | "full" | "ultra"))
        .map(|a| a[1].clone())
}
