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

fn codex_prefer_workflow(mode: OlemMode, global: bool) -> String {
    let cwd = if global {
        " Set `cwd` to the absolute workspace root on each call."
    } else {
        ""
    };
    let extra = match mode {
        OlemMode::Lite => "",
        OlemMode::Full => {
            "\n- Use `olem_impact` before changing shared signatures or schemas and `olem_code_mode` for scripted queries (synchronous TypeScript)."
        }
    };
    format!(
        r#"Prefer Olem MCP tools over shell commands for supported repository work. Call listed tools directly. For deferred tools, use the host's tool search first.{cwd}
- Start searches (`rg`), file reads (`cat`, `sed`) and Git inspection (`git diff`) with `olem_explore`. Batch `queries` (use `kind:"git"` for Git) and `read_files`.
- Prefer `olem_apply` over `apply_patch`. Group related changes in `edits` and include the file's latest `rev` on each line-range edit.
- Run tests and lint with `olem_verify`. Use `commands` only for independent checks like `cargo test` or `pytest`.{extra}
Follow project instructions. Use native tools for independent checks or when Olem is unavailable or unsuitable."#
    )
}

pub fn workflow(host: &str, mode: OlemMode, rules: RulePolicy, global: bool) -> String {
    let mut guidance = match (host, rules) {
        (_, RulePolicy::Off) => return String::new(),
        ("agy", _) => agy_workflow(mode, rules, global),
        ("claude" | "pi" | "dsh", _) => namespaced_workflow(host, mode, rules, global),
        ("codex", RulePolicy::Prefer) => codex_prefer_workflow(mode, global),
        ("codex", RulePolicy::Strict) => codex_strict_workflow(mode, global),
        _ => unreachable!("unknown host {host}"),
    };
    guidance.push_str("\nUse `rules:true` only for trusted `olem.verify.json`. ");
    guidance.push_str(VERIFY_GUIDANCE);
    guidance
}

impl HostPlan {
    pub(super) fn save_installation(&mut self, dir: &Path, policy: InstallPolicy) -> Result<()> {
        let mode = self.report.mode;
        let settings = Installation {
            version: env!("CARGO_PKG_VERSION").into(),
            mode,
            policy,
        };
        let file = ConfigFile::read(dir.join(FILE))?;
        let content = format!("{}\n", serde_json::to_string_pretty(&settings)?);
        self.record(
            file.path.clone(),
            format!(
                "save installation (mode={}, rules={}, rewrite={})",
                mode.as_str(),
                policy.rules.as_str(),
                policy.rewrite
            ),
        );
        if file.text()? != Some(&content) {
            self.files.replace_managed(file, Some(content));
        }
        Ok(())
    }

    pub(super) fn remove_installation(&mut self, dir: &Path) -> Result<()> {
        self.remove(
            ConfigFile::read(dir.join(FILE))?,
            "remove Olem installation preferences",
        );
        Ok(())
    }

    pub(super) fn remove_rules(
        &mut self,
        path: PathBuf,
        uninstall_action: Option<&str>,
    ) -> Result<()> {
        let file = ConfigFile::read(path)?;
        let host = self.report.host.as_str();
        let current = file.marked(RULE_MARKERS)?;
        if !current
            .heading()
            .is_some_and(|heading| owns_heading(heading, host))
        {
            return Ok(());
        }
        let stripped = current.remove();
        let delete =
            stripped.is_empty() && (file.path.ends_with("APPEND_SYSTEM.md") || host == "agy");
        let action = uninstall_action.map_or_else(
            || format!("remove legacy {host} workflow block"),
            str::to_owned,
        );
        if delete && uninstall_action.is_some() {
            self.remove(file, &action);
        } else if delete {
            self.record(file.path.clone(), action);
            self.files.delete(file)?;
        } else {
            self.write(file, stripped, action)?;
        }
        Ok(())
    }

    pub(super) fn remove_skill(&mut self, dir: PathBuf, legacy: bool) -> Result<()> {
        let file = if dir.is_symlink() {
            None
        } else {
            let file = ConfigFile::read(dir.join("SKILL.md"))?;
            file.text()?.is_some_and(managed_skill).then_some(file)
        };
        let Some(file) = file else {
            if legacy && (dir.is_symlink() || dir.try_exists()?) {
                self.report
                    .warnings
                    .push(format!("Preserved unrecognized skill at {}", dir.display()));
            }
            return Ok(());
        };
        let action = if legacy {
            "remove legacy repo-level Olem skill"
        } else {
            "remove managed Olem skill"
        };
        // A shared legacy directory keeps the usual backup. Never rename or
        // recursively remove a directory another process may still write to.
        if legacy
            && fs::read_dir(&dir)?
                .take(2)
                .collect::<std::io::Result<Vec<_>>>()?
                .len()
                > 1
        {
            self.record(file.path.clone(), action);
            self.files.delete(file)?;
        } else {
            self.remove(file, action);
            self.prune.push(dir);
        }
        Ok(())
    }

    pub(super) fn save_skill(&mut self, dir: &Path, rules: RulePolicy) -> Result<()> {
        let file = ConfigFile::read(dir.join("skills/olem/SKILL.md"))?;
        match file.text()? {
            Some(text) if !managed_skill(text) => return Ok(()),
            None if rules != RulePolicy::Strict => return Ok(()),
            _ => {}
        }
        self.record(file.path.clone(), "update Olem CLI fallback skill");
        if rules == RulePolicy::Strict {
            self.files
                .write(file, skill_md(self.report.mode, self.report.host == "dsh"))
        } else {
            self.files.delete(file)
        }
    }
}

pub(super) fn owns_heading(h: &str, host: &str) -> bool {
    match host {
        "codex" => h.contains("(Codex,"),
        "dsh" => h.contains("(DeepSeek Harness,"),
        "pi" => h.contains("(Pi,"),
        "claude" => h.starts_with("## Olem Workflow (mode="),
        "agy" => h.contains("(Antigravity,"),
        _ => false,
    }
}

pub(super) fn managed_skill(text: &str) -> bool {
    text.lines().any(|line| {
        line.starts_with("# Olem Skill (mode=") || line.starts_with("# Olem CLI Fallback (mode=")
    })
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
                let block = MarkedBlock::parse(&text, PROFILE_MARKERS).ok()?.body;
                if block.is_empty() {
                    return None;
                }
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
                detected_dsh_profiles(&profiles)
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
        .filter(|a| a[0] == "--mode")
        .find_map(|a| installed_mode(&a[1]))
        .map(str::to_owned)
}
