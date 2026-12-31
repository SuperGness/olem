//! Refresh only an existing Olem installation, without staging or switching binaries.
use super::*;

pub const HOSTS: [HostKind; 5] = [
    HostKind::Claude,
    HostKind::Codex,
    HostKind::Agy,
    HostKind::Dsh,
    HostKind::Pi,
];

#[derive(Deserialize)]
struct Server {
    command: String,
    args: Vec<String>,
}

impl Server {
    fn root(&self) -> Option<&str> {
        self.args
            .windows(2)
            .find(|a| a[0] == "--root")
            .map(|a| a[1].as_str())
    }

    fn mode(&self) -> Option<&str> {
        self.args
            .windows(2)
            .find(|a| a[0] == "--mode")
            .map(|a| a[1].as_str())
    }

    fn matches(&self, host: HostKind, global: bool) -> bool {
        self.args.first().is_some_and(|s| s == "mcp")
            && self.args.iter().any(|a| a == "--global") == global
            && self.root().is_none() == global
            && self
                .args
                .windows(2)
                .filter(|a| a[0] == "--host")
                .all(|a| a[1] == host.as_str())
    }
}

fn homebrew_prefix(path: &Path) -> Option<&Path> {
    let formula = path.parent()?.parent()?.parent()?;
    if formula.ends_with("Cellar/olem") && path.ends_with("bin/olem") {
        return formula.parent()?.parent();
    }
    None
}

// Older npm installs saved the launcher, while current_exe points at the native package.
fn npm_launcher_for(launcher: &Path, binary: &Path) -> bool {
    let launcher = olem_proto::normalize_canon_path(launcher);
    let Some(dir) = launcher.parent() else {
        return false;
    };
    let root = if launcher.ends_with("@olemer/cli/bin/olem.cjs") {
        dir.parent().unwrap().to_owned()
    } else if cfg!(windows) && launcher.ends_with("olem.cmd") {
        dir.join("node_modules/@olemer/cli")
    } else {
        return false;
    };
    let Some(bin) = binary.parent() else {
        return false;
    };
    if bin == root.join("vendor") {
        return true;
    }
    let Some(package) = bin.parent() else {
        return false;
    };
    bin.ends_with("bin")
        && package
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("cli-"))
        && (package.parent() == root.parent()
            || package.parent() == Some(&root.join("node_modules/@olemer")))
}

// A temporary launcher installs a regular file, not a link. Only accept that
// specific destination and compare the actual bytes before migrating it.
fn staged_copy(paths: &GlobalHostPaths, command: &Path, binary: &Path) -> Result<bool> {
    use std::io::Read;
    if !olem_proto::paths_eq_platform(command, &paths.staged_binary())
        || (!is_ephemeral_exec_path(binary) && find_olem_in_path().is_some())
        || !command.try_exists()?
    {
        return Ok(false);
    }
    let installed = command.symlink_metadata()?;
    if !installed.is_file() || installed.len() != binary.metadata()?.len() {
        return Ok(false);
    }
    let mut source = fs::File::open(binary)?;
    let mut copy = fs::File::open(command)?;
    let (mut a, mut b) = ([0; 32768], [0; 32768]);
    while let n @ 1.. = source.read(&mut a)? {
        match copy.read_exact(&mut b[..n]) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(err) => return Err(err.into()),
        }
        if a[..n] != b[..n] {
            return Ok(false);
        }
    }
    Ok(copy.read(&mut b[..1])? == 0
        && source.metadata()?.len() == installed.len()
        && copy.metadata()?.len() == installed.len())
}

// Keep the configured launcher when the host still uses this installation.
pub fn matching_command(
    paths: &GlobalHostPaths,
    command: &Path,
    binary: &Path,
) -> Result<Option<PathBuf>> {
    let resolved;
    let candidate = if command.is_relative() {
        if !matches!(command.to_str(), Some("olem" | "olem.exe" | "olem.cmd")) {
            return Ok(None);
        }
        let Some(path) = find_executable_in_path("olem") else {
            return Ok(None);
        };
        resolved = path;
        &resolved
    } else {
        command
    };
    // Homebrew can keep the old keg until after post_install runs.
    if let Some(prefix) = homebrew_prefix(binary)
        && homebrew_prefix(command) == Some(prefix)
    {
        return Ok(Some(prefix.join("bin/olem")));
    }
    if same_canonical_file(candidate, binary)
        || npm_launcher_for(candidate, binary)
        || staged_copy(paths, candidate, binary)
            .with_context(|| format!("compare staged Olem binary {}", candidate.display()))?
    {
        return Ok(Some(command.to_owned()));
    }
    if command.is_relative()
        || !matches!(
            command.file_name().and_then(|s| s.to_str()),
            Some("olem" | "olem.exe" | "olem.cmd")
        )
        || command.try_exists()?
    {
        return Ok(None);
    }
    // A package manager may already have removed the versioned directory.
    let stable = find_olem_in_path().filter(|p| same_canonical_file(p, binary));
    Ok(Some(stable.unwrap_or_else(|| binary.to_owned())))
}

fn dsh_server(file: &ConfigFile) -> Result<Option<Server>> {
    let block = file.marked(PROFILE_MARKERS)?;
    if block.body.is_empty() {
        return Ok(None);
    }
    let command = block
        .body
        .lines()
        .find_map(|s| s.trim().strip_prefix("command: "))
        .with_context(|| format!("missing Olem command in {}", file.path.display()))?;
    let args = block
        .body
        .lines()
        .filter_map(|s| s.trim().strip_prefix("- "))
        .filter(|s| s.starts_with('"'))
        .map(serde_json::from_str)
        .collect::<serde_json::Result<_>>()
        .with_context(|| format!("invalid Olem arguments in {}", file.path.display()))?;
    Ok(Some(Server {
        command: serde_json::from_str(command)?,
        args,
    }))
}

fn json_server(path: PathBuf) -> Result<Option<Server>> {
    let file = ConfigFile::read(path)?;
    let Some(text) = file.text()? else {
        return Ok(None);
    };
    let mut doc: Value =
        serde_json::from_str(text).with_context(|| format!("read {}", file.path.display()))?;
    doc.pointer_mut("/mcpServers/olem")
        .map(|entry| {
            serde_json::from_value(entry.take())
                .with_context(|| format!("invalid mcpServers.olem in {}", file.path.display()))
        })
        .transpose()
}

fn pi_server(dir: &Path) -> Result<Option<Server>> {
    let file = ConfigFile::read(dir.join("extensions/olem.ts"))?;
    if let Some(text) = file
        .text()?
        .filter(|text| text.starts_with(PI_EXTENSION_MARKER))
        && let Some(config) = text
            .lines()
            .find_map(|s| s.strip_prefix("const CONFIG = ")?.strip_suffix(';'))
    {
        let mut value: Value = serde_json::from_str(config)?;
        return Ok(Some(serde_json::from_value(value["server"].take())?));
    }
    // Pi v0.1.12 registered the server in mcp.json.
    json_server(dir.join("mcp.json"))
}

pub struct Candidate<'a> {
    pub host: HostKind,
    pub version: Option<String>,
    pub mode: OlemMode,
    policy: InstallPolicy,
    dir: PathBuf,
    workspace: Option<&'a Path>,
    claude_mcp: PathBuf,
    command: String,
    root: Option<String>,
    pub dsh_profiles: Vec<String>,
}

impl<'a> Candidate<'a> {
    pub fn detect(
        paths: &GlobalHostPaths,
        workspace: Option<&'a Path>,
        host: HostKind,
        binary: &Path,
        skip_version: Option<&str>,
    ) -> Result<Option<Self>> {
        let id = host.as_str();
        let dir = match workspace {
            Some(root) => workspace_config_dir(root, id),
            None => paths.config_dir(id),
        };
        if !dir.try_exists()? {
            return Ok(None);
        }
        let saved = installation(&dir)?;
        let rules = match host {
            HostKind::Agy => dir.join("rules/AGENTS.md"),
            HostKind::Claude => workspace.unwrap_or(&dir).join("CLAUDE.md"),
            HostKind::Pi if workspace.is_some() => dir.join("APPEND_SYSTEM.md"),
            _ => workspace.unwrap_or(&dir).join("AGENTS.md"),
        };
        let file = ConfigFile::read(rules)?;
        let heading = file
            .marked(RULE_MARKERS)?
            .heading()
            .filter(|h| policy::owns_heading(h, id));
        let legacy_version = heading.and_then(heading_version);
        // Restoring an old instructions file can leave legacy rules next to current preferences.
        let current = saved
            .as_ref()
            .is_some_and(|s| Some(s.version.as_str()) == skip_version);
        if current && (legacy_version.is_none() || legacy_version.as_deref() == skip_version) {
            return Ok(None);
        }
        // A service named `olem` alone is not proof of an installation. Codex and DSH
        // used the same project AGENTS.md, so one of their headings may be missing.
        if saved.is_none() && legacy_version.is_none() {
            let owned = match host {
                HostKind::Pi => is_managed_pi_extension(&dir.join("extensions/olem.ts")),
                HostKind::Dsh => true, // Require a marked YAML block below.
                HostKind::Codex => {
                    let skill = workspace.map_or_else(
                        || dir.join("skills/olem/SKILL.md"),
                        |ws| ws.join(".agents/skills/olem/SKILL.md"),
                    );
                    ConfigFile::read(skill)?
                        .text()?
                        .is_some_and(policy::managed_skill)
                        || (workspace.is_some()
                            && dir.join("hooks.json").is_file()
                            && missing_codex_hooks(&dir)?.is_empty())
                }
                _ => false,
            };
            if !owned {
                return Ok(None);
            }
        }
        let claude_mcp =
            workspace.map_or_else(|| paths.claude_json_path.clone(), |ws| ws.join(".mcp.json"));
        let mut profiles = Vec::new();
        let server = match host {
            HostKind::Codex => {
                let file = ConfigFile::read(dir.join("config.toml"))?;
                let Some(raw) = file.text()? else {
                    return Ok(None);
                };
                let doc = parse_codex_toml(raw, &file.path)?;
                if codex_mcp_command(&doc).is_none() {
                    return Ok(None);
                }
                let (command, args) = codex_cmd_args(&doc).with_context(|| {
                    format!("invalid Olem MCP command in {}", file.path.display())
                })?;
                Some(Server { command, args })
            }
            HostKind::Claude => json_server(claude_mcp.clone())?,
            HostKind::Agy => {
                let plugin = ConfigFile::read(dir.join("plugin.json"))?;
                if read_json_object_or_empty(&plugin)?.get("name") != Some(&json!("olem")) {
                    return Ok(None);
                }
                json_server(dir.join("mcp_config.json"))?
            }
            HostKind::Pi => pi_server(&dir)?,
            HostKind::Dsh if workspace.is_some() => {
                dsh_server(&ConfigFile::read(dir.join("olem.patch.yml"))?)?
            }
            HostKind::Dsh => {
                let mut first = None;
                for name in discover_dsh_profiles(&dir.join("profiles"), None)? {
                    let file = dsh_profile_file(&dir, &name)?;
                    if let Some(server) = dsh_server(&file)?
                        && server.matches(host, true)
                        && matching_command(paths, Path::new(&server.command), binary)?.is_some()
                    {
                        profiles.push(name);
                        first.get_or_insert(server);
                    }
                }
                first
            }
            _ => unreachable!(),
        };
        let Some(server) = server.filter(|s| s.matches(host, workspace.is_none())) else {
            return Ok(None);
        };
        let Some(command) = matching_command(paths, Path::new(&server.command), binary)? else {
            return Ok(None);
        };
        let (version, mode, policy) = if let Some(s) = saved {
            let version = if current {
                legacy_version
            } else {
                Some(s.version)
            };
            (version, s.mode, s.policy)
        } else {
            let legacy_mode = heading.and_then(heading_mode);
            let mode = server
                .mode()
                .or(legacy_mode.as_deref())
                .context("cannot determine legacy Olem tool mode")?;
            let mode = parse_mode(mode)?;
            let policy = legacy_policy(host, &dir, &claude_mcp, legacy_version.is_some())?;
            (legacy_version, mode, policy)
        };
        Ok(Some(Self {
            host,
            version,
            mode,
            policy,
            dir,
            workspace,
            claude_mcp,
            command: command.to_string_lossy().into_owned(),
            root: server.root().map(str::to_owned),
            dsh_profiles: profiles,
        }))
    }

    pub fn apply(self, dry_run: bool) -> Result<InstallReport> {
        let Self {
            host,
            mode,
            policy,
            dir,
            workspace,
            claude_mcp,
            command,
            root,
            dsh_profiles,
            ..
        } = self;
        let mut plan = HostPlan::new(host.as_str(), mode, dry_run);
        let base = workspace.unwrap_or(&dir);
        match host {
            HostKind::Claude => install_claude_core(
                &dir,
                claude_mcp,
                base.join("CLAUDE.md"),
                &command,
                root.as_deref(),
                policy,
                plan,
            ),
            HostKind::Codex => install_codex_core(
                &dir,
                base.join("AGENTS.md"),
                workspace,
                &command,
                root.as_deref(),
                policy,
                plan,
            ),
            HostKind::Agy => install_agy_core(dir, &command, root.as_deref(), policy, plan),
            HostKind::Pi => install_pi_core(&dir, &command, root.as_deref(), policy, plan),
            HostKind::Dsh => {
                if let Some(root) = root {
                    let file = ConfigFile::read(dir.join("olem.patch.yml"))?;
                    let updated = file
                        .marked(PROFILE_MARKERS)?
                        .upsert(&dsh_managed_yaml_block(&command, Some(&root), mode));
                    plan.write(file, updated, "refresh Olem workspace patch")?;
                } else {
                    for name in dsh_profiles {
                        plan.write_dsh_profile(&dir, &name, &command, None)?;
                    }
                }
                plan.save_dsh_settings(&dir, base, policy)?;
                plan.finish()
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_copy_requires_the_entire_regular_file_to_match() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = GlobalHostPaths::under_home(dir.path());
        let command = paths.staged_binary();
        fs::create_dir_all(command.parent().unwrap())?;
        let binary = dir.path().join("npx-source/olem");
        fs::create_dir_all(binary.parent().unwrap())?;
        fs::write(&binary, vec![b'a'; 32769])?;
        for (bytes, expected) in [
            (vec![b'a'; 32769], true),
            (vec![b'b'; 32769], false),
            (vec![b'a'; 32768], false),
            (vec![b'a'; 32770], false),
        ] {
            fs::write(&command, bytes)?;
            assert_eq!(staged_copy(&paths, &command, &binary)?, expected);
        }
        Ok(())
    }
}
