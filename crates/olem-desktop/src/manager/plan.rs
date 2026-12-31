use super::*;
use std::collections::BTreeMap;
use std::process::Command;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Request {
    Switch(Replacement),
    Use(PathBuf),
    Host(String, Option<Settings>),
    Client(Operation),
    AddCustom(ClientOptions),
}

impl Request {
    pub(super) fn switching(&self) -> bool {
        matches!(self, Self::Switch(_) | Self::Use(_))
    }
    fn removing(&self) -> bool {
        matches!(
            self,
            Self::Host(_, None) | Self::Client(Operation::Remove { .. })
        )
    }
}

// 预览和确认共用同一个已校验的临时下载，取消时自动清理。
#[derive(Clone)]
pub(super) struct Replacement {
    version: String,
    source: PathBuf,
    _download: Option<std::sync::Arc<olem_proto::TempDirGuard>>,
}
impl PartialEq for Replacement {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version && self.source == other.source
    }
}
impl Eq for Replacement {}

pub(super) type Inputs = BTreeMap<PathBuf, Option<Vec<u8>>>;

/// The selected CLI can be older than the desktop installer. Run it in an isolated
/// home containing only the global files for this host. We publish the differences
/// through the same checked transaction as the CLI's own installer.
struct Mirror {
    _temp: olem_proto::TempDirGuard,
    paths: GlobalHostPaths,
    entry: PathBuf,
    legacy_stage: Option<PathBuf>,
    files: BTreeMap<PathBuf, PathBuf>,
}

impl Mirror {
    fn new(
        real: &GlobalHostPaths,
        entry: PathBuf,
        version: Option<&str>,
        id: &str,
        inputs: &mut Inputs,
    ) -> Result<Self> {
        let temp = olem_proto::TempDirGuard::new("olem-mirror")?;
        let paths = GlobalHostPaths::under_home(temp.path());
        let real_dir = real.config_dir(id);
        let dir = paths.config_dir(id);
        let mut files = BTreeMap::new();
        let names: &[&str] = match id {
            "claude" => {
                files.insert(
                    paths.claude_json_path.clone(),
                    real.claude_json_path.clone(),
                );
                &["CLAUDE.md", "settings.json"]
            }
            "codex" => &[
                "config.toml",
                "hooks.json",
                "AGENTS.md",
                "skills/olem/SKILL.md",
            ],
            "agy" => &[
                "plugin.json",
                "assets/logo.svg",
                "mcp_config.json",
                "hooks.json",
                "rules/AGENTS.md",
            ],
            "pi" => &["mcp.json", "extensions/olem.ts", "AGENTS.md"],
            "dsh" => {
                let mut profiles = hosts::profiles(&real_dir)?;
                if profiles.is_empty() {
                    profiles.extend([
                        PathBuf::from("profiles/desktop/cordis.patch.yml"),
                        PathBuf::from("profiles/web/cordis.patch.yml"),
                    ]);
                }
                for name in profiles {
                    let path = dir.join(&name);
                    fs::create_dir_all(path.parent().unwrap())?;
                    files.insert(path, real_dir.join(name));
                }
                &["AGENTS.md", "skills/olem/SKILL.md"]
            }
            _ => bail!("未知的编程助手 {id}"),
        };
        for name in names.iter().copied().chain(["olem-install.json"]) {
            files.insert(dir.join(name), real_dir.join(name));
        }
        for (copy, original) in &files {
            ensure!(
                original.is_absolute(),
                "请使用绝对路径配置 {}",
                original.display()
            );
            let contents = read(original)?;
            if let Some(data) = &contents {
                fs::create_dir_all(copy.parent().unwrap())?;
                fs::write(copy, data)?;
            }
            inputs.insert(original.clone(), contents);
        }
        // v0.1.1–v0.1.8 会把临时目录中的程序复制到安装目录，即使目标就是程序自身。
        // 让旧安装器在临时用户目录内暂存，实际入口不参与配置写入。
        let legacy_stage = version
            .map(SemVer::parse)
            .transpose()?
            .filter(|v| (v.major, v.minor, v.patch) < (0, 1, 9))
            .map(|_| paths.bin_install_dir.join(EXE));
        Ok(Self {
            _temp: temp,
            paths,
            entry,
            legacy_stage,
            files,
        })
    }

    fn setup(
        &self,
        binary: &Path,
        id: &str,
        settings: Settings,
        dry: bool,
        policy: bool,
    ) -> Result<Outcome> {
        // 由目标版本执行预览，钩子和 MCP 始终使用最终入口，避免升级时误判路径变化。
        let entry = if self.entry.is_file() {
            self.entry.as_path()
        } else {
            binary
        };
        let bin = entry.parent().unwrap();
        let home = &self.paths.home_dir;
        let mut cmd = Command::new(binary);
        cmd.current_dir(home)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env(
                "OLEM_INSTALL_DIR",
                self.legacy_stage
                    .as_ref()
                    .map_or(bin, |_| &self.paths.bin_install_dir),
            )
            .env("OLEM_NO_PATH_UPDATE", "1")
            .env(
                "PATH",
                std::env::join_paths(std::iter::once(bin.to_owned()).chain(
                    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
                ))?,
            );
        for key in [
            "GEMINI_HOME",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "DSH_HOME",
            "PI_CODING_AGENT_DIR",
        ] {
            cmd.env_remove(key);
        }
        cmd.args([
            "setup",
            "--host",
            id,
            "--mode",
            settings.mode.as_str(),
            "--binary",
        ])
        .arg(entry)
        .arg("--json");
        if dry {
            cmd.arg("--dry-run");
        }
        if policy {
            cmd.args(["--rules", settings.rules.as_str()]);
            if matches!(id, "claude" | "pi") {
                cmd.arg(if settings.rewrite {
                    "--rewrite"
                } else {
                    "--no-rewrite"
                });
            }
        }
        let out = discovery::run(&mut cmd, 45)?;
        if !out.success {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains(&format!("invalid value '{id}' for '--host")) {
                return Ok(Outcome::Unsupported(format!("目标版本不支持 {id}")));
            }
            if policy && stderr.contains("unexpected argument '--rules'") {
                if settings.rules != RulePolicy::Strict
                    || settings.rewrite != matches!(id, "claude" | "pi")
                {
                    return Ok(Outcome::Unsupported(
                        "目标版本只支持严格规则，且无法关闭 Claude Code 或 Pi 的命令改写".into(),
                    ));
                }
                // Older installers cannot remove newer preferences and hooks on their own.
                let cleanup = self.disconnect(id, dry)?;
                let mut outcome = self.setup(binary, id, settings, dry, false)?;
                if let Outcome::Ready(report) = &mut outcome {
                    report.actions.extend(cleanup.actions);
                }
                return Ok(outcome);
            }
            bail!("{id} 接入失败（exit {}）。{}", out.exit_code, stderr.trim());
        }
        let result: SetupReport =
            serde_json::from_slice(&out.stdout).context("Olem setup 未返回有效的 JSON")?;
        ensure!(
            result.scope == "global" && result.dry_run == dry && result.reports.len() == 1,
            "Olem setup 返回的范围或宿主数量不符"
        );
        let report = result.reports.into_iter().next().unwrap();
        ensure!(
            report.host == id
                && report.mode == settings.mode
                && report.dry_run == dry
                && !report.actions.is_empty(),
            "Olem setup 返回的 {id} 操作不完整"
        );
        Ok(Outcome::Ready(report))
    }

    fn disconnect(&self, id: &str, dry: bool) -> Result<installer::InstallReport> {
        let paths = &self.paths;
        match id {
            "claude" => installer::uninstall_claude_global(paths, dry),
            "codex" => installer::uninstall_codex_global(paths, dry),
            "agy" => installer::uninstall_agy_global(paths, dry),
            "pi" => installer::uninstall_pi_global(paths, dry),
            "dsh" => installer::uninstall_dsh_global(paths, None, dry),
            _ => bail!("未知的编程助手 {id}"),
        }
    }

    fn output(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        let data = read(path)?;
        let (Some(staged), Some(contents)) = (&self.legacy_stage, &data) else {
            return Ok(data);
        };
        let extension = path.extension().and_then(|e| e.to_str());
        if !matches!(extension, Some("json" | "toml" | "yml")) || !staged.is_file() {
            return Ok(data);
        }
        // MCP 配置里是路径，JSON 钩子里是一整条命令。单引号只在 TOML 里表示字符串。
        let staged = staged.to_str().context("旧版安装器的临时路径需要 UTF-8")?;
        let entry = self.entry.to_str().context("所选 Olem 路径需要 UTF-8")?;
        let text = std::str::from_utf8(contents)
            .with_context(|| format!("旧版配置不是 UTF-8 {}", path.display()))?;
        let target = serde_json::to_string(entry)?;
        let mut text = text.replace(&serde_json::to_string(staged)?, &target);
        if extension == Some("toml") {
            text = text.replace(&format!("'{staged}'"), &target);
        } else if extension == Some("json") {
            let hook_prefix = |program: &str| -> Result<String> {
                #[cfg(not(windows))]
                let bin = olem_proto::proc_exec::quote_shell_arg(program);
                #[cfg(windows)]
                let bin = format!("\"{program}\"");
                let mut prefix = serde_json::to_string(&format!("{bin} hook "))?;
                prefix.pop();
                Ok(prefix)
            };
            text = text.replace(&hook_prefix(staged)?, &hook_prefix(entry)?);
        }
        Ok(Some(text.into_bytes()))
    }

    fn reported_files(&self, report: installer::InstallReport) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for action in report.actions {
            if self.legacy_stage.as_ref() == Some(&action.path) {
                continue;
            }
            let path = self
                .files
                .get(&action.path)
                .with_context(|| format!("安装器请求修改范围外的文件 {}", action.path.display()))?;
            files.push(path.clone());
        }
        files.sort();
        files.dedup();
        Ok(files)
    }
}

#[derive(Deserialize)]
struct SetupReport {
    scope: String,
    dry_run: bool,
    reports: Vec<installer::InstallReport>,
}

enum Outcome {
    Ready(installer::InstallReport),
    Unsupported(String),
}

impl Manager {
    pub fn preview_switch(&self, version: &str) -> Result<Preview> {
        let version = version_id(version)?;
        let source = self.program(&version)?.path;
        self.preview_replacement(version, source, None)
    }

    pub(super) fn preview_replacement(
        &self,
        version: String,
        source: PathBuf,
        tmp: Option<olem_proto::TempDirGuard>,
    ) -> Result<Preview> {
        self.preview(Request::Switch(Replacement {
            version,
            source,
            _download: tmp.map(std::sync::Arc::new),
        }))
    }

    pub fn preview_use(&self, path: &Path) -> Result<Preview> {
        self.preview(Request::Use(path.to_owned()))
    }

    pub fn preview_rollback(&self, progress: impl FnMut(DownloadProgress)) -> Result<Preview> {
        let state = self.configuration()?;
        let version = state.previous.context("没有可回退的版本")?;
        if let Some(path) = self.selection()?.previous_entry
            && path != state.binary
            && path.is_file()
            && discovery::probe(&path)? == version
        {
            return self.preview_use(&path);
        }
        if self.stored(&version)?.is_file() {
            self.preview_switch(&version)
        } else {
            self.preview_download(&version, progress)
        }
    }

    pub fn preview_host(&self, id: &str, settings: Option<Settings>) -> Result<Preview> {
        self.preview(Request::Host(id.to_owned(), settings))
    }

    pub fn preview_client(&self, operation: Operation) -> Result<Preview> {
        self.preview(Request::Client(operation))
    }

    pub fn preview_custom(&self, options: ClientOptions) -> Result<Preview> {
        self.preview(Request::AddCustom(options))
    }

    fn preview(&self, request: Request) -> Result<Preview> {
        let selected = self.configuration()?;
        let mut entry = selected.binary.clone();
        let mut inputs = Inputs::new();
        let mut changes = vec![];
        let mut files = vec![];
        let target = match &request {
            Request::Switch(replacement) => {
                if let Some(hint) = selected.update_hint {
                    bail!("请通过原安装工具更新程序。{hint}")
                }
                ensure!(
                    !entry.is_symlink() && (!entry.try_exists()? || selected.active.is_some()),
                    "请检查当前安装路径 {}，不会覆盖符号链接或未知文件。",
                    entry.display()
                );
                files.push(entry.clone());
                Some(replacement.version.clone())
            }
            Request::Use(path) => {
                let program = discovery::program(path)?;
                ensure!(
                    program.path.file_name().is_some_and(|n| n == EXE),
                    "请选择文件名为 {EXE} 的 Olem 程序"
                );
                ensure!(
                    program.source != "npx",
                    "npx 临时目录可能被清理，请选择持久安装"
                );
                entry = program.path;
                Some(program.version)
            }
            _ if request.removing() => selected.active.clone(),
            _ => Some(
                selected
                    .active
                    .clone()
                    .context("未发现 Olem，请先安装或选择本机程序")?,
            ),
        };
        let update_path =
            request.switching() && (selected.active.is_none() || selected.binary != entry);
        if update_path {
            for (path, _) in self.shell_updates(&entry, &mut inputs)? {
                files.push(path);
            }
        }
        let binary = match &request {
            Request::Switch(replacement) => replacement.source.clone(),
            _ => entry.clone(),
        };
        if !request.removing()
            && let Some(version) = &target
        {
            discovery::check_version(&binary, version)?;
        }
        let clients = self.plan_clients(&request, &binary, &entry, target.as_deref())?;
        if let Some(clients) = &clients {
            files.extend(clients.plan.files());
        }
        for host in self.hosts()? {
            let mut settings = match &request {
                Request::Switch(_) | Request::Use(_) if host.configured && !host.read_only => {
                    Some(host.settings)
                }
                Request::Host(id, settings) if id == host.id => {
                    ensure!(
                        !host.read_only,
                        "{} 由其他工具管理或配置无效，无法修改",
                        host.name
                    );
                    ensure!(
                        settings.is_some() || host.configured,
                        "{} 尚未接入",
                        host.name
                    );
                    *settings
                }
                _ => continue,
            };
            let mirror = Mirror::new(
                &self.paths,
                entry.clone(),
                target.as_deref(),
                host.id,
                &mut inputs,
            )?;
            let mut reason = None;
            let report = if let Some(options) = settings {
                ensure!(
                    !options.rewrite || matches!(host.id, "claude" | "pi"),
                    "只有 Claude Code 和 Pi 支持命令改写"
                );
                match mirror.setup(&binary, host.id, options, true, true)? {
                    Outcome::Ready(report) => report,
                    Outcome::Unsupported(why) if request.switching() => {
                        settings = None;
                        reason = Some(why);
                        mirror.disconnect(host.id, true)?
                    }
                    Outcome::Unsupported(why) => bail!("{} 暂时无法接入。{why}", host.name),
                }
            } else {
                mirror.disconnect(host.id, true)?
            };
            let affected = mirror.reported_files(report)?;
            ensure!(
                !affected.is_empty(),
                "未找到 {} 可管理的全局配置",
                host.name
            );
            files.extend(affected.iter().cloned());
            changes.push(Change {
                id: host.id,
                name: host.name,
                settings,
                reason,
                files: affected,
            });
        }
        if changes.is_empty() && clients.is_none() && !request.switching() {
            bail!("没有检测到可管理的编程助手，请单独选择要接入的助手");
        }
        Ok(Preview {
            entry,
            original_entry: selected.binary,
            update_path,
            from: selected.active,
            target,
            changes,
            clients,
            files,
            request,
            inputs,
        })
    }

    pub fn apply(&self, preview: &Preview, confirmed: bool) -> Result<()> {
        ensure!(
            !preview.needs_confirmation() || confirmed,
            "请先确认受影响的宿主和配置文件"
        );
        ensure!(
            self.apply_confirmed(preview)?.is_none(),
            "版本或配置在预览后发生变化，请重新预览"
        );
        Ok(())
    }

    /// 在锁内重建计划。内容有变时不写文件，返回新预览供用户再次确认。
    pub fn apply_confirmed(&self, preview: &Preview) -> Result<Option<Box<Preview>>> {
        let _lock = self.lock()?;
        let fresh = self.preview(preview.request.clone())?;
        if fresh != *preview {
            return Ok(Some(Box::new(fresh)));
        }
        if !preview.disconnects() {
            self.activate(preview)?;
            return Ok(None);
        }
        // 先解除明确授权的直连，后续任一步失败时由外层事务一起恢复。
        let mut disconnects = ConfigTransaction::default();
        for change in preview
            .changes
            .iter()
            .filter(|change| change.settings.is_none())
        {
            self.stage_host(&mut disconnects, preview, change)?;
        }
        disconnects.commit_then(|| self.activate(preview))?;
        Ok(None)
    }

    fn activate(&self, preview: &Preview) -> Result<()> {
        if let Request::Switch(replacement) = &preview.request {
            let binary = preview.entry.clone();
            let old = olem_proto::TempDirGuard::new_in(&self.root, "olem-backup")?;
            let backup = old.path().join(EXE);
            let existed = binary.try_exists()?;
            if existed {
                fs::copy(&binary, &backup)?;
            }
            installer::install_checked_binary(&replacement.source, &binary, |copy| {
                discovery::check_version(copy, &replacement.version)
            })?;
            if let Err(cause) = self.publish(preview) {
                let restore = if existed {
                    installer::install_checked_binary(&backup, &binary, |_| Ok(()))
                } else {
                    fs::remove_file(&binary).map_err(Into::into)
                };
                if let Err(err) = restore {
                    bail!(
                        "{cause:#}。恢复程序失败。{err:#}。请检查 {}",
                        old.keep().display()
                    );
                }
                return Err(cause.context("切换失败，已恢复原程序"));
            }
            Ok(())
        } else {
            self.publish(preview)
        }
    }

    fn publish(&self, preview: &Preview) -> Result<()> {
        let mut tx = ConfigTransaction::default();
        if preview.changes_program() {
            let mut selection = self.selection()?;
            if preview.from != preview.target || preview.original_entry != preview.entry {
                selection.previous = preview.from.clone();
                selection.previous_entry = preview
                    .from
                    .as_ref()
                    .map(|_| preview.original_entry.clone());
            }
            selection.entry = Some(preview.entry.clone());
            selection.active = preview.target.clone();
            self.stage_selection(&mut tx, &selection)?;
        }
        if preview.update_path {
            for (path, data) in self.shell_updates(&preview.entry, &mut Inputs::new())? {
                let before = preview
                    .inputs
                    .get(&path)
                    .context("终端配置发生变化，请重新预览")?;
                tx.stage_checked(&path, before.as_deref(), Some(data), false)?;
            }
        }
        for change in preview
            .changes
            .iter()
            .filter(|change| change.settings.is_some())
        {
            self.stage_host(&mut tx, preview, change)?;
        }
        if let Some(clients) = &preview.clients {
            clients.plan.stage(&mut tx)?;
        }
        tx.commit_then(|| {
            self.validate(preview)?;
            #[cfg(all(windows, not(test)))]
            if preview.update_path {
                ensure!(
                    installer::prioritize_windows_user_path(preview.entry.parent().unwrap())?,
                    "无法注册 Windows 用户 PATH，请检查 OLEM_NO_PATH_UPDATE 和用户目录"
                );
            }
            Ok(())
        })
    }

    fn stage_host(
        &self,
        tx: &mut ConfigTransaction,
        preview: &Preview,
        change: &Change,
    ) -> Result<()> {
        let mut inputs = Inputs::new();
        let mirror = Mirror::new(
            &self.paths,
            preview.entry.clone(),
            preview.target.as_deref(),
            change.id,
            &mut inputs,
        )?;
        ensure!(
            inputs
                .iter()
                .all(|(path, value)| preview.inputs.get(path) == Some(value)),
            "{} 的配置已改变，请重新预览",
            change.name
        );
        let report = if let Some(settings) = change.settings {
            match mirror.setup(&preview.entry, change.id, settings, false, true)? {
                Outcome::Ready(report) => report,
                Outcome::Unsupported(reason) => bail!("{} 接入失败。{reason}", change.name),
            }
        } else {
            mirror.disconnect(change.id, false)?
        };
        let written = mirror.reported_files(report)?;
        ensure!(
            written == change.files,
            "{} 的安装计划已改变，请重新预览。预计 {:?}，实际 {:?}",
            change.name,
            change.files,
            written
        );
        for (copy, path) in &mirror.files {
            let updated = mirror.output(copy)?;
            if inputs[path] == updated {
                continue;
            }
            ensure!(
                change.files.contains(path),
                "{} 未在预览中列出",
                path.display()
            );
            tx.stage_checked(path, inputs[path].as_deref(), updated, true)?;
        }
        Ok(())
    }

    fn validate(&self, preview: &Preview) -> Result<()> {
        let binary = preview.entry.clone();
        if let Some(clients) = &preview.clients {
            clients.plan.validate()?;
        }
        if !preview.request.removing()
            && let Some(version) = &preview.target
        {
            discovery::check_version(&binary, version)?;
        }
        let hosts = self.hosts()?;
        for change in &preview.changes {
            let host = hosts
                .iter()
                .find(|h| h.id == change.id)
                .context("找不到已接入的助手")?;
            if let Some(expected) = change.settings {
                ensure!(
                    host.configured
                        && !host.read_only
                        && host.command.as_ref() == Some(&binary)
                        && host.settings == expected
                        && host.issues.is_empty()
                        && host
                            .olem_version
                            .as_ref()
                            .is_none_or(|v| Some(v) == preview.target.as_ref()),
                    "{} 的程序路径、版本、策略或钩子验证失败。{}",
                    host.name,
                    host.issues.join("，")
                );
            } else {
                ensure!(
                    !host.configured && (!host.read_only || host.magpie_project) && !host.magpie,
                    "{} 仍有 Olem 配置，请检查自定义服务",
                    host.name
                );
            }
        }
        Ok(())
    }

    fn shell_updates(&self, entry: &Path, inputs: &mut Inputs) -> Result<Vec<(PathBuf, Vec<u8>)>> {
        if cfg!(windows) {
            return Ok(Vec::new());
        }
        let home = &self.paths.home_dir;
        let shell = std::env::var_os("SHELL").map(PathBuf::from);
        let shell = shell
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str());
        let paths = match shell {
            Some("bash") => {
                let profile = [".bash_profile", ".bash_login", ".profile"]
                    .into_iter()
                    .map(|name| home.join(name))
                    .find(|path| path.exists())
                    .unwrap_or_else(|| home.join(".bash_profile"));
                vec![profile, home.join(".bashrc")]
            }
            Some("fish") => vec![home.join(".config/fish/conf.d/olem-desktop.fish")],
            _ => vec![home.join(".zshrc")],
        };
        let dir = entry
            .parent()
            .unwrap()
            .to_str()
            .context("程序路径无法写入 Shell 配置")?;
        ensure!(
            !dir.contains([':', '\n', '\r']),
            "程序目录含有 PATH 不支持的字符"
        );
        let quoted = olem_proto::quote_shell_arg_for_platform(dir, false);
        let line = if shell == Some("fish") {
            format!("fish_add_path --move --prepend {quoted}")
        } else {
            format!(
                "case \"$PATH\" in {quoted}|{quoted}:*) ;; *) export PATH={quoted}\"${{PATH:+:$PATH}}\" ;; esac"
            )
        };
        let mut updates = Vec::new();
        for path in paths {
            let path = if path.is_symlink() {
                fs::canonicalize(path)?
            } else {
                path
            };
            let original = read(&path)?;
            let mut data = Vec::new();
            let mut lines = original
                .as_deref()
                .unwrap_or_default()
                .split_inclusive(|b| *b == b'\n')
                .peekable();
            while let Some(part) = lines.next() {
                // 只替换客户端生成的两行，切回之前的程序时仍能正确调整优先级。
                if part == b"# Olem Desktop\n"
                    && lines.peek().is_some_and(|next| {
                        next.starts_with(b"case \"$PATH\" in ")
                            || next.starts_with(b"fish_add_path --move --prepend ")
                    })
                {
                    lines.next();
                } else {
                    data.extend_from_slice(part);
                }
            }
            inputs.insert(path.clone(), original);
            if !data.is_empty() && !data.ends_with(b"\n") {
                data.push(b'\n');
            }
            data.extend_from_slice(format!("# Olem Desktop\n{line}\n").as_bytes());
            if inputs[&path].as_deref() != Some(data.as_slice()) {
                updates.push((path, data));
            }
        }
        Ok(updates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mirror_only_accepts_the_temporary_binary() -> Result<()> {
        let home = tempfile::tempdir()?;
        let real = GlobalHostPaths::under_home(home.path());
        let entry = home.path().join(EXE);
        let mirror = |version| {
            Mirror::new(
                &real,
                entry.clone(),
                Some(version),
                "codex",
                &mut Inputs::new(),
            )
        };
        let report = |path| installer::InstallReport {
            host: "codex".into(),
            mode: OlemMode::Lite,
            dry_run: true,
            actions: vec![installer::FilePlanAction {
                path,
                action: "stage".into(),
                applied: false,
            }],
            warnings: vec![],
        };
        let legacy = mirror("0.1.8")?;
        let staged = legacy.paths.bin_install_dir.join(EXE);
        assert!(legacy.reported_files(report(staged.clone()))?.is_empty());
        assert!(legacy.reported_files(report(entry.clone())).is_err());
        assert!(
            legacy
                .reported_files(report(staged.with_extension("other")))
                .is_err()
        );
        let current = mirror("0.1.9")?;
        assert!(
            current
                .reported_files(report(current.paths.bin_install_dir.join(EXE)))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn legacy_hooks_and_mcp_use_the_selected_executable() -> Result<()> {
        let home = tempfile::tempdir()?;
        let real = GlobalHostPaths::under_home(home.path());
        let entry = home.path().join("用户's tools").join(EXE);
        let mut mirror = Mirror::new(
            &real,
            entry.clone(),
            Some("0.1.0"),
            "claude",
            &mut Inputs::new(),
        )?;
        let staged = mirror.paths.home_dir.join("temporary home").join(EXE);
        fs::create_dir_all(staged.parent().unwrap())?;
        fs::write(&staged, [])?;
        mirror.legacy_stage = Some(staged.clone());
        let settings = mirror.paths.claude_json_path.clone();
        #[cfg(not(windows))]
        let quoted = |exe: &Path| format!("'{}'", exe.display().to_string().replace('\'', "'\\''"));
        #[cfg(windows)]
        let quoted = |exe: &Path| format!("\"{}\"", exe.display());
        let config = |exe: &Path| {
            serde_json::json!({
                "command": exe,
                "hook": format!("{} hook session-start --host claude", quoted(exe)),
                "preserved": format!("{}-other", staged.display())
            })
        };
        fs::write(&settings, serde_json::to_vec(&config(&staged))?)?;
        let updated: serde_json::Value =
            serde_json::from_slice(&mirror.output(&settings)?.unwrap())?;
        assert_eq!(updated, config(&entry));
        for (name, separator) in [("config.toml", " = "), ("cordis.patch.yml", ": ")] {
            let path = mirror.paths.home_dir.join(name);
            let line = |exe: &Path| {
                format!(
                    "command{separator}{}\n",
                    serde_json::to_string(exe).unwrap()
                )
            };
            fs::write(&path, line(&staged))?;
            assert_eq!(mirror.output(&path)?.unwrap(), line(&entry).as_bytes());
        }
        Ok(())
    }
}
