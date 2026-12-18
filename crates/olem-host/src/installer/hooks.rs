use super::*;
use toml_edit::{DocumentMut, Item};

// Keep the group (including its matcher) unless we removed its last handler.
fn retain_hook_handlers(
    hooks: &mut Map<String, Value>,
    event: &str,
    mut keep: impl FnMut(&mut Value) -> bool,
) -> bool {
    let Some(groups) = hooks.get_mut(event).and_then(Value::as_array_mut) else {
        return false;
    };
    let mut removed = false;
    groups.retain_mut(|group| {
        let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = handlers.len();
        handlers.retain_mut(&mut keep);
        removed |= handlers.len() != before;
        before == 0 || !handlers.is_empty()
    });
    if removed && groups.is_empty() {
        hooks.remove(event);
    }
    removed
}

pub(super) fn codex_mcp_command(doc: &DocumentMut) -> Option<&str> {
    doc.get("mcp_servers")?
        .get("olem")?
        .get("command")?
        .as_str()
}

struct OlemHook {
    event: &'static str,
    marker: &'static str,
    previous: Option<String>,
    target: Option<String>,
}

fn definitions(
    markers: &'static [(&'static str, &'static str)],
    previous: Option<&str>,
    target: Option<&str>,
) -> impl Iterator<Item = OlemHook> {
    markers.iter().map(move |&(event, marker)| {
        let render = |bin| format_shell_hook_cmd(bin, marker.trim_start());
        OlemHook {
            event,
            marker,
            previous: previous.map(render),
            target: target.map(render),
        }
    })
}

impl OlemHook {
    fn matches(&self, command: &str) -> bool {
        let command = command.trim();
        // The MCP command also identifies renamed binaries supplied via --binary.
        if self.previous.as_deref() == Some(command) || self.target.as_deref() == Some(command) {
            return true;
        }
        let Some(exe) = command.strip_suffix(self.marker) else {
            return false;
        };
        let exe = exe.strip_prefix("& ").unwrap_or(exe);
        let path = match exe.as_bytes().first() {
            Some(b'\'') => exe[1..].strip_suffix('\'').filter(|p| !p.contains('\'')),
            Some(b'"') => exe[1..].strip_suffix('"').filter(|p| !p.contains('"')),
            _ if exe.contains(char::is_whitespace) || exe.contains([';', '|', '&', '>', '<']) => {
                None
            }
            _ => Some(exe),
        };
        path.and_then(|p| p.rsplit(['/', '\\']).next())
            .is_some_and(|name| name == "olem" || name.eq_ignore_ascii_case("olem.exe"))
    }

    fn in_toml(&self, doc: &DocumentMut) -> Result<bool> {
        // Integer indexing covers both [[hooks.Event]] and arrays of inline tables.
        fn items(array: &Item) -> impl Iterator<Item = &Item> {
            (0..).map_while(|i| array.get(i))
        }
        let Some(groups) = doc.get("hooks").and_then(|table| table.get(self.event)) else {
            return Ok(false);
        };
        let event = self.event;
        anyhow::ensure!(
            groups.is_array() || groups.is_array_of_tables(),
            "hooks.{event} in config.toml must be an array"
        );
        let mut found = false;
        for (i, group) in items(groups).enumerate() {
            let handlers = group
                .get("hooks")
                .filter(|item| item.is_array() || item.is_array_of_tables())
                .with_context(|| {
                    format!("hooks.{event}[{i}].hooks in config.toml must be an array")
                })?;
            for (j, handler) in items(handlers).enumerate() {
                let kind = handler
                    .get("type")
                    .and_then(Item::as_str)
                    .with_context(|| {
                        format!(
                            "hooks.{event}[{i}].hooks[{j}].type in config.toml must be a string"
                        )
                    })?;
                if kind == "command" {
                    let cmd = handler.get("command").and_then(Item::as_str).with_context(|| format!("hooks.{event}[{i}].hooks[{j}].command in config.toml must be a string"))?;
                    found |= self.matches(cmd);
                }
            }
        }
        Ok(found)
    }

    fn matches_handler(&self, handler: &Value) -> bool {
        handler["type"] == "command"
            && handler
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|cmd| self.matches(cmd))
    }
}

pub(super) fn remove_olem_hooks(
    hooks: &mut Map<String, Value>,
    markers: &'static [(&'static str, &'static str)],
    previous: Option<&str>,
    target: Option<&str>,
) -> bool {
    let mut changed = false;
    for hook in definitions(markers, previous, target) {
        changed |=
            retain_hook_handlers(hooks, hook.event, |handler| !hook.matches_handler(handler));
    }
    changed
}

fn codex_events<'a>(
    root: &'a mut Map<String, Value>,
    path: &Path,
) -> Result<&'a mut Map<String, Value>> {
    let events = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks in {} must be a JSON object", path.display()))?;
    for (event, _) in CODEX_HOOK_MARKERS {
        let Some(groups) = events.get(event) else {
            continue;
        };
        let groups = groups
            .as_array()
            .with_context(|| format!("hooks.{event} in {} must be an array", path.display()))?;
        for (i, group) in groups.iter().enumerate() {
            let handlers = group["hooks"].as_array().with_context(|| {
                format!(
                    "hooks.{event}[{i}].hooks in {} must be an array",
                    path.display()
                )
            })?;
            for (j, handler) in handlers.iter().enumerate() {
                anyhow::ensure!(
                    handler["type"].is_string(),
                    "hooks.{event}[{i}].hooks[{j}].type in {} must be a string",
                    path.display()
                );
                if handler["type"] == "command" {
                    anyhow::ensure!(
                        handler["command"].is_string(),
                        "hooks.{event}[{i}].hooks[{j}].command in {} must be a string",
                        path.display()
                    );
                }
            }
        }
    }
    Ok(events)
}

/// A pre-upgrade Claude installation can have both SessionStart and
/// PreCompact but no notification for the identity discarded by /clear.
pub fn has_claude_clear_hook(mcp_path: &Path, settings_path: &Path) -> Result<bool> {
    let mcp = read_json_object_or_empty(&ConfigFile::read(mcp_path.to_owned())?)?;
    let command = mcp
        .get("mcpServers")
        .and_then(|servers| servers["olem"]["command"].as_str());
    let settings = read_json_object_or_empty(&ConfigFile::read(settings_path.to_owned())?)?;
    let hook = definitions(&CLAUDE_HOOK_MARKERS, command, None)
        .find(|hook| hook.event == "SessionEnd")
        .unwrap();
    Ok(settings
        .get("hooks")
        .and_then(|events| events[hook.event].as_array())
        .into_iter()
        .flatten()
        .filter(|group| matches!(group["matcher"].as_str(), None | Some("" | "*" | "clear")))
        .filter_map(|group| group["hooks"].as_array())
        .flatten()
        .any(|handler| hook.matches_handler(handler)))
}

/// Check the definitions in a single Codex config directory, independent of user trust decisions.
pub fn missing_codex_hooks(dir: &Path) -> Result<Vec<&'static str>> {
    let path = dir.join("config.toml");
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let doc = parse_codex_toml(&raw, &path)?;
    let file = ConfigFile::read(dir.join("hooks.json"))?;
    let mut root = read_json_object_or_empty(&file)?;
    let events = codex_events(&mut root, &file.path)?;
    let mut missing = Vec::new();
    for hook in definitions(&CODEX_HOOK_MARKERS, codex_mcp_command(&doc), None) {
        let in_json = events
            .get(hook.event)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|group| group.get("hooks")?.as_array())
            .flatten()
            .any(|handler| hook.matches_handler(handler));
        if !hook.in_toml(&doc)? && !in_json {
            missing.push(hook.event);
        }
    }
    Ok(missing)
}

pub(super) fn plan_codex_hooks(
    transaction: &mut ConfigTransaction,
    hooks_path: PathBuf,
    doc: &DocumentMut,
    olem_cmd: &str,
    dry_run: bool,
) -> Result<Option<FilePlanAction>> {
    let file = ConfigFile::read(hooks_path)?;
    let mut root = read_json_object_or_empty(&file)?;
    let hooks = codex_events(&mut root, &file.path)?;
    let mut changed = Vec::new();
    for hook in definitions(&CODEX_HOOK_MARKERS, codex_mcp_command(doc), Some(olem_cmd)) {
        // Codex loads both files. Leave inline definitions under user control.
        let mut desired = if hook.in_toml(doc)? {
            None
        } else {
            hook.target.as_deref()
        };
        let mut updated = false;
        let removed = retain_hook_handlers(hooks, hook.event, |handler| {
            if !hook.matches_handler(handler) {
                return true;
            }
            // Trust state includes the group and handler indices. Keep the first in place.
            let Some(command) = desired.take() else {
                return false;
            };
            if handler["command"] != command {
                handler["command"] = Value::String(command.to_owned());
                updated = true;
            }
            true
        });
        if let Some(command) = desired {
            let groups = hooks
                .entry(hook.event)
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap();
            groups.push(json!({"hooks":[{"type":"command","command":command,"timeout":5}]}));
            updated = true;
        }
        if updated || removed {
            changed.push(hook.event);
        }
    }
    if changed.is_empty() {
        return Ok(None);
    }
    let eol = detect_line_ending(file.text()?.unwrap_or_default());
    let rendered = format_json_pretty_with_eol(&root, eol)?;
    plan_config_write(
        transaction,
        file,
        rendered,
        dry_run,
        format!("update Codex hooks.json ({})", changed.join(" + ")),
    )
    .map(Some)
}

pub(super) fn remove_codex_hooks_file(
    hooks_path: &Path,
    binary: Option<&str>,
    dry_run: bool,
) -> Result<Option<FilePlanAction>> {
    let file = ConfigFile::read(hooks_path.to_owned())?;
    let Some(raw) = file.text()? else {
        return Ok(None);
    };
    let mut root = read_json_object_or_empty(&file)?;
    let hooks = codex_events(&mut root, &file.path)?;
    if !remove_olem_hooks(hooks, &CODEX_HOOK_MARKERS, binary, None) {
        return Ok(None);
    }
    if hooks.is_empty() {
        root.remove("hooks");
    }
    let msg = if root.is_empty() {
        if !dry_run {
            fs::remove_file(hooks_path)
                .with_context(|| format!("failed to remove {}", hooks_path.display()))?;
            let backup = hooks_path.with_file_name("hooks.json.olem.bak");
            if backup.exists() {
                fs::remove_file(&backup)
                    .with_context(|| format!("failed to remove {}", backup.display()))?;
            }
        }
        "remove empty Codex hooks.json"
    } else {
        write_json_pretty(
            hooks_path,
            &Value::Object(root),
            detect_line_ending(raw),
            dry_run,
        )?;
        "remove Olem hooks from Codex hooks.json"
    };
    Ok(Some(plan(hooks_path.to_path_buf(), msg, dry_run)))
}
