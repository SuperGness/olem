use super::*;
use toml_edit::{DocumentMut, Item};

// Keep the group (including its matcher) unless we removed its last handler.
fn retain_hook_handlers(
    hooks: &mut Map<String, Value>,
    event: &str,
    mut keep: impl FnMut(&str, &mut Value) -> bool,
) -> bool {
    let Some(groups) = hooks.get_mut(event).and_then(Value::as_array_mut) else {
        return false;
    };
    let mut removed = false;
    groups.retain_mut(|group| {
        let matcher = group["matcher"].as_str().unwrap_or_default().to_owned();
        let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = handlers.len();
        handlers.retain_mut(|handler| keep(&matcher, handler));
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

    fn toml_matchers(&self, doc: &DocumentMut) -> Result<Vec<String>> {
        // Integer indexing covers both [[hooks.Event]] and arrays of inline tables.
        fn items(array: &Item) -> impl Iterator<Item = &Item> {
            (0..).map_while(|i| array.get(i))
        }
        let Some(groups) = doc.get("hooks").and_then(|table| table.get(self.event)) else {
            return Ok(Vec::new());
        };
        let event = self.event;
        anyhow::ensure!(
            groups.is_array() || groups.is_array_of_tables(),
            "hooks.{event} in config.toml must be an array"
        );
        let mut matchers = Vec::new();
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
                    if self.matches(cmd) {
                        let matcher = match group.get("matcher") {
                            Some(m) => m.as_str().with_context(|| {
                                format!(
                                    "hooks.{event}[{i}].matcher in config.toml must be a string"
                                )
                            })?,
                            None => "",
                        };
                        matchers.push(matcher.to_owned());
                    }
                }
            }
        }
        Ok(matchers)
    }

    fn json_matchers(&self, events: &Map<String, Value>) -> Vec<String> {
        events
            .get(self.event)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|group| {
                group["hooks"]
                    .as_array()
                    .is_some_and(|handlers| handlers.iter().any(|h| self.matches_handler(h)))
            })
            .map(|group| group["matcher"].as_str().unwrap_or_default().to_owned())
            .collect()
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
        changed |= retain_hook_handlers(hooks, hook.event, |_, h| !hook.matches_handler(h));
    }
    changed
}

fn codex_events<'a>(
    root: &'a mut Map<String, Value>,
    path: &Path,
) -> Result<&'a mut Map<String, Value>> {
    let events = json_child(root, "hooks", path)?;
    for (event, _) in CODEX_HOOK_MARKERS {
        let Some(groups) = events.get(event) else {
            continue;
        };
        let groups = groups
            .as_array()
            .with_context(|| format!("hooks.{event} in {} must be an array", path.display()))?;
        for (i, group) in groups.iter().enumerate() {
            anyhow::ensure!(
                group.get("matcher").is_none_or(Value::is_string),
                "hooks.{event}[{i}].matcher in {} must be a string",
                path.display()
            );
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

fn codex_inputs(event: &str) -> &'static [&'static str] {
    match event {
        "SessionStart" => &["startup", "resume", "clear", "compact", "fork"],
        "PreCompact" => &["auto", "manual"],
        _ => unreachable!(),
    }
}

fn matched_inputs<'a>(matcher: &str, inputs: &[&'a str]) -> Result<Vec<&'a str>> {
    let mut matched = inputs.to_vec();
    if matches!(matcher, "" | "*") {
        return Ok(matched);
    }
    if matcher
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '|'))
    {
        matched.retain(|input| matcher.split('|').any(|name| name == *input));
    } else {
        if inputs.is_empty() {
            olem_proto::regex_is_match(matcher, "")
                .with_context(|| format!("invalid hook matcher {matcher:?}"))?;
            return Ok(Vec::new());
        }
        let mut keep = Vec::with_capacity(matched.len());
        for input in matched {
            if olem_proto::regex_is_match(matcher, input)
                .with_context(|| format!("invalid hook matcher {matcher:?}"))?
            {
                keep.push(input);
            }
        }
        matched = keep;
    }
    Ok(matched)
}

fn uncovered<'a>(matchers: &[String], inputs: &[&'a str]) -> Result<Vec<&'a str>> {
    let mut missing = inputs.to_vec();
    for matcher in matchers {
        let matched = matched_inputs(matcher, &missing)?;
        missing.retain(|input| !matched.contains(input));
    }
    Ok(missing)
}

pub(super) fn claude_hook_enabled(event: &str, rewrite: bool) -> bool {
    event != "PostToolUse" && (event != "PreToolUse" || rewrite)
}

fn claude_hooks(mcp_path: &Path) -> Result<Vec<OlemHook>> {
    let mcp = read_json_object_or_empty(&ConfigFile::read(mcp_path.to_owned())?)?;
    let command = mcp
        .get("mcpServers")
        .and_then(|servers| servers["olem"]["command"].as_str());
    Ok(definitions(&CLAUDE_HOOK_MARKERS, command, None).collect())
}

pub fn has_claude_bash_hook(dir: &Path, mcp_path: &Path) -> Result<bool> {
    let hook = claude_hooks(mcp_path)?
        .into_iter()
        .find(|hook| hook.event == "PreToolUse")
        .unwrap();
    let mut files = vec![dir.join("settings.json")];
    if mcp_path.ends_with(".mcp.json") {
        files.push(dir.join("settings.local.json"));
    }
    for file in files {
        let settings = read_json_object_or_empty(&ConfigFile::read(file)?)?;
        if let Some(events) = settings.get("hooks").and_then(Value::as_object)
            && uncovered(&hook.json_matchers(events), &["Bash"])?.is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn missing_claude_hooks(
    mcp_path: &Path,
    settings_path: &Path,
    rewrite: bool,
) -> Result<Vec<&'static str>> {
    let settings = read_json_object_or_empty(&ConfigFile::read(settings_path.to_owned())?)?;
    anyhow::ensure!(
        settings.get("disableAllHooks") != Some(&Value::Bool(true)),
        "disableAllHooks=true in {} prevents Olem hooks from running",
        settings_path.display()
    );
    let events = settings.get("hooks").and_then(Value::as_object);
    let mut missing = Vec::new();
    for hook in claude_hooks(mcp_path)? {
        if !claude_hook_enabled(hook.event, rewrite) {
            continue;
        }
        let inputs: &[&str] = match hook.event {
            "SessionStart" => &["startup", "resume", "clear", "compact"],
            "PreCompact" => &["auto", "manual"],
            "SessionEnd" => &["clear"],
            "PreToolUse" => &["Bash"],
            _ => unreachable!(),
        };
        let matchers = events.map(|e| hook.json_matchers(e)).unwrap_or_default();
        if !uncovered(&matchers, inputs)?.is_empty() {
            missing.push(hook.event);
        }
    }
    Ok(missing)
}

/// Check the definitions in a single Codex config directory, independent of user trust decisions.
pub fn missing_codex_hooks(dir: &Path) -> Result<Vec<&'static str>> {
    let path = dir.join("config.toml");
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let doc = parse_codex_toml(&raw, &path)?;
    anyhow::ensure!(
        doc.get("features")
            .and_then(|f| f.get("hooks"))
            .and_then(Item::as_bool)
            != Some(false),
        "features.hooks=false in {} disables Olem hooks in this scope",
        path.display()
    );
    let file = ConfigFile::read(dir.join("hooks.json"))?;
    let mut root = read_json_object_or_empty(&file)?;
    let events = codex_events(&mut root, &file.path)?;
    let mut missing = Vec::new();
    for hook in definitions(&CODEX_HOOK_MARKERS, codex_mcp_command(&doc), None) {
        let mut matchers = hook.toml_matchers(&doc)?;
        matchers.extend(hook.json_matchers(events));
        let inputs = codex_inputs(hook.event);
        if !uncovered(&matchers, inputs)?.is_empty() {
            missing.push(hook.event);
        }
    }
    Ok(missing)
}

pub(super) fn plan_codex_hooks(
    plan: &mut HostPlan,
    hooks_path: PathBuf,
    doc: &DocumentMut,
    previous_cmd: Option<&str>,
    olem_cmd: &str,
) -> Result<()> {
    let file = ConfigFile::read(hooks_path)?;
    let mut root = read_json_object_or_empty(&file)?;
    let hooks = codex_events(&mut root, &file.path)?;
    let mut changed = Vec::new();
    for hook in definitions(&CODEX_HOOK_MARKERS, previous_cmd, Some(olem_cmd)) {
        // TOML 由用户维护。JSON 中只保留尚未覆盖的来源，避免重复注入上下文。
        let inline = hook.toml_matchers(doc)?;
        let json = hook.json_matchers(hooks);
        let inputs = codex_inputs(hook.event);
        let mut available = uncovered(&inline, inputs)?;
        let mut keep = std::collections::BTreeMap::new();
        for matcher in &json {
            let mut matched = matched_inputs(matcher, inputs)?;
            let original = matched.len();
            matched.retain(|input| available.contains(input));
            if matched.len() == original {
                keep.insert(matcher.clone(), matcher.clone());
            } else if !matched.is_empty() {
                keep.insert(matcher.clone(), matched.join("|"));
            }
            available.retain(|input| !matched.contains(input));
        }
        let command = hook.target.as_deref().unwrap();
        let mut added = Vec::new();
        let mut updated = false;
        let removed = retain_hook_handlers(hooks, hook.event, |matcher, handler| {
            if !hook.matches_handler(handler) {
                return true;
            }
            let Some(desired) = keep.remove(matcher) else {
                return false;
            };
            if desired != matcher {
                // 同组可能还有其他命令，只把 Olem 移到新组，保留 timeout 等设置。
                handler["command"] = Value::String(command.to_owned());
                added.push(json!({"matcher":desired,"hooks":[handler]}));
                return false;
            }
            // Trust state includes the group and handler indices. Keep the first in place.
            if handler["command"] != command {
                handler["command"] = Value::String(command.to_owned());
                updated = true;
            }
            true
        });
        if inline.is_empty() && json.is_empty() {
            added.push(json!({"hooks":[{"type":"command","command":command,"timeout":5}]}));
        }
        if !added.is_empty() {
            let groups = hooks
                .entry(hook.event)
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap();
            groups.extend(added);
            updated = true;
        }
        if updated || removed {
            changed.push(hook.event);
        }
    }
    if !changed.is_empty() {
        plan.write_json(
            file,
            &root,
            format!("update Codex hooks.json ({})", changed.join(" + ")),
        )?;
    }
    Ok(())
}

pub(super) fn remove_codex_hooks_file(
    plan: &mut HostPlan,
    path: PathBuf,
    binary: Option<&str>,
) -> Result<()> {
    let file = ConfigFile::read(path)?;
    let mut root = read_json_object_or_empty(&file)?;
    let hooks = codex_events(&mut root, &file.path)?;
    if !remove_olem_hooks(hooks, &CODEX_HOOK_MARKERS, binary, None) {
        return Ok(());
    }
    if hooks.is_empty() {
        root.remove("hooks");
    }
    if root.is_empty() {
        plan.remove_with_backup(file, "remove empty Codex hooks.json")
    } else {
        plan.write_json(file, &root, "remove Olem hooks from Codex hooks.json")
    }
}
