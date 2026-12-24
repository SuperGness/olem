use super::*;
use crate::installer::{apply_line_ending, detect_line_ending};
use toml_edit::{ArrayOfTables, DocumentMut, Item as TomlItem, Table, TableLike};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Item {
    Mcp {
        segments: Vec<String>,
        format: ConfigFormat,
        value: Value,
    },
    Hook {
        event: String,
        command: String,
        toml: bool,
    },
    Skill {
        body: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Entry {
    pub file: PathBuf,
    pub item: Item,
    pub owners: BTreeSet<String>,
    pub keep_depth: usize,
    pub created: bool,
    pub original: Option<PathBuf>,
}

impl Entry {
    pub fn same_field(&self, other: &Self) -> bool {
        self.file == other.file
            && match (&self.item, &other.item) {
                (Item::Mcp { segments: a, .. }, Item::Mcp { segments: b, .. }) => a == b,
                (Item::Hook { event: a, .. }, Item::Hook { event: b, .. }) => a == b,
                (Item::Skill { .. }, Item::Skill { .. }) => true,
                _ => false,
            }
    }

    pub fn label(&self) -> String {
        match &self.item {
            Item::Mcp { segments, .. } => format!("MCP {}/olem", config::pointer(segments)),
            Item::Hook { event, .. } => format!("hooks.{event}"),
            Item::Skill { .. } => "Olem skill".into(),
        }
    }

    fn matches(&self, raw: &str) -> Result<bool> {
        match &self.item {
            Item::Mcp {
                segments,
                format,
                value,
            } => Ok(config::read_server(*format, raw, segments)?.as_ref() == Some(value)),
            Item::Hook {
                event,
                command,
                toml,
            } => Ok(if *toml {
                let doc = raw.parse::<DocumentMut>()?;
                let mut matches = kimi_hooks(&doc)?
                    .into_iter()
                    .filter(|h| is_hook(*h, event, command));
                matches.next().is_some_and(|h| h.len() == 2) && matches.next().is_none()
            } else {
                config::matches_json_hook(raw, event, command)?
            }),
            Item::Skill { body } => Ok(raw == body),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let raw = text(&self.file)?
            .with_context(|| format!("missing {} at {}", self.label(), self.file.display()))?;
        ensure!(
            self.matches(&raw)
                .with_context(|| self.file.display().to_string())?,
            "{}: {} was changed or removed",
            self.file.display(),
            self.label()
        );
        Ok(())
    }
}

fn kimi_hooks(doc: &DocumentMut) -> Result<Vec<&dyn TableLike>> {
    let Some(hooks) = doc.get("hooks") else {
        return Ok(Vec::new());
    };
    if let Some(tables) = hooks.as_array_of_tables() {
        return Ok(tables.iter().map(|t| t as &dyn TableLike).collect());
    }
    hooks
        .as_array()
        .context("Kimi hooks must be an array of tables")?
        .iter()
        .map(|v| {
            v.as_inline_table()
                .map(|t| t as &dyn TableLike)
                .context("expected a Kimi hook table")
        })
        .collect()
}

fn is_hook(table: &dyn TableLike, event: &str, command: &str) -> bool {
    table.get("event").and_then(TomlItem::as_str) == Some(event)
        && table.get("command").and_then(TomlItem::as_str) == Some(command)
}

fn edit_kimi(raw: &str, event: &str, previous: Option<&str>, next: Option<&str>) -> Result<String> {
    let mut doc = raw.parse::<DocumentMut>()?;
    let hooks = kimi_hooks(&doc)?;
    let index = previous.and_then(|cmd| hooks.iter().position(|t| is_hook(*t, event, cmd)));
    if let Some(cmd) = next {
        ensure!(
            !hooks.iter().any(|h| is_hook(*h, event, cmd)),
            "hooks.{event} already contains this command outside Olem"
        );
    }
    let new = next.map(|cmd| {
        let mut table = Table::new();
        table["event"] = toml_edit::value(event);
        table["command"] = toml_edit::value(cmd);
        table
    });
    if !doc.contains_key("hooks") {
        doc["hooks"] = TomlItem::ArrayOfTables(ArrayOfTables::new());
    }
    if let Some(array) = doc["hooks"].as_array_mut() {
        if let Some(i) = index {
            array.remove(i);
        }
        if let Some(table) = new {
            array.push(table.into_inline_table());
        }
    } else {
        let tables = doc["hooks"].as_array_of_tables_mut().unwrap();
        if let Some(i) = index {
            tables.remove(i);
        }
        if let Some(table) = new {
            tables.push(table);
        }
        if tables.is_empty() {
            doc.remove("hooks");
        }
    }
    Ok(apply_line_ending(doc.to_string(), detect_line_ending(raw)))
}

#[derive(Clone, PartialEq, Eq)]
struct Edit {
    before: Option<String>,
    after: Option<String>,
    original: Option<PathBuf>,
}

#[derive(Default, Clone, PartialEq, Eq)]
pub(super) struct FileSet(BTreeMap<PathBuf, Edit>);

impl FileSet {
    pub fn registry(
        &mut self,
        path: &Path,
        original: Option<String>,
        update: Option<String>,
    ) -> Result<()> {
        ensure!(
            !self.0.contains_key(path),
            "invalid host configuration at {}",
            path.display()
        );
        self.0.insert(
            path.to_owned(),
            Edit {
                before: original,
                after: update,
                original: None,
            },
        );
        Ok(())
    }

    pub fn apply(&mut self, prior: Option<&Entry>, entry: &mut Entry, adopt: bool) -> Result<()> {
        let file = &entry.file;
        let edit = match self.0.entry(file.clone()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let raw = text(file)?;
                e.insert(Edit {
                    before: raw.clone(),
                    after: raw,
                    original: None,
                })
            }
        };
        let remove = entry.owners.is_empty();
        let raw = edit.after.as_deref().unwrap_or("");
        if let Some(old) = prior {
            ensure!(
                old.matches(raw)?,
                "{} changed outside Olem; keep the file and repair or forget this registration",
                old.label()
            );
            if !remove && entry.item == old.item {
                return Ok(());
            }
        } else if edit.before.is_none() {
            entry.created = true;
        }
        let output = match &entry.item {
            Item::Mcp {
                format,
                segments,
                value,
            } => {
                if prior.is_none() {
                    entry.keep_depth = config::existing_depth(*format, raw, segments)?;
                    if let Some(current) = config::read_server(*format, raw, segments)? {
                        let command = current
                            .get("command")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        ensure!(
                            !Path::new(command)
                                .file_stem()
                                .and_then(|v| v.to_str())
                                .is_some_and(|s| s.to_ascii_lowercase().starts_with("magpie")),
                            "MCP service belongs to Magpie and is read-only"
                        );
                        ensure!(
                            adopt,
                            "MCP entry {} already exists; review the entry before using --adopt",
                            entry.label()
                        );
                        if edit.original.is_none() {
                            let mut backup = file.as_os_str().to_owned();
                            backup.push(".olem-original.bak");
                            let mut dest = PathBuf::from(backup);
                            let mut suffix = 1;
                            while dest.try_exists()? || dest.is_symlink() {
                                dest = file
                                    .with_added_extension(format!("olem-original.{suffix}.bak"));
                                suffix += 1;
                            }
                            edit.original = Some(dest);
                        }
                        entry.original = edit.original.clone();
                    }
                }
                if !remove {
                    config::edit_server(*format, raw, segments, Some(value))?
                } else if let Some(path) = &entry.original {
                    let saved = text(path)?
                        .with_context(|| format!("missing original backup {}", path.display()))?;
                    config::restore_server(*format, raw, &saved, segments, value)?
                } else {
                    let result = config::edit_server(*format, raw, segments, None)?;
                    config::prune_empty(*format, &result, segments, entry.keep_depth)?
                }
            }
            Item::Hook {
                event,
                command,
                toml,
            } => {
                let old = prior.and_then(|e| {
                    if let Item::Hook { command, .. } = &e.item {
                        Some(command.as_str())
                    } else {
                        None
                    }
                });
                let new = (!remove).then_some(command.as_str());
                if *toml {
                    edit_kimi(raw, event, old, new)?
                } else {
                    if old.is_none() {
                        entry.keep_depth = config::hook_depth(raw, event)?;
                    }
                    if let Some(cmd) = new
                        && old != new
                    {
                        ensure!(
                            !config::json_hook_commands(raw, event)?
                                .iter()
                                .any(|c| c == cmd),
                            "hooks.{event} already contains this command outside Olem"
                        );
                    }
                    let text = config::edit_json_hook(raw, event, old, new)?;
                    if remove {
                        config::prune_hook(text, event, entry.keep_depth)?
                    } else {
                        text
                    }
                }
            }
            Item::Skill { body } => {
                ensure!(
                    prior.is_some() || edit.before.is_none(),
                    "unmanaged SKILL.md already exists; disable automatic skills to keep it"
                );
                if remove { String::new() } else { body.clone() }
            }
        };
        if !remove {
            ensure!(
                entry.matches(&output)?,
                "failed to validate {}",
                entry.label()
            );
        }
        let trimmed = output.trim();
        let empty_object = trimmed
            .strip_prefix('{')
            .and_then(|body| body.strip_suffix('}'))
            .is_some_and(|body| body.trim().is_empty());
        edit.after = if remove && entry.created && (trimmed.is_empty() || empty_object) {
            None
        } else {
            Some(output)
        };
        Ok(())
    }

    pub fn changed(&self) -> Vec<PathBuf> {
        self.0
            .iter()
            .filter(|(_, e)| e.before != e.after || e.original.is_some())
            .flat_map(|(p, e)| std::iter::once(p.clone()).chain(e.original.clone()))
            .collect()
    }

    pub fn stage(&self, tx: &mut ConfigTransaction, registry: &Path) -> Result<()> {
        for (path, edit) in &self.0 {
            let before = edit.before.as_deref().map(str::as_bytes);
            if let Some(original) = &edit.original {
                tx.stage_original(
                    path,
                    before.context("expected existing file for adoption")?,
                    original,
                )?;
            }
            tx.stage_checked(
                path,
                before,
                edit.after.as_ref().map(|s| s.as_bytes().to_owned()),
                path != registry && edit.original.is_none(),
            )?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (path, edit) in &self.0 {
            ensure!(
                text(path)? == edit.after,
                "configuration readback mismatch at {}",
                path.display()
            );
        }
        Ok(())
    }
}
