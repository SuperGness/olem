//! Edit individual MCP service entries without replacing the surrounding settings.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod json;
#[cfg(test)]
mod tests;
mod toml;

pub use json::{edit_json_hook, json_hook_commands};
pub(super) use json::{hook_depth, matches_json_hook, prune_hook};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFormat {
    Json,
    Jsonc,
    Toml,
}

/// The empty pointer selects the root. A slash by itself selects the empty key.
pub fn parse_pointer(s: &str) -> Result<Vec<String>> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    s.strip_prefix('/')
        .context("an RFC 6901 pointer must be empty or start with '/'")?
        .split('/')
        .map(|part| {
            let mut key = String::new();
            let mut chars = part.chars();
            while let Some(c) = chars.next() {
                key.push(match c {
                    '~' => match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => bail!("invalid escape in pointer {s:?}, expected ~0 or ~1"),
                    },
                    _ => c,
                });
            }
            Ok(key)
        })
        .collect()
}

pub fn pointer(keys: &[String]) -> String {
    keys.iter().fold(String::new(), |mut path, key| {
        path.push('/');
        path.push_str(&key.replace('~', "~0").replace('/', "~1"));
        path
    })
}

// Keep the native syntax trees so that unrelated TOML values (including dates)
// never have to pass through JSON, and edits can use the original byte offsets.
enum Document<'a> {
    Json(json::Document<'a>),
    Toml(toml_edit::Document<&'a str>),
}

#[derive(Clone, Copy)]
enum Node<'a> {
    Json(&'a jsonc_parser::ast::Value<'a>),
    Toml(&'a toml_edit::Item),
}

type Children<'a> = Box<dyn Iterator<Item = (&'a str, Node<'a>)> + 'a>;

impl<'a> Node<'a> {
    fn children(self) -> Option<Children<'a>> {
        match self {
            Self::Json(v) => Some(Box::new(
                v.as_object()?
                    .properties
                    .iter()
                    .map(|p| (p.name.as_str(), Self::Json(&p.value))),
            )),
            Self::Toml(v) => Some(Box::new(
                v.as_table_like()?
                    .iter()
                    .map(|(key, item)| (key, Self::Toml(item))),
            )),
        }
    }

    fn get(self, key: &str) -> Option<Self> {
        match self {
            Self::Json(v) => Some(Self::Json(&v.as_object()?.get(key)?.value)),
            Self::Toml(v) => v.get(key).map(Self::Toml),
        }
    }

    fn value(self) -> Result<Value> {
        match self {
            Self::Json(v) => Ok(v.clone().into()),
            Self::Toml(v) => toml::to_json(v),
        }
    }

    fn discover(self, path: &mut Vec<String>, found: &mut Vec<Vec<String>>) -> Result<()> {
        if let Some(children) = self.children() {
            for (key, child) in children {
                path.push(key.to_owned());
                if matches!(key, "mcpServers" | "servers" | "mcp_servers") {
                    ensure!(
                        child.children().is_some(),
                        "{} must be an object or table",
                        pointer(path)
                    );
                    found.push(path.clone());
                }
                child.discover(path, found)?;
                path.pop();
            }
        }
        Ok(())
    }
}

impl<'a> Document<'a> {
    fn parse(format: ConfigFormat, raw: &'a str) -> Result<Self> {
        match format {
            ConfigFormat::Json | ConfigFormat::Jsonc => {
                Ok(Self::Json(json::Document::parse(raw, format)?))
            }
            ConfigFormat::Toml => Ok(Self::Toml(toml_edit::Document::parse(raw)?)),
        }
    }

    fn root(&self) -> Node<'_> {
        match self {
            Self::Json(doc) => Node::Json(&doc.root),
            Self::Toml(doc) => Node::Toml(doc.as_item()),
        }
    }

    fn lookup(&self, keys: &[String]) -> Result<(Node<'_>, usize)> {
        let mut node = self.root();
        for (i, key) in keys.iter().enumerate() {
            let Some(child) = node.get(key) else {
                return Ok((node, i));
            };
            ensure!(
                child.children().is_some(),
                "{} must be an object or table",
                pointer(&keys[..=i])
            );
            node = child;
        }
        Ok((node, keys.len()))
    }

    fn server(&self, keys: &[String]) -> Result<Option<Value>> {
        let (servers, depth) = self.lookup(keys)?;
        if depth != keys.len() {
            return Ok(None);
        }
        let mut path = keys.to_vec();
        for (name, server) in servers.children().context("expected a server map")? {
            path.push(name.to_owned());
            ensure!(
                server.children().is_some(),
                "{} must be an object or table",
                pointer(&path)
            );
            if server.get("command").is_none() {
                ensure!(
                    !["cmd", "run", "executable"]
                        .iter()
                        .any(|key| server.get(key).is_some()),
                    "{} uses an unsupported launch field. Copy the MCP command and arguments instead",
                    pointer(&path)
                );
            }
            // Some clients use command arrays. Mixing the two schemas would
            // produce an unreadable config even when no olem entry exists yet.
            for field in ["command", "args"] {
                if let Some(child) = server.get(field) {
                    let value = child
                        .value()
                        .with_context(|| format!("{}/{field}", pointer(&path)))?;
                    validate_field(&path, field, &value)?;
                }
            }
            path.pop();
        }
        servers
            .get("olem")
            .map(Node::value)
            .transpose()
            .with_context(|| format!("cannot represent {}/olem as JSON", pointer(keys)))
    }
}

fn validate_field(keys: &[String], field: &str, value: &Value) -> Result<()> {
    if field == "command" {
        ensure!(
            value.is_string(),
            "{}/command must be a string",
            pointer(keys)
        );
    } else {
        ensure!(
            value
                .as_array()
                .is_some_and(|args| args.iter().all(Value::is_string)),
            "{}/args must be an array of strings",
            pointer(keys)
        );
    }
    Ok(())
}

pub fn candidates(format: ConfigFormat, raw: &str) -> Result<Vec<Vec<String>>> {
    let mut found = Vec::new();
    Document::parse(format, raw)?
        .root()
        .discover(&mut Vec::new(), &mut found)?;
    Ok(found)
}

pub fn read_server(format: ConfigFormat, raw: &str, keys: &[String]) -> Result<Option<Value>> {
    Document::parse(format, raw)?.server(keys)
}

pub fn edit_server(
    format: ConfigFormat,
    raw: &str,
    keys: &[String],
    value: Option<&Value>,
) -> Result<String> {
    let doc = Document::parse(format, raw)?;
    let previous = doc.server(keys)?;
    if previous.as_ref() == value {
        return Ok(raw.to_owned());
    }
    let mut path = keys.to_vec();
    path.push("olem".to_owned());
    if let Some(value) = value {
        ensure!(value.is_object(), "{} must be an object", pointer(&path));
        for field in ["command", "args"] {
            if let Some(child) = value.get(field) {
                validate_field(&path, field, child)?;
            }
        }
    }
    let result = doc.edit(&path, value)?;
    ensure!(
        read_server(format, &result, keys)?.as_ref() == value,
        "could not round-trip {}",
        pointer(&path)
    );
    Ok(result)
}

pub(super) fn restore_server(
    format: ConfigFormat,
    raw: &str,
    original: &str,
    keys: &[String],
    installed: &Value,
) -> Result<String> {
    let prior =
        read_server(format, original, keys)?.context("original service was not found in backup")?;
    // Keep original comments and formatting. Never restore unrelated settings over later edits.
    if edit_server(format, original, keys, Some(installed))? == raw {
        return Ok(original.to_owned());
    }
    if format == ConfigFormat::Jsonc {
        use jsonc_parser::common::Ranged;
        let range = |text: &str| -> Result<_> {
            let doc = Document::parse(format, text)?;
            let (map, _) = doc.lookup(keys)?;
            let Some(Node::Json(value)) = map.get("olem") else {
                bail!("missing MCP entry")
            };
            Ok(value.start()..value.end())
        };
        let mut result = raw.to_owned();
        result.replace_range(range(raw)?, &original[range(original)?]);
        return Ok(result);
    }
    edit_server(format, raw, keys, Some(&prior))
}

/// Save this before the first installation to distinguish user-created parents.
pub fn existing_depth(format: ConfigFormat, raw: &str, keys: &[String]) -> Result<usize> {
    Ok(Document::parse(format, raw)?.lookup(keys)?.1)
}

/// Only remove empty, uncommented parents created below the recorded depth.
pub fn prune_empty(
    format: ConfigFormat,
    raw: &str,
    keys: &[String],
    keep_depth: usize,
) -> Result<String> {
    ensure!(
        keep_depth <= keys.len(),
        "invalid parent depth for {}",
        pointer(keys)
    );
    let mut text = raw.to_owned();
    for depth in (keep_depth + 1..=keys.len()).rev() {
        let doc = Document::parse(format, &text)?;
        let (node, actual) = doc.lookup(&keys[..depth])?;
        if actual < depth {
            continue;
        }
        if node
            .children()
            .is_some_and(|mut children| children.next().is_some())
        {
            break;
        }
        let safe = match node {
            Node::Json(v) => json::empty_uncommented(&text, v),
            Node::Toml(v) => toml::empty_uncommented(&text, v),
        };
        if !safe {
            break;
        }
        text = doc.edit(&keys[..depth], None)?;
    }
    Document::parse(format, &text)?;
    Ok(text)
}

impl Document<'_> {
    fn edit(&self, path: &[String], value: Option<&Value>) -> Result<String> {
        match self {
            Self::Json(doc) => doc.edit(path, value),
            Self::Toml(doc) => toml::edit(doc, path, value),
        }
    }
}
