use super::{ConfigFormat, pointer};
use crate::installer::{apply_line_ending, detect_line_ending};
use anyhow::{Context, Result, ensure};
use jsonc_parser::ast::{self, Array, Object};
use jsonc_parser::common::{Range, Ranged};
use jsonc_parser::tokens::Token;
use jsonc_parser::{CollectOptions, ParseOptions, parse_to_ast};
use serde_json::{Value, json};
use std::collections::HashSet;

pub(super) struct Document<'a> {
    raw: &'a str,
    pub root: ast::Value<'a>,
    // Commas in strings and comments must never be treated as separators.
    commas: Vec<usize>,
}

fn check_keys(value: &ast::Value<'_>, path: &mut Vec<String>) -> Result<()> {
    match value {
        ast::Value::Object(obj) => {
            let mut seen = HashSet::new();
            for prop in &obj.properties {
                let key = prop.name.as_str();
                path.push(key.to_owned());
                ensure!(
                    seen.insert(key),
                    "duplicate key {} at byte {}",
                    pointer(path),
                    prop.start()
                );
                check_keys(&prop.value, path)?;
                path.pop();
            }
        }
        ast::Value::Array(array) => {
            for (i, element) in array.elements.iter().enumerate() {
                path.push(i.to_string());
                check_keys(element, path)?;
                path.pop();
            }
        }
        _ => {}
    }
    Ok(())
}

impl<'a> Document<'a> {
    pub fn parse(raw: &'a str, format: ConfigFormat) -> Result<Self> {
        let jsonc = format == ConfigFormat::Jsonc;
        let options = ParseOptions {
            allow_comments: jsonc,
            allow_trailing_commas: jsonc,
            allow_missing_commas: false,
            allow_single_quoted_strings: false,
            allow_loose_object_property_names: false,
            allow_hexadecimal_numbers: false,
            allow_unary_plus_numbers: false,
            allow_bare_decimal_point_numbers: false,
            allow_non_finite_numbers: false,
            allow_extended_string_escapes: false,
        };
        let collect = CollectOptions {
            tokens: true,
            ..Default::default()
        };
        let parsed = parse_to_ast(raw, &collect, &options)?;
        let mut commas = Vec::new();
        for token in parsed.tokens.context("missing JSON tokens")? {
            match token.token {
                Token::Comma => commas.push(token.start()),
                // The AST conversion turns out-of-range numbers into strings.
                Token::Number(n) => {
                    n.parse::<serde_json::Number>()
                        .with_context(|| format!("invalid number at byte {}", token.start()))?;
                }
                Token::String(_) => ensure!(
                    !token.text(raw).bytes().any(|b| b < 0x20),
                    "unescaped control character in string at byte {}",
                    token.start()
                ),
                _ => {}
            }
        }
        let root = parsed.value.unwrap_or_else(|| {
            ast::Value::Object(Object {
                range: Range::from_byte_index(raw.len()),
                properties: Vec::new(),
            })
        });
        ensure!(
            root.as_object().is_some(),
            "configuration root must be a JSON object"
        );
        check_keys(&root, &mut Vec::new())?;
        Ok(Self { raw, root, commas })
    }

    fn comma_between(&self, start: usize, end: usize) -> Option<usize> {
        let index = self.commas.partition_point(|&offset| offset < start);
        self.commas
            .get(index)
            .copied()
            .filter(|&offset| offset < end)
    }

    // Insert at the end so existing hooks keep their execution order. Only add
    // the necessary separator and the new entry, even for one-line objects.
    fn append<T: Ranged>(&self, parent: Range, items: &[T], entry: &str) -> String {
        let mut text = self.raw.to_owned();
        let close = parent.end - 1;
        let comma = items
            .last()
            .and_then(|last| self.comma_between(last.end(), close));
        let line = self.raw[..close].rfind('\n').map_or(0, |p| p + 1);
        let suffix = if comma.is_some() { "," } else { "" };
        if line > parent.start && self.raw[line..close].trim().is_empty() {
            let indent = items.first().and_then(|first| {
                let start = self.raw[..first.start()].rfind('\n')? + 1;
                let prefix = &self.raw[start..first.start()];
                prefix.trim().is_empty().then_some(prefix)
            });
            let fallback = format!("{}  ", &self.raw[line..close]);
            let indent = indent.unwrap_or(&fallback);
            let eol = detect_line_ending(self.raw);
            text.insert_str(line, &format!("{indent}{entry}{suffix}{eol}"));
        } else {
            let position = self.raw[..close].trim_end().len();
            let space = if items.is_empty() { "" } else { " " };
            text.insert_str(position, &format!("{space}{entry}{suffix}"));
        }
        if comma.is_none()
            && let Some(last) = items.last()
        {
            text.insert(last.end(), ',');
        }
        text
    }

    // Work backwards to handle runs of adjacent removals, including the last
    // item of a strict JSON array. Do not remove adjacent comments as trivia.
    fn removals<T: Ranged>(
        &self,
        parent: Range,
        items: &[T],
        remove: &[bool],
        cuts: &mut Vec<Range>,
    ) {
        let mut end = parent.end - 1;
        let mut need_separator = remove.iter().any(|&v| !v)
            && items
                .last()
                .is_some_and(|last| self.comma_between(last.end(), end).is_some());
        for (item, &delete) in items.iter().zip(remove).rev() {
            let mut range = item.range();
            if (delete || !need_separator)
                && let Some(comma) = self.comma_between(range.end, end)
            {
                if delete && self.raw[range.end..comma].trim().is_empty() {
                    range.end = comma + 1;
                } else {
                    cuts.push(Range::new(comma, comma + 1));
                }
            }
            if delete {
                let prefix = self.raw[..range.start].trim_end_matches([' ', '\t']);
                let tail = &self.raw[range.end..];
                let rest = tail.trim_start_matches([' ', '\t']);
                if prefix.ends_with('\n') && rest.starts_with(['\n', '\r']) {
                    range.start = prefix.len();
                    range.end +=
                        tail.len() - rest.len() + if rest.starts_with("\r\n") { 2 } else { 1 };
                } else if prefix.ends_with(',') {
                    range.start = prefix.len();
                }
                cuts.push(range);
            } else {
                need_separator = true;
            }
            end = item.start();
        }
    }

    fn cut(&self, mut cuts: Vec<Range>) -> String {
        cuts.sort_unstable_by_key(|range| range.start);
        let mut text = self.raw.to_owned();
        for range in cuts.into_iter().rev() {
            text.replace_range(range.start..range.end, "");
        }
        text
    }

    pub fn edit(&self, path: &[String], value: Option<&Value>) -> Result<String> {
        let mut node = &self.root;
        for (i, key) in path.iter().enumerate() {
            let object = node
                .as_object()
                .with_context(|| format!("{} must be an object", pointer(&path[..i])))?;
            let Some(prop) = object.get(key) else {
                let Some(value) = value else {
                    return Ok(self.raw.to_owned());
                };
                let mut nested = value.clone();
                for name in path[i + 1..].iter().rev() {
                    nested = json!({ (name): nested });
                }
                if object.width() == 0 {
                    let eol = detect_line_ending(self.raw);
                    let separator = if self.raw.is_empty() || self.raw.ends_with('\n') {
                        ""
                    } else {
                        eol
                    };
                    let body = serde_json::to_string_pretty(&json!({ (key): nested }))?;
                    return Ok(format!(
                        "{}{separator}{}{eol}",
                        self.raw,
                        apply_line_ending(body, eol)
                    ));
                }
                let entry = format!("{}: {nested}", serde_json::to_string(key)?);
                return Ok(self.append(object.range, &object.properties, &entry));
            };
            if i + 1 == path.len() {
                if let Some(value) = value {
                    let mut text = self.raw.to_owned();
                    text.replace_range(prop.value.start()..prop.value.end(), &value.to_string());
                    return Ok(text);
                }
                let mut cuts = Vec::new();
                let remove: Vec<_> = object
                    .properties
                    .iter()
                    .map(|p| p.start() == prop.start())
                    .collect();
                self.removals(object.range, &object.properties, &remove, &mut cuts);
                return Ok(self.cut(cuts));
            }
            node = &prop.value;
        }
        anyhow::bail!("cannot replace the configuration root")
    }
}

pub(super) fn empty_uncommented(raw: &str, value: &ast::Value<'_>) -> bool {
    value.width() >= 2 && raw[value.start() + 1..value.end() - 1].trim().is_empty()
}

struct HookGroup<'a> {
    handlers: &'a Array<'a>,
    commands: Vec<Option<&'a str>>,
}

fn groups<'a>(root: &'a ast::Value<'a>, event: &str) -> Result<Option<&'a Array<'a>>> {
    let Some(hooks) = root.as_object().and_then(|o| o.get("hooks")) else {
        return Ok(None);
    };
    let hooks = hooks.value.as_object().context("hooks must be an object")?;
    let Some(property) = hooks.get(event) else {
        return Ok(None);
    };
    Ok(Some(property.value.as_array().with_context(|| {
        format!("hooks.{event} must be an array")
    })?))
}

fn handlers<'a>(groups: &'a Array<'a>, event: &str) -> Result<Vec<HookGroup<'a>>> {
    let mut result = Vec::new();
    for (i, group) in groups.elements.iter().enumerate() {
        let path = format!("hooks.{event}[{i}]");
        let group = group
            .as_object()
            .with_context(|| format!("{path} must be an object"))?;
        ensure!(
            group
                .get("matcher")
                .is_none_or(|p| p.value.as_string_lit().is_some()),
            "{path}.matcher must be a string"
        );
        let handlers = group
            .get_array("hooks")
            .with_context(|| format!("{path}.hooks must be an array"))?;
        let mut commands = Vec::new();
        for (j, handler) in handlers.elements.iter().enumerate() {
            let path = format!("{path}.hooks[{j}]");
            let handler = handler
                .as_object()
                .with_context(|| format!("{path} must be an object"))?;
            let kind = handler
                .get_string("type")
                .with_context(|| format!("{path}.type must be a string"))?;
            let command = if kind.value == "command" {
                let cmd = handler
                    .get_string("command")
                    .with_context(|| format!("{path}.command must be a string"))?;
                Some(cmd.value.as_ref())
            } else {
                None
            };
            commands.push(command);
        }
        result.push(HookGroup { handlers, commands });
    }
    Ok(result)
}

pub(crate) fn matches_json_hook(raw: &str, event: &str, command: &str) -> Result<bool> {
    let doc = Document::parse(raw, ConfigFormat::Jsonc)?;
    let Some(groups) = groups(&doc.root, event)? else {
        return Ok(false);
    };
    let mut found = false;
    for (node, group) in groups.elements.iter().zip(handlers(groups, event)?) {
        for (handler, cmd) in group.handlers.elements.iter().zip(group.commands) {
            if cmd == Some(command) {
                // A matcher, timeout or duplicate may belong to the user.
                if found
                    || node.as_object().unwrap().properties.len() != 1
                    || handler.as_object().unwrap().properties.len() != 2
                {
                    return Ok(false);
                }
                found = true;
            }
        }
    }
    Ok(found)
}

pub(crate) fn hook_depth(raw: &str, event: &str) -> Result<usize> {
    let doc = Document::parse(raw, ConfigFormat::Jsonc)?;
    if groups(&doc.root, event)?.is_some() {
        return Ok(2);
    }
    Ok(usize::from(
        doc.root.as_object().and_then(|o| o.get("hooks")).is_some(),
    ))
}

pub(crate) fn prune_hook(raw: String, event: &str, keep_depth: usize) -> Result<String> {
    if keep_depth >= 2 {
        return Ok(raw);
    }
    let doc = Document::parse(&raw, ConfigFormat::Jsonc)?;
    let Some(prop) = doc
        .root
        .as_object()
        .and_then(|o| o.get_object("hooks"))
        .and_then(|o| o.get(event))
    else {
        return Ok(raw);
    };
    if !empty_uncommented(&raw, &prop.value) {
        return Ok(raw);
    }
    let text = doc.edit(&["hooks".into(), event.into()], None)?;
    super::prune_empty(ConfigFormat::Jsonc, &text, &["hooks".into()], keep_depth)
}

pub fn json_hook_commands(raw: &str, event: &str) -> Result<Vec<String>> {
    let doc = Document::parse(raw, ConfigFormat::Jsonc)?;
    let Some(groups) = groups(&doc.root, event)? else {
        return Ok(Vec::new());
    };
    Ok(handlers(groups, event)?
        .into_iter()
        .flat_map(|group| group.commands.into_iter().flatten().map(str::to_owned))
        .collect())
}

pub fn edit_json_hook(
    raw: &str,
    event: &str,
    previous: Option<&str>,
    next: Option<&str>,
) -> Result<String> {
    let doc = Document::parse(raw, ConfigFormat::Jsonc)?;
    let mut cuts = Vec::new();
    let mut present = false;
    if let Some(groups) = groups(&doc.root, event)? {
        let mut delete_groups = Vec::new();
        for group in handlers(groups, event)? {
            present |= next.is_some() && group.commands.contains(&next);
            let remove: Vec<_> = group
                .commands
                .iter()
                .map(|&cmd| previous.is_some() && previous != next && cmd == previous)
                .collect();
            let delete = !remove.is_empty() && remove.iter().all(|&v| v);
            delete_groups.push(delete);
            if !delete && remove.contains(&true) {
                doc.removals(
                    group.handlers.range,
                    &group.handlers.elements,
                    &remove,
                    &mut cuts,
                );
            }
        }
        doc.removals(groups.range, &groups.elements, &delete_groups, &mut cuts);
    }
    let mut text = doc.cut(cuts);
    if let Some(next) = next.filter(|_| !present) {
        let group = json!({"hooks": [{"type": "command", "command": next}]});
        let doc = Document::parse(&text, ConfigFormat::Jsonc)?;
        text = if let Some(groups) = groups(&doc.root, event)? {
            doc.append(groups.range, &groups.elements, &group.to_string())
        } else {
            doc.edit(&["hooks".into(), event.into()], Some(&json!([group])))?
        };
    }
    json_hook_commands(&text, event)?;
    Ok(text)
}
