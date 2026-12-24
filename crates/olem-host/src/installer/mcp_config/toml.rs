use crate::installer::{apply_line_ending, detect_line_ending};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Number, Value};
use std::ops::Range;
use toml_edit::{Document, InlineTable, Item, Key, Table, TableLike, Value as TomlValue};

fn table_json(table: &dyn TableLike) -> Result<Value> {
    let mut fields = Map::new();
    for (key, item) in table.iter() {
        fields.insert(
            key.to_owned(),
            to_json(item).with_context(|| format!("invalid field {key:?}"))?,
        );
    }
    Ok(Value::Object(fields))
}

fn value_json(value: &TomlValue) -> Result<Value> {
    Ok(match value {
        TomlValue::String(s) => Value::from(s.value().as_str()),
        TomlValue::Integer(n) => Value::from(*n.value()),
        TomlValue::Float(n) => {
            Value::Number(Number::from_f64(*n.value()).context("non-finite TOML number")?)
        }
        TomlValue::Boolean(b) => Value::Bool(*b.value()),
        TomlValue::Array(a) => Value::Array(a.iter().map(value_json).collect::<Result<_>>()?),
        TomlValue::InlineTable(t) => table_json(t)?,
        TomlValue::Datetime(_) => bail!("cannot restore a TOML datetime from a JSON snapshot"),
    })
}

pub(super) fn to_json(item: &Item) -> Result<Value> {
    match item {
        Item::Table(table) => table_json(table),
        Item::ArrayOfTables(a) => Ok(Value::Array(
            a.iter().map(|t| table_json(t)).collect::<Result<_>>()?,
        )),
        Item::Value(v) => value_json(v),
        Item::None => bail!("missing TOML value"),
    }
}

fn to_inline(fields: &Map<String, Value>) -> Result<InlineTable> {
    let mut table = InlineTable::new();
    for (key, value) in fields {
        table.insert(
            key,
            to_toml(value).with_context(|| format!("invalid TOML field {key:?}"))?,
        );
    }
    Ok(table)
}

fn to_toml(value: &Value) -> Result<TomlValue> {
    Ok(match value {
        Value::String(s) => s.into(),
        Value::Bool(b) => (*b).into(),
        Value::Number(n) if n.is_f64() => n.as_f64().context("invalid float")?.into(),
        Value::Number(n) => n
            .as_i64()
            .context("integer outside TOML's signed 64-bit range")?
            .into(),
        Value::Array(values) => values.iter().map(to_toml).collect::<Result<TomlValue>>()?,
        Value::Object(fields) => to_inline(fields)?.into(),
        Value::Null => bail!("TOML has no null value"),
    })
}

// A value can span multiple lines. Its first line includes the complete dotted
// key. The parser reports table headers separately, even for interleaved tables.
fn lines(raw: &str, span: Range<usize>) -> Range<usize> {
    let start = raw[..span.start].rfind('\n').map_or(0, |p| p + 1);
    let end = raw[span.end..]
        .find('\n')
        .map_or(raw.len(), |p| span.end + p + 1);
    start..end
}

fn table_lines(raw: &str, table: &Table, cuts: &mut Vec<Range<usize>>) -> Result<()> {
    if !table.is_implicit() {
        cuts.push(lines(
            raw,
            table.span().context("missing TOML table header")?,
        ));
    }
    for (_, child) in table.iter() {
        match child {
            Item::Table(t) => table_lines(raw, t, cuts)?,
            Item::ArrayOfTables(a) => {
                for t in a.iter() {
                    table_lines(raw, t, cuts)?;
                }
            }
            _ => cuts.push(lines(raw, child.span().context("missing TOML value")?)),
        }
    }
    Ok(())
}

fn key_path(path: &[String]) -> String {
    path.iter()
        .map(|key| Key::new(key).to_string())
        .collect::<Vec<_>>()
        .join(".")
}

// Inline tables can contain interleaved dotted keys. Reprinting the table
// groups those keys together and can drop comments attached to an old entry.
fn edit_inline(
    raw: &str,
    table: &InlineTable,
    path: &[String],
    value: Option<&Value>,
) -> Result<String> {
    let mut cuts = Vec::new();
    let mut last_kept = None;
    for (keys, item) in table.get_values() {
        let suffix = item
            .decor()
            .suffix()
            .and_then(|s| s.span())
            .context("missing TOML value suffix")?;
        if keys.len() < path.len() || keys.iter().zip(path).any(|(k, name)| k.get() != name) {
            last_kept = last_kept.max(Some(suffix.end));
            continue;
        }
        let prefix = keys
            .last()
            .and_then(|k| k.leaf_decor().prefix())
            .and_then(|s| s.span())
            .context("missing TOML key prefix")?;
        let start = if raw[prefix.clone()].trim().is_empty() {
            prefix.start
        } else {
            prefix.end
        };
        cuts.push(start..suffix.start);
        if raw[suffix.end..].starts_with(',') {
            cuts.push(suffix.end..suffix.end + 1);
        }
    }
    if let Some(last) = last_kept
        && !table.trailing_comma()
        && raw[last..].starts_with(',')
    {
        cuts.push(last..last + 1);
    }
    cuts.sort_unstable_by_key(|range| range.start);
    let mut text = raw.to_owned();
    for range in cuts.into_iter().rev() {
        text.replace_range(range, "");
    }
    if let Some(value) = value {
        let open = table.span().context("missing inline table")?.start + 1;
        let separator = if last_kept.is_some() { "," } else { "" };
        let entry = format!(" {} = {}{separator}", key_path(path), to_toml(value)?);
        text.insert_str(open, &entry);
    }
    Ok(text)
}

pub(super) fn empty_uncommented(raw: &str, item: &Item) -> bool {
    // New standard parents are implicit and disappear with the final child.
    // Never delete an explicit parent section that a user added afterwards.
    item.as_inline_table()
        .and_then(InlineTable::span)
        .is_some_and(|span| raw[span.start + 1..span.end - 1].trim().is_empty())
}

pub(super) fn edit(doc: &Document<&str>, path: &[String], value: Option<&Value>) -> Result<String> {
    let raw = doc.raw();
    let eol = detect_line_ending(raw);
    let mut current = Some(doc.as_item());
    let mut inline = None;
    for (depth, key) in path.iter().enumerate() {
        let Some(parent) = current else { break };
        if let Some(table) = parent.as_inline_table().filter(|t| !t.is_dotted()) {
            inline = Some((table, depth));
        }
        current = parent.get(key.as_str());
    }
    let mut text = raw.to_owned();
    if let (Some(old), Some(value)) = (current.and_then(Item::as_inline_table), value)
        && !old.is_dotted()
    {
        let span = old.span().context("missing inline value")?;
        text.replace_range(span, &to_toml(value)?.to_string());
        return Ok(text);
    }
    if let Some((table, depth)) = inline {
        return edit_inline(raw, table, &path[depth..], value);
    }
    let mut cuts = Vec::new();
    if let Some(old) = current {
        if let Some(table) = old.as_table() {
            table_lines(raw, table, &mut cuts)?;
        } else {
            cuts.push(lines(raw, old.span().context("missing TOML value")?));
        }
    }
    cuts.sort_unstable_by_key(|range| range.start);
    let header = current
        .and_then(Item::as_table)
        .filter(|t| !t.is_implicit())
        .and_then(Table::span);
    let mut insertion = raw.len();
    for range in cuts.into_iter().rev() {
        if value.is_some() && header.as_ref().is_some_and(|h| range.contains(&h.start)) {
            insertion = range.end;
        } else {
            text.replace_range(range.clone(), "");
            insertion -= range.len();
        }
    }
    if let Some(value) = value {
        let body = to_inline(value.as_object().context("expected a TOML table")?)?.into_table();
        let mut block = String::new();
        if insertion > 0 && !text[..insertion].ends_with('\n') {
            block.push_str(eol);
        }
        if header.is_none() {
            block.push_str(&format!("[{}]{eol}", key_path(path)));
        }
        block.push_str(&apply_line_ending(body.to_string(), eol));
        text.insert_str(insertion, &block);
    }
    // A final line without a terminator stays that way after an append or cut.
    if !raw.is_empty() && !raw.ends_with('\n') && text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}
