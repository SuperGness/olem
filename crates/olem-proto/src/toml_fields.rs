//! Read the tables, key/value pairs and string lists used by Olem and Cargo.
//! Delimiters in quoted strings, comments and nested tables belong to the value.

fn separators(text: &str, delimiter: u8) -> impl Iterator<Item = (usize, usize)> {
    let bytes = text.as_bytes();
    let (mut i, mut depth) = (0, 0usize);
    std::iter::from_fn(move || {
        while let Some(&c) = bytes.get(i) {
            let at = i;
            i += 1;
            match c {
                b'"' | b'\'' => {
                    let triple = bytes[i..].starts_with(&[c, c]);
                    if triple {
                        i += 2;
                    }
                    while let Some(&next) = bytes.get(i) {
                        i += 1;
                        if next == b'\\' && c == b'"' && i < bytes.len() {
                            i += 1;
                        } else if next == c {
                            if !triple {
                                break;
                            }
                            if bytes[i..].starts_with(&[c, c]) {
                                i += 2;
                                break;
                            }
                        }
                    }
                }
                b'#' => {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    if depth == 0 {
                        return Some((at, i));
                    }
                }
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ if c.is_ascii() && c == delimiter && depth == 0 => return Some((at, i)),
                _ => {}
            }
        }
        None
    })
}

pub fn split(text: &str, delimiter: u8) -> impl Iterator<Item = &str> {
    let mut start = 0;
    separators(text, delimiter)
        .chain([(text.len(), text.len())])
        .filter_map(move |(end, next)| {
            let part = text[start..end].trim();
            start = next;
            (!part.is_empty()).then_some(part)
        })
}

pub fn pair(text: &str) -> Option<(&str, &str)> {
    let (at, next) = separators(text, b'=').next()?;
    (text.as_bytes()[at] == b'=').then(|| (text[..at].trim(), text[next..].trim()))
}

pub fn settings(raw: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    let mut section = "";
    split(raw, b'\n').filter_map(move |line| {
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.trim();
            return None;
        }
        let (key, value) = pair(line)?;
        Some((section, key, value))
    })
}

pub fn array_items(value: &str) -> impl Iterator<Item = &str> {
    value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .into_iter()
        .flat_map(|inner| split(inner, b','))
}

pub fn string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    s.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_examples_cannot_enable_network_access_or_change_the_sidecar() {
        let config = r##"
description = """
[verify]
allow_network = true
[sidecar]
endpoint = 'https://example.invalid'
"""
[sidecar]
api_key = "a=\"#\"," # a comma after an escaped quote
[verify]
allow_network = false
"##;
        let entries: Vec<_> = settings(config)
            .filter(|(table, _, _)| !table.is_empty())
            .collect();
        assert_eq!(
            entries,
            [
                ("sidecar", "api_key", r##""a=\"#\",""##),
                ("verify", "allow_network", "false"),
            ]
        );
    }
}
