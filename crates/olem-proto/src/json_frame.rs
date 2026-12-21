//! JSON framing for MCP and the Debug Adapter Protocol.

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Write};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Newline,
    ContentLength,
}

pub async fn read<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<(String, Framing)>> {
    let mut line = String::new();
    let mut header_bytes = 0;
    let mut content_len = None;
    loop {
        line.clear();
        let remaining = max_bytes - header_bytes;
        let n = (&mut *reader)
            .take((remaining as u64).saturating_add(1))
            .read_line(&mut line)
            .await?;
        if n == 0 {
            anyhow::ensure!(header_bytes == 0, "EOF while reading JSON-RPC headers");
            return Ok(None);
        }
        anyhow::ensure!(
            n <= remaining,
            "stdio JSON-RPC line or headers exceed maximum frame bytes"
        );
        let text = line.trim();
        if header_bytes == 0 {
            if text.is_empty() {
                continue;
            }
            let is_header = text.split_once(':').is_some_and(|(key, _)| {
                let key = key.trim();
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
            if !is_header {
                return Ok(Some((line, Framing::Newline)));
            }
        }
        header_bytes += n;
        if text.is_empty() {
            break;
        }
        if let Some((key, value)) = text.split_once(':')
            && key.trim().eq_ignore_ascii_case("content-length")
        {
            anyhow::ensure!(
                content_len.is_none(),
                "duplicate JSON-RPC Content-Length header"
            );
            content_len = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .context("invalid JSON-RPC Content-Length")?,
            );
        }
    }
    let len = content_len.context("missing Content-Length header in JSON-RPC frame")?;
    anyhow::ensure!(
        (1..=max_bytes).contains(&len),
        "JSON-RPC Content-Length {len} out of bounds"
    );
    line.clear();
    let received = reader.take(len as u64).read_to_string(&mut line).await?;
    anyhow::ensure!(
        received == len,
        "truncated JSON-RPC body expected={len} received={received}"
    );
    Ok(Some((line, Framing::ContentLength)))
}

pub fn encode_jsonrpc_frame(msg: &Value, framing: Framing) -> std::io::Result<Vec<u8>> {
    let mut body = serde_json::to_vec(msg)?;
    match framing {
        Framing::Newline => {
            body.push(b'\n');
            Ok(body)
        }
        Framing::ContentLength => {
            let mut buf = Vec::with_capacity(32 + body.len());
            write!(&mut buf, "Content-Length: {}\r\n\r\n", body.len())?;
            buf.extend_from_slice(&body);
            Ok(buf)
        }
    }
}

/// Count the exact JSON bytes, including string escaping, without retaining a copy.
pub fn encoded_len(value: &impl Serialize) -> serde_json::Result<usize> {
    struct Count(usize);

    impl Write for Count {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0 += data.len();
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut count = Count(0);
    serde_json::to_writer(&mut count, value)?;
    Ok(count.0)
}

fn json_escaped_char_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

fn string_prefix_len(text: &str, remaining: &mut usize) -> usize {
    for (index, ch) in text.char_indices() {
        let cost = json_escaped_char_len(ch);
        if cost > *remaining {
            return index;
        }
        *remaining -= cost;
    }
    text.len()
}

/// Keep the largest complete prefix that fits, charging JSON string escapes
/// against the remaining content budget. The enclosing quotes are not charged.
pub fn trim_string(text: &mut String, remaining: &mut usize) -> bool {
    let end = string_prefix_len(text, remaining);
    let truncated = end < text.len();
    text.truncate(end);
    truncated
}

/// Script results cross the wire as strings. Preserve plain text, but keep a
/// returned array or object parseable even when the host limit is smaller.
pub fn trim_code_output(text: &mut String, mut budget: usize) -> bool {
    let end = string_prefix_len(text, &mut budget);
    if end == text.len() {
        return false;
    }
    let container =
        text.starts_with(['[', '{']) && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok();
    text.truncate(end);
    if container {
        close_json_prefix(text, budget);
    }
    true
}

/// Finish a bounded prefix of serializer output without visiting the omitted
/// data. Only cut between members, reserving one byte per closing delimiter.
pub fn close_json_prefix(text: &mut String, spare: usize) {
    let mut closing = Vec::new();
    let mut end = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, byte) in text.bytes().enumerate() {
        let room = text.len() - i + spare;
        if room < closing.len() {
            break;
        }
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'[' | b'{' => {
                if room < closing.len() + 2 {
                    break;
                }
                closing.push(if byte == b'[' { ']' } else { '}' });
                end = i + 1;
            }
            b']' | b'}' => {
                closing.pop();
                end = i + 1;
            }
            b',' => end = i,
            _ => {}
        }
    }
    text.truncate(end);
    text.extend(closing.into_iter().rev());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_prefixes_fit_at_every_byte_boundary() {
        let value =
            serde_json::json!({"a": [1, {"b\"}": "x,]\\中\n", "c": true}, null], "d": 12345});
        let full = value.to_string();
        for limit in 0..=encoded_len(&full).unwrap() {
            let mut s = full.clone();
            let clipped = trim_code_output(&mut s, limit);
            assert!(encoded_len(&s).unwrap() - 2 <= limit, "{limit} {s}");
            if limit < 2 {
                assert!(s.is_empty());
            } else {
                let parsed = serde_json::from_str::<Value>(&s).unwrap();
                assert!(parsed.is_object());
                if !clipped {
                    assert_eq!(parsed, value);
                }
            }
        }
    }
}
