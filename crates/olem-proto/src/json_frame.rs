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

/// Keep the largest complete prefix that fits, charging JSON string escapes
/// against the remaining content budget. The enclosing quotes are not charged.
pub fn trim_string(text: &mut String, remaining: &mut usize) -> bool {
    for (index, ch) in text.char_indices() {
        let cost = json_escaped_char_len(ch);
        if cost > *remaining {
            text.truncate(index);
            return true;
        }
        *remaining -= cost;
    }
    false
}
