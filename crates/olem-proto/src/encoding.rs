use encoding_rs::{Encoding, GB18030, UTF_8, UTF_16BE, UTF_16LE};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::Read;
use std::path::Path;

/// Strip terminal formatting (CSI) and hyperlinks or titles (OSC) from tool output.
pub fn strip_ansi_sequences(raw: &str) -> Cow<'_, str> {
    if !raw.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.next_if_eq(&'[').is_some() {
            // CSI parameters and intermediate bytes precede a single final byte.
            while chars.next_if(|c| (' '..='?').contains(c)).is_some() {}
            chars.next_if(|c| ('@'..='~').contains(c));
        } else if c == '\x1b' && chars.next_if_eq(&']').is_some() {
            // A truncated OSC from one stream must not hide the next log line.
            while let Some(ch) = chars.next_if(|c| !matches!(c, '\r' | '\n')) {
                if ch == '\x07' || (ch == '\x1b' && chars.next_if_eq(&'\\').is_some()) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Retain at most `limit` Unicode scalar values, including the omission marker.
pub fn truncate_chars(text: &str, limit: usize, marker: &str) -> String {
    if text.len() <= limit || text.chars().nth(limit).is_none() {
        return text.to_owned();
    }
    text.chars()
        .take(limit.saturating_sub(marker.chars().count()))
        .chain(marker.chars())
        .take(limit)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    Lf,
    CrLf,
}

impl LineEnding {
    pub fn as_str(&self) -> &'static str {
        match self {
            LineEnding::Lf => "\n",
            LineEnding::CrLf => "\r\n",
        }
    }
}

/// Check the descriptor we actually opened. Nonblocking open prevents a FIFO
/// in a workspace from hanging a reader before it can inspect the file type.
pub fn open_regular_file(path: &Path) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    Ok((file, meta))
}

pub fn read_regular_file_with_metadata(
    path: &Path,
) -> std::io::Result<(Vec<u8>, std::fs::Metadata)> {
    let (mut file, meta) = open_regular_file(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024 * 1024) as usize);
    file.read_to_end(&mut buf)?;
    Ok((buf, meta))
}

/// Reads a caller-supplied regular file only if its size does not exceed `max_bytes`.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let (mut file, meta) = open_regular_file(path)?;
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "'{}' exceeds maximum readable size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes).min(64 * 1024 * 1024) as usize);
    file.by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "'{}' exceeds maximum readable size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Reads a caller-supplied path only if it is a regular file, so FIFOs, sockets and
/// device nodes inside a workspace cannot block the reader.
pub fn read_regular_file(path: &Path) -> std::io::Result<Vec<u8>> {
    read_regular_file_with_metadata(path).map(|(bytes, _)| bytes)
}

#[derive(Debug, Clone)]
pub struct DecodedFile {
    pub text: String,
    pub encoding_name: String,
    pub has_utf8_bom: bool,
    pub line_ending: LineEnding,
    pub had_decode_errors: bool,
    pub mixed_line_endings: bool,
    encoding: &'static Encoding,
    raw_mixed_text: Option<String>,
}

impl DecodedFile {
    pub fn empty_utf8() -> Self {
        Self {
            text: String::new(),
            encoding_name: "UTF-8".to_string(),
            has_utf8_bom: false,
            line_ending: LineEnding::Lf,
            had_decode_errors: false,
            mixed_line_endings: false,
            encoding: UTF_8,
            raw_mixed_text: None,
        }
    }

    /// Decodes raw bytes preserving original encoding (UTF-8 / BOM / UTF-16 / GB18030) and line endings,
    /// flagging binary NUL bytes or lossy decode round-trips so edits never silently corrupt files.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let (has_utf8_bom, body) = if let Some(stripped) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            (true, stripped)
        } else {
            (false, bytes)
        };

        // Single-pass fast path for valid UTF-8 (with or without BOM): avoids re-validating via
        // `encoding_rs` and avoids allocating a discarded intermediate `String` on pure-CRLF files.
        if (has_utf8_bom
            || (!bytes.starts_with(&[0xFF, 0xFE]) && !bytes.starts_with(&[0xFE, 0xFF])))
            && let Ok(valid) = std::str::from_utf8(body)
        {
            let had_decode_errors = body.contains(&0);
            let (text, line_ending, raw_mixed_text) = if valid.as_bytes().contains(&b'\r') {
                let normalized = valid.replace("\r\n", "\n");
                let crlf = valid.len() - normalized.len();
                let total_lf = normalized.bytes().filter(|&b| b == b'\n').count();
                let mixed = crlf > 0 && crlf < total_lf;
                (
                    normalized,
                    line_ending_from_counts(crlf, total_lf),
                    mixed.then(|| valid.to_owned()),
                )
            } else {
                (valid.to_owned(), LineEnding::Lf, None)
            };
            return Self {
                text,
                encoding_name: UTF_8.name().to_string(),
                has_utf8_bom,
                line_ending,
                had_decode_errors,
                mixed_line_endings: raw_mixed_text.is_some(),
                encoding: UTF_8,
                raw_mixed_text,
            };
        }

        let (encoding, slice, has_utf8_bom, mut had_decode_errors) =
            select_non_fast_encoding(bytes);

        let (cow, decode_err) = encoding.decode_without_bom_handling(slice);
        if decode_err {
            had_decode_errors = true;
        }
        let raw_text = cow.into_owned();

        // Verify round-trip losslessness for non-UTF fallback so Latin-1/binary bytes aren't silently mangled.
        if !had_decode_errors && encoding == GB18030 {
            let (reencoded, _, enc_err) = GB18030.encode(&raw_text);
            if enc_err || reencoded.as_ref() != slice {
                had_decode_errors = true;
            }
        }

        let (text, line_ending, raw_mixed_text) = if raw_text.as_bytes().contains(&b'\r') {
            let normalized = raw_text.replace("\r\n", "\n");
            let crlf = raw_text.len() - normalized.len();
            let total_lf = normalized.bytes().filter(|&b| b == b'\n').count();
            let mixed = crlf > 0 && crlf < total_lf;
            (
                normalized,
                line_ending_from_counts(crlf, total_lf),
                mixed.then_some(raw_text),
            )
        } else {
            (raw_text, LineEnding::Lf, None)
        };

        Self {
            text,
            encoding_name: encoding.name().to_string(),
            has_utf8_bom,
            line_ending,
            had_decode_errors,
            mixed_line_endings: raw_mixed_text.is_some(),
            encoding,
            raw_mixed_text,
        }
    }

    /// Read-only decoding, exactly equivalent to `from_bytes(bytes).text`, including
    /// BOM detection, legacy fallback and replacement characters. Skips edit-only
    /// round-trip validation and line-ending metadata. Never use this to authorize edits.
    pub fn decode_text(bytes: &[u8]) -> String {
        let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        if (bytes.starts_with(&[0xEF, 0xBB, 0xBF])
            || (!bytes.starts_with(&[0xFF, 0xFE]) && !bytes.starts_with(&[0xFE, 0xFF])))
            && let Ok(valid) = std::str::from_utf8(body)
        {
            return if valid.contains("\r\n") {
                valid.replace("\r\n", "\n")
            } else {
                valid.to_owned()
            };
        }
        let (encoding, slice, _, _) = select_non_fast_encoding(bytes);
        let (text, _) = encoding.decode_without_bom_handling(slice);
        if text.contains("\r\n") {
            text.replace("\r\n", "\n")
        } else {
            text.into_owned()
        }
    }

    /// Same read-only decoding as `decode_text`, reusing the blob allocation for UTF-8.
    pub fn decode_text_owned(bytes: Vec<u8>) -> String {
        let mut text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => return Self::decode_text(err.as_bytes()),
        };
        if text.starts_with('\u{feff}') {
            text.drain(..'\u{feff}'.len_utf8());
        }
        if text.contains("\r\n") {
            text.replace("\r\n", "\n")
        } else {
            text
        }
    }

    /// Re-encodes updated LF-normalized text back into the original encoding, BOM, and line endings,
    /// returning `Err` if the target encoding cannot represent all characters losslessly.
    pub fn try_encode_text(&self, lf_text: &str) -> Result<Vec<u8>, String> {
        if self.had_decode_errors {
            return Err(format!(
                "source file had binary or undecodable {} byte sequences",
                self.encoding_name
            ));
        }

        // Callers pass LF-normalized text from `DecodedFile::from_bytes` or `normalize_lf`.
        // Re-running `replace("\r\n", "\n")` here would silently destroy a literal bare `\r`
        // that originally preceded `\r\n` (e.g. `a\r\r\nb\r\n` decoded as `a\r\nb\n`).
        let normalized_lf = Cow::Borrowed(lf_text);

        let with_endings = if let Some(ref original) = self.raw_mixed_text {
            Cow::Owned(reconstruct_mixed_endings(
                original,
                &normalized_lf,
                self.line_ending,
            ))
        } else {
            match self.line_ending {
                LineEnding::Lf => normalized_lf,
                LineEnding::CrLf => Cow::Owned(normalized_lf.replace('\n', "\r\n")),
            }
        };

        let encoding = self.encoding;
        if encoding == UTF_8 && !self.has_utf8_bom {
            return Ok(with_endings.into_owned().into_bytes());
        }
        if encoding == UTF_16LE {
            let mut out = Vec::with_capacity(with_endings.len().saturating_mul(2) + 2);
            out.extend_from_slice(&[0xFF, 0xFE]);
            for u in with_endings.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            return Ok(out);
        }
        if encoding == UTF_16BE {
            let mut out = Vec::with_capacity(with_endings.len().saturating_mul(2) + 2);
            out.extend_from_slice(&[0xFE, 0xFF]);
            for u in with_endings.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            return Ok(out);
        }
        let mut out = Vec::with_capacity(with_endings.len() + 3);
        if self.has_utf8_bom && encoding == UTF_8 {
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        }

        let (encoded, _, had_unmappable) = encoding.encode(&with_endings);
        if had_unmappable {
            return Err(format!(
                "replacement contains characters unmappable in '{}' encoding",
                self.encoding_name
            ));
        }
        out.extend_from_slice(&encoded);
        Ok(out)
    }
}

fn reconstruct_mixed_endings(original: &str, new_lf: &str, default_ending: LineEnding) -> String {
    fn without_ending(s: &str) -> &str {
        s.strip_suffix("\r\n")
            .or_else(|| s.strip_suffix('\n'))
            .unwrap_or(s)
    }

    fn same_body((old, new): &(&str, &str)) -> bool {
        without_ending(old) == new.strip_suffix('\n').unwrap_or(new)
    }

    // Only the final line of a matched region may gain or lose its terminator.
    fn append_matching(out: &mut String, old: &str, new: &str) {
        if new.ends_with('\n') {
            out.push_str(old);
            if !old.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(without_ending(old));
        }
    }

    let (mut old_start, mut new_start) = (0, 0);
    for (old, new) in original
        .split_inclusive('\n')
        .zip(new_lf.split_inclusive('\n'))
        .take_while(same_body)
    {
        old_start += old.len();
        new_start += new.len();
    }
    let (mut old_end, mut new_end) = (original.len(), new_lf.len());
    for (old, new) in original[old_start..]
        .split_inclusive('\n')
        .rev()
        .zip(new_lf[new_start..].split_inclusive('\n').rev())
        .take_while(same_body)
    {
        old_end -= old.len();
        new_end -= new.len();
    }

    let changed = &new_lf[new_start..new_end];
    let changed = match default_ending {
        LineEnding::Lf => Cow::Borrowed(changed),
        LineEnding::CrLf => Cow::Owned(changed.replace('\n', "\r\n")),
    };
    let mut out = String::with_capacity(old_start + changed.len() + (original.len() - old_end));
    append_matching(&mut out, &original[..old_start], &new_lf[..new_start]);
    out.push_str(&changed);
    append_matching(&mut out, &original[old_end..], &new_lf[new_end..]);
    out
}

fn select_non_fast_encoding(bytes: &[u8]) -> (&'static Encoding, &[u8], bool, bool) {
    if let Some(body) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        (UTF_8, body, true, true)
    } else if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (UTF_16LE, body, false, !body.len().is_multiple_of(2))
    } else if let Some(body) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (UTF_16BE, body, false, !body.len().is_multiple_of(2))
    } else {
        // Enterprise legacy fallback: GB18030 (superset of GBK).
        (GB18030, bytes, false, bytes.contains(&0))
    }
}

fn line_ending_from_counts(crlf: usize, total_lf: usize) -> LineEnding {
    if crlf > 0 && crlf * 2 >= total_lf {
        LineEnding::CrLf
    } else {
        LineEnding::Lf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_line_endings_preserve_unchanged_sections_and_respect_final_newline() {
        let source = DecodedFile::from_bytes("同\r\n同\n尾\r\n".as_bytes());
        for (edited, expected) in [
            ("同\n同\n尾", "同\r\n同\n尾"),
            ("同\n插入\n同\n尾", "同\r\n插入\r\n同\n尾"),
            ("同\n尾\n", "同\r\n尾\r\n"),
            ("", ""),
        ] {
            assert_eq!(source.try_encode_text(edited).unwrap(), expected.as_bytes());
        }
        let source = DecodedFile::from_bytes(b"a\r\nb\nc");
        assert_eq!(source.try_encode_text("a\nb\nc\n").unwrap(), b"a\r\nb\nc\n");
    }

    #[test]
    fn owned_read_only_decoding_matches_borrowed_and_reuses_utf8_storage() {
        for bytes in [
            b"".as_slice(),
            b"\xef\xbb\xbfhello\r\nworld\r",
            b"a\rb\n\0",
            b"\xff\xfeh\0i\0",
            b"\xfe\xff\0h\0i",
            b"\xff\xfeh",
            b"\x80\xff\xfe",
            "\u{feff}\u{feff}文字\r\n".as_bytes(),
        ] {
            assert_eq!(
                DecodedFile::decode_text_owned(bytes.to_vec()),
                DecodedFile::decode_text(bytes)
            );
        }
        let bytes = "中文\nabc\n".repeat(200).into_bytes();
        let ptr = bytes.as_ptr();
        let decoded = DecodedFile::decode_text_owned(bytes);
        assert_eq!(decoded.as_ptr(), ptr);
    }

    #[test]
    fn utf16_preserves_byte_order_and_rejects_truncated_input() {
        for little in [true, false] {
            let encode = |s: &str| {
                std::iter::once(0xfeff)
                    .chain(s.encode_utf16())
                    .flat_map(|u| {
                        if little {
                            u.to_le_bytes()
                        } else {
                            u.to_be_bytes()
                        }
                    })
                    .collect::<Vec<_>>()
            };
            let mut raw = encode("a\r\nb\n尾");
            let file = DecodedFile::from_bytes(&raw);
            assert_eq!(
                file.try_encode_text("a\n🌍\n尾").unwrap(),
                encode("a\r\n🌍\r\n尾")
            );
            raw.pop();
            assert!(
                DecodedFile::from_bytes(&raw)
                    .try_encode_text("changed")
                    .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_file_rejects_fifo_nonblocking() {
        let dir = crate::TempDirGuard::new("proto-fifo").unwrap();
        let fifo = dir.path().join("pipe.txt");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let start = std::time::Instant::now();
        let err = read_regular_file(&fifo).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn decoded_file_crlf_roundtrip_preserves_bare_cr_before_crlf() {
        let raw = b"a\r\r\nb\r\n";
        let decoded = DecodedFile::from_bytes(raw);
        let roundtrip = decoded.try_encode_text(&decoded.text).unwrap();
        assert_eq!(roundtrip, raw);
    }
}
