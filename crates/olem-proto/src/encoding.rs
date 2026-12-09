use encoding_rs::{Encoding, GB18030, UTF_8, UTF_16BE, UTF_16LE};
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone)]
pub struct DecodedFile {
    pub text: String,
    pub encoding_name: String,
    pub has_utf8_bom: bool,
    pub line_ending: LineEnding,
    pub had_decode_errors: bool,
    pub mixed_line_endings: bool,
    raw_mixed_lines: Option<Vec<(String, bool)>>,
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
            raw_mixed_lines: None,
        }
    }

    /// Decodes raw bytes preserving original encoding (UTF-8 / BOM / UTF-16 / GB18030) and line endings,
    /// flagging binary NUL bytes or lossy decode round-trips so edits never silently corrupt files.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let (encoding, slice, has_utf8_bom, mut had_decode_errors) = select_encoding(bytes);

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

        let crlf = raw_text.matches("\r\n").count();
        let total_lf = raw_text.matches('\n').count();
        let line_ending = line_ending_from_counts(crlf, total_lf);
        let mixed_line_endings = crlf > 0 && crlf < total_lf;

        let raw_mixed_lines = if mixed_line_endings {
            Some(split_raw_lines_with_endings(&raw_text))
        } else {
            None
        };

        let normalized = if crlf > 0 {
            raw_text.replace("\r\n", "\n")
        } else {
            raw_text
        };

        Self {
            text: normalized,
            encoding_name: encoding.name().to_string(),
            has_utf8_bom,
            line_ending,
            had_decode_errors,
            mixed_line_endings,
            raw_mixed_lines,
        }
    }

    /// Read-only decoding, exactly equivalent to `from_bytes(bytes).text`, including
    /// BOM detection, legacy fallback and replacement characters. Skips edit-only
    /// round-trip validation and per-line copies. Never use this to authorize edits.
    pub fn decode_text(bytes: &[u8]) -> String {
        let (encoding, slice, _, _) = select_encoding(bytes);
        let (text, _) = encoding.decode_without_bom_handling(slice);
        if text.contains("\r\n") {
            text.replace("\r\n", "\n")
        } else {
            text.into_owned()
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

        let normalized_lf = if lf_text.contains("\r\n") {
            lf_text.replace("\r\n", "\n")
        } else {
            lf_text.to_string()
        };

        let with_endings = if let Some(ref orig_lines) = self.raw_mixed_lines {
            reconstruct_mixed_endings(orig_lines, &normalized_lf, self.line_ending)
        } else {
            match self.line_ending {
                LineEnding::Lf => normalized_lf,
                LineEnding::CrLf => normalized_lf.replace('\n', "\r\n"),
            }
        };

        let encoding = Encoding::for_label(self.encoding_name.as_bytes()).unwrap_or(UTF_8);
        let mut out = Vec::with_capacity(with_endings.len() + 4);
        if self.has_utf8_bom && encoding == UTF_8 {
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        } else if encoding == UTF_16LE {
            out.extend_from_slice(&[0xFF, 0xFE]);
            for u in with_endings.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            return Ok(out);
        } else if encoding == UTF_16BE {
            out.extend_from_slice(&[0xFE, 0xFF]);
            for u in with_endings.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            return Ok(out);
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

    /// Re-encodes updated LF-normalized text back into the original encoding, BOM, and line endings.
    pub fn encode_text(&self, lf_text: &str) -> Vec<u8> {
        if let Ok(bytes) = self.try_encode_text(lf_text) {
            return bytes;
        }
        let with_endings = match self.line_ending {
            LineEnding::Lf => lf_text.to_string(),
            LineEnding::CrLf => lf_text.replace("\r\n", "\n").replace('\n', "\r\n"),
        };
        let encoding = Encoding::for_label(self.encoding_name.as_bytes()).unwrap_or(UTF_8);
        let (encoded, _, _) = encoding.encode(&with_endings);
        encoded.into_owned()
    }
}

fn split_raw_lines_with_endings(raw_text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for seg in raw_text.split_inclusive('\n') {
        if let Some(stripped) = seg.strip_suffix("\r\n") {
            out.push((stripped.to_string(), true));
        } else if let Some(stripped) = seg.strip_suffix('\n') {
            out.push((stripped.to_string(), false));
        } else {
            out.push((seg.to_string(), false));
        }
    }
    out
}

fn reconstruct_mixed_endings(
    orig: &[(String, bool)],
    new_lf: &str,
    default_ending: LineEnding,
) -> String {
    let mut new_segs: Vec<(&str, bool)> = Vec::new();
    for seg in new_lf.split_inclusive('\n') {
        if let Some(s) = seg.strip_suffix('\n') {
            new_segs.push((s, true));
        } else {
            new_segs.push((seg, false));
        }
    }
    if !new_lf.ends_with('\n') && !new_lf.is_empty() {
        // Ensure final non-newline tail is captured if split_inclusive already emitted it
    }

    let mut prefix = 0usize;
    while prefix < orig.len() && prefix < new_segs.len() && orig[prefix].0 == new_segs[prefix].0 {
        prefix += 1;
    }

    let mut orig_end = orig.len();
    let mut new_end = new_segs.len();
    while orig_end > prefix && new_end > prefix && orig[orig_end - 1].0 == new_segs[new_end - 1].0 {
        orig_end -= 1;
        new_end -= 1;
    }

    let mut out = String::with_capacity(new_lf.len() + new_segs.len());
    for (idx, &(body, has_nl)) in new_segs.iter().enumerate() {
        out.push_str(body);
        if has_nl {
            let use_crlf = if idx < prefix {
                orig[idx].1
            } else if idx >= new_end {
                let orig_idx = orig_end + (idx - new_end);
                orig.get(orig_idx)
                    .map(|x| x.1)
                    .unwrap_or(default_ending == LineEnding::CrLf)
            } else {
                default_ending == LineEnding::CrLf
            };
            if use_crlf {
                out.push_str("\r\n");
            } else {
                out.push('\n');
            }
        }
    }
    out
}

fn select_encoding(bytes: &[u8]) -> (&'static Encoding, &[u8], bool, bool) {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let body = &bytes[3..];
        let bad = std::str::from_utf8(body).is_err() || body.contains(&0);
        (UTF_8, body, true, bad)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        let body = &bytes[2..];
        (UTF_16LE, body, false, !body.len().is_multiple_of(2))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let body = &bytes[2..];
        (UTF_16BE, body, false, !body.len().is_multiple_of(2))
    } else if std::str::from_utf8(bytes).is_ok() {
        (UTF_8, bytes, false, bytes.contains(&0))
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
    fn preserves_crlf_and_bom() {
        let raw = b"\xEF\xBB\xBFfn a() {}\r\nfn b() {}\r\n";
        let dec = DecodedFile::from_bytes(raw);
        assert!(dec.has_utf8_bom);
        assert_eq!(dec.line_ending, LineEnding::CrLf);
        assert_eq!(dec.text, "fn a() {}\nfn b() {}\n");
        let re = dec.encode_text("fn a() {}\nfn c() {}\n");
        assert_eq!(re, b"\xEF\xBB\xBFfn a() {}\r\nfn c() {}\r\n");
    }

    #[test]
    fn readonly_decode_matches_edit_decode_for_all_fallbacks() {
        let mut samples: Vec<Vec<u8>> = vec![
            vec![],
            b"a\r\nb\nc\r\nlast\r".to_vec(),
            b"\xEF\xBB\xBFbom\r\n".to_vec(),
            b"a\0b".to_vec(),
            b"\xEF\xBB\xBF\xFF\r\n".to_vec(),
            b"\xFF\xFE\x00".to_vec(),
            b"\xFE\xFF\xD8\x00".to_vec(),
            b"\x81\x30\xFF".to_vec(),
        ];
        let text = "中文\r\nsecond\nlast\r";
        samples.push(GB18030.encode(text).0.into_owned());
        for little in [true, false] {
            let mut raw = if little {
                vec![0xFF, 0xFE]
            } else {
                vec![0xFE, 0xFF]
            };
            for unit in text.encode_utf16() {
                raw.extend_from_slice(&if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            samples.push(raw);
        }
        // Exercise invalid UTF-8/legacy tails and binary inputs without a new dependency.
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let bytes = [a, b, b'\r', b'\n'];
                assert_eq!(
                    DecodedFile::decode_text(&bytes),
                    DecodedFile::from_bytes(&bytes).text
                );
            }
        }
        for bytes in samples {
            let decoded = DecodedFile::from_bytes(&bytes);
            assert_eq!(DecodedFile::decode_text(&bytes), decoded.text);
            if !decoded.had_decode_errors {
                assert_eq!(decoded.try_encode_text(&decoded.text).unwrap(), bytes);
            } else {
                assert!(decoded.try_encode_text(&decoded.text).is_err());
            }
        }
    }

    #[test]
    fn line_ending_statistics_keep_majority_and_tie_behavior() {
        for (text, ending, mixed) in [
            ("a\r\nb\n", LineEnding::CrLf, true),
            ("a\r\nb\nc\n", LineEnding::Lf, true),
            ("a\r\nb\r\n", LineEnding::CrLf, false),
            ("no newline", LineEnding::Lf, false),
        ] {
            let decoded = DecodedFile::from_bytes(text.as_bytes());
            assert_eq!(decoded.line_ending, ending);
            assert_eq!(decoded.mixed_line_endings, mixed);
            assert_eq!(
                decoded.try_encode_text(&decoded.text).unwrap(),
                text.as_bytes()
            );
        }
    }

    #[test]
    fn preserves_gb18030() {
        let sample = "// 中文注释\r\nlet x = 1;\r\n";
        let (gb_bytes, _, _) = GB18030.encode(sample);
        let dec = DecodedFile::from_bytes(&gb_bytes);
        assert_eq!(dec.encoding_name, "gb18030");
        assert_eq!(dec.line_ending, LineEnding::CrLf);
        assert!(dec.text.contains("中文注释"));
        let re = dec.encode_text(&dec.text);
        assert_eq!(re, gb_bytes.as_ref());
    }
}
