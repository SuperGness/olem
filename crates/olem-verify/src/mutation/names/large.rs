//! Prefer the complete program with plain comments and blank lines elided.
//! For larger targets, retain a sparse index of independently verifiable blocks.
mod functions;

use super::{FilterWriter, MAX_SOURCE_BYTES, Source};
use memchr::{memchr, memchr_iter, memmem, memrchr};
use olem_proto::GrammarId;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const PAGE: usize = 4096;
const MAX_GAPS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Gap {
    start: u64,
    end: u64,
    line: usize,
    newlines: usize,
}

// The same content hash can occur with different extensions. Check the
// language at lookup time, since the snapshot reader only gets a byte stream.
const HASH_COMMENT: u8 = 1;
const SLASH_COMMENT: u8 = 2;
const QUOTED: u8 = 4;
const ANGLE: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Summary {
    len: u64,
    flags: u8,
    gaps: Vec<Gap>,
    digest: Option<[u8; 32]>,
    blocks: Vec<functions::Block>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Start,
    Blank,
    Hash,
    Slash,
    Block,
    Code,
}

fn lines(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let end = memchr(b'\n', bytes).map_or(bytes.len(), |i| i + 1);
        let (line, rest) = bytes.split_at(end);
        bytes = rest;
        Some(line)
    })
}

// Pages end at a newline, except inside a very long line. Keep the opening
// and closing delimiters of long comments, and the newline before any gap.
fn padding(page: &[u8], mode: &mut Mode) -> Option<u8> {
    if *mode == Mode::Start
        && page[0].is_ascii_alphanumeric()
        && page.ends_with(b"\n")
        && !page.contains(&b'/')
    {
        // A page beginning with code must stay. Without a block opener the
        // next page also starts on a normal line.
        return None;
    }
    let before = *mode;
    let mut flags = 0;
    let mut safe = true;
    for line in lines(page) {
        let mut body = line;
        if *mode == Mode::Start {
            body = body.trim_ascii_start();
            *mode = if body.is_empty() {
                Mode::Blank
            } else if let Some(text) = body.strip_prefix(b"//") {
                body = text;
                Mode::Slash
            } else if let Some(text) = body.strip_prefix(b"#") {
                body = text;
                Mode::Hash
            } else if let Some(text) = body.strip_prefix(b"/*") {
                body = text;
                safe = false;
                Mode::Block
            } else {
                Mode::Code
            };
        }
        match *mode {
            Mode::Blank => {}
            Mode::Hash => flags |= HASH_COMMENT,
            Mode::Slash | Mode::Block => flags |= SLASH_COMMENT,
            _ => safe = false,
        }
        // Exclude delimiters, escapes, interpolation and directives. Stop
        // treating a block as plain text as soon as its contents are uncertain.
        let body = body.strip_suffix(b"\r\n").unwrap_or(body);
        if *mode != Mode::Code
            && !body.iter().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b' ' | b'\t' | b'\n' | b'_' | b'-' | b'.' | b',')
            })
        {
            *mode = Mode::Code;
            safe = false;
        }
        if line.ends_with(b"\n") && *mode != Mode::Block {
            *mode = Mode::Start;
        }
    }
    (safe && before == *mode).then_some(flags)
}

// Once a multiline literal could have begun, keep the rest verbatim. Ordinary
// quoted imports can precede a gap in languages with single-line strings.
fn opaque(page: &[u8], keep_partial_quotes: bool) -> bool {
    page.contains(&b'`')
        || page.contains(&b'\\')
        || (page.contains(&b'\'') || page.contains(&b'"'))
            && (keep_partial_quotes && !page.ends_with(b"\n")
                || page.contains(&b'\'') && memmem::find(page, b"'''").is_some()
                || page.contains(&b'"') && memmem::find(page, b"\"\"\"").is_some())
}

pub(super) fn index(mut file: impl Read, writer: &mut FilterWriter) -> io::Result<u64> {
    let mut page = Vec::with_capacity(PAGE);
    let mut gaps = Vec::<Gap>::new();
    let mut kept = None;
    let mut blocks = functions::Index::default();
    let mut compact = true;
    let (mut offset, mut line) = (0, 1);
    let (mut flags, mut prefix) = (0, 0);
    let mut mode = Mode::Start;
    let mut verbatim = false;
    loop {
        file.by_ref()
            .take((PAGE - page.len()) as u64)
            .read_to_end(&mut page)?;
        if page.is_empty() {
            break;
        }
        let end = memrchr(b'\n', &page).map_or(page.len(), |i| i + 1);
        // Never shorten indentation on a nonblank line, even when it spans pages.
        if compact
            && mode == Mode::Blank
            && !page
                .iter()
                .take_while(|&&b| b != b'\n')
                .all(u8::is_ascii_whitespace)
        {
            compact = false;
        }
        let bytes = &page[..end];
        let newlines = if bytes.ends_with(b"\n") {
            memchr_iter(b'\n', bytes).count()
        } else {
            0
        };
        let next = offset + end as u64;
        blocks.push(bytes, offset, line);
        if compact
            && !verbatim
            && let Some(kind) = padding(bytes, &mut mode)
            && offset > 0
        {
            // Until the first omitted page, the snapshot hash already covers
            // precisely the bytes we need. Avoid a second hash of that prefix.
            kept.get_or_insert_with(|| writer.hash.clone());
            flags |= prefix | kind;
            if let Some(last) = gaps.last_mut().filter(|g| g.end == offset) {
                last.end = next;
                last.newlines += newlines;
            } else {
                gaps.push(Gap {
                    start: offset,
                    end: next,
                    line,
                    newlines,
                });
            }
        } else if compact {
            if let Some(hash) = &mut kept {
                hash.update(bytes);
            }
            verbatim |= opaque(bytes, true);
            if bytes.contains(&b'"') || bytes.contains(&b'\'') {
                prefix |= QUOTED;
            }
            if bytes.contains(&b'<') {
                prefix |= ANGLE;
            }
        }
        writer.write_all(bytes)?;
        line += newlines;
        offset = next;
        page.drain(..end);
        if kept.as_ref().map_or(offset, blake3::Hasher::count) > MAX_SOURCE_BYTES
            || gaps.len() > MAX_GAPS
        {
            compact = false;
        }
    }
    let blocks = if compact {
        Vec::new()
    } else {
        gaps.clear();
        blocks.finish(offset, line)
    };
    if !gaps.is_empty() || !blocks.is_empty() {
        writer.filter.large = Some(Box::new(Summary {
            len: offset,
            flags,
            gaps,
            digest: kept.filter(|_| compact).map(|h| *h.finalize().as_bytes()),
            blocks,
        }));
    }
    Ok(offset)
}

impl Summary {
    fn accepts(&self, grammar: GrammarId) -> bool {
        use GrammarId::*;
        let unsupported = match grammar {
            Python | Gdscript => SLASH_COMMENT,
            Rust | C | Cpp => HASH_COMMENT | QUOTED,
            JavaScript | Tsx => HASH_COMMENT | ANGLE,
            Php => HASH_COMMENT | QUOTED | ANGLE,
            TypeScript | Go | Java => HASH_COMMENT,
            _ => return false,
        };
        self.flags & unsupported == 0
    }

    pub(super) fn uses_fragments(&self) -> bool {
        !self.blocks.is_empty()
    }

    // A caller needs all of its imports and bindings. A changed target may
    // supply just the declaration and statements needed to look up its callers.
    pub(super) fn read_size(&self, path: &Path, target: bool) -> Option<u64> {
        if !self.blocks.is_empty() {
            return target.then_some(super::MAX_FRAGMENT_BYTES);
        }
        if !self.accepts(GrammarId::from_path(path)) {
            return None;
        }
        Some(self.gaps.iter().fold(self.len, |n, gap| {
            n.saturating_sub(gap.end.saturating_sub(gap.start))
        }))
    }

    fn remap(&self, line: usize) -> usize {
        let removed: usize = self
            .gaps
            .iter()
            .map(|g| line.saturating_sub(g.line).min(g.newlines))
            .sum();
        line - removed
    }

    pub(super) fn read(
        &self,
        path: &Path,
        available: &mut u64,
        changed: Option<&[(usize, usize)]>,
    ) -> io::Result<Option<Source>> {
        if !self.blocks.is_empty() {
            return functions::read(&self.blocks, self.len, path, available, changed);
        }
        if !self.accepts(GrammarId::from_path(path)) {
            return Ok(None);
        }
        let mut len = self.len;
        let (mut offset, mut line) = (0, 1);
        for gap in &self.gaps {
            if gap.start < offset
                || gap.end <= gap.start
                || gap.end > self.len
                || gap.line < line
                || gap.newlines as u64 > gap.end - gap.start
            {
                return Err(io::Error::other("invalid source range in caller cache"));
            }
            offset = gap.end;
            line = gap.line.saturating_add(gap.newlines);
            len -= gap.end - gap.start;
        }
        if len > (*available).min(MAX_SOURCE_BYTES) {
            return Ok(None);
        }
        let changed = changed.map(|ranges| {
            ranges
                .iter()
                .filter_map(|&(start, end)| {
                    let a = self.remap(start);
                    let b = self.remap(end + 1);
                    (a < b).then(|| (a, b - 1))
                })
                .collect::<Vec<_>>()
        });
        if changed.as_ref().is_some_and(Vec::is_empty) {
            return Ok(None);
        }
        let (mut file, meta) = olem_proto::encoding::open_regular_file(path)?;
        if meta.len() != self.len {
            return Ok(None);
        }
        let mut bytes = Vec::with_capacity(len as usize);
        let mut from = 0;
        for (to, next) in self
            .gaps
            .iter()
            .map(|g| (g.start, g.end))
            .chain([(self.len, self.len)])
        {
            if !read_range(&mut file, from, to - from, &mut bytes, available)? {
                return Ok(None);
            }
            from = next;
        }
        if Some(blake3::hash(&bytes).as_bytes()) != self.digest.as_ref() {
            return Ok(None);
        }
        Ok(String::from_utf8(bytes).ok().map(|text| (text, changed)))
    }
}

fn read_range(
    file: &mut std::fs::File,
    from: u64,
    len: u64,
    bytes: &mut Vec<u8>,
    available: &mut u64,
) -> io::Result<bool> {
    file.seek(SeekFrom::Start(from))?;
    let start = bytes.len();
    let result = Read::by_ref(file).take(len).read_to_end(bytes);
    let read = (bytes.len() - start) as u64;
    *available -= read;
    olem_proto::record_disk_read(read);
    Ok(result? as u64 == len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutation::NameFilter;
    use std::fs;

    fn snapshot(path: &Path, source: &str) -> NameFilter {
        fs::write(path, source).unwrap();
        let (digest, filter) = NameFilter::read(source.as_bytes(), source.len() as u64).unwrap();
        assert_eq!(digest, blake3::hash(source.as_bytes()).to_hex().as_str());
        let json = serde_json::to_string(&filter).unwrap();
        assert!(!json.contains("return"));
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn oversized_program_reads_only_blocks_with_changed_functions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.py");
        let pad = "value = 123456789 + 42\r\n".repeat(50_000);
        let first = "def head(n):\n    return n + 1";
        let middle = "def middle(n):\n    return n + 2";
        let last = "def tail(n):\n    return n + 3";
        let source = format!("{first}\n{pad}{middle}\n{pad}{last}");
        let filter = snapshot(&path, &source);
        let edits = [(2, 2), (50_003, 50_004), (100_006, 100_006)];
        let mut budget = 256 * 1024;
        assert!(
            filter
                .read_large(&path, &mut budget, None)
                .unwrap()
                .is_none()
        );
        assert_eq!(budget, 256 * 1024);
        let (text, lines) = filter
            .read_large(&path, &mut budget, Some(&edits))
            .unwrap()
            .unwrap();
        assert_eq!(text, format!("{first}\n{middle}\n{last}\n"));
        assert_eq!(lines.unwrap(), [(2, 2), (3, 4), (6, 6)]);
        assert!(budget > 0 && budget < 128 * 1024);
        let mut tiny = 1;
        assert!(
            filter
                .read_large(&path, &mut tiny, Some(&edits))
                .unwrap()
                .is_none()
        );
        assert_eq!(tiny, 1);
        let mut budget = MAX_SOURCE_BYTES;
        assert!(
            filter
                .read_large(&path, &mut budget, Some(&[(3, 4)]))
                .unwrap()
                .is_none()
        );
        fs::write(&path, source.replace("n + 2", "n - 2")).unwrap();
        let before = budget;
        assert!(
            filter
                .read_large(&path, &mut budget, Some(&edits))
                .unwrap()
                .is_none()
        );
        assert!(budget < before);
    }

    #[test]
    fn huge_body_reads_verified_header_and_only_changed_statements() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.py");
        let pad = format!("    value = '{}'\r\n", "x".repeat(1950)).repeat(575);
        let source = format!("seed = 1\ndef shared(x):\n{pad}    x = x - 1\n{pad}    return x + 2");
        let filter = snapshot(&path, &source);
        assert!(filter.uses_fragments());
        assert_eq!(filter.large_read_size("calc.py", true), Some(256 * 1024));
        assert_eq!(filter.large_read_size("calc.py", false), None);
        let mut budget = MAX_SOURCE_BYTES;
        assert!(
            filter
                .read_large(&path, &mut budget, None)
                .unwrap()
                .is_none()
        );
        let edits = [(578, 578), (1154, 1154)];
        let mut tiny = 1;
        assert!(
            filter
                .read_large(&path, &mut tiny, Some(&edits))
                .unwrap()
                .is_none()
        );
        assert_eq!(tiny, 1);
        let (text, lines) = filter
            .read_large(&path, &mut budget, Some(&edits))
            .unwrap()
            .unwrap();
        assert_eq!(text, "def shared(x):\n    x = x - 1\n    return x + 2\n");
        assert_eq!(lines.unwrap(), [(2, 3)]);
        assert_eq!(MAX_SOURCE_BYTES - budget, text.len() as u64 - 1);
        for (old, new) in [("shared", "unused"), ("x - 1", "x + 1"), ("x + 2", "x - 2")] {
            fs::write(&path, source.replace(old, new)).unwrap();
            assert!(
                filter
                    .read_large(&path, &mut budget, Some(&edits))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn huge_export_body_maps_a_middle_hunk_and_ignores_nested_scopes() {
        let dir = tempfile::tempdir().unwrap();
        let pad = format!("  value = '{}';\n", "x".repeat(1950)).repeat(575);
        for (file, header) in [
            ("calc.ts", "export function shared(x: number) {"),
            ("calc.js", "export function shared(x) {"),
            ("arrow.ts", "export const shared = (x: number) => {"),
        ] {
            let path = dir.path().join(file);
            let source = format!(
                "{header}\n{pad}  x = x + 1;\n{pad}  function local() {{\n    return x - 2;\n  }}\n}}\n"
            );
            let filter = snapshot(&path, &source);
            let mut budget = MAX_SOURCE_BYTES;
            let (text, lines) = filter
                .read_large(&path, &mut budget, Some(&[(577, 577)]))
                .unwrap()
                .unwrap();
            assert_eq!(text.lines().nth(1), Some("  x = x + 1;"));
            assert_eq!(lines.unwrap(), [(2, 2)]);
            assert!(MAX_SOURCE_BYTES - budget < 100);
            assert!(
                filter
                    .read_large(&path, &mut budget, Some(&[(1154, 1154)]))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn huge_python_body_resumes_after_nested_suites_and_continuations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.py");
        let data = format!("    data = '{}'\n", "x".repeat(1950)).repeat(1150);
        let source =
            format!("def shared(x):\n    def local(t): return t + 3\n{data}    return x + 2\n");
        let filter = snapshot(&path, &source);
        let mut budget = 128;
        let (text, lines) = filter
            .read_large(&path, &mut budget, Some(&[(2, 2), (1153, 1153)]))
            .unwrap()
            .unwrap();
        assert_eq!(text, "def shared(x):\n    return x + 2\n");
        assert_eq!(lines.unwrap(), [(2, 2)]);
        assert_eq!(128 - budget, text.len() as u64);

        let inner = data.replace("    data", "        data");
        let source = format!(
            "def shared(x):\n    x = x - 1\n    async def local(t):\n{inner}        return (\n    t + 3\n        )\n    # def sample(x):\n    label = 'class Sample:'\n    return x + 2\n"
        );
        let filter = snapshot(&path, &source);
        let mut budget = 256;
        assert!(
            filter
                .read_large(&path, &mut budget, Some(&[(1155, 1155)]))
                .unwrap()
                .is_none()
        );
        assert_eq!(budget, 256);
        let (text, lines) = filter
            .read_large(&path, &mut budget, Some(&[(2, 2), (1159, 1159)]))
            .unwrap()
            .unwrap();
        assert_eq!(text, "def shared(x):\n    x = x - 1\n    return x + 2\n");
        assert_eq!(lines.unwrap(), [(2, 3)]);
    }

    #[test]
    fn huge_script_body_resumes_after_nested_blocks_across_windows() {
        let dir = tempfile::tempdir().unwrap();
        let pad = format!("    data = '{}';\n", "x".repeat(1950)).repeat(1150);
        for (file, nested) in [
            ("calc.js", "function local(t) {"),
            ("calc.ts", "const local = (t: number) => {"),
            ("expr.ts", "const local = function(t: number): number {"),
        ] {
            let path = dir.path().join(file);
            let source = format!(
                "export function shared(x) {{\n  {nested}\n{pad}    if (t) {{ t = t - 1; }}\n    let label = '}}'; // }}\n    return t + 3;\n  }};\n  // function fake(t) {{}}\n  let msg = 'function fake(t)';\n  return x + 2;\n}}\n"
            );
            let filter = snapshot(&path, &source);
            let mut budget = 256;
            assert!(
                filter
                    .read_large(&path, &mut budget, Some(&[(1153, 1155)]))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(budget, 256);
            let (text, lines) = filter
                .read_large(&path, &mut budget, Some(&[(1159, 1159)]))
                .unwrap()
                .unwrap();
            assert_eq!(lines.unwrap(), [(2, 2)]);
            assert_eq!(text.lines().nth(1), Some("  return x + 2;"));
            assert!(budget > 160);
        }
    }

    #[test]
    fn frequent_nested_callbacks_keep_window_sized_metadata_and_separate_edits() {
        let dir = tempfile::tempdir().unwrap();
        for (file, head, pair, tail) in [
            (
                "calc.py",
                "def shared(x):\n",
                "    x = x - 1\n    def local(t): return t + 3\n",
                "    return x\n",
            ),
            (
                "calc.js",
                "export function shared(x) {\n",
                "    x = x - 1;\n    xs.map(t => t + 3);\n",
                "    return x;\n}\n",
            ),
        ] {
            let path = dir.path().join(file);
            let source = format!("{head}{}{tail}", pair.repeat(60_000));
            let filter = snapshot(&path, &source);
            let size = serde_json::to_vec(&filter).unwrap().len();
            assert!(size < 64 * 1024, "{file} stored {size} bytes");
            let mut budget = MAX_SOURCE_BYTES;
            let (text, _) = filter
                .read_large(&path, &mut budget, Some(&[(60_002, 60_004)]))
                .unwrap()
                .unwrap();
            assert_eq!(text.matches("x - 1").count(), 2, "{file}");
            assert!(!text.contains("t + 3"));
            assert!(MAX_SOURCE_BYTES - budget <= super::super::MAX_FRAGMENT_BYTES);
            assert!(
                filter
                    .read_large(&path, &mut budget, Some(&[(60_003, 60_003)]))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn ambiguous_inner_return_type_does_not_close_a_script_function_early() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.ts");
        let pad = format!("  data = '{}';\n", "x".repeat(1950)).repeat(1150);
        let source = format!(
            "export function shared(x) {{\n{pad}  x = x - 1;\n  function local(t): {{v: number}} {{\n    t = t + 1;\n    return {{v: t}};\n  }}\n}}\n"
        );
        let filter = snapshot(&path, &source);
        let mut budget = 256;
        assert!(
            filter
                .read_large(&path, &mut budget, Some(&[(1154, 1154)]))
                .unwrap()
                .is_none()
        );
        assert_eq!(budget, 256);
    }

    #[test]
    fn huge_body_skips_a_single_overlong_row_before_the_edit() {
        let dir = tempfile::tempdir().unwrap();
        let pad = "x".repeat(MAX_SOURCE_BYTES as usize + 456);
        for (file, header, tail) in [
            ("calc.py", "def shared(x):", "    return x + 1\n"),
            (
                "calc.ts",
                "export function shared(x: number) {",
                "    return x + 1;\n}\n",
            ),
        ] {
            let path = dir.path().join(file);
            let filter = snapshot(&path, &format!("{header}\n    data = '{pad}'\n{tail}"));
            let mut budget = 256;
            let (text, lines) = filter
                .read_large(&path, &mut budget, Some(&[(3, 3)]))
                .unwrap()
                .unwrap();
            assert!(text.contains("return x + 1"));
            assert_eq!(lines.unwrap(), [(2, 2)]);
            assert!(budget > 160);
        }
    }

    #[test]
    fn dense_body_hunks_share_the_file_and_search_read_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.py");
        let pad = format!("seed = '{}'\n", "x".repeat(1950)).repeat(500);
        let body = format!("    x = x + 1  # {}\n", "y".repeat(1950)).repeat(264);
        let filter = snapshot(&path, &format!("{pad}def shared(x):\n{body}{pad}"));
        let edits = [(502, 765)];
        for (limit, expected) in [(MAX_SOURCE_BYTES, 132), (64 * 1024, 33)] {
            let mut budget = limit;
            let (text, lines) = filter
                .read_large(&path, &mut budget, Some(&edits))
                .unwrap()
                .unwrap();
            assert_eq!(lines.unwrap(), [(2, expected + 1)]);
            assert_eq!(text.lines().count(), expected + 1);
            assert!(limit - budget <= limit.min(256 * 1024));
            assert_eq!(limit - budget, text.len() as u64);
        }
    }

    #[test]
    fn functions_either_side_of_a_long_assignment_remain_independent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.py");
        let pad = "x".repeat(MAX_SOURCE_BYTES as usize);
        let source = format!("def a(): return 1\ndata = '{pad}'\ndef b(): return 2\n");
        let filter = snapshot(&path, &source);
        let mut budget = 128;
        let (text, lines) = filter
            .read_large(&path, &mut budget, Some(&[(1, 3)]))
            .unwrap()
            .unwrap();
        assert_eq!(text, "def a(): return 1\ndef b(): return 2\n");
        assert_eq!(lines.unwrap(), [(1, 1), (2, 2)]);
        assert_eq!(128 - budget, text.len() as u64);
    }

    #[test]
    fn oversized_exports_are_complete_and_exclude_literal_text() {
        let dir = tempfile::tempdir().unwrap();
        let pad = "value += 123456789 + 42;\n".repeat(50_000);
        let function = "export function total(n) {\n  return n > 0;\n}";
        let path = dir.path().join("calc.ts");
        let filter = snapshot(&path, &format!("{pad}{function}\n{pad}"));
        let js = path.with_extension("js");
        fs::copy(&path, &js).unwrap();
        for path in [&path, &js] {
            let mut budget = 128 * 1024;
            let (text, lines) = filter
                .read_large(path, &mut budget, Some(&[(50_002, 50_002)]))
                .unwrap()
                .unwrap();
            assert_eq!(text, format!("{function}\n"));
            assert_eq!(lines.unwrap(), [(2, 2)]);
        }
        for (start, end) in [("const text = `", "`;"), ("/*", "*/")] {
            let source = format!("{start}\n{pad}{function}\n{pad}{end}");
            let filter = snapshot(&path, &source);
            let mut budget = MAX_SOURCE_BYTES;
            assert!(
                filter
                    .read_large(&path, &mut budget, Some(&[(50_003, 50_003)]))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn never_returns_a_truncated_suite_or_definition_inside_a_python_string() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("calc.py");
        let body = "    total += 123456789\n".repeat(100_000);
        for source in [
            format!("def total():\n{body}    return total\n"),
            format!("text = '''\n{body}def fake():\n    return 3\n'''\n"),
        ] {
            let filter = snapshot(&path, &source);
            let mut budget = MAX_SOURCE_BYTES;
            let edits = [(2, 2), (100_003, 100_003)];
            assert!(
                filter
                    .read_large(&path, &mut budget, Some(&edits))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn complete_program_with_remapped_edits_and_bounded_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.py");
        let pad = "# generated 12345\r\n".repeat(60_000);
        let source = format!(
            "from calc import due\n{pad}def total(n):\n    return due(n) > 0\n{pad}def zero():\n    return 0\n"
        );
        let filter = snapshot(&path, &source);
        let mut budget = 32_768;
        let edits = [(500, 500), (60_003, 60_003), (120_005, 120_005)];
        let (text, lines) = filter
            .read_large(&path, &mut budget, Some(&edits))
            .unwrap()
            .unwrap();
        assert_eq!(32_768 - budget, text.len() as u64);
        assert!(text.starts_with("from calc import due\n"));
        let ranges = lines.unwrap();
        assert_eq!(ranges.len(), 2);
        let changed: Vec<_> = ranges
            .iter()
            .map(|&(a, b)| {
                assert_eq!(a, b);
                text.lines().nth(a - 1).unwrap()
            })
            .collect();
        assert_eq!(changed, ["    return due(n) > 0", "    return 0"]);
        let mut tiny = 1;
        assert!(filter.read_large(&path, &mut tiny, None).unwrap().is_none());
        assert_eq!(tiny, 1);
        let before = budget;
        assert!(
            filter
                .read_large(&path, &mut budget, Some(&edits[..1]))
                .unwrap()
                .is_none()
        );
        assert!(
            filter
                .read_large(&path.with_extension("rs"), &mut budget, None)
                .unwrap()
                .is_none()
        );
        assert_eq!(budget, before);
        fs::write(&path, source.replace("> 0", "< 0")).unwrap();
        assert!(
            filter
                .read_large(&path, &mut budget, None)
                .unwrap()
                .is_none()
        );
        assert_eq!(before - budget, text.len() as u64);
    }

    #[test]
    fn preserves_long_comment_delimiters_imports_and_javascript_newlines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("caller.ts");
        let pad = "x".repeat(800_000);
        let source = format!(
            "import {{ price }} from './calc';\n//{pad}\n/*{pad}\nprice(99)\n*/\n{}\nfunction due() {{ return\nprice(1); }}",
            " ".repeat(800_000)
        );
        let filter = snapshot(&path, &source);
        let mut budget = 32_768;
        let (text, lines) = filter
            .read_large(&path, &mut budget, None)
            .unwrap()
            .unwrap();
        assert!(lines.is_none());
        assert!(text.starts_with("import { price } from './calc';\n//"));
        assert!(text.contains("\n/*"));
        assert!(text.contains("\nprice(99)\n*/\n"));
        assert!(text.ends_with("\nfunction due() { return\nprice(1); }"));
        assert_eq!(32_768 - budget, text.len() as u64);
    }

    #[test]
    fn preserves_test_scope_and_never_promotes_a_commented_call() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("use_it.rs");
        let source = format!(
            "#[cfg(test)]\n{}mod tests {{ fn f() {{crate::owner::pay()}} }}\n// crate::owner::pay()\nfn run() {{crate::owner::save()}}",
            "// generated text\n".repeat(130_000)
        );
        let filter = snapshot(&path, &source);
        let mut budget = 32_768;
        let (text, _) = filter
            .read_large(&path, &mut budget, None)
            .unwrap()
            .unwrap();
        let edges = olem_graph::resolve_candidate_calls(
            dir.path(),
            &[
                ("src/owner.rs", "pub fn pay() {} pub fn save() {}"),
                ("src/use_it.rs", &text),
            ],
            &[],
        )
        .unwrap()
        .edges;
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].to_symbol, "save");
    }

    #[test]
    fn does_not_treat_literals_or_code_as_padding() {
        let dir = tempfile::tempdir().unwrap();
        let pad = "// generated text\n".repeat(130_000);
        for (file, source) in [
            ("caller.ts", format!("const text = `\n{pad}price(12)`;\n")),
            (
                "caller.rs",
                format!("const TEXT: &str = \"\n{pad}price(12)\";\n"),
            ),
            (
                "caller.py",
                format!("text = '''\n{}price(12)'''\n", pad.replace("//", "#")),
            ),
            ("caller.js", "const value = 'price(12)';\n".repeat(90_000)),
        ] {
            let path = dir.path().join(file);
            let filter = snapshot(&path, &source);
            let mut budget = MAX_SOURCE_BYTES;
            assert!(
                filter
                    .read_large(&path, &mut budget, None)
                    .unwrap()
                    .is_none(),
                "{file}"
            );
            assert_eq!(budget, MAX_SOURCE_BYTES);
        }
    }
}
