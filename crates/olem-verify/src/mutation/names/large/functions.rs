//! Index line-aligned blocks while the snapshot is already being hashed. Only
//! changed targets can use fragments. Callers need their complete import scope.
mod body;

use super::{GrammarId, Source, lines, read_range};
use memchr::{memchr_iter, memmem};
use std::io;
use std::path::Path;

const BLOCK: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Block {
    #[serde(flatten)]
    source: Span,
    jsx_possible: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    body: Vec<Span>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Span {
    offset: u64,
    len: u64,
    first: usize,
    last: usize,
    digest: [u8; 32],
}

impl Span {
    fn new(bytes: &[u8], offset: u64, first: usize, last: usize) -> Self {
        Self {
            offset,
            len: bytes.len() as u64,
            first,
            last,
            digest: *blake3::hash(bytes).as_bytes(),
        }
    }

    fn intersects(&self, ranges: &[(usize, usize)]) -> bool {
        let i = ranges.partition_point(|&(_, end)| end < self.first);
        ranges.get(i).is_some_and(|&(start, _)| start <= self.last)
    }

    fn read(
        &self,
        file: &mut std::fs::File,
        len: u64,
        bytes: &mut Vec<u8>,
        available: &mut u64,
    ) -> io::Result<bool> {
        if self.len > 2 * BLOCK
            || self.offset.saturating_add(self.len) > len
            || self.first == 0
            || self.last < self.first
            || self.last as u64 > len
        {
            return Err(io::Error::other("invalid source block in caller cache"));
        }
        bytes.clear();
        Ok(read_range(file, self.offset, self.len, bytes, available)?
            && blake3::hash(bytes).as_bytes() == &self.digest)
    }
}

#[derive(Default)]
pub(super) struct Index {
    blocks: Vec<Block>,
    pending: Vec<u8>,
    body: Option<body::Index>,
    first: usize,
    continued: bool,
    opaque: bool,
    angle: bool,
    jsx_possible: bool,
    braces: i64,
}

impl Index {
    // Cut before an unindented statement, never at an arbitrary byte count.
    // This preserves the end of a Python suite even across many blank lines.
    // Do not start a new block after a possible multiline literal or comment.
    pub(super) fn push(&mut self, bytes: &[u8], offset: u64, line: usize) {
        if self.opaque && self.pending.is_empty() {
            return;
        }
        // A page without a newline can start a multi-megabyte assignment.
        // Split before it so it cannot hide the preceding function.
        if self.pending.len() < BLOCK as usize && bytes.ends_with(b"\n") {
            self.track(bytes);
            self.pending.extend_from_slice(bytes);
            return;
        }
        // In a long indented suite or a block with no closing brace, a page
        // cannot start another top-level declaration. Track it in one pass.
        if !self.continued
            && bytes.ends_with(b"\n")
            && !bytes.contains(&b'}')
            && (self.braces > 0
                || bytes[0].is_ascii_whitespace()
                    && memchr_iter(b'\n', &bytes[..bytes.len() - 1])
                        .all(|i| bytes[i + 1].is_ascii_whitespace()))
        {
            self.track(bytes);
            self.append(bytes, offset);
            return;
        }
        let mut start = 0;
        for (i, body) in lines(bytes).enumerate() {
            if !self.continued
                && self.braces == 0
                && (body[0].is_ascii_alphabetic() || body[0] == b'_')
            {
                self.append(&bytes[..start], offset);
                self.flush(offset + start as u64, line + i - 1);
                if !self.opaque {
                    self.first = line + i;
                    self.jsx_possible = self.angle;
                    self.track(&bytes[start..]);
                    self.pending.extend_from_slice(&bytes[start..]);
                }
                return;
            }
            self.track(body);
            start += body.len();
        }
        self.append(bytes, offset);
    }

    fn append(&mut self, bytes: &[u8], offset: u64) {
        let limit = (2 * BLOCK) as usize;
        if self.pending.len() <= limit {
            let start = offset - self.pending.len() as u64;
            self.pending.extend_from_slice(bytes);
            if self.pending.len() > limit && !self.opaque {
                self.body = body::Index::new(&self.pending, start, self.first.max(1));
            }
        } else if let Some(body) = &mut self.body {
            if self.opaque {
                self.body = None;
            } else {
                body.push(bytes);
            }
        }
    }

    fn track(&mut self, bytes: &[u8]) {
        self.continued = !bytes.ends_with(b"\n");
        self.angle |= bytes.contains(&b'<');
        self.opaque |= super::opaque(bytes, false)
            || bytes.contains(&b'/') && memmem::find(bytes, b"/*").is_some()
            || self.continued && matches!(bytes.last(), Some(b'/' | b'\'' | b'"'));
        if bytes.contains(&b'{') || bytes.contains(&b'}') {
            self.braces +=
                memchr_iter(b'{', bytes).count() as i64 - memchr_iter(b'}', bytes).count() as i64;
        }
    }

    fn flush(&mut self, end: u64, last: usize) {
        let len = self.pending.len() as u64;
        // Every supported declaration has a parameter list or an arrow. Do
        // not hash or persist unrelated data blocks from generated sources.
        if len <= 2 * BLOCK && (self.pending.contains(&b'(') || self.pending.contains(&b'>')) {
            self.blocks.push(Block {
                source: Span::new(&self.pending, end - len, self.first.max(1), last),
                jsx_possible: self.jsx_possible,
                body: Vec::new(),
            });
        } else if let Some(body) = self.body.take()
            && let Some(block) = body.finish(self.jsx_possible)
        {
            self.blocks.push(block);
        }
        self.pending.clear();
    }

    pub(super) fn finish(mut self, end: u64, line: usize) -> Vec<Block> {
        self.flush(end, line - usize::from(!self.continued));
        self.blocks
    }
}

pub(super) fn read(
    blocks: &[Block],
    len: u64,
    path: &Path,
    available: &mut u64,
    changed: Option<&[(usize, usize)]>,
) -> io::Result<Option<Source>> {
    let Some(ranges) = changed.filter(|r| !r.is_empty()) else {
        return Ok(None);
    };
    let grammar = GrammarId::from_path(path);
    if !matches!(
        grammar,
        GrammarId::Python | GrammarId::TypeScript | GrammarId::JavaScript | GrammarId::Tsx
    ) {
        return Ok(None);
    }
    let (mut file, meta) = olem_proto::encoding::open_regular_file(path)?;
    if meta.len() != len {
        return Ok(None);
    }
    let mut text = String::new();
    let mut lines = Vec::new();
    let mut next = 1;
    // Reserve room in the shared budget for caller discovery on broad diffs.
    let floor = available.saturating_sub(super::super::MAX_FRAGMENT_BYTES);
    for block in blocks {
        if matches!(grammar, GrammarId::JavaScript | GrammarId::Tsx) && block.jsx_possible {
            continue;
        }
        let mut bytes = Vec::new();
        let mapped;
        let (base, ranges) = if block.body.is_empty() {
            if block.source.len > *available - floor || !block.source.intersects(ranges) {
                continue;
            }
            if !block.source.read(&mut file, len, &mut bytes, available)? {
                return Ok(None);
            }
            (block.source.first, ranges)
        } else {
            let mut changed = 0;
            let mut part = Vec::new();
            for span in &block.body {
                let header = if bytes.is_empty() {
                    block.source.len
                } else {
                    0
                };
                if span.len.saturating_add(header) > *available - floor || !span.intersects(ranges)
                {
                    continue;
                }
                if (bytes.is_empty()
                    && !block.source.read(&mut file, len, &mut bytes, available)?)
                    || !span.read(&mut file, len, &mut part, available)?
                {
                    return Ok(None);
                }
                changed += body::append_changes(
                    &mut bytes,
                    &part,
                    span.first,
                    ranges,
                    grammar == GrammarId::Python,
                );
            }
            if changed == 0 {
                continue;
            }
            if grammar != GrammarId::Python {
                let missing = super::super::missing_braces(&bytes);
                bytes.push(b'\n');
                bytes.resize(bytes.len() + missing, b'}');
            }
            // Only statements from the Git hunk are eligible, never the
            // declaration (which may span lines) or synthetic closing braces.
            let header_lines = block.source.last - block.source.first + 1;
            mapped = [(header_lines + 1, header_lines + changed)];
            (1, mapped.as_slice())
        };
        let Ok(source) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Some(tree) = olem_graph::parse_candidate_tree(grammar, source) else {
            continue;
        };
        let root = tree.root_node();
        if root.has_error() || (!block.body.is_empty() && root.named_child_count() != 1) {
            continue;
        }
        for node in root.named_children(&mut root.walk()) {
            // Keep the entire enclosing declaration. A bare method would lose
            // its owner and could be confused with a method of another class.
            let declaration = if grammar == GrammarId::Python {
                matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "decorated_definition"
                )
            } else {
                node.kind() == "export_statement"
                    && node
                        .child_by_field_name("declaration")
                        .is_some_and(|n| match n.kind() {
                            "function_declaration" | "class_declaration" => true,
                            "lexical_declaration" | "variable_declaration" => {
                                n.named_children(&mut n.walk()).any(|item| {
                                    item.child_by_field_name("value").is_some_and(|v| {
                                        matches!(v.kind(), "arrow_function" | "function_expression")
                                    })
                                })
                            }
                            _ => false,
                        })
            };
            if !declaration || node.start_position().column != 0 {
                continue;
            }
            let first = base + node.start_position().row;
            let last = base + node.end_position().row;
            let i = ranges.partition_point(|&(_, end)| end < first);
            if ranges.get(i).is_none_or(|&(start, _)| start > last) {
                continue;
            }
            text.push_str(&source[node.byte_range()]);
            text.push('\n');
            for &(start, end) in ranges[i..].iter().take_while(|&&(start, _)| start <= last) {
                lines.push((
                    next + (start.max(first) - first),
                    next + (end.min(last) - first),
                ));
            }
            next += last - first + 1;
        }
    }
    Ok((!lines.is_empty()).then_some((text, Some(lines))))
}
