//! Sparse hints for a single declaration that outgrew the complete block.
//! Keep the header and line-aligned spans separately so a late edit need not
//! reread the intervening body. Only digests and coordinates reach the cache.
mod scope;

use super::{BLOCK, Block, Span, lines};
use memchr::{memchr_iter, memchr3, memchr3_iter, memmem, memrchr};
use scope::Scope;

pub(super) struct Index {
    header: Span,
    python: bool,
    jsx_possible: bool,
    offset: u64,
    line: usize,
    pending: Vec<u8>,
    spans: Vec<Span>,
    scope: Scope,
    stopped: bool,
    skipping_line: bool,
}

impl Index {
    pub(super) fn new(bytes: &[u8], offset: u64, first: usize) -> Option<Self> {
        if !bytes.contains(&b'(') && !bytes.contains(&b'>') {
            return None;
        }
        let mut start = 0;
        let mut header = None;
        let mut declaration = None;
        let complete = memrchr(b'\n', bytes)? + 1;
        for (i, row) in lines(&bytes[..complete]).enumerate() {
            let code = row.trim_ascii_end();
            let python = code.starts_with(b"def ") || code.starts_with(b"async def ");
            let exported = code.strip_prefix(b"export ").is_some_and(|decl| {
                let decl = decl.strip_prefix(b"default ").unwrap_or(decl);
                decl.starts_with(b"function ")
                    || decl.starts_with(b"async function ")
                    || decl.starts_with(b"const ")
            });
            if python || exported {
                declaration = Some((start, first + i, python));
                header = None;
            }
            if let Some((from, line, py)) = declaration {
                if (py && code.ends_with(b":")) || (!py && code.ends_with(b"{")) {
                    let signature = &bytes[from..start + row.len()];
                    if (py && signature.contains(&b')'))
                        || (!py
                            && (!signature.starts_with(b"export const ")
                                || memmem::find(signature, b"=>").is_some()))
                    {
                        header = Some((from, line, first + i, signature, py));
                        declaration = None;
                    }
                }
            } else if header.is_some_and(|(_, _, _, _, py)| py)
                && !code.is_empty()
                && !code[0].is_ascii_whitespace()
                && code[0] != b'#'
            {
                header = None;
            }
            start += row.len();
        }
        let (start, line, last, row, python) = header?;
        let after = start + row.len();
        let mut index = Self {
            header: Span::new(row, offset + start as u64, line, last),
            python,
            jsx_possible: bytes[..start].contains(&b'<'),
            offset: offset + after as u64,
            line: last + 1,
            pending: Vec::new(),
            spans: Vec::new(),
            scope: Scope::Outer,
            stopped: false,
            skipping_line: false,
        };
        index.push(&bytes[after..complete]);
        if complete < bytes.len() {
            index.skip_partial(&bytes[complete..]);
        }
        Some(index)
    }

    fn skip_partial(&mut self, bytes: &[u8]) {
        self.flush();
        // A missing declaration or delimiter could change the owner of all
        // subsequent lines. Ordinary long data assignments remain skippable.
        self.stopped |= !self.scope.can_skip(bytes, self.python, true);
        self.offset += bytes.len() as u64;
        self.skipping_line = true;
    }

    pub(super) fn push(&mut self, mut bytes: &[u8]) {
        if self.stopped {
            return;
        }
        // Omit an overlong physical line in its entirety, then resume at the
        // next newline. Never splice the last page of a string into a hunk.
        if self.skipping_line {
            let end = memchr::memchr(b'\n', bytes);
            let tail = &bytes[..end.unwrap_or(bytes.len())];
            if !self.scope.can_skip(tail, self.python, false) {
                self.stopped = true;
                return;
            }
            let Some(i) = end else {
                self.offset += bytes.len() as u64;
                return;
            };
            self.line += 1;
            self.offset += (i + 1) as u64;
            self.skipping_line = false;
            bytes = &bytes[i + 1..];
        } else if bytes.len() >= super::super::PAGE && !bytes.ends_with(b"\n") {
            self.skip_partial(bytes);
            return;
        }
        while !bytes.is_empty() {
            let available = BLOCK as usize - self.pending.len();
            if bytes.len() <= available {
                self.pending.extend_from_slice(bytes);
                return;
            }
            // Preserve complete physical lines across page and block boundaries.
            if let Some(i) = memrchr(b'\n', &bytes[..available]) {
                self.pending.extend_from_slice(&bytes[..=i]);
                bytes = &bytes[i + 1..];
            }
            if self.pending.is_empty() {
                self.stopped = true;
                return;
            }
            self.flush();
            if self.stopped {
                return;
            }
        }
    }

    fn flush(&mut self) {
        let mut bytes = std::mem::take(&mut self.pending);
        // Dense arithmetic still takes one pass per window. Split only when
        // a declaration might change the owner of the following statements.
        if self.scope.plain(&bytes, self.python) {
            self.record(&bytes);
        } else if self.scope.interior(&bytes) {
            self.offset += bytes.len() as u64;
            self.line += memchr_iter(b'\n', &bytes).count();
        } else {
            // Bound metadata by window count even when generated code
            // alternates between outer statements and thousands of callbacks.
            // Both bounds are in the outer scope, so a selected window can
            // replay its interior starting from Scope::Outer.
            let mut first = None;
            let mut last = (0, 0);
            let mut offset = 0;
            for row in lines(&bytes) {
                match self.scope.outer_row(row, self.python) {
                    Some(true) if candidate(row, self.python) => {
                        first.get_or_insert((offset, self.line));
                        last = (offset + row.len(), self.line);
                    }
                    Some(_) => {}
                    None => {
                        self.stopped = true;
                        break;
                    }
                }
                offset += row.len();
                self.line += usize::from(row.ends_with(b"\n"));
            }
            if let Some((start, line)) = first {
                self.spans.push(Span::new(
                    &bytes[start..last.0],
                    self.offset + start as u64,
                    line,
                    last.1,
                ));
            }
            self.offset += offset as u64;
        }
        bytes.clear();
        self.pending = bytes;
    }

    fn record(&mut self, bytes: &[u8]) {
        let next_line = self.line + memchr_iter(b'\n', bytes).count();
        if !bytes.is_empty() && possible_operator(bytes, self.python) {
            // Trim only the two ends of the window. Sparse edits can then
            // read a single verified statement even in a multi-MiB body.
            let mut start = 0;
            let mut first = self.line;
            for row in lines(bytes) {
                if candidate(row, self.python) {
                    break;
                }
                start += row.len();
                first += 1;
            }
            let mut end = bytes.len();
            let mut last = next_line - usize::from(bytes.ends_with(b"\n"));
            while end > start {
                let from = memrchr(b'\n', &bytes[start..end - 1]).map_or(start, |i| start + i + 1);
                if candidate(&bytes[from..end], self.python) {
                    break;
                }
                end = from;
                last -= 1;
            }
            if start < end {
                self.spans.push(Span::new(
                    &bytes[start..end],
                    self.offset + start as u64,
                    first,
                    last,
                ));
            }
        }
        self.line = next_line;
        self.offset += bytes.len() as u64;
    }

    pub(super) fn finish(mut self, jsx_possible: bool) -> Option<Block> {
        self.flush();
        (!self.spans.is_empty()).then_some(Block {
            source: self.header,
            jsx_possible: jsx_possible || self.jsx_possible,
            body: self.spans,
        })
    }
}

pub(super) fn append_changes(
    out: &mut Vec<u8>,
    bytes: &[u8],
    first: usize,
    ranges: &[(usize, usize)],
    python: bool,
) -> usize {
    let mut scope = Scope::Outer;
    let plain = scope.plain(bytes, python);
    let mut count = 0;
    for (i, row) in lines(bytes).enumerate() {
        if !plain {
            match scope.outer_row(row, python) {
                Some(true) => {}
                Some(false) => continue,
                None => break,
            }
        }
        if crate::mutation::in_ranges(first + i, ranges) {
            out.extend_from_slice(row);
            count += 1;
        }
    }
    count
}

fn candidate(row: &[u8], python: bool) -> bool {
    let comment = if python { &b"#"[..] } else { &b"//"[..] };
    !row.trim_ascii_start().starts_with(comment) && possible_operator(row, python)
}

// Avoid hashing or storing windows of plain generated assignments. The AST
// decides whether a selected line actually contains a mutation candidate.
fn possible_operator(code: &[u8], python: bool) -> bool {
    memchr3_iter(b'+', b'-', b'*', code).any(|i| code.get(i + 1) != Some(&b'='))
        || memchr3(b'<', b'>', b'!', code).is_some()
        || memmem::find(code, b"==").is_some()
        || if python {
            memmem::find(code, b"and").is_some() || memmem::find(code, b"or").is_some()
        } else {
            memchr::memchr2(b'&', b'|', code).is_some()
        }
}
