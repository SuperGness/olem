//! Track just the outermost nested declaration across body windows. The
//! snapshot scanner already rules out escapes and multiline strings/comments.
use memchr::{memchr, memchr2, memchr3, memmem};

pub(super) enum Scope {
    Outer,
    Python { indent: usize, depth: usize },
    Signature { parens: usize, arrow: bool },
    Braces(usize),
}

fn possible(bytes: &[u8], python: bool) -> bool {
    memmem::find(bytes, b"class").is_some()
        || if python {
            memmem::find(bytes, b"def").is_some()
        } else {
            memmem::find(bytes, b"function").is_some() || memmem::find(bytes, b"=>").is_some()
        }
}

impl Scope {
    pub(super) fn plain(&self, bytes: &[u8], python: bool) -> bool {
        matches!(self, Self::Outer) && !possible(bytes, python)
    }

    pub(super) fn interior(&self, bytes: &[u8]) -> bool {
        matches!(self, Self::Braces(_)) && memchr2(b'{', b'}', bytes).is_none()
    }

    pub(super) fn can_skip(&self, bytes: &[u8], python: bool, first: bool) -> bool {
        match self {
            Self::Outer if python => {
                let head = bytes.trim_ascii_start();
                !first || head.len() > 5 && !head.starts_with(b"async") && !python_header(head)
            }
            Self::Outer => {
                // A keyword or an arrow can straddle two skipped pages.
                let suffix = &bytes[bytes.len().saturating_sub(b"function".len())..];
                let tail = suffix.rsplit(|b| !b.is_ascii_alphabetic()).next().unwrap();
                memchr2(b'{', b'}', bytes).is_none()
                    && !possible(bytes, false)
                    && !bytes.ends_with(b"=")
                    && (tail.is_empty()
                        || !b"function".starts_with(tail) && !b"class".starts_with(tail))
            }
            Self::Python { .. } => !brackets(bytes),
            Self::Signature { .. } => false,
            Self::Braces(_) => self.interior(bytes),
        }
    }

    pub(super) fn outer_row(&mut self, row: &[u8], python: bool) -> Option<bool> {
        if python {
            self.python(row)
        } else {
            self.script(row)
        }
    }

    fn python(&mut self, row: &[u8]) -> Option<bool> {
        let code = row.trim_ascii_start();
        if code.is_empty() || code.starts_with(b"#") {
            return Some(matches!(self, Self::Outer));
        }
        let mut column = 0;
        for b in &row[..row.len() - code.len()] {
            column = match b {
                b' ' => column + 1,
                b'\t' => (column / 8 + 1) * 8,
                _ => return None,
            };
        }
        // A dedented line in parentheses is still part of the inner suite.
        if let Self::Python { indent, depth } = self
            && *depth == 0
            && column <= *indent
        {
            *self = Self::Outer;
        }
        if matches!(self, Self::Outer) {
            if !python_header(code) {
                return Some(true);
            }
            *self = Self::Python {
                indent: column,
                depth: 0,
            };
        }
        if let Self::Python { depth, .. } = self
            && brackets(code)
        {
            syntax(code, true, |_, b| {
                match b {
                    b'(' | b'[' | b'{' => *depth += 1,
                    b')' | b']' | b'}' => *depth = depth.checked_sub(1)?,
                    _ => {}
                }
                Some(())
            })?;
        }
        Some(false)
    }

    fn script(&mut self, row: &[u8]) -> Option<bool> {
        // A whole window benefits from substring search, but repeating it
        // for every short line costs more than checking the few marker bytes.
        if matches!(self, Self::Outer)
            && !row.iter().enumerate().any(|(i, b)| match b {
                b'=' => row.get(i + 1) == Some(&b'>'),
                b'f' => row[i..].starts_with(b"function"),
                b'c' => row[i..].starts_with(b"class"),
                _ => false,
            })
        {
            return Some(true);
        }
        if self.interior(row) {
            return Some(false);
        }
        let mut outer = matches!(self, Self::Outer);
        syntax(row, false, |i, b| {
            match self {
                Self::Outer => {
                    let arrow = b == b'=' && row.get(i + 1) == Some(&b'>');
                    if arrow
                        || b == b'f' && keyword(row, i, b"function")
                        || b == b'c' && keyword(row, i, b"class")
                    {
                        outer = false;
                        *self = Self::Signature { parens: 0, arrow };
                    }
                }
                Self::Signature { parens, arrow } => match b {
                    b'(' | b'[' => *parens += 1,
                    // The surrounding call or array ends an expression-bodied
                    // arrow, for example values.map(x => x + 1).
                    b')' | b']' if *arrow && *parens == 0 => *self = Self::Outer,
                    b')' | b']' => *parens = parens.checked_sub(1)?,
                    // Object and generic types can have braces before the
                    // implementation. Accept only simple named return types.
                    b'<' if *parens == 0 => return None,
                    b':' if *parens == 0 => {
                        let tail = row[i + 1..].trim_ascii_start();
                        let end = tail.iter().position(|b| !b.is_ascii_alphanumeric())?;
                        if end == 0 || !tail[end..].trim_ascii_start().starts_with(b"{") {
                            return None;
                        }
                    }
                    b'{' if *parens == 0 => *self = Self::Braces(1),
                    b';' if *parens == 0 => *self = Self::Outer,
                    b'}' if *parens == 0 => return None,
                    _ => {}
                },
                Self::Braces(depth) => match b {
                    b'{' => *depth += 1,
                    b'}' => {
                        *depth -= 1;
                        if *depth == 0 {
                            *self = Self::Outer;
                        }
                    }
                    _ => {}
                },
                Self::Python { .. } => unreachable!(),
            }
            Some(())
        })?;
        Some(outer)
    }
}

fn python_header(code: &[u8]) -> bool {
    let head = code
        .strip_prefix(b"async")
        .unwrap_or(code)
        .trim_ascii_start();
    [b"def".as_slice(), b"class"].iter().any(|kw| {
        head.strip_prefix(*kw)
            .is_some_and(|tail| tail.first().is_some_and(u8::is_ascii_whitespace))
    })
}

fn brackets(bytes: &[u8]) -> bool {
    memchr3(b'(', b'[', b'{', bytes).is_some() || memchr3(b')', b']', b'}', bytes).is_some()
}

fn keyword(row: &[u8], i: usize, word: &[u8]) -> bool {
    let ident = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | 128..);
    row[i..].starts_with(word)
        && (i == 0 || !ident(&row[i - 1]))
        && !row.get(i + word.len()).is_some_and(ident)
}

// Avoid interpreting keywords and closing braces in ordinary quoted strings
// or line comments. Ambiguous regular expressions cannot establish a boundary.
fn syntax(row: &[u8], python: bool, mut visit: impl FnMut(usize, u8) -> Option<()>) -> Option<()> {
    let mut i = 0;
    while i < row.len() {
        match row[i] {
            quote @ (b'\'' | b'"') => i += memchr(quote, &row[i + 1..])? + 1,
            b'#' if python => break,
            b'/' if !python && row.get(i + 1) == Some(&b'/') => break,
            b'/' if !python => return None,
            b => visit(i, b)?,
        }
        i += 1;
    }
    Some(())
}
