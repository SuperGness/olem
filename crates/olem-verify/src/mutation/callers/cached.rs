//! Borrow exact, already parsed outlines when a large file has no usable
//! snapshot excerpt. No additional read or parse of the full file is needed.
use olem_graph::outline::SymbolSpan;
use olem_proto::GrammarId;
use std::path::Path;

pub struct CachedOutline<'a> {
    pub text: &'a str,
    pub offsets: &'a [usize],
    pub spans: &'a [SymbolSpan],
}

/// Providers must match the raw content digest and grammar and skip misses.
pub trait CachedOutlines: Send + Sync {
    fn visit(
        &self,
        path: &Path,
        hash: &str,
        grammar: GrammarId,
        on_hit: &mut dyn FnMut(CachedOutline<'_>),
    );
}

type Excerpts = (String, Vec<(usize, usize)>);

pub(super) fn excerpts(
    cache: &dyn CachedOutlines,
    path: &Path,
    hash: &str,
    changes: &[(usize, usize)],
    limit: usize,
) -> Option<Excerpts> {
    let grammar = GrammarId::from_path(path);
    if limit == 0
        || !matches!(
            grammar,
            GrammarId::Python | GrammarId::JavaScript | GrammarId::Tsx | GrammarId::TypeScript
        )
    {
        return None;
    }
    let mut result = None;
    cache.visit(path, hash, grammar, &mut |doc| {
        result = doc.select(grammar == GrammarId::Python, changes, limit);
    });
    result
}

impl CachedOutline<'_> {
    fn lines(&self, start: usize, end: usize) -> &str {
        let from = self.offsets[start - 1];
        let to = self.offsets.get(end).copied().unwrap_or(self.text.len());
        &self.text[from..to]
    }

    fn header_end(&self, first: usize, last: usize, python: bool, limit: usize) -> Option<usize> {
        let mut signature = false;
        for line in first..last {
            if self.lines(first, line).len() >= limit {
                break;
            }
            let row = self.lines(line, line).trim_end();
            signature |= row.contains(')') || !python && row.contains("=>");
            if signature && row.ends_with(if python { ':' } else { '{' }) {
                return Some(line);
            }
        }
        None
    }

    fn select(&self, python: bool, changes: &[(usize, usize)], limit: usize) -> Option<Excerpts> {
        let mut text = String::new();
        let mut mapped = Vec::new();
        let mut next = 1;
        let mut through = 0;
        for span in self.spans {
            let (first, last) = (span.start_line, span.end_line);
            if first <= through || !matches!(span.kind.as_str(), "def" | "function" | "class") {
                continue;
            }
            let i = changes.partition_point(|&(_, end)| end < first);
            if changes.get(i).is_none_or(|&(start, _)| start > last) {
                continue;
            }
            let head = self.lines(first, first);
            // Preserve explicit visibility and reject a nested declaration
            // viewed without its owner. A span alone cannot prove an export.
            let visible = if python {
                head.starts_with("def ")
                    || head.starts_with("async def ")
                    || head.starts_with("class ")
            } else {
                head.starts_with("export ")
            };
            if !visible {
                continue;
            }
            let whole = self.lines(first, last);
            let ranges = changes[i..].iter().take_while(|&&(start, _)| start <= last);
            if text.len() + whole.len() < limit {
                text.push_str(whole);
                if !whole.ends_with('\n') {
                    text.push('\n');
                }
                mapped.extend(ranges.map(|&(start, end)| {
                    (
                        next + start.max(first) - first,
                        next + end.min(last) - first,
                    )
                }));
                next += last - first + 1;
            } else {
                if span.kind == "class" {
                    continue;
                }
                let before = text.len();
                let Some(header_end) = self.header_end(first, last, python, limit - before) else {
                    continue;
                };
                text.push_str(self.lines(first, header_end));
                let mut count = 0;
                for &(start, end) in ranges {
                    let (start, end) = (start.max(header_end + 1), end.min(last));
                    if start > end {
                        continue;
                    }
                    let part = self.lines(start, end);
                    let suffix = usize::from(!part.ends_with('\n')) + if python { 0 } else { 2 };
                    if text.len() + part.len() + suffix > limit {
                        continue;
                    }
                    text.push_str(part);
                    if !part.ends_with('\n') {
                        text.push('\n');
                    }
                    count += end - start + 1;
                }
                let braces = if python {
                    0
                } else {
                    super::names::missing_braces(&text.as_bytes()[before..])
                };
                if count == 0 || text.len() + braces + usize::from(braces > 0) > limit {
                    text.truncate(before);
                    continue;
                }
                next += header_end - first + 1;
                mapped.push((next, next + count - 1));
                next += count;
                if braces > 0 {
                    text.extend(std::iter::repeat_n('}', braces));
                    text.push('\n');
                    next += 1;
                }
            }
            through = last;
        }
        (!mapped.is_empty()).then_some((text, mapped))
    }
}
