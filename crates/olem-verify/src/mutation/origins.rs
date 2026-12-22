//! Evidence from partial declarations or runtime observations needs the full
//! snapshot before it can select an edit. Reuse the mutation planner's tree.
use super::{CandidateEdit, Trigger};
use olem_graph::outline::SymbolSpan;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Debug, Default)]
pub(super) struct Impact {
    pub exports: HashSet<String>,
    inferred: Option<Box<Inferred>>,
}

#[derive(Debug)]
struct Inferred {
    hash: String,
    symbols: HashMap<String, Vec<Origin>>,
}

#[derive(Debug)]
pub(super) enum Origin {
    Fragment { export: String },
    Observed { line: usize, needs_static: bool },
}

impl Trigger {
    pub(super) fn shared(exports: HashSet<String>) -> Self {
        Self::HighImpact(Impact {
            exports,
            inferred: None,
        })
    }

    pub(super) fn infer(&mut self, hash: &str, name: &str, origin: Origin) {
        if let Self::HighImpact(impact) = self {
            let inferred = impact.inferred.get_or_insert_with(|| {
                Box::new(Inferred {
                    hash: hash.into(),
                    symbols: HashMap::new(),
                })
            });
            inferred
                .symbols
                .entry(name.into())
                .or_default()
                .push(origin);
        }
    }
}

impl Inferred {
    fn confirmed<'a>(
        &self,
        spans: &'a [SymbolSpan],
        aliases: &HashMap<String, String>,
    ) -> Vec<&'a SymbolSpan> {
        let mut unique = HashMap::new();
        for span in spans {
            let name = span.qualified_name.as_str();
            if self.symbols.contains_key(name)
                && matches!(
                    span.kind.as_str(),
                    "fn" | "func" | "def" | "function" | "method"
                )
            {
                // Name-only static evidence requires a unique declaration. A
                // runtime trace can independently identify one by its line.
                for line in [None, Some(span.start_line)] {
                    unique
                        .entry((name, line))
                        .and_modify(|s| *s = None)
                        .or_insert(Some(span));
                }
            }
        }
        let mut confirmed = Vec::new();
        for (name, origins) in &self.symbols {
            for origin in origins {
                let line = match origin {
                    Origin::Observed {
                        line,
                        needs_static: false,
                    } => Some(*line),
                    Origin::Fragment { export }
                        if aliases.get(export).unwrap_or(export) != name =>
                    {
                        continue;
                    }
                    _ => None,
                };
                if let Some(&Some(span)) = unique.get(&(name.as_str(), line))
                    && !matches!(origin, Origin::Observed {line, ..} if *line != span.start_line)
                {
                    confirmed.push(span);
                }
            }
        }
        confirmed
    }
}

impl Impact {
    pub(super) fn retain_edits(
        &self,
        candidates: &mut Vec<CandidateEdit>,
        root: Node<'_>,
        source: &str,
        spans: &[SymbolSpan],
        aliases: &HashMap<String, String>,
    ) {
        let local: HashSet<_> = self
            .exports
            .iter()
            .map(|name| aliases.get(name).unwrap_or(name))
            .collect();
        let hot: Vec<_> = spans
            .iter()
            .filter(|s| local.contains(&s.qualified_name) || local.contains(&s.name))
            .collect();
        let inferred = self
            .inferred
            .as_ref()
            .filter(|h| blake3::hash(source.as_bytes()).to_hex().as_str() == h.hash)
            .map(|h| h.confirmed(spans, aliases))
            .unwrap_or_default();
        candidates.retain(|edit| {
            hot.iter()
                .any(|span| (span.start_byte..span.end_byte).contains(&edit.start_byte))
                || inferred.iter().any(|span| owns_edit(root, span, edit))
        });
    }
}

// A named function's range may also include other functions or callbacks.
fn owns_edit(root: Node<'_>, span: &SymbolSpan, edit: &CandidateEdit) -> bool {
    if !(span.start_byte..span.end_byte).contains(&edit.start_byte) {
        return false;
    }
    let mut node = root.named_descendant_for_byte_range(edit.start_byte, edit.end_byte);
    while let Some(n) = node {
        if n.start_byte() == span.start_byte && n.end_byte() == span.end_byte {
            return true;
        }
        if matches!(
            n.kind(),
            "function_definition"
                | "function_declaration"
                | "method_definition"
                | "method_declaration"
                | "function_item"
                | "lambda"
                | "closure_expression"
        ) {
            return false;
        }
        node = n.parent();
        if matches!(n.kind(), "arrow_function" | "function_expression")
            && !node
                .is_some_and(|p| p.start_byte() == span.start_byte && p.end_byte() == span.end_byte)
        {
            return false;
        }
    }
    false
}
