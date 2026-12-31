//! Session-scoped views of indexed declarations and outgoing edges.
use crate::{EdgeKind, SegmentedSemanticGraph, impact_query::path_in_scope, norm_rel_path};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

pub const REVISION_HISTORY_LIMIT: usize = 8;
const MAX_SNAPSHOT_BYTES: usize = 256 * 1024;
pub const REVISION_FRAME_BYTES: usize = REVISION_HISTORY_LIMIT * MAX_SNAPSHOT_BYTES;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Symbols,
    Calls,
    Dependencies,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChangeScope {
    pub paths: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub symbols: BTreeSet<String>,
    pub include: BTreeSet<ChangeKind>,
}

impl ChangeScope {
    pub fn normalize(&mut self) -> Result<()> {
        ensure!(
            self.symbols.iter().all(|s| !s.trim().is_empty()),
            "changes requires non-empty symbols"
        );
        ensure!(
            self.paths.iter().all(|p| !p.trim().is_empty()),
            "changes requires non-empty paths"
        );
        self.paths = self
            .paths
            .iter()
            .map(|p| norm_rel_path(p).trim_end_matches('/').to_owned())
            .collect();
        if self.paths.contains(".") || self.paths.contains("") {
            self.paths.clear();
        }
        if self.include.is_empty() {
            self.include.extend([
                ChangeKind::Symbols,
                ChangeKind::Calls,
                ChangeKind::Dependencies,
            ]);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Fact {
    kind: ChangeKind,
    file: String,
    symbol: String,
    line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Target>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Target {
    relation: String,
    file: String,
    symbol: String,
    line: u32,
    source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChangeSnapshot {
    pub revision: String,
    #[serde(default)]
    pub retain: bool,
    pub scope: ChangeScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_issue: Option<String>,
    facts: BTreeSet<Fact>,
}

impl ChangeSnapshot {
    pub fn collect(graphs: &[Arc<SegmentedSemanticGraph>], scope: ChangeScope) -> Result<Self> {
        let paths: HashSet<_> = scope.paths.iter().map(String::as_str).collect();
        let wanted = |file: &str| paths.is_empty() || path_in_scope(&paths, file);
        let mut facts = BTreeSet::new();
        const LIMIT: usize = 4096;
        let mut symbols = crate::impact_query::SymbolQueries::default();
        for symbol in &scope.symbols {
            symbols.insert(symbol);
        }
        let wanted_symbol = |s: &str| scope.symbols.is_empty() || symbols.matches(s);
        for graph in graphs {
            graph.visit_sources(None, |arena, exports, edges| {
                if facts.len() > LIMIT {
                    return;
                }
                // A segment owns the exports and outgoing edges of one source file.
                let file = exports
                    .first()
                    .map(|ex| ex.file)
                    .or_else(|| edges.first().map(|e| e.from_file));
                let Some(file) = file.map(|id| arena.file_str(id)).filter(|p| wanted(p)) else {
                    return;
                };
                if scope.include.contains(&ChangeKind::Symbols) {
                    for ex in exports {
                        if !wanted_symbol(arena.sym_str(ex.sym)) {
                            continue;
                        }
                        facts.insert(Fact {
                            kind: ChangeKind::Symbols,
                            file: file.into(),
                            symbol: arena.sym_str(ex.sym).into(),
                            line: ex.line,
                            signature: Some(arena.slice(ex.sig_off, ex.sig_len).to_owned()),
                            target: None,
                        });
                        if facts.len() > LIMIT {
                            return;
                        }
                    }
                }
                for edge in edges {
                    let unresolved = edge.unresolved_call(arena);
                    let kind = if edge.kind() == EdgeKind::Calls || unresolved {
                        ChangeKind::Calls
                    } else {
                        ChangeKind::Dependencies
                    };
                    if !scope.include.contains(&kind)
                        || !wanted_symbol(arena.sym_str(edge.from_sym))
                    {
                        continue;
                    }
                    facts.insert(Fact {
                        kind,
                        file: file.into(),
                        symbol: arena.sym_str(edge.from_sym).into(),
                        line: edge.from_line,
                        signature: None,
                        target: Some(Target {
                            relation: if unresolved {
                                "unresolved_call"
                            } else {
                                edge.kind().as_str()
                            }
                            .into(),
                            file: arena.file_str(edge.to_file).into(),
                            symbol: arena.sym_str(edge.to_sym).into(),
                            line: edge.to_line,
                            source: edge.source().as_str().into(),
                        }),
                    });
                    if facts.len() > LIMIT {
                        return;
                    }
                }
            });
            ensure!(
                facts.len() <= LIMIT,
                "changes exceeds {LIMIT} facts, narrow paths, symbols or include"
            );
        }
        let view = Self {
            revision: crate::next_unique_id("rev"),
            retain: false,
            parse_issue: graphs.iter().find_map(|g| g.parse_issue.clone()),
            scope,
            facts,
        };
        ensure!(
            crate::json_frame::encoded_len(&view)? <= MAX_SNAPSHOT_BYTES,
            "changes exceeds 256 KiB, narrow paths, symbols or include"
        );
        Ok(view)
    }

    pub fn report(&self, before: Option<&Self>, summary: bool) -> Result<String> {
        let render = |mut output: serde_json::Value| {
            let warnings: Vec<_> = before
                .into_iter()
                .chain([self])
                .filter_map(|view| {
                    view.parse_issue
                        .as_ref()
                        .map(|message| format!("{}: {message}", view.revision))
                })
                .collect();
            if !warnings.is_empty() {
                output["complete"] = false.into();
                output["warnings"] = warnings.into();
            }
            Ok(serde_json::to_string(&output)?)
        };
        let Some(old) = before else {
            let mut output = serde_json::json!({"status":"baseline", "revision":self.revision});
            if summary {
                output["total"] = self.facts.len().into();
            } else {
                output["items"] = serde_json::to_value(&self.facts)?;
            }
            return render(output);
        };
        // Compare equal rows first. Pair only unique remaining sites for the
        // same declaration or edge, never guess between multiple overloads.
        let mut groups = BTreeMap::<_, (Vec<&Fact>, Vec<&Fact>)>::new();
        for (prior, rows) in [
            (true, old.facts.difference(&self.facts)),
            (false, self.facts.difference(&old.facts)),
        ] {
            for row in rows {
                let target = row
                    .target
                    .as_ref()
                    .map(|t| (&t.relation, &t.file, &t.symbol));
                let group = groups
                    .entry((row.kind, &row.file, &row.symbol, target))
                    .or_default();
                if prior {
                    group.0.push(row);
                } else {
                    group.1.push(row);
                }
            }
        }
        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        for (before, after) in groups.into_values() {
            if let ([a], [b]) = (before.as_slice(), after.as_slice()) {
                changed.push((*a, *b));
            } else {
                added.extend(after);
                removed.extend(before);
            }
        }
        if summary {
            return render(
                serde_json::json!({"status":"delta","revision":self.revision,"since":old.revision,
                "added":added.len(),"removed":removed.len(),"changed":changed.len()}),
            );
        }
        let changed: Vec<_> = changed
            .into_iter()
            .map(|(a, b)| serde_json::json!({"before":a,"after":b}))
            .collect();
        render(serde_json::json!({
            "status":"delta", "revision":self.revision, "since":old.revision,
            "added":added, "removed":removed, "changed":changed
        }))
    }
}
