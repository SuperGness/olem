//! Find the small set of files needed to resolve direct calls. None of the
//! name or module matches here is itself counted as a caller.
use super::{HIGH_IMPACT_CALLERS, Search, Target, is_automatic_source, module_key, names};
use olem_graph::candidate_call_family;
use olem_proto::GrammarId;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

const MAX_MODULE_CHECKS: usize = 1_000_000;

#[derive(Clone, Copy)]
pub(super) struct Source<'a> {
    pub path: &'a str,
    pub filter: &'a names::NameFilter,
    pub len: u64,
}

impl Source<'_> {
    fn forwards(self, family: GrammarId) -> bool {
        let has = |s| self.filter.may_contain(names::key(s));
        match family {
            GrammarId::TypeScript => {
                has("export")
                    && has("from")
                    && (has("export{")
                        || has("default")
                        || has("const")
                        || !self.filter.call_syntax)
            }
            GrammarId::Python => has("from") && has("import"),
            GrammarId::Rust => has("pub use") && has("use"),
            _ => false,
        }
    }
}

pub(super) struct Candidates<'a> {
    pub forwarders: Vec<Source<'a>>,
    pub callers: Vec<Source<'a>>,
    pub direct: usize,
}

// Follow module names backwards from the changed definitions. The language
// resolver will check the actual import paths, aliases and cycles. Restrict
// each extra hop to files with re-export syntax, not the entire workspace.
fn forwarding_paths<'a>(
    family: GrammarId,
    sources: &[Source<'a>],
    targets: &[Target<'_>],
) -> (Vec<Source<'a>>, HashMap<&'a str, Source<'a>>) {
    if !matches!(
        family,
        GrammarId::TypeScript | GrammarId::Python | GrammarId::Rust
    ) {
        return Default::default();
    }
    let possible: Vec<_> = sources
        .iter()
        .copied()
        .filter(|s| s.forwards(family))
        .collect();
    if possible.is_empty() {
        return Default::default();
    }
    let mut frontier: std::collections::VecDeque<_> = targets
        .iter()
        .filter_map(|t| module_key(t.path).map(|key| (key, true)))
        .collect();
    let python_names: Vec<_> = if family == GrammarId::Python {
        targets
            .iter()
            .flat_map(|t| &t.symbols)
            .map(|name| names::key(name))
            .collect()
    } else {
        Vec::new()
    };
    let mut direct = 0;
    let mut seen: HashSet<_> = targets.iter().map(|t| t.path).collect();
    let mut expanded = HashSet::new();
    let mut forwarders = Vec::new();
    let mut clients = HashMap::new();
    let mut checks = MAX_MODULE_CHECKS;
    // Expand each name once, keeping distinct files even for equal basenames.
    // Count both probes against the same limit, independent of chain depth.
    'search: while let Some((key, first_hop)) = frontier.pop_front() {
        if !expanded.insert(key) {
            continue;
        }
        for &source in &possible {
            if checks == 0 {
                break 'search;
            }
            checks -= 1;
            if !source.filter.may_contain(key) {
                continue;
            }
            // A plain Python import may remain public alongside local code.
            // On the first hop the original name is known, so avoid expanding
            // unrelated clients. A later hop may already use a renamed export.
            if first_hop
                && family == GrammarId::Python
                && source.filter.call_syntax
                && !source.path.ends_with("/__init__.py")
                && !source.filter.may_contain(names::key("as"))
                && !source.filter.may_contain(names::key("__all__"))
                && !python_names.iter().any(|&s| source.filter.may_contain(s))
            {
                continue;
            }
            if !seen.insert(source.path) {
                continue;
            }
            let Some(module) = module_key(source.path) else {
                continue;
            };
            // An import can also be an ordinary client. Only reserve a
            // forwarding slot if another file can refer to the module.
            let mut referenced = false;
            for &other in sources.iter().take(checks) {
                checks -= 1;
                if other.path != source.path && other.filter.may_contain(module) {
                    referenced = true;
                    if other.filter.call_syntax {
                        clients.insert(other.path, other);
                    }
                }
            }
            if referenced {
                // Being imported elsewhere must not cost a direct client its
                // place in the first batch. Keep the remaining routes in order.
                if first_hop
                    && direct < HIGH_IMPACT_CALLERS
                    && source.filter.call_syntax
                    && python_names.iter().any(|&s| source.filter.may_call(s))
                {
                    forwarders.insert(direct, source);
                    direct += 1;
                } else {
                    forwarders.push(source);
                }
                frontier.push_back((module, false));
            }
        }
    }
    (forwarders, clients)
}

impl<'a> Search<'a> {
    pub(super) fn candidates(
        &self,
        family: &str,
        targets: &[Target<'_>],
    ) -> Option<Candidates<'a>> {
        let sources: Vec<_> = self
            .hashes
            .iter()
            .filter_map(|(path, file)| {
                if candidate_call_family(path).as_str() != family || !is_automatic_source(path) {
                    return None;
                }
                let filter = self.filters.get(&file.hash)?;
                let len = if file.identity.len > names::MAX_SOURCE_BYTES {
                    filter.large_read_size(path, targets.iter().any(|t| t.path == path))?
                } else {
                    file.identity.len
                };
                Some(Source { path, filter, len })
            })
            .collect();
        let has_partial = self.runtime || targets.iter().any(|t| self.partial.contains_key(t.path));
        // A definition recovered from the host outline need not have a
        // readable snapshot excerpt of its own in this list.
        if sources.len() < HIGH_IMPACT_CALLERS && !has_partial {
            return None;
        }
        let grammar = candidate_call_family(targets[0].path);
        let (forwarders, clients) = forwarding_paths(grammar, &sources, targets);
        let mut candidates = HashMap::new();
        for (path, source) in clients {
            candidates.insert(path, (source, (true, true, false)));
        }
        for target in targets {
            let module = module_key(target.path);
            let partial = self.partial.get(target.path);
            for name in &target.symbols {
                let key = names::key(name);
                let default_export = target.aliases.get("default") == Some(name);
                let aliases: Vec<_> = target
                    .aliases
                    .iter()
                    .filter(|(alias, origin)| *origin == name && *alias != "default")
                    .map(|(alias, _)| names::key(alias))
                    .collect();
                let mut matches = sources.iter().filter_map(|&source| {
                    if source.path == target.path {
                        return None;
                    }
                    let file = source.filter;
                    let mentioned =
                        file.may_contain(key) || aliases.iter().any(|&a| file.may_contain(a));
                    // A computed name may be split across multiple identifiers.
                    // Use the namespace and access syntax only to nominate it.
                    if !mentioned && !default_export {
                        let computed = file.call_syntax
                            && match grammar {
                                GrammarId::Python => file.may_contain(names::key("getattr")),
                                GrammarId::TypeScript => {
                                    file.may_contain(names::key("["))
                                        && file.may_contain(names::key("as"))
                                }
                                _ => false,
                            };
                        if !computed {
                            return None;
                        }
                    }
                    let same_module = module.is_some_and(|m| file.may_contain(m));
                    if !mentioned && !same_module {
                        return None;
                    }
                    let called = file.may_call(key)
                        || aliases.iter().any(|&a| file.may_call(a))
                        || file.may_contain(names::key("as"))
                        || grammar == GrammarId::Python && file.may_contain(names::key("getattr"))
                        || default_export;
                    Some((
                        source,
                        (
                            file.call_syntax,
                            same_module,
                            called && (mentioned || default_export),
                        ),
                    ))
                });
                // A caller via a re-export need not mention the original name.
                let needed = if forwarders.is_empty() && partial.is_none() && !self.runtime {
                    HIGH_IMPACT_CALLERS
                } else {
                    1
                };
                let first: Vec<_> = matches.by_ref().take(needed).collect();
                if first.len() < needed {
                    continue;
                }
                for (source, rank) in first.into_iter().chain(matches) {
                    let best = candidates.entry(source.path).or_insert((source, rank));
                    best.1 = best.1.max(rank);
                }
            }
        }
        for source in &forwarders {
            candidates.remove(source.path);
        }
        if candidates.len() + forwarders.len() < HIGH_IMPACT_CALLERS && !has_partial {
            return None;
        }
        // Changed definitions can call one another and are already in memory.
        for target in targets {
            candidates.remove(target.path);
        }
        let mut ranked: Vec<_> = candidates.into_values().collect();
        ranked.sort_unstable_by_key(|&(s, rank)| (Reverse(rank), s.len, s.path));
        let direct = ranked
            .iter()
            .take(HIGH_IMPACT_CALLERS)
            .take_while(|(_, rank)| *rank == (true, true, true))
            .count();
        Some(Candidates {
            forwarders,
            direct,
            callers: ranked.into_iter().map(|(s, _)| s).collect(),
        })
    }
}
