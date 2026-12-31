//! Shared matching rules for full graphs and persisted impact candidates.
use crate::{
    CompactEdge, CompactExport, CsrSemanticGraph, EdgeKind, StringArena, norm_rel_path,
    norm_rel_path_cow,
};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

#[inline]
pub fn path_in_scope(paths: &HashSet<&str>, file: &str) -> bool {
    paths.contains(file)
        || file
            .match_indices('/')
            .any(|(i, _)| paths.contains(&file[..i]))
}

/// Preserve the first requested path for slicing and deduplicate normalized targets.
pub fn normalized_targets(paths: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    paths
        .iter()
        .map(|p| norm_rel_path(p))
        .filter(|p| !p.is_empty() && seen.insert(p.trim_end_matches('/').to_owned()))
        .collect()
}

fn reversed_parts(symbol: &str) -> impl Iterator<Item = &str> {
    symbol
        .trim()
        .rsplit('.')
        .flat_map(|s| s.rsplit("::"))
        .filter(|s| !s.is_empty())
}

/// A reverse trie borrows the query names. Looking up a method visits only its
/// own qualifiers, even if thousands of unrelated types implement that method.
#[derive(Clone, Default)]
pub struct SymbolQueries<'a> {
    by_tail: HashMap<&'a str, usize>,
    qualifiers: HashMap<(usize, &'a str), usize>,
    terminal: Vec<bool>,
}

impl<'a> SymbolQueries<'a> {
    pub fn is_empty(&self) -> bool {
        self.by_tail.is_empty()
    }

    pub fn insert(&mut self, symbol: &'a str) {
        let mut parts = reversed_parts(symbol);
        let tail = parts.next().unwrap_or(symbol.trim());
        let mut new_node = || {
            self.terminal.push(false);
            self.terminal.len() - 1
        };
        let mut node = *self.by_tail.entry(tail).or_insert_with(&mut new_node);
        for part in parts {
            node = *self
                .qualifiers
                .entry((node, part))
                .or_insert_with(&mut new_node);
        }
        self.terminal[node] = true;
    }

    pub fn insert_trait_target(&mut self, symbol: &'a str) {
        if let Some((prefix, _)) = symbol.rsplit_once("::").or_else(|| symbol.rsplit_once('.')) {
            let tail = prefix.rsplit("::").next().unwrap_or(prefix).trim();
            if !tail.is_empty() {
                self.insert(tail);
            }
            self.insert(prefix);
        }
        self.insert(symbol);
    }

    // CSR indexes names ending in a separator under the empty tail.
    pub fn tails(&self) -> impl Iterator<Item = &str> {
        let extra = (!self.by_tail.is_empty() && !self.by_tail.contains_key("")).then_some("");
        self.by_tail.keys().copied().chain(extra)
    }

    pub(crate) fn tail_ids(&self, arena: &StringArena) -> HashSet<u32> {
        self.tails()
            .filter_map(|name| arena.lookup_tail_id(name))
            .collect()
    }

    /// A common method name can have thousands of callers in other files.
    /// Use the smaller reverse lookup, retaining unresolved destinations.
    pub(crate) fn visit_incoming<'g, K: Copy + 'g>(
        &self,
        arena: &StringArena,
        file: Option<u32>,
        by_file: impl Fn(u32) -> &'g [K],
        by_tail: impl Fn(&str) -> &'g [K],
        mut visit: impl FnMut(K),
    ) {
        if let Some(file) = file {
            let known = by_file(file);
            let unknown = arena.lookup_file_id("").map_or(&[][..], &by_file);
            let mut count = 0;
            if self.tails().any(|tail| {
                count += by_tail(tail).len();
                count > known.len() + unknown.len()
            }) {
                for &key in known.iter().chain(unknown) {
                    visit(key);
                }
                return;
            }
        }
        for tail in self.tails() {
            for &key in by_tail(tail) {
                visit(key);
            }
        }
    }

    pub(crate) fn matches_unknown(&self, name: &str, unresolved: bool) -> bool {
        if unresolved {
            self.by_tail.contains_key(crate::symbol_tail_name(name))
        } else {
            self.matches(name)
        }
    }

    pub fn matches(&self, symbol: &str) -> bool {
        let mut parts = reversed_parts(symbol);
        let tail = parts.next().unwrap_or(symbol.trim());
        let Some(&root) = self.by_tail.get(tail) else {
            return false;
        };
        let mut node = root;
        for part in parts {
            if self.terminal[node] {
                return true;
            }
            let Some(&child) = self.qualifiers.get(&(node, part)) else {
                return false;
            };
            node = child;
        }
        // A shorter edge may omit the module, but never the type. A::run
        // matches crate::A::run in either direction. A bare run is ambiguous.
        node != root || (!tail.is_empty() && self.terminal[root])
    }
}

pub fn matching_trait_edges(csr: &CsrSemanticGraph, queries: &SymbolQueries<'_>) -> Vec<u32> {
    sorted_keys(trait_keys(
        &csr.arena,
        queries,
        |tail| csr.rev_tail_edges_by_name(tail),
        |id| csr.edges[id as usize],
    ))
}

pub(crate) fn sorted_keys<K: Ord>(mut keys: Vec<K>) -> Vec<K> {
    keys.sort_unstable();
    keys.dedup();
    keys
}

// The two stores use different keys (edge index or segment and offset).
// Only the reverse lookup and the final dereference depend on that layout.
pub(crate) fn trait_keys<'g, K: Copy + 'g>(
    arena: &StringArena,
    queries: &SymbolQueries<'_>,
    by_tail: impl Fn(&str) -> &'g [K],
    edge_at: impl Fn(K) -> CompactEdge,
) -> Vec<K> {
    let mut keys = Vec::new();
    for tail in queries.tails() {
        for &key in by_tail(tail) {
            let edge = edge_at(key);
            if edge.kind() == EdgeKind::ImplementsTrait
                && queries.matches(arena.sym_str(edge.to_sym))
            {
                keys.push(key);
            }
        }
    }
    keys
}

/// An impact candidate ID adds an exact definition location and signature
/// to the same file#symbol syntax accepted by source lookups.
#[derive(Debug, Eq, Hash, PartialEq)]
pub struct ScopedSymbol<'a> {
    pub file: Cow<'a, str>,
    pub name: &'a str,
    pub revision: Option<(u32, &'a str)>,
}

impl<'a> ScopedSymbol<'a> {
    #[inline]
    pub fn parse(query: &'a str) -> Option<Self> {
        let (file, fragment) = query.split_once('#')?;
        let (file, fragment) = if fragment.contains('#') {
            // Names can contain a raw identifier or private member, and a
            // path can itself contain '#'. Prefer the source file boundary.
            query
                .match_indices('#')
                .rev()
                .find_map(|(i, _)| {
                    let base = &query[..i];
                    (crate::GrammarId::from_path(std::path::Path::new(base))
                        != crate::GrammarId::PlainText)
                        .then_some((base, &query[i + 1..]))
                })
                .unwrap_or((file, fragment))
        } else {
            (file, fragment)
        };
        if file.is_empty() || file.ends_with('.') || fragment.is_empty() {
            return None;
        }
        let revision = fragment.rsplit_once('@').and_then(|(name, suffix)| {
            let (line, hash) = suffix.split_once(':')?;
            Some((name, line.parse().ok()?, hash))
        });
        // Preserve unqualified raw identifiers such as Rust's r#type.
        if revision.is_none() && !file.contains(['.', '/', '\\']) {
            return None;
        }
        Some(Self {
            file: norm_rel_path_cow(file),
            name: revision.map_or(fragment, |(name, _, _)| name),
            revision: revision.map(|(_, line, hash)| (line, hash)),
        })
    }
}

#[derive(Default)]
struct FileQueries<'a> {
    names: SymbolQueries<'a>,
    ids: HashSet<(&'a str, u32, &'a str)>,
    resolved: HashMap<Cow<'a, str>, HashSet<u32>>,
}

// SCIP uses Service::pay where the TypeScript export uses Service.pay.
// Normalize only after validating the exact ID against the export.
fn resolved_name(name: &str) -> Cow<'_, str> {
    if name.contains("::") {
        name.replace("::", ".").into()
    } else {
        name.into()
    }
}

/// Bind selectors once per graph. Resolve exact IDs while visiting exports,
/// before looking up any incoming edges, so stale IDs cannot match by name.
#[derive(Default)]
pub struct ImpactQueries<'a> {
    global: SymbolQueries<'a>,
    scoped: HashMap<u32, FileQueries<'a>>,
    pub names: Vec<&'a str>,
    has_scoped: bool,
}

impl<'a> ImpactQueries<'a> {
    pub(crate) fn new(
        arena: &StringArena,
        symbols: &'a [String],
        scope: &HashSet<&str>,
        external: impl Fn(Option<u32>) -> bool,
    ) -> Self {
        let mut queries = Self {
            names: Vec::with_capacity(symbols.len()),
            ..Self::default()
        };
        for raw in symbols.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if let Some(selector) = ScopedSymbol::parse(raw) {
                queries.has_scoped = true;
                if !scope.is_empty() && !path_in_scope(scope, &selector.file) {
                    continue;
                }
                let file = arena.lookup_file_id(&selector.file);
                // A language projection can contain calls into another index.
                // Keep those candidates until the merged graph checks the hash.
                let Some(id) = file else {
                    if external(file) {
                        queries.names.push(selector.name);
                    }
                    continue;
                };
                let local = queries.scoped.entry(id).or_default();
                if let Some((line, hash)) = selector.revision {
                    if external(file) {
                        local
                            .resolved
                            .entry(resolved_name(selector.name))
                            .or_default()
                            .insert(line);
                        queries.names.push(selector.name);
                    } else {
                        local.ids.insert((selector.name, line, hash));
                    }
                } else {
                    local.names.insert(selector.name);
                    queries.names.push(selector.name);
                }
            } else {
                queries.names.push(raw);
                queries.global.insert(raw);
            }
        }
        queries
    }

    pub fn has_symbols(&self) -> bool {
        self.has_scoped || !self.global.is_empty()
    }

    pub(crate) fn scoped_file_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.scoped.keys().copied()
    }

    pub(crate) fn single_file(&self) -> Option<u32> {
        (self.global.is_empty() && self.scoped.len() == 1)
            .then(|| *self.scoped.keys().next().unwrap())
    }

    pub(crate) fn has_file(&self, id: u32) -> bool {
        self.scoped.contains_key(&id)
    }

    pub(crate) fn global(&self) -> &SymbolQueries<'a> {
        &self.global
    }

    pub(crate) fn matches_export(&mut self, arena: &'a StringArena, ex: &CompactExport) -> bool {
        let name = arena.sym_str(ex.sym);
        if !self.has_scoped {
            return self.global.matches(name);
        }
        if let Some(local) = self.scoped.get_mut(&ex.file) {
            if !local.ids.is_empty()
                && local
                    .ids
                    .contains(&(name, ex.line, arena.slice(ex.hash_off, ex.hash_len)))
            {
                local
                    .resolved
                    .entry(resolved_name(name))
                    .or_default()
                    .insert(ex.line);
                self.names.push(name);
                return true;
            }
            if local.names.matches(name) {
                return true;
            }
        }
        !self.global.is_empty() && self.global.matches(name)
    }

    // Exact IDs are candidates for checking the export line and signature. They
    // become incoming-edge queries only after matches_export validates them.
    fn export_tail_ids(&self, arena: &StringArena) -> HashSet<u32> {
        let mut tails = self.global.tail_ids(arena);
        for local in self.scoped.values() {
            let exact = local
                .ids
                .iter()
                .map(|(name, _, _)| crate::symbol_tail_name(name));
            tails.extend(
                local
                    .names
                    .tails()
                    .chain(exact)
                    .filter_map(|name| arena.lookup_tail_id(name)),
            );
        }
        tails
    }

    pub(crate) fn lookup_names(&self) -> Cow<'_, SymbolQueries<'a>> {
        if !self.has_scoped {
            return Cow::Borrowed(&self.global);
        }
        let mut all = SymbolQueries::default();
        for &name in &self.names {
            all.insert(name);
        }
        Cow::Owned(all)
    }

    pub(crate) fn matches_edge(&self, edge: CompactEdge, name: &str) -> bool {
        if !self.has_scoped {
            return self.global.matches(name);
        }
        (!self.global.is_empty() && self.global.matches(name))
            || self.scoped.get(&edge.to_file).is_some_and(|local| {
                local.names.matches(name)
                    || (!local.resolved.is_empty()
                        && local
                            .resolved
                            .get(resolved_name(name).as_ref())
                            .is_some_and(|lines| lines.contains(&edge.to_line)))
            })
    }

    pub fn matches_signature(&self, arena: &StringArena, file: &str, name: &str) -> bool {
        self.global.matches(name)
            || arena
                .lookup_file_id(file)
                .and_then(|id| self.scoped.get(&id))
                .is_some_and(|local| {
                    local.names.matches(name)
                        || local.resolved.contains_key(resolved_name(name).as_ref())
                })
    }
}

pub struct FirstHop<'a> {
    pub queries: ImpactQueries<'a>,
    pub files: BTreeSet<&'a str>,
    pub symbols: BTreeSet<&'a str>,
    pub definitions: Vec<&'a crate::CompactExport>,
    pub edges: Vec<u32>,
}

/// Resolve the same first hop for local analysis and cross-language expansion.
/// Keep the request immutable. A shorter matching name is evidence for one
/// edge, not permission to search for that name in other namespaces.
pub fn first_hop<'a>(
    csr: &'a CsrSemanticGraph,
    paths: &'a [String],
    requested: &'a [String],
) -> FirstHop<'a> {
    let scope: HashSet<_> = paths.iter().map(|p| p.trim_end_matches('/')).collect();
    let in_scope = |file: &str| paths.is_empty() || path_in_scope(&scope, file);
    let mut queries = ImpactQueries::new(&csr.arena, requested, &scope, |_| false);
    let single = queries.single_file().or_else(|| match paths {
        [path] => csr.arena.lookup_file_id(path),
        _ => None,
    });
    let paths_only = !queries.has_symbols() && !paths.is_empty();
    let tails =
        (!paths_only && !csr.exports.is_empty()).then(|| queries.export_tail_ids(&csr.arena));
    let mut files: BTreeSet<_> = paths.iter().map(String::as_str).collect();
    let mut symbols = BTreeSet::new();
    let mut edges = Vec::new();
    let mut exports = SymbolQueries::default();
    let mut definitions = Vec::new();
    let mut visit_export = |exp: &'a CompactExport| {
        if single.is_some_and(|id| id != exp.file) {
            return;
        }
        let file = csr.arena.file_str(exp.file);
        if in_scope(file) && (paths_only || queries.matches_export(&csr.arena, exp)) {
            let symbol = csr.arena.sym_str(exp.sym);
            files.insert(file);
            symbols.insert(symbol);
            if paths_only {
                exports.insert(symbol);
            } else {
                definitions.push(exp);
            }
        }
    };
    if let Some(tails) = tails {
        // Each export belongs to one bucket. Restore declaration order across buckets.
        let mut export_ids = Vec::new();
        for tail in tails {
            export_ids.extend_from_slice(csr.rev_export_ids_by_tail(tail));
        }
        export_ids.sort_unstable();
        for id in export_ids {
            visit_export(&csr.exports[id as usize]);
        }
    } else {
        csr.exports.iter().for_each(visit_export);
    }

    if paths_only {
        files.extend(csr.arena.files_in_scope(&scope));
        // Explicit files first, followed by directory descendants in path order.
        for file in paths
            .iter()
            .map(|p| p.trim_end_matches('/'))
            .chain(files.iter().copied().filter(|f| !scope.contains(f)))
        {
            edges.extend_from_slice(csr.rev_file_edges_by_name(file));
        }
    }
    let active = queries.lookup_names();
    let by_name = if paths_only { &exports } else { &active };
    let start = edges.len();
    by_name.visit_incoming(
        &csr.arena,
        single,
        |id| csr.rev_file_edges(id),
        |tail| csr.rev_tail_edges_by_name(tail),
        |id| {
            let edge = csr.edges[id as usize];
            let file = csr.arena.file_str(edge.to_file);
            let symbol = csr.arena.sym_str(edge.to_sym);
            if file.is_empty() {
                let unresolved = edge.unresolved_call(&csr.arena);
                if !by_name.matches_unknown(symbol, unresolved) {
                    return;
                }
                if !unresolved && in_scope(file) {
                    symbols.insert(symbol);
                }
            } else {
                // The path-only lookup already covered resolved edges.
                if paths_only || !in_scope(file) || !queries.matches_edge(edge, symbol) {
                    return;
                }
                files.insert(file);
                symbols.insert(symbol);
            }
            edges.push(id);
        },
    );
    edges[start..].sort_unstable();
    FirstHop {
        queries,
        files,
        symbols,
        definitions,
        edges,
    }
}

pub fn first_hop_callers(
    csr: &CsrSemanticGraph,
    symbols: &[String],
    paths: &[String],
) -> Vec<(String, String)> {
    let mut callers = BTreeSet::new();
    for id in first_hop(csr, &normalized_targets(paths), symbols).edges {
        let edge = csr.edges[id as usize];
        if edge.unresolved_call(&csr.arena) {
            continue;
        }
        callers.insert((
            csr.arena.file_str(edge.from_file),
            csr.arena.sym_str(edge.from_sym),
        ));
    }
    callers
        .into_iter()
        .map(|(f, s)| (f.to_owned(), s.to_owned()))
        .collect()
}

pub fn second_hop_edges<'a>(
    csr: &CsrSemanticGraph,
    callers: impl Iterator<Item = (&'a str, &'a str)>,
) -> Vec<u32> {
    sorted_keys(second_hop_keys(
        &csr.arena,
        callers,
        |file| csr.rev_file_edges(file),
        |tail| csr.rev_tail_edges_by_name(tail),
        |id| csr.edges[id as usize],
    ))
}

/// Use the smaller reverse index per caller file. Both branches must enforce
/// the same file and symbol predicates, even for unresolved targets.
pub(crate) fn second_hop_keys<'a, 'g, K: Copy + 'g>(
    arena: &StringArena,
    callers: impl Iterator<Item = (&'a str, &'a str)>,
    by_file: impl Fn(u32) -> &'g [K],
    by_tail: impl Fn(&str) -> &'g [K],
    edge_at: impl Fn(K) -> CompactEdge,
) -> Vec<K> {
    let mut groups = HashMap::<_, SymbolQueries>::new();
    for (file, symbol) in callers {
        let Some(id) = arena.lookup_file_id(file) else {
            continue;
        };
        if !by_file(id).is_empty() {
            groups.entry(id).or_default().insert(symbol);
        }
    }
    let mut result = Vec::new();
    let mut lists = Vec::new();
    for (file, queries) in groups {
        let incoming = by_file(file);
        let mut collect = |keys: &[K]| {
            for &key in keys {
                let edge = edge_at(key);
                if edge.to_file == file
                    && !matches!(edge.kind(), EdgeKind::Imports | EdgeKind::ReExports)
                    && (edge.from_file != edge.to_file || edge.from_sym != edge.to_sym)
                    && queries.matches(arena.sym_str(edge.to_sym))
                {
                    result.push(key);
                }
            }
        };
        let mut count = 0;
        lists.clear();
        for tail in queries.tails() {
            let list = by_tail(tail);
            count += list.len();
            if count >= incoming.len() {
                lists.clear();
                lists.push(incoming);
                break;
            }
            if !list.is_empty() {
                lists.push(list);
            }
        }
        for &keys in &lists {
            collect(keys);
        }
    }
    result
}
