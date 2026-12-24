//! Short paths between requested definitions, entirely within the impact result.
use super::{MAX_VISITS, node_name, overload_line};
use olem_proto::{
    CallAnalysis, CallStep, CsrSemanticGraph, EdgeKind, EdgeSource, ImpactResponse, SemanticEdge,
    SymbolStatus,
};
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};

const MAX_HOPS: usize = 6;
const MAX_PATHS: usize = 3;

struct Path<'a> {
    nodes: Vec<usize>,
    edges: Vec<&'a SemanticEdge>,
}

/// The two-hop neighborhoods of several selectors can overlap. Use only their
/// actual calls. A missing example never establishes that a path is absent.
pub(crate) fn impact_paths<'a>(
    csr: &'a CsrSemanticGraph,
    analysis: &'a CallAnalysis,
    response: &'a ImpactResponse,
) -> Vec<Vec<CallStep>> {
    let selected = || {
        analysis
            .targets
            .iter()
            .filter(|t| t.status == SymbolStatus::Found)
            .map(|t| &t.candidates[0])
    };
    if selected().nth(1).is_none() {
        return Vec::new();
    }
    let calls = response
        .exact_edges
        .iter()
        .chain(&response.inferred_edges)
        .filter(|e| {
            e.kind == EdgeKind::Calls
                && !e.to_file.is_empty()
                && !matches!(
                    e.source,
                    EdgeSource::DynamicCandidate
                        | EdgeSource::GitCoChange
                        | EdgeSource::SvnCoChange
                )
        })
        .take(MAX_VISITS)
        .collect::<Vec<_>>();
    if calls.is_empty() {
        return Vec::new();
    }

    // Only collect definition lines for symbols with outgoing calls. Source
    // lines identify call sites, whereas destination lines identify definitions.
    let mut starts = HashMap::new();
    let mut caller_files = vec![false; csr.arena.files.len()];
    for e in &calls {
        let id = csr
            .arena
            .lookup_file_id(&e.from_file)
            .expect("materialized caller");
        caller_files[id as usize] = true;
        starts
            .entry((
                e.from_file.as_str(),
                node_name(&e.from_file, &e.from_symbol),
            ))
            .or_insert_with(Vec::new);
    }
    for def in &csr.exports {
        if !caller_files[def.file as usize] {
            continue;
        }
        let file = csr.arena.file_str(def.file);
        if let Some(lines) = starts.get_mut(&(file, node_name(file, csr.arena.sym_str(def.sym)))) {
            lines.push(def.line as usize);
        }
    }
    starts.retain(|_, lines| {
        lines.sort_unstable();
        lines.dedup();
        lines.len() > 1
    });
    let mut ids = HashMap::new();
    let mut identify = |file: &'a str, symbol: &'a str, line: usize, caller| {
        let key = (file, node_name(file, symbol));
        let overload = starts
            .get(&key)
            .map(|lines| overload_line(lines, line, caller));
        if overload == Some(0) {
            return None;
        }
        let id = ids.len();
        Some(*ids.entry((key, overload)).or_insert(id))
    };
    // Assign the first IDs to distinct query roots, in selector order.
    let mut roots = 0;
    for c in selected() {
        if let Some(id) = identify(&c.file, &c.symbol, c.line, false) {
            roots = roots.max(id + 1);
        }
    }
    if roots < 2 {
        return Vec::new();
    }
    let mut next = HashMap::<usize, Vec<(usize, &SemanticEdge)>>::new();
    for e in calls {
        if let Some(from) = identify(&e.from_file, &e.from_symbol, e.from_line, true)
            && let Some(to) = identify(&e.to_file, &e.to_symbol, e.to_line, false)
            && from != to
        {
            next.entry(from).or_default().push((to, e));
        }
    }
    for edges in next.values_mut() {
        edges.sort_unstable_by_key(|(_, e)| {
            (
                !e.source.is_exact(),
                e.from_line,
                &e.to_file,
                &e.to_symbol,
                e.to_line,
                e.source.as_str(),
            )
        });
    }

    find_paths(&next, roots)
        .into_iter()
        .map(Path::into_steps)
        .collect()
}

fn find_paths<'a>(
    next: &HashMap<usize, Vec<(usize, &'a SemanticEdge)>>,
    roots: usize,
) -> Vec<Path<'a>> {
    let mut paths = Vec::new();
    let mut budget = MAX_VISITS;
    'roots: for start in 0..roots {
        if !next.contains_key(&start) {
            continue;
        }
        let mut queue = VecDeque::from([(start, 0)]);
        let mut parents = HashMap::new();
        while let Some((from, depth)) = queue.pop_front() {
            let Some(edges) = next.get(&from) else {
                continue;
            };
            for &(to, edge) in edges {
                if budget == 0 {
                    break 'roots;
                }
                budget -= 1;
                if to == start || parents.contains_key(&to) {
                    continue;
                }
                parents.insert(to, (from, edge));
                if to < roots {
                    paths.push(Path::backtrack(&parents, to));
                }
                if depth + 1 < MAX_HOPS {
                    queue.push_back((to, depth + 1));
                }
            }
        }
    }
    paths.sort_by_key(|p| {
        (
            Reverse(p.nodes.iter().filter(|&&id| id < roots).count()),
            p.edges.len(),
        )
    });
    let mut kept = Vec::<Path>::new();
    for path in paths {
        if kept.iter().any(|p| {
            p.nodes
                .windows(path.nodes.len())
                .any(|part| part == path.nodes)
        }) {
            continue;
        }
        kept.push(path);
        if kept.len() == MAX_PATHS {
            break;
        }
    }
    kept
}

impl<'a> Path<'a> {
    fn backtrack(parents: &HashMap<usize, (usize, &'a SemanticEdge)>, mut id: usize) -> Self {
        let mut path = Self {
            nodes: vec![id],
            edges: Vec::new(),
        };
        while let Some(&(parent, e)) = parents.get(&id) {
            path.nodes.push(parent);
            path.edges.push(e);
            id = parent;
        }
        path.nodes.reverse();
        path.edges.reverse();
        path
    }

    fn into_steps(self) -> Vec<CallStep> {
        self.edges
            .into_iter()
            .enumerate()
            .map(|(i, e)| {
                let mut edge = e.clone();
                // Impact hop labels describe distance from the query, not path order.
                if let Some(detail) = edge.detail.strip_prefix("hop2|") {
                    edge.detail = detail.to_owned();
                } else if matches!(edge.detail.as_str(), "hop1" | "hop2") {
                    edge.detail.clear();
                }
                CallStep {
                    hop: i + 1,
                    source_line: None,
                    edge,
                }
            })
            .collect()
    }
}
