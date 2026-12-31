//! Bounded, per-traversal lookup for repeatedly expanded source segments.
use super::{CompactEdge, Node, StringArena, node_matcher, unrooted};
use std::collections::{HashMap, hash_map::Entry};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};

// Limit the two row arrays across this walk to 8 MiB. The existing per-level
// grouping still handles wide frontiers when there isn't space to retain them.
const MAX_ROWS: usize = 8 * 1024 * 1024 / (2 * size_of::<u32>());
const MIN_ROWS: usize = 64;

#[derive(Default)]
pub(super) struct Sources {
    // A file ID is local to one graph. None records the first direct scan.
    segments: HashMap<(usize, u32), Option<SourceRuns>>,
    rows_used: usize,
}

impl Sources {
    pub(super) fn lookup(
        &mut self,
        graph: usize,
        rows: &[CompactEdge],
        hops_left: usize,
        multiple: bool,
        tail_id: Option<u32>,
    ) -> Option<&mut SourceRuns> {
        if rows.len() < MIN_ROWS {
            return None;
        }
        let key = (graph, rows[0].from_file);
        // A direct integer comparison is cheap. Only build a tail index for
        // longer walks. Never convert an existing index just for the last hop.
        let min_hops = if tail_id.is_some() { 6 } else { 2 };
        if hops_left < min_hops || rows.len() > MAX_ROWS - self.rows_used {
            let runs = self.segments.get_mut(&key)?.as_mut()?;
            return (tail_id.is_some() || runs.name_hash.is_some()).then_some(runs);
        }
        // A wide level can share the setup immediately. Otherwise wait for
        // a second scan of the same segment within this traversal.
        match self.segments.entry(key) {
            Entry::Vacant(slot) if !multiple => {
                if hops_left > min_hops {
                    slot.insert(None);
                }
                None
            }
            entry => Some(entry.or_default().get_or_insert_with(|| {
                self.rows_used += rows.len();
                SourceRuns::default()
            })),
        }
    }
}

/// First row of every contiguous run, linked in original order within its bucket.
#[derive(Default)]
pub(super) struct SourceRuns {
    name_hash: Option<RandomState>,
    heads: Vec<u32>,
    next: Vec<u32>,
}

impl SourceRuns {
    const END: u32 = u32::MAX;

    fn hash(seed: &RandomState, name: &str) -> usize {
        let mut hash = seed.build_hasher();
        // Separators can differ across compiler and syntax graphs. This is
        // only a filter. Always check the full symbol before visiting a run.
        for part in name
            .as_bytes()
            .split(|b| matches!(b, b'.' | b':' | b'\\'))
            .filter(|s| !s.is_empty())
        {
            part.hash(&mut hash);
        }
        hash.finish() as usize
    }

    fn index(&mut self, rows: &[CompactEdge], key: impl Fn(u32) -> usize) {
        self.heads.clear();
        self.heads.resize(rows.len(), Self::END);
        self.next.resize(rows.len(), Self::END);
        let mut start = rows.len();
        for run in rows.chunk_by(|a, b| a.from_sym == b.from_sym).rev() {
            start -= run.len();
            let bucket = key(run[0].from_sym) % rows.len();
            self.next[start] = self.heads[bucket];
            self.heads[bucket] = start as u32;
        }
    }

    pub(super) fn visit(
        &mut self,
        node: &Node,
        arena: &StringArena,
        rows: &[CompactEdge],
        tail_id: Option<u32>,
        mut add: impl FnMut(&StringArena, CompactEdge) -> bool,
    ) {
        let key = if let Some(seed) = &self.name_hash {
            Self::hash(seed, &node.symbol)
        } else if let Some(id) = tail_id {
            if self.heads.is_empty() {
                self.index(rows, |s| arena.sym_tail_id(s) as usize);
            }
            id as usize
        } else {
            // Qualified names need separator normalization. Switch at most
            // once, reusing the two row arrays even if earlier hops were plain.
            let seed = RandomState::new();
            self.index(rows, |s| {
                Self::hash(&seed, unrooted(&node.file, arena.sym_str(s)))
            });
            let key = Self::hash(&seed, &node.symbol);
            self.name_hash = Some(seed);
            key
        };
        let matches_node = node_matcher(&node.file, &node.symbol);
        let mut start = self.heads[key % rows.len()];
        while start != Self::END {
            let rest = &rows[start as usize..];
            let source = rest[0].from_sym;
            if matches_node(arena.sym_str(source)) {
                for &edge in rest.iter().take_while(|e| e.from_sym == source) {
                    if !add(arena, edge) {
                        return;
                    }
                }
            }
            start = self.next[start as usize];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_proto::{CsrSemanticGraph, EdgeKind, EdgeSource, SemanticEdge, SemanticIndexSnapshot};

    fn graph() -> CsrSemanticGraph {
        let snapshot = SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: "work".into(),
            lang: "rust".into(),
            config_hash: String::new(),
            tree_stamp: String::new(),
            exports: vec![],
            edges: (1..=1024)
                .map(|line| {
                    SemanticEdge::new(
                        ("a.rs", "crate::Item::run", line),
                        ("a.rs", "sink", 1),
                        EdgeKind::Calls,
                        EdgeSource::SyntaxInferred,
                        "",
                    )
                })
                .collect(),
        };
        CsrSemanticGraph::from_snapshots([&snapshot])
    }

    #[test]
    fn setup_is_lazy_and_the_final_hop_reuses_an_existing_index() {
        let g = graph();
        let mut sources = Sources::default();
        let tail = g.arena.lookup_tail_id("run");
        assert!(sources.lookup(0, &g.edges, 4, false, tail).is_none());
        assert!(sources.lookup(0, &g.edges, 16, false, tail).is_none());
        let runs = sources.lookup(0, &g.edges, 15, false, tail).unwrap();
        let node = Node {
            file: "a.rs".into(),
            symbol: "run".into(),
            overload: None,
        };
        runs.visit(&node, &g.arena, &g.edges, tail, |_, _| {
            panic!("Item.run is a different symbol")
        });
        assert!(sources.lookup(0, &g.edges, 1, false, tail).is_some());
        assert!(sources.lookup(0, &g.edges, 1, false, None).is_none());
        assert_eq!(sources.rows_used, g.edges.len());
    }

    #[test]
    fn full_budget_keeps_previous_segments_and_declines_new_ones() {
        let g = graph();
        let mut sources = Sources::default();
        let count = MAX_ROWS / g.edges.len();
        let node = Node {
            file: "a.rs".into(),
            symbol: "Item.run".into(),
            overload: None,
        };
        let mut lookup = |graph| {
            let Some(runs) = sources.lookup(graph, &g.edges, 4, true, None) else {
                return false;
            };
            runs.visit(&node, &g.arena, &g.edges, None, |_, _| false);
            true
        };
        for graph in 0..count {
            assert!(lookup(graph));
        }
        assert!(!lookup(count));
        assert!(lookup(0));
        assert_eq!(sources.rows_used, MAX_ROWS);
    }
}
