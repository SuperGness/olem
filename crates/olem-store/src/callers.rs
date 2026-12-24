use super::{CachedConn, StoreHandle, StoredGraph};
use anyhow::Result;
use olem_proto::{
    CompactEdge, EdgeKind, EdgeSource, HIGH_IMPACT_CALLERS, SegmentedDeltaPlan,
    SegmentedSemanticGraph, norm_rel_path,
};
use rusqlite::params;
use std::collections::{BTreeMap, HashMap, HashSet};

// Verification checks the frozen tree and removes tests and deleted files.
type SymbolCallers = HashMap<String, Vec<String>>;

#[derive(Clone)]
pub struct CachedCallGraph {
    pub graph: std::sync::Arc<SegmentedSemanticGraph>,
    pub updated_at_ms: i64,
}

pub struct StoredCallers {
    pub symbols: SymbolCallers,
    pub updated_at_ms: i64,
}

impl StoreHandle {
    /// Sparse verification hints keyed by target path and exact symbol name.
    /// Read all languages from one SQLite snapshot, without loading a graph.
    pub async fn stored_file_callers(
        &self,
        worktree: String,
        files: Vec<String>,
    ) -> Result<HashMap<String, StoredCallers>> {
        if files.is_empty() {
            return Ok(HashMap::new());
        }
        self.with_reader(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let mut query = conn.prepare_cached(
                "SELECT c.callers_json, m.updated_at FROM semantic_file_callers c
                 JOIN semantic_csr_manifests m USING (worktree_id, lang)
                 WHERE c.worktree_id = ?1 AND c.file_path = ?2",
            )?;
            let mut result = HashMap::new();
            let files: HashSet<_> = files.iter().map(|file| norm_rel_path(file)).collect();
            for path in files {
                let mut symbols = SymbolCallers::new();
                let mut updated_at_ms = i64::MAX;
                let mut rows = query.query(params![worktree, path])?;
                while let Some(row) = rows.next()? {
                    // A merged result can only be as fresh as its oldest language.
                    updated_at_ms = updated_at_ms.min(row.get(1)?);
                    let callers: SymbolCallers = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
                    for (symbol, paths) in callers {
                        symbols.entry(symbol).or_default().extend(paths);
                    }
                }
                if !symbols.is_empty() {
                    for callers in symbols.values_mut() {
                        callers.sort_unstable();
                        callers.dedup();
                    }
                    result.insert(
                        path,
                        StoredCallers {
                            symbols,
                            updated_at_ms,
                        },
                    );
                }
            }
            tx.commit()?;
            Ok(result)
        })
        .await
    }
}

fn external_call(edge: CompactEdge) -> bool {
    edge.kind() == EdgeKind::Calls
        && edge.from_file != edge.to_file
        && !matches!(
            edge.source(),
            EdgeSource::DynamicCandidate | EdgeSource::GitCoChange | EdgeSource::SvnCoChange
        )
}

pub(super) struct CallerSummaries {
    upserts: HashMap<String, String>,
    // Full saves must also remove any targets absent from the replacement graph.
    deletes: Option<Vec<String>>,
}

impl CallerSummaries {
    pub(super) fn full(graph: &SegmentedSemanticGraph) -> Result<Self> {
        Self::build(graph, graph.incoming_files(HIGH_IMPACT_CALLERS), None)
    }

    pub(super) fn delta(
        base: &SegmentedSemanticGraph,
        graph: &SegmentedSemanticGraph,
        plan: &SegmentedDeltaPlan,
    ) -> Result<Self> {
        // A replaced segment can stop calling one target and start calling another.
        // Only inspect those source segments and the affected reverse postings.
        let mut targets = HashSet::new();
        for path in plan
            .deletes
            .iter()
            .chain(plan.upserts.iter().map(|(_, seg)| &seg.file_path))
        {
            for revision in [base, graph] {
                revision.visit_sources(Some(path), |arena, _, edges| {
                    for &edge in edges {
                        if external_call(edge) {
                            let path = arena.file_str(edge.to_file);
                            if !path.is_empty() && !targets.contains(path) {
                                targets.insert(path.to_owned());
                            }
                        }
                    }
                });
            }
        }
        Self::build(graph, targets, Some(Vec::new()))
    }

    fn build(
        graph: &SegmentedSemanticGraph,
        targets: impl IntoIterator<Item = String>,
        mut deletes: Option<Vec<String>>,
    ) -> Result<Self> {
        let mut upserts = HashMap::new();
        for path in targets {
            let mut symbols = BTreeMap::<String, Vec<String>>::new();
            graph.visit_file_callers(&path, |arena, edge| {
                let symbol = arena.sym_str(edge.to_sym);
                let caller = arena.file_str(edge.from_file);
                if external_call(edge) && !symbol.is_empty() && !caller.is_empty() {
                    // Reverse postings group all calls from a source segment together.
                    if let Some(paths) = symbols.get_mut(symbol) {
                        if paths.last().is_none_or(|last| last != caller) {
                            paths.push(caller.to_owned());
                        }
                    } else {
                        symbols.insert(symbol.to_owned(), vec![caller.to_owned()]);
                    }
                }
                true
            });
            symbols.retain(|_, callers| callers.len() >= HIGH_IMPACT_CALLERS);
            if !symbols.is_empty() {
                // Stable encoding avoids writes when only call sites or segment order change.
                for callers in symbols.values_mut() {
                    callers.sort_unstable();
                }
                upserts.insert(path, serde_json::to_string(&symbols)?);
            } else if let Some(deletes) = &mut deletes {
                deletes.push(path);
            }
        }
        Ok(Self { upserts, deletes })
    }

    pub(super) fn bytes(&self) -> usize {
        self.upserts
            .iter()
            .map(|(file, json)| file.len() + json.len())
            .sum()
    }

    pub(super) fn save(&self, conn: &CachedConn, entry: &StoredGraph) -> Result<()> {
        let (worktree, lang) = (&entry.worktree_id, &entry.lang);
        let mut stale = Vec::new();
        let deletes = if let Some(deletes) = &self.deletes {
            deletes
        } else {
            let mut existing = conn.prepare_cached(
                "SELECT file_path FROM semantic_file_callers WHERE worktree_id = ?1 AND lang = ?2",
            )?;
            let mut rows = existing.query(params![worktree, lang])?;
            while let Some(row) = rows.next()? {
                let path = row.get_ref(0)?.as_str()?;
                if !self.upserts.contains_key(path) {
                    stale.push(path.to_owned());
                }
            }
            &stale
        };
        if !deletes.is_empty() {
            let mut delete = conn.prepare_cached(
                "DELETE FROM semantic_file_callers WHERE worktree_id = ?1 AND lang = ?2 AND file_path = ?3",
            )?;
            for path in deletes {
                delete.execute(params![worktree, lang, path])?;
            }
        }
        if !self.upserts.is_empty() {
            let mut upsert = conn.prepare_cached(
                "INSERT INTO semantic_file_callers(worktree_id, lang, file_path, callers_json)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT(worktree_id, file_path, lang)
                 DO UPDATE SET callers_json = excluded.callers_json
                 WHERE callers_json != excluded.callers_json",
            )?;
            for (file, json) in &self.upserts {
                upsert.execute(params![worktree, lang, file, json])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
