//! The cursor carries positions, not a handle into the cache. Eviction or a new
//! worker can replay the same breadth-first prefix on the same immutable graph.
use super::{Graph, MAX_VISITS, Scan, scan};
use anyhow::{Result, ensure};
use olem_proto::{CallAnalysis, CallPage, CallTraversal, ImpactRequest, Lock, SymbolStatus};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;

type Key = [u8; 32];

fn query_key(graphs: &[Graph], request: &ImpactRequest, root: Option<&Path>) -> Result<Key> {
    let q = request.calls.as_ref().unwrap();
    // Page size, source previews, formatting and budgets never change the walk.
    let selectors = (
        &request.symbols,
        &request.paths,
        q.direction,
        q.depth,
        &q.scope,
        &q.symbol_id,
        &q.signature,
        q.include_references,
        q.include_contracts,
        q.include_tests,
        q.include_generated,
        q.include_dependencies,
    );
    let mut hash = blake3::Hasher::new();
    if let Some(root) = root {
        hash.update(root.as_os_str().as_encoded_bytes());
    }
    hash.update(&[0]);
    hash.update(&serde_json::to_vec(&selectors)?);
    for graph in graphs {
        hash.update(graph.revision());
    }
    Ok(*hash.finalize().as_bytes())
}

struct Prefix {
    key: Key,
    limit: usize,
    scan: Arc<Scan>,
}

// Keep only bounded, unrendered prefixes. Source lines and freshness diagnostics
// are fetched for the current request, outside the cache and its lock.
static PREFIXES: Lock<VecDeque<Prefix>> = Lock::new(VecDeque::new());
const MAX_PREFIXES: usize = 4;
const MAX_PREFIX_BYTES: usize = 8 * 1024 * 1024;

fn cacheable(scan: &Scan) -> bool {
    let walk = &scan.result;
    if walk.edges.is_empty() && walk.references.is_empty() && walk.candidates.is_empty() {
        return false;
    }
    let target = &scan.analysis.targets[0];
    let mut bytes = target.query.capacity()
        + target
            .candidates
            .iter()
            .map(|c| {
                c.file.capacity() + c.symbol.capacity() + c.signature.capacity() + c.id.capacity()
            })
            .sum::<usize>()
        + walk.edges.capacity() * size_of::<olem_proto::CallStep>()
        + walk.references.capacity() * size_of::<olem_proto::CallStep>()
        + walk.candidates.capacity() * size_of::<olem_proto::SemanticEdge>()
        + scan
            .visited
            .iter()
            .map(|s| size_of::<String>() + s.capacity())
            .sum::<usize>();
    for e in walk
        .edges
        .iter()
        .chain(&walk.references)
        .map(|s| &s.edge)
        .chain(&walk.candidates)
    {
        bytes += e.from_file.capacity()
            + e.from_symbol.capacity()
            + e.to_file.capacity()
            + e.to_symbol.capacity()
            + e.detail.capacity();
        if bytes > MAX_PREFIX_BYTES {
            return false;
        }
    }
    true
}

fn prefix(graphs: &[Graph], request: &ImpactRequest, key: Key, limit: usize) -> Arc<Scan> {
    if let Some(hit) = PREFIXES
        .lock()
        .iter()
        .find(|p| p.key == key && p.limit >= limit)
    {
        return Arc::clone(&hit.scan);
    }
    let scan = Arc::new(scan(graphs, request, limit, true));
    if cacheable(&scan) {
        let mut entries = PREFIXES.lock();
        let replaced = entries.iter().position(|p| p.key == key);
        let retired = if let Some(i) = replaced {
            if entries[i].limit > limit {
                return scan;
            }
            entries.remove(i)
        } else if entries.len() == MAX_PREFIXES {
            entries.pop_front()
        } else {
            None
        };
        entries.push_back(Prefix {
            key,
            limit,
            scan: Arc::clone(&scan),
        });
        drop(entries);
        // Large prefixes can own thousands of strings. Free them outside the lock.
        drop(retired);
    }
    scan
}

fn slice<T: Clone>(
    rows: &[T],
    start: usize,
    limit: usize,
    reason: &str,
    page: &mut CallPage,
    analysis: &mut CallAnalysis,
) -> Vec<T> {
    if rows.len() > start + limit {
        page.has_more = true;
        analysis.truncated = true;
        analysis.incomplete(reason);
    }
    // A previous page may have scanned farther (e.g. includeTotal). In that
    // case an auxiliary stream can already be ahead of this prefix.
    rows.iter().skip(start).take(limit).cloned().collect()
}

pub(super) fn query(
    graphs: &[Graph],
    request: &ImpactRequest,
    root: Option<&Path>,
    track_files: bool,
) -> Result<Scan> {
    let q = request.calls.as_ref().unwrap();
    let key = query_key(graphs, request, root)?;
    let mut page = CallPage::new(key, q.cursor.as_deref())?;
    // Preserve the cheap first-page walk and its existing truncation diagnostics.
    if q.cursor.is_none() && !q.include_total {
        let mut first = scan(graphs, request, q.limit, track_files);
        page.has_more = first.more;
        first.result.page = Some(page);
        return Ok(first);
    }

    // Grow geometrically, so sequential pages don't each walk the entire prefix.
    let [edges, references, candidates] = page.start;
    let needed = edges.max(references).max(candidates) + q.limit;
    let limit = if q.include_total {
        MAX_VISITS
    } else {
        needed.next_power_of_two().clamp(512, MAX_VISITS)
    };
    let prefix = prefix(graphs, request, key, limit);
    let mut analysis = prefix.analysis.clone();
    let walk = &prefix.result;
    page.has_more = prefix.more;
    if q.include_total
        && analysis.targets[0].status == SymbolStatus::Found
        && !analysis
            .unresolved_reasons
            .iter()
            .any(|r| matches!(r.as_str(), "visit_limit" | "target_out_of_scope"))
    {
        page.total = Some(walk.edges.len());
    }
    let result = CallTraversal {
        edges: slice(
            &walk.edges,
            edges,
            q.limit,
            "result_limit",
            &mut page,
            &mut analysis,
        ),
        references: slice(
            &walk.references,
            references,
            q.limit,
            "reference_limit",
            &mut page,
            &mut analysis,
        ),
        candidates: slice(
            &walk.candidates,
            candidates,
            q.limit,
            "candidate_limit",
            &mut page,
            &mut analysis,
        ),
        page: Some(page),
        path_found: None,
    };
    ensure!(
        q.cursor.is_none()
            || !result.edges.is_empty()
            || !result.references.is_empty()
            || !result.candidates.is_empty(),
        "invalid call cursor at end of results"
    );
    Ok(Scan {
        analysis,
        result,
        visited: Arc::clone(&prefix.visited),
        more: prefix.more,
    })
}
