//! Rank evidence already collected by impact analysis without a second tree walk.
use std::collections::{BTreeMap, BTreeSet};

use olem_proto::{EdgeKind, EdgeSource, ImpactResponse};
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Direct,
    Indirect,
    Dependency,
    CoChange,
    Lexical,
}

#[derive(Serialize)]
struct Recommendation<'a> {
    path: &'a str,
    rank: Reason,
    reasons: BTreeSet<Reason>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    evidence: Vec<serde_json::Value>,
}

/// Counts use the strongest reason once per test. Keep weaker evidence on
/// expanded rows without promoting historical pairs to verified test targets.
pub fn related_tests(
    response: &ImpactResponse,
    expand: bool,
    limit: Option<usize>,
) -> anyhow::Result<String> {
    let mut rows = BTreeMap::<&str, BTreeSet<Reason>>::new();
    let mut evidence = BTreeMap::<&str, Vec<serde_json::Value>>::new();
    for path in &response.affected_tests {
        let reasons = rows.entry(path.as_str()).or_default();
        if path.ends_with(" (inline unit tests)") {
            reasons.insert(Reason::Dependency);
            if expand {
                evidence
                    .entry(path)
                    .or_default()
                    .push(serde_json::json!({"kind":"inline_tests"}));
            }
        }
    }
    for path in &response.test_imports {
        rows.entry(path).or_default().insert(Reason::Dependency);
        if expand {
            evidence
                .entry(path)
                .or_default()
                .push(serde_json::json!({"kind":"module_import"}));
        }
    }
    for edge in response.exact_edges.iter().chain(&response.inferred_edges) {
        if edge.source == EdgeSource::GitCoChange || edge.source == EdgeSource::DynamicCandidate {
            continue;
        }
        let Some(reasons) = rows.get_mut(edge.from_file.as_str()) else {
            continue;
        };
        let reason = match edge.kind {
            EdgeKind::Calls if edge.to_file.is_empty() => Reason::Lexical,
            EdgeKind::Calls if edge.detail == "hop2" || edge.detail.starts_with("hop2|") => {
                Reason::Indirect
            }
            EdgeKind::Calls => Reason::Direct,
            _ if !edge.to_file.is_empty() => Reason::Dependency,
            _ => Reason::Lexical,
        };
        reasons.insert(reason);
        if expand {
            evidence
                .entry(&edge.from_file)
                .or_default()
                .push(serde_json::json!({
                    "kind":edge.kind,"reason":reason,"source":edge.source,
                    "caller":edge.from_symbol,"line":edge.from_line,
                    "target":edge.to_symbol,"file":edge.to_file,"target_line":edge.to_line
                }));
        }
    }
    for pair in &response.co_changes {
        if crate::impact::is_test_target(&pair.co_file) {
            rows.entry(&pair.co_file)
                .or_default()
                .insert(Reason::CoChange);
            if expand {
                evidence.entry(&pair.co_file).or_default().push(serde_json::json!({
                    "kind":"co_change","file":pair.target_file,"support":pair.support,"confidence":pair.confidence
                }));
            }
        }
    }
    let mut counts = BTreeMap::<Reason, usize>::new();
    let mut tests = Vec::new();
    for (path, mut reasons) in rows {
        if reasons.is_empty() {
            reasons.insert(Reason::Lexical);
        }
        let rank = *reasons.first().unwrap();
        *counts.entry(rank).or_default() += 1;
        if expand || rank <= Reason::Dependency {
            tests.push(Recommendation {
                path,
                rank,
                reasons,
                evidence: evidence.remove(path).unwrap_or_default(),
            });
        }
    }
    tests.sort_by_key(|test| test.rank);
    let eligible = tests.len();
    if let Some(n) = limit.or((!expand).then_some(16)) {
        tests.truncate(n);
    }
    let total = counts.values().sum::<usize>();
    let search = response.test_search.as_ref().map(|scope| {
        let analysis = response.analysis.as_ref().expect("impact analysis");
        let complete = scope.complete(analysis);
        let status = if !tests.is_empty() {
            "candidates_found"
        } else if total > 0 {
            "candidates_hidden"
        } else if complete {
            "no_candidates_in_scope"
        } else {
            "inconclusive"
        };
        serde_json::json!({
            "status": status, "max_caller_hops": scope.max_caller_hops,
            "scope_limited": analysis.scope_limited, "complete": complete,
            "incomplete_files": scope.incomplete_files, "walk_failed": scope.walk_failed,
            "no_search_terms": scope.no_search_terms, "coverage_measured": false
        })
    });
    Ok(serde_json::to_string(&serde_json::json!({
        "analysis":response.analysis, "tests":tests, "counts":counts,
        "total":total, "omitted":total - tests.len(), "warnings":response.warnings,
        "omitted_by_filter":total - eligible, "omitted_by_limit":eligible - tests.len(),
        "test_search":search
    }))?)
}
