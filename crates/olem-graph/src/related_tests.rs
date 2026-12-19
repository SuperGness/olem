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
}

/// Counts use the strongest reason once per test. Keep weaker evidence on
/// expanded rows without promoting historical pairs to verified test targets.
pub fn related_tests(
    response: &ImpactResponse,
    expand: bool,
    limit: Option<usize>,
) -> anyhow::Result<String> {
    let mut rows = BTreeMap::<&str, BTreeSet<Reason>>::new();
    for path in &response.affected_tests {
        let reasons = rows.entry(path.as_str()).or_default();
        if path.ends_with(" (inline unit tests)") {
            reasons.insert(Reason::Dependency);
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
    }
    for pair in &response.co_changes {
        if crate::impact::is_test_path(&pair.co_file) {
            rows.entry(&pair.co_file)
                .or_default()
                .insert(Reason::CoChange);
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
            });
        }
    }
    tests.sort_by_key(|test| test.rank);
    if let Some(n) = limit.or((!expand).then_some(16)) {
        tests.truncate(n);
    }
    let total = counts.values().sum::<usize>();
    Ok(serde_json::to_string(&serde_json::json!({
        "analysis":response.analysis, "tests":tests, "counts":counts,
        "total":total, "omitted":total - tests.len(), "warnings":response.warnings
    }))?)
}
