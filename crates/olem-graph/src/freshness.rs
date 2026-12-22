//! Report only conditions observed during the same index refresh as the query.
use olem_proto::impact_query::{ScopedSymbol, normalized_targets, path_in_scope};
use olem_proto::{ImpactRequest, ImpactResponse, IndexStatus, WatcherIssue, norm_rel_path_cow};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

#[derive(Default)]
pub struct IndexFreshness {
    pub(crate) stale: HashSet<String>,
    pub(crate) watcher: Option<WatcherIssue>,
}

impl IndexFreshness {
    pub fn annotate(&self, req: &ImpactRequest, resp: &mut ImpactResponse) {
        self.annotate_with_visits(req, resp, std::iter::empty());
    }

    pub(crate) fn annotate_with_visits<'a>(
        &self,
        req: &ImpactRequest,
        resp: &mut ImpactResponse,
        visited: impl Iterator<Item = &'a String>,
    ) {
        if self.stale.is_empty() && self.watcher.is_none() {
            return;
        }
        let mut status = IndexStatus {
            watcher: self.watcher,
            ..Default::default()
        };
        if !self.stale.is_empty() {
            let mut files = self.relevant_files(req, resp);
            if resp
                .traversal
                .as_ref()
                .is_some_and(|t| t.path_found != Some(true))
            {
                files.extend(visited.filter_map(|file| self.stale.get(file).map(String::as_str)));
            }
            status.scip_stale_count = files.len();
            status.scip_stale_elsewhere = self.stale.len() - files.len();
            status.scip_stale_files = files
                .into_iter()
                .filter(|file| !crate::is_sensitive_path(Path::new(file)))
                .take(3)
                .map(str::to_owned)
                .collect();
        }
        let analysis = resp.analysis.as_mut().expect("impact or call analysis");
        if status.scip_stale_count != 0 {
            analysis.incomplete("stale_scip");
            if let Some(traversal) = &mut resp.traversal
                && traversal.path_found == Some(false)
            {
                traversal.path_found = None;
            }
        }
        analysis.index_status = Some(status);
    }

    fn relevant_files(&self, req: &ImpactRequest, resp: &ImpactResponse) -> BTreeSet<&str> {
        let mut files = BTreeSet::new();
        if !req.paths.is_empty() {
            let paths = normalized_targets(&req.paths);
            let scope = paths.iter().map(|p| p.trim_end_matches('/')).collect();
            files.extend(
                self.stale
                    .iter()
                    .map(String::as_str)
                    .filter(|p| path_in_scope(&scope, p)),
            );
        }
        let mut note = |path: &str| {
            if let Some(file) = self.stale.get(path) {
                files.insert(file.as_str());
            }
        };
        if let Some(query) = &req.calls {
            if let Some(file) = &query.to_file {
                note(&norm_rel_path_cow(file));
            }
            for id in query.symbol_id.iter().chain(&query.to_id) {
                if let Some(selector) = ScopedSymbol::parse(id) {
                    note(&selector.file);
                }
            }
        }
        for target in &resp
            .analysis
            .as_ref()
            .expect("impact or call analysis")
            .targets
        {
            if let Some(selector) = ScopedSymbol::parse(target.query.trim()) {
                note(&selector.file);
            }
            for candidate in &target.candidates {
                note(&candidate.file);
            }
        }
        for test in &resp.affected_tests {
            note(test.strip_suffix(" (inline unit tests)").unwrap_or(test));
        }
        if let Some(slice) = &resp.slice {
            note(&slice.path);
        }
        let mut edge = |e: &olem_proto::SemanticEdge| {
            if e.source == olem_proto::EdgeSource::GitCoChange {
                return;
            }
            note(&e.from_file);
            note(&e.to_file);
        };
        resp.exact_edges
            .iter()
            .chain(&resp.inferred_edges)
            .chain(&resp.dynamic_candidates)
            .for_each(&mut edge);
        if let Some(walk) = &resp.traversal {
            for step in walk.edges.iter().chain(&walk.references) {
                edge(&step.edge);
            }
            walk.candidates.iter().for_each(edge);
        }
        files
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_proto::CallAnalysis;

    #[test]
    fn scoped_diagnostics_count_distinct_files_and_limit_safe_examples() {
        let freshness = IndexFreshness {
            stale: [
                "src/a.ts",
                "src/b.ts",
                "src/c.ts",
                "src/d.ts",
                "src/.env",
                "src2/other.ts",
                "gone.ts",
            ]
            .map(str::to_owned)
            .into(),
            watcher: Some(WatcherIssue::Unavailable),
        };
        let request = ImpactRequest {
            paths: vec!["./src/".into(), "src/a.ts".into()],
            ..Default::default()
        };
        let mut response = ImpactResponse {
            analysis: Some(CallAnalysis {
                scan_complete: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        freshness.annotate(&request, &mut response);
        let analysis = response.analysis.as_ref().unwrap();
        let status = analysis.index_status.as_ref().unwrap();
        assert_eq!(status.scip_stale_count, 5);
        assert_eq!(
            status.scip_stale_files,
            ["src/a.ts", "src/b.ts", "src/c.ts"]
        );
        assert_eq!(status.scip_stale_elsewhere, 2);
        assert_eq!(status.watcher, Some(WatcherIssue::Unavailable));
        assert_eq!(analysis.unresolved_reasons, ["stale_scip"]);
    }
}
