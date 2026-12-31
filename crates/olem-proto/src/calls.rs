use crate::{ImpactRequest, ImpactResponse, SemanticEdge};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    #[default]
    #[serde(alias = "upstream")]
    Callers,
    #[serde(alias = "downstream")]
    Callees,
    Both,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallFormat {
    Compact,
    #[default]
    Normal,
    Detailed,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CallQuery {
    pub direction: CallDirection,
    pub depth: usize,
    pub limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(alias = "includeTotal", skip_serializing_if = "std::ops::Not::not")]
    pub include_total: bool,
    pub scope: Vec<String>,
    pub format: CallFormat,
    pub compact: bool,
    #[serde(alias = "maxTokens")]
    pub max_tokens: Option<usize>,
    #[serde(alias = "includeSource")]
    pub include_source: Option<bool>,
    #[serde(alias = "includeReferences")]
    pub include_references: bool,
    #[serde(alias = "includeContracts")]
    pub include_contracts: bool,
    #[serde(alias = "includeTests")]
    pub include_tests: bool,
    #[serde(alias = "includeGenerated")]
    pub include_generated: bool,
    #[serde(alias = "includeDependencies")]
    pub include_dependencies: bool,
    #[serde(alias = "symbolId")]
    pub symbol_id: Option<String>,
    pub signature: Option<String>,
    pub to: Option<String>,
    #[serde(alias = "toFile")]
    pub to_file: Option<String>,
    #[serde(alias = "toId")]
    pub to_id: Option<String>,
    #[serde(alias = "toSignature")]
    pub to_signature: Option<String>,
}

impl Default for CallQuery {
    fn default() -> Self {
        Self {
            direction: CallDirection::Callers,
            depth: 1,
            limit: 64,
            cursor: None,
            include_total: false,
            format: CallFormat::Normal,
            compact: false,
            max_tokens: None,
            include_source: None,
            include_references: false,
            include_contracts: false,
            include_tests: true,
            include_generated: true,
            include_dependencies: true,
            scope: Vec::new(),
            signature: None,
            symbol_id: None,
            to: None,
            to_file: None,
            to_id: None,
            to_signature: None,
        }
    }
}

impl ImpactRequest {
    pub fn validate_calls(&self) -> Result<()> {
        let Some(q) = &self.calls else { return Ok(()) };
        const CALLS_EX: &str = r#"{"symbols":["my_fn"],"calls":{"direction":"callers","depth":2}}"#;
        ensure!(
            self.symbols.len() <= 1
                && (self.symbols.first().is_some_and(|s| !s.trim().is_empty())
                    || q.symbol_id.is_some()),
            "[E_INVALID_CALLS] call queries need exactly one non-empty 'symbols' entry or 'calls.symbol_id' (got symbols={:?}). Example: {CALLS_EX}",
            self.symbols
        );
        ensure!(
            !self.run_checks
                && self.line.is_none()
                && self.var.is_none()
                && self.error_hint.is_none(),
            "[E_INVALID_CALLS] 'calls' cannot be combined with 'run_checks', 'line', 'var', or 'error_hint'. Example: {CALLS_EX}"
        );
        ensure!(
            (1..=16).contains(&q.depth),
            "[E_INVALID_CALLS] calls.depth must be in 1..=16 (got {}). Example: {CALLS_EX}",
            q.depth
        );
        ensure!(
            (1..=512).contains(&q.limit),
            "[E_INVALID_CALLS] calls.limit must be in 1..=512 (got {}). Example: {CALLS_EX}",
            q.limit
        );
        ensure!(
            !q.compact || q.format != CallFormat::Detailed,
            "[E_INVALID_CALLS] calls.compact=true conflicts with calls.format=\"detailed\". Example: {CALLS_EX}"
        );
        ensure!(
            q.max_tokens != Some(0),
            "[E_INVALID_CALLS] calls.max_tokens must be >= 1 (got 0). Omit it for the default"
        );
        ensure!(
            (q.cursor.is_none() && !q.include_total) || (q.to.is_none() && q.to_id.is_none()),
            "[E_INVALID_CALLS] calls.cursor and calls.include_total are not supported for path queries ('to'/'to_id')"
        );
        ensure!(
            q.to.is_some()
                || q.to_id.is_some()
                || (q.to_file.is_none() && q.to_signature.is_none()),
            "[E_INVALID_CALLS] calls.to_file and calls.to_signature require calls.to or calls.to_id"
        );
        ensure!(
            q.to.is_none() && q.to_id.is_none() || q.direction == CallDirection::Callees,
            "[E_INVALID_CALLS] call path queries ('to'/'to_id') require calls.direction=\"callees\" (got {:?})",
            q.direction
        );
        for value in q
            .scope
            .iter()
            .chain(&self.paths)
            .chain(&self.symbols)
            .chain(&q.to)
            .chain(&q.to_id)
            .chain(&q.to_file)
            .chain(&q.signature)
            .chain(&q.to_signature)
            .chain(&q.symbol_id)
        {
            ensure!(
                !value.trim().is_empty(),
                "[E_INVALID_CALLS] call selectors must not be empty or whitespace-only. Example: {CALLS_EX}"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolStatus {
    Found,
    Ambiguous,
    NotFound,
    Unresolved,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct SymbolCandidate {
    pub file: String,
    pub symbol: String,
    pub line: usize,
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SymbolResolution {
    pub query: String,
    pub status: SymbolStatus,
    pub candidates: Vec<SymbolCandidate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WatcherIssue {
    Disabled,
    Unavailable,
    Stopped,
}

/// Query-specific diagnostics. Other stale documents are counted without
/// exposing unrelated paths or marking the current index walk incomplete.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct IndexStatus {
    #[serde(default, skip_serializing_if = "is_zero_count")]
    pub scip_stale_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scip_stale_files: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_count")]
    pub scip_stale_elsewhere: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watcher: Option<WatcherIssue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CallAnalysis {
    pub targets: Vec<SymbolResolution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_status: Option<IndexStatus>,
    pub exact_calls: usize,
    pub inferred_calls: usize,
    #[serde(default, skip_serializing_if = "is_zero_count")]
    pub contract_links: usize,
    #[serde(default, skip_serializing_if = "is_zero_count")]
    pub references: usize,
    pub unresolved_candidates: usize,
    /// Completion of the requested index walk, never proof of runtime reachability.
    pub scan_complete: bool,
    pub scope_limited: bool,
    pub truncated: bool,
    pub unresolved_reasons: Vec<String>,
}

fn is_zero_count(n: &usize) -> bool {
    *n == 0
}

impl CallAnalysis {
    pub fn incomplete(&mut self, reason: &str) {
        self.scan_complete = false;
        if !self.unresolved_reasons.iter().any(|r| r == reason) {
            self.unresolved_reasons.push(reason.to_owned());
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CallStep {
    pub hop: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<String>,
    #[serde(flatten)]
    pub edge: SemanticEdge,
}

/// Internal page state travels with the daemon response. Only the renderer knows
/// how many items will fit after source previews and the host's output budget.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CallPage {
    key: [u8; 32],
    pub start: [usize; 3],
    pub has_more: bool,
    pub total: Option<usize>,
}

impl CallPage {
    pub fn new(key: [u8; 32], cursor: Option<&str>) -> Result<Self> {
        let mut page = Self {
            key,
            start: [0; 3],
            has_more: false,
            total: None,
        };
        if let Some(cursor) = cursor {
            let mut parts = cursor.split('.');
            for offset in &mut page.start {
                *offset = parts
                    .next()
                    .and_then(|part| part.parse::<u16>().ok())
                    .ok_or_else(|| anyhow::anyhow!("invalid call cursor"))?
                    as usize;
            }
            ensure!(
                page.start != [0; 3] && page.encode(page.start) == cursor,
                "invalid or stale call cursor: query or index changed, restart from the first page"
            );
        }
        Ok(page)
    }

    fn encode(&self, [edges, references, candidates]: [usize; 3]) -> String {
        let positions = format!("{edges}.{references}.{candidates}");
        let tag = blake3::keyed_hash(&self.key, positions.as_bytes()).to_hex();
        format!("{positions}.{}", &tag[..24])
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CallTraversal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<CallPage>,
    pub edges: Vec<CallStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<CallStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<SemanticEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_found: Option<bool>,
}

impl CallTraversal {
    pub fn next_cursor(&self) -> Option<String> {
        let page = self.page.as_ref().filter(|p| p.has_more)?;
        let [edges, references, candidates] = page.start;
        Some(page.encode([
            edges + self.edges.len(),
            references + self.references.len(),
            candidates + self.candidates.len(),
        ]))
    }

    /// Keep a nonempty prefix of the last remaining list. An empty page would
    /// give the caller its input cursor again and could never make progress.
    fn trim_items(&mut self, allowed: usize, size: usize) -> Result<()> {
        let count = self.edges.len() + self.references.len() + self.candidates.len();
        if let Some(page) = &mut self.page {
            ensure!(
                count > 1,
                "one call result exceeds the output budget, raise the budget or use compact output"
            );
            page.has_more = true;
        }
        let minimum = |len| usize::from(self.page.is_some() && len == count);
        if !self.references.is_empty() {
            let n = self.references.len();
            self.references.truncate((n / 2).max(minimum(n)));
        } else if !self.candidates.is_empty() {
            let n = self.candidates.len();
            self.candidates.truncate((n / 2).max(minimum(n)));
        } else {
            let n = self.edges.len();
            let fit = (n as u128 * allowed as u128 / size as u128) as usize;
            self.edges.truncate(fit.max(minimum(n)));
        }
        Ok(())
    }

    /// A resolved path has up to 16 ordered steps and one candidate per end.
    /// Charge only the JSON we remove, then recheck the complete response.
    /// A token-only overflow removes one item before recounting.
    fn trim_path(
        &mut self,
        analysis: &mut CallAnalysis,
        compact: bool,
        excess_bytes: usize,
    ) -> Result<bool> {
        fn json_len(buf: &mut Vec<u8>, item: impl Serialize) -> Result<usize> {
            buf.clear();
            serde_json::to_writer(&mut *buf, &item)?;
            Ok(buf.len())
        }

        let mut removed = 0;
        let mut buf = Vec::new();
        for line in self
            .edges
            .iter_mut()
            .rev()
            .filter_map(|s| s.source_line.take())
        {
            if removed + line.len() >= excess_bytes {
                return Ok(true);
            }
            // Count the escaped string plus its key and the separating comma.
            removed += ",\"source_line\":".len() + json_len(&mut buf, line)?;
            if removed >= excess_bytes {
                return Ok(true);
            }
        }
        for c in analysis.targets.iter_mut().flat_map(|t| &mut t.candidates) {
            if !c.signature.is_empty() {
                removed += ",\"signature\":".len() + json_len(&mut buf, &c.signature)?;
                c.signature.clear();
                if removed >= excess_bytes {
                    return Ok(true);
                }
            }
        }
        for target in analysis.targets.iter_mut().rev() {
            if let Some(candidate) = target.candidates.pop() {
                removed += json_len(&mut buf, candidate)?;
                if removed >= excess_bytes {
                    return Ok(true);
                }
            }
        }
        // If the route alone is too large, preserve the longest prefix.
        while let Some(step) = self.edges.pop() {
            removed += if compact {
                json_len(&mut buf, CompactSite::from(&step))?
            } else {
                json_len(&mut buf, step)?
            };
            removed += usize::from(!self.edges.is_empty());
            if removed >= excess_bytes {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl ImpactResponse {
    /// MCP and Code Mode expose the same ordered walk. Keep JSON valid even
    /// when a host's inline budget cannot fit all the call sites.
    pub fn call_json(&mut self, cap: usize, query: &CallQuery) -> Result<String> {
        self.render_call_page(cap, query, None)
    }

    /// Reuse the page already rendered for JavaScript when fitting its escaped
    /// JSON into the tool response. Only shorter continuations need rendering.
    pub fn call_json_for_script(
        &mut self,
        cap: usize,
        query: &CallQuery,
        full: &str,
    ) -> Result<String> {
        self.render_call_page(cap, query, Some(full))
    }

    fn render_call_page(
        &mut self,
        cap: usize,
        query: &CallQuery,
        mut script_page: Option<&str>,
    ) -> Result<String> {
        let escaped = script_page.is_some();
        let cap = query
            .max_tokens
            .map_or(cap, |tokens| cap.min(tokens.saturating_mul(4)));
        let compact = query.compact || query.format == CallFormat::Compact;
        let analysis = self
            .analysis
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing call analysis in ImpactResponse"))?;
        let traversal = self
            .traversal
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing call traversal in ImpactResponse"))?;
        const TOO_SMALL: &str =
            "call query metadata exceeds the output budget, narrow the selector";
        let found_path = traversal.path_found == Some(true);
        loop {
            let json = match script_page.take() {
                Some(full) => Cow::Borrowed(full),
                None => Cow::Owned(render_calls(analysis, traversal, compact, &self.warnings)?),
            };
            // Keep the existing transport ceiling. Only initialize the offline
            // vocabulary when a token limit could actually be exceeded.
            let mut allowed = cap;
            if json.len() <= cap && escaped {
                let size = crate::json_frame::encoded_len(&json)? - 2;
                if size > cap {
                    allowed = json.len() * cap / size;
                }
            }
            if json.len() <= allowed
                && let Some(limit) = query.max_tokens.filter(|&n| n < json.len())
            {
                static ENCODER: std::sync::LazyLock<tiktoken::CoreBpe> =
                    std::sync::LazyLock::new(tiktoken::encoding::o200k_base);
                let count = ENCODER.count(&json);
                if count > limit {
                    allowed = json.len() * limit / count;
                }
            }
            if json.len() <= allowed {
                return Ok(json.into_owned());
            }
            analysis.truncated = true;
            analysis.incomplete("output_budget");
            if let Some(status) = analysis
                .index_status
                .as_mut()
                .filter(|s| !s.scip_stale_files.is_empty())
            {
                // The count still identifies a stale result if examples do not fit.
                status.scip_stale_files.pop();
            } else if !traversal.references.is_empty()
                || !traversal.candidates.is_empty()
                || (!found_path && !traversal.edges.is_empty())
            {
                traversal.trim_items(allowed, json.len())?;
            } else if found_path {
                ensure!(
                    traversal.trim_path(analysis, compact, json.len().saturating_sub(cap))?,
                    TOO_SMALL
                );
            } else if let Some(t) = analysis
                .targets
                .iter_mut()
                .max_by_key(|t| t.candidates.len())
                .filter(|t| !t.candidates.is_empty())
            {
                t.candidates.truncate(t.candidates.len() / 2);
            } else {
                anyhow::bail!(TOO_SMALL);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn token_budget_checks_dense_json_even_when_the_byte_limit_fits() {
    // Windows workers have a 1 MiB main stack. With release LTO a token
    // cache built on the stack can overflow even the unbudgeted call.
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(check_call_json_budgets)
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(test)]
#[test]
fn long_stale_file_samples_are_dropped_before_call_evidence() {
    for compact in [false, true] {
        let mut response = ImpactResponse {
            analysis: Some(CallAnalysis {
                index_status: Some(IndexStatus {
                    scip_stale_count: 7,
                    scip_stale_files: vec!["nested/".repeat(200)],
                    ..Default::default()
                }),
                unresolved_reasons: vec!["stale_scip".into()],
                ..Default::default()
            }),
            traversal: Some(CallTraversal {
                path_found: Some(true),
                edges: vec![CallStep {
                    hop: 1,
                    source_line: None,
                    edge: SemanticEdge::new(
                        ("a.ts", "start", 1),
                        ("b.ts", "end", 2),
                        crate::EdgeKind::Calls,
                        crate::EdgeSource::SyntaxInferred,
                        "",
                    ),
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = response
            .call_json(
                700,
                &CallQuery {
                    compact,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(json.len() <= 700);
        let body: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(body["analysis"]["index_status"]["scip_stale_count"], 7);
        assert!(
            body["analysis"]["index_status"]
                .get("scip_stale_files")
                .is_none()
        );
        assert_eq!(body["edges"].as_array().unwrap().len(), 1);
        assert_eq!(body["path_found"], true);
    }
}

#[cfg(test)]
fn check_call_json_budgets() {
    let response = ImpactResponse {
        analysis: Some(CallAnalysis {
            scan_complete: true,
            inferred_calls: 1,
            ..Default::default()
        }),
        traversal: Some(CallTraversal {
            edges: vec![CallStep {
                hop: 1,
                edge: SemanticEdge::new(
                    ("a.ts", "start", 1),
                    ("b.ts", "end", 2),
                    crate::EdgeKind::Calls,
                    crate::EdgeSource::SyntaxInferred,
                    "",
                ),
                source_line: Some("支付_9 + 雪_7 < x_2 | A_6".repeat(34)),
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    let enc = tiktoken::encoding::o200k_base();
    let mut numbered = response.clone();
    let args: Vec<_> = (0..40).map(|i| format!("x_{i}")).collect();
    numbered.traversal.as_mut().unwrap().edges[0].source_line =
        Some(format!("calc({});", args.join(", ")));
    // Numbered identifiers cost more tokens than their average byte length suggests.
    for (mut page, budget) in [(response, None), (numbered, Some(209))] {
        let full = page.call_json(usize::MAX, &CallQuery::default()).unwrap();
        let limit = budget.unwrap_or_else(|| full.len().div_ceil(4));
        assert!(full.len() <= limit * 4);
        assert!(enc.count(&full) > limit);
        let query = CallQuery {
            max_tokens: Some(limit),
            ..Default::default()
        };
        let direct = page.clone().call_json(usize::MAX, &query).unwrap();
        let script = page
            .call_json_for_script(usize::MAX, &query, &full)
            .unwrap();
        for limited in [direct, script] {
            assert!(enc.count(&limited) <= limit);
            assert!(limited.len() <= limit * 4);
            assert!(limited.contains("output_budget"));
        }
    }
}

#[derive(Serialize)]
struct CompactSite<'a> {
    hop: usize,
    from: (&'a str, &'a str, usize),
    to: (&'a str, &'a str, usize),
    source: crate::EdgeSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    contract: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_line: Option<&'a str>,
}

impl<'a> From<&'a CallStep> for CompactSite<'a> {
    fn from(step: &'a CallStep) -> Self {
        let e = &step.edge;
        Self {
            hop: step.hop,
            from: (&e.from_symbol, &e.from_file, e.from_line),
            to: (&e.to_symbol, &e.to_file, e.to_line),
            source: e.source,
            contract: e.detail.strip_prefix("contract:"),
            source_line: step.source_line.as_deref(),
        }
    }
}

fn render_calls(
    analysis: &CallAnalysis,
    walk: &CallTraversal,
    compact: bool,
    warnings: &[String],
) -> Result<String> {
    #[derive(Serialize)]
    struct PageInfo {
        returned: usize,
        has_more: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        total: Option<usize>,
    }
    #[derive(Serialize)]
    struct Output<'a> {
        analysis: &'a CallAnalysis,
        #[serde(skip_serializing_if = "Option::is_none")]
        warnings: Option<&'a [String]>,
        edges: Edges<'a>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        references: &'a Vec<CallStep>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        candidates: &'a Vec<SemanticEdge>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path_found: Option<bool>,
        #[serde(flatten)]
        page: Option<PageInfo>,
    }
    #[derive(Serialize)]
    #[serde(untagged)]
    enum Edges<'a> {
        Normal(&'a [CallStep]),
        Compact(Vec<CompactSite<'a>>),
    }
    let edges = if compact {
        Edges::Compact(walk.edges.iter().map(CompactSite::from).collect())
    } else {
        Edges::Normal(&walk.edges)
    };
    Ok(serde_json::to_string(&Output {
        analysis,
        warnings: (!warnings.is_empty()).then_some(warnings),
        edges,
        references: &walk.references,
        candidates: &walk.candidates,
        path_found: walk.path_found,
        page: walk.page.as_ref().map(|page| PageInfo {
            returned: walk.edges.len(),
            has_more: page.has_more,
            next_cursor: walk.next_cursor(),
            total: page.total,
        }),
    })?)
}
