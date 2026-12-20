use crate::{ImpactRequest, ImpactResponse, SemanticEdge};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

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
        ensure!(
            self.symbols.len() <= 1
                && (self.symbols.first().is_some_and(|s| !s.trim().is_empty())
                    || q.symbol_id.is_some()),
            "call queries need one symbol or symbol_id"
        );
        ensure!(
            !self.run_checks
                && self.line.is_none()
                && self.var.is_none()
                && self.error_hint.is_none(),
            "calls cannot be combined with checks, slicing or error_hint"
        );
        ensure!((1..=16).contains(&q.depth), "depth must be 1..16");
        ensure!((1..=512).contains(&q.limit), "limit must be 1..512");
        ensure!(
            !q.compact || q.format != CallFormat::Detailed,
            "compact conflicts with detailed format"
        );
        ensure!(q.max_tokens != Some(0), "max_tokens must be positive");
        ensure!(
            q.to.is_some()
                || q.to_id.is_some()
                || (q.to_file.is_none() && q.to_signature.is_none()),
            "to_file and to_signature require a destination"
        );
        ensure!(
            q.to.is_none() && q.to_id.is_none() || q.direction == CallDirection::Callees,
            "call paths require direction=callees"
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
            ensure!(!value.trim().is_empty(), "call selectors must not be empty");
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

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CallAnalysis {
    pub targets: Vec<SymbolResolution>,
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

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CallTraversal {
    pub edges: Vec<CallStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<CallStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<SemanticEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_found: Option<bool>,
}

impl ImpactResponse {
    /// MCP and Code Mode expose the same ordered walk. Keep JSON valid even
    /// when a host's inline budget cannot fit all the call sites.
    pub fn call_json(&mut self, cap: usize, query: &CallQuery) -> Result<String> {
        #[derive(Serialize)]
        struct Output<'a> {
            analysis: &'a CallAnalysis,
            #[serde(flatten)]
            traversal: &'a CallTraversal,
        }
        let cap = query
            .max_tokens
            .map_or(cap, |tokens| cap.min(tokens.saturating_mul(4)));
        let compact = query.compact || query.format == CallFormat::Compact;
        let analysis = self.analysis.as_mut().expect("call analysis");
        let traversal = self.traversal.as_mut().expect("call traversal");
        loop {
            let json = if compact {
                compact_json(analysis, traversal)?
            } else {
                serde_json::to_string(&Output {
                    analysis,
                    traversal,
                })?
            };
            // Keep the existing transport ceiling. Only initialize the offline
            // vocabulary when a token limit could actually be exceeded.
            let mut allowed = cap;
            if json.len() <= cap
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
                return Ok(json);
            }
            analysis.truncated = true;
            analysis.incomplete("output_budget");
            if !traversal.references.is_empty() {
                traversal
                    .references
                    .truncate(traversal.references.len() / 2);
            } else if !traversal.candidates.is_empty() {
                traversal
                    .candidates
                    .truncate(traversal.candidates.len() / 2);
            } else if !traversal.edges.is_empty() {
                traversal.edges.truncate(
                    ((traversal.edges.len() as u128 * allowed as u128) / json.len() as u128)
                        as usize,
                );
            } else if let Some(t) = analysis
                .targets
                .iter_mut()
                .max_by_key(|t| t.candidates.len())
                .filter(|t| !t.candidates.is_empty())
            {
                t.candidates.truncate(t.candidates.len() / 2);
            } else {
                anyhow::bail!("call query metadata exceeds the output budget, narrow the selector");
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
fn check_call_json_budgets() {
    let mut response = ImpactResponse {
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
    let full = response
        .call_json(usize::MAX, &CallQuery::default())
        .unwrap();
    let limit = full.len().div_ceil(4);
    assert!(enc.count(&full) > limit);
    let limited = response
        .call_json(
            usize::MAX,
            &CallQuery {
                max_tokens: Some(limit),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(enc.count(&limited) <= limit);
    assert!(limited.contains("output_budget"));
}

fn compact_json(analysis: &CallAnalysis, walk: &CallTraversal) -> Result<String> {
    #[derive(Serialize)]
    struct Site<'a> {
        hop: usize,
        from: (&'a str, &'a str, usize),
        to: (&'a str, &'a str, usize),
        source: crate::EdgeSource,
        #[serde(skip_serializing_if = "Option::is_none")]
        contract: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_line: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct Compact<'a> {
        analysis: &'a CallAnalysis,
        edges: Vec<Site<'a>>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        references: &'a Vec<CallStep>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        candidates: &'a Vec<SemanticEdge>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path_found: Option<bool>,
    }
    let edges = walk
        .edges
        .iter()
        .map(|step| {
            let e = &step.edge;
            Site {
                hop: step.hop,
                from: (&e.from_symbol, &e.from_file, e.from_line),
                to: (&e.to_symbol, &e.to_file, e.to_line),
                source: e.source,
                contract: e.detail.strip_prefix("contract:"),
                source_line: step.source_line.as_deref(),
            }
        })
        .collect();
    Ok(serde_json::to_string(&Compact {
        analysis,
        edges,
        references: &walk.references,
        candidates: &walk.candidates,
        path_found: walk.path_found,
    })?)
}
