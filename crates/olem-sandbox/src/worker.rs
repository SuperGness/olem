use anyhow::{Context as AnyhowContext, Result};
use olem_graph::{
    ImpactInput, analyze_impact, backward_slice, index_cpp_worktree,
    index_external_scip_with_freshness, index_gdscript_worktree, index_go_worktree,
    index_java_worktree, index_php_worktree, index_python_worktree, index_rust_worktree,
    index_typescript_worktree, is_sensitive_path, search::execute_explore_cancellable,
};
use olem_proto::git_snapshot::{SourceSnapshot, normalize_path};
use olem_proto::query_args::{
    QuerySource, ROOT_ALIASES, append_git_args, apply_outer_path, normalize_impact_args,
    normalize_query, normalize_slice_aliases, prepare_queries, take_alias,
};
use olem_proto::{
    CodeModeRequest, CodeModeResponse, CodeModeStatus, DaemonRequest, DaemonResponse, DecodedFile,
    ExploreQuery, ExploreRequest, ExploreResultItem, GrammarId, ImpactRequest, Lock as Mutex,
    discover_repo, now_epoch_ms, send_daemon_sync_cancellable,
};
use rquickjs::function::{Func, Opt};
use rquickjs::{Context as JsContext, Ctx, Error as JsError, Function, Object, Runtime, Value};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::allocator::{
    DEFAULT_JS_QUOTA_BYTES, DEFAULT_MANAGED_QUOTA_BYTES, JsQuotaCounters, QuotaRustAllocator,
    current_process_rss_bytes,
};
use crate::transpile::transpile_with_diagnostics;

pub const DEFAULT_COOP_TIMEOUT_MS: u64 = 5_000;
pub(crate) const DEFAULT_KILL_GRACE_MS: u64 = 500;
pub const DEFAULT_KILL_TIMEOUT_MS: u64 = DEFAULT_COOP_TIMEOUT_MS + DEFAULT_KILL_GRACE_MS;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 6 * 1024;
pub const MAX_CODE_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_BYTES: usize =
    6 * MAX_CODE_BYTES + 16 * 1024 + olem_proto::REVISION_FRAME_BYTES;
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_ERROR_BYTES: usize = 4 * 1024;
pub(crate) const MAX_WARNINGS: usize = 5;
pub(crate) const MAX_WARNING_BYTES: usize = 240;
pub(crate) const MAX_TIMEOUT_MS: u64 = 30_000;

pub(crate) fn resolve_timeout_ms(req: &CodeModeRequest) -> (u64, u64) {
    let coop = req.coop_timeout_ms.unwrap_or(DEFAULT_COOP_TIMEOUT_MS);
    let kill = req
        .kill_timeout_ms
        .unwrap_or_else(|| {
            coop.saturating_add(DEFAULT_KILL_GRACE_MS)
                .min(MAX_TIMEOUT_MS)
        })
        .max(coop.saturating_add(50));
    (coop, kill)
}

/// Policy ceilings, not caller-controlled allocations. Validate before copying or transpiling.
pub(crate) fn validate_request(req: &CodeModeRequest) -> Result<()> {
    anyhow::ensure!(
        req.code.len() <= MAX_CODE_BYTES,
        "code_mode code exceeds {MAX_CODE_BYTES} bytes"
    );
    anyhow::ensure!(
        req.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES) <= MAX_OUTPUT_BYTES,
        "code_mode output budget exceeds {MAX_OUTPUT_BYTES} bytes"
    );
    let js = req.js_quota_bytes.unwrap_or(DEFAULT_JS_QUOTA_BYTES);
    let managed = req
        .managed_quota_bytes
        .unwrap_or(DEFAULT_MANAGED_QUOTA_BYTES);
    anyhow::ensure!(
        js <= DEFAULT_JS_QUOTA_BYTES && managed <= DEFAULT_MANAGED_QUOTA_BYTES && js <= managed,
        "code_mode memory quota exceeds policy or managed quota is smaller than JS quota"
    );
    let (coop, kill) = resolve_timeout_ms(req);
    anyhow::ensure!(
        coop <= MAX_TIMEOUT_MS - 50 && kill <= MAX_TIMEOUT_MS,
        "code_mode timeout exceeds {MAX_TIMEOUT_MS}ms policy"
    );
    Ok(())
}

fn strip_sandbox_non_query_keys(obj: &mut serde_json::Map<String, serde_json::Value>) {
    for key in ROOT_ALIASES.into_iter().chain([
        "worktree_root",
        "max_output_tokens",
        "max_tokens",
        "max_output_bytes",
        "max_bytes",
        "max_chars",
        "max_output_chars",
        "max_inline_tokens",
    ]) {
        obj.remove(key);
    }
}

fn normalize_sandbox_slice_obj(obj: &mut serde_json::Map<String, serde_json::Value>) {
    strip_sandbox_non_query_keys(obj);
    normalize_slice_aliases(obj);
}

const EXPLORE_USAGE_HINT: &str = "Usage: olem.explore(\"pat\" | {pattern, path?, kind?} | {git_ref?, svn_rev?, queries?, read_files?, outline_paths?}); SDK: search, explore, read, outline, slice, astSearch, callers, cochange, querySpill";

fn normalize_sandbox_explore_value(val: &mut serde_json::Value) -> Result<()> {
    use serde_json::{Value, json};

    match val {
        Value::String(pat) => {
            if !pat.trim().is_empty() {
                let pat = std::mem::take(pat);
                *val = json!({ "queries": [{ "kind": "lexical", "pattern": pat }] });
            }
            return Ok(());
        }
        Value::Array(items) => {
            if !items.is_empty()
                && items.iter().all(|item| {
                    item.is_object() || item.as_str().is_some_and(|s| !s.trim().is_empty())
                })
            {
                let queries = val.take();
                *val = Value::Object([("queries".to_owned(), queries)].into_iter().collect());
            } else {
                return Ok(());
            }
        }
        Value::Object(_) => {}
        _ => return Ok(()),
    }

    let Some(args) = val.as_object_mut() else {
        return Ok(());
    };
    strip_sandbox_non_query_keys(args);

    let has_request_envelope_key = [
        "queries",
        "read_files",
        "read_slices",
        "outline_paths",
        "git_args",
    ]
    .iter()
    .any(|k| args.contains_key(*k));
    let has_single_query_key = [
        "kind", "pattern", "query", "args", "cmd", "command", "spill_id", "lang", "language",
        "glob",
    ]
    .iter()
    .any(|k| args.contains_key(*k));
    if !has_request_envelope_key && has_single_query_key {
        let mut single = std::mem::take(args);
        for key in ["git_ref", "svn_rev"] {
            if let Some(reference) = single.remove(key) {
                args.insert(key.into(), reference);
            }
        }
        args.insert("queries".into(), Value::Array(vec![Value::Object(single)]));
    }

    for list_key in ["read_files", "outline_paths"] {
        if let Some(Value::String(single)) = args.get(list_key).cloned() {
            let trimmed = single.trim();
            if !trimmed.is_empty() {
                args.insert(list_key.into(), json!([trimmed]));
            }
        }
    }

    if !args.contains_key("path") && !has_single_query_key {
        take_alias(args, "path", "file");
    }

    apply_outer_path(args);

    append_git_args(args)?;
    prepare_queries(args, QuerySource::Sdk, |_, q| {
        if let Value::String(pat) = q
            && !pat.trim().is_empty()
        {
            *q = json!({ "kind": "lexical", "pattern": std::mem::take(pat) });
        } else if let Some(obj) = q.as_object_mut() {
            strip_sandbox_non_query_keys(obj);
            normalize_query(obj, QuerySource::Sdk);
        }
        Ok(())
    })?;
    if let Some(Value::Array(slices)) = args.get_mut("read_slices") {
        for s in slices.iter_mut() {
            if let Some(sobj) = s.as_object_mut() {
                normalize_sandbox_slice_obj(sobj);
            }
        }
    }
    Ok(())
}

fn normalize_sandbox_impact_value(val: &mut serde_json::Value) {
    let Some(args) = val.as_object_mut() else {
        return;
    };
    strip_sandbox_non_query_keys(args);
    normalize_impact_args(args, QuerySource::Sdk);
}

pub(crate) fn limit_response(resp: &mut CodeModeResponse, max_output: usize) {
    resp.warnings.truncate(MAX_WARNINGS);
    for warning in &mut resp.warnings {
        truncate_utf8_in_place(warning, MAX_WARNING_BYTES);
    }
    resp.truncated |= truncate_utf8_in_place(&mut resp.output, max_output.min(MAX_OUTPUT_BYTES));
    if let Some(error) = &mut resp.error {
        resp.truncated |= truncate_utf8_in_place(error, MAX_ERROR_BYTES);
    }
}

pub(crate) fn failure_response(
    started: Instant,
    status: CodeModeStatus,
    message: &str,
) -> CodeModeResponse {
    let end = message.floor_char_boundary(MAX_ERROR_BYTES);
    CodeModeResponse {
        revisions: Vec::new(),
        status,
        warnings: Vec::new(),
        output: String::new(),
        truncated: end < message.len(),
        js_heap_peak_bytes: 0,
        managed_heap_peak_bytes: 0,
        rss_bytes: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        sdk_calls: 0,
        error: Some(message[..end].to_owned()),
    }
}

/// Reject before extending the buffer, including JSON escaping overhead.
struct EnvelopeWriter(Vec<u8>);
impl Write for EnvelopeWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_ENVELOPE_BYTES.saturating_sub(self.0.len()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "worker envelope byte limit exceeded",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn encode_envelope(envelope: &WorkerEnvelope) -> Result<Vec<u8>> {
    validate_request(&envelope.request)?;
    let mut writer = EnvelopeWriter(Vec::new());
    serde_json::to_writer(&mut writer, envelope)?;
    writer.write_all(b"\n")?;
    Ok(writer.0)
}

fn read_envelope(reader: &mut impl BufRead) -> Result<WorkerEnvelope> {
    let mut bytes = Vec::new();
    // Bound the read itself, not a String after an unbounded read_line allocation.
    reader
        .take((MAX_ENVELOPE_BYTES + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= MAX_ENVELOPE_BYTES,
        "worker envelope byte limit exceeded"
    );
    anyhow::ensure!(!bytes.is_empty(), "empty worker envelope on stdin");
    let envelope: WorkerEnvelope =
        serde_json::from_slice(&bytes).context("invalid WorkerEnvelope JSON on stdin")?;
    validate_request(&envelope.request)?;
    Ok(envelope)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerEnvelope {
    pub worktree_root: PathBuf,
    #[serde(default)]
    pub daemon_socket: Option<PathBuf>,
    #[serde(default)]
    pub db_path: Option<PathBuf>,
    /// Wall-clock UNIX epoch ms recorded when the supervisor started timing this request.
    /// Clamped deduction removes OS spawn / antivirus cold-start clock skew from child deadlines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_epoch_ms: Option<u64>,
    /// Remaining cooperative budget computed by the supervisor immediately after spawning the child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_coop_ms: Option<u64>,
    pub request: CodeModeRequest,
}

// Reuse one consistent snapshot, including its diagnostics, for this script.
struct LocalIndex {
    snapshots: Vec<olem_proto::SemanticIndexSnapshot>,
    freshness: olem_graph::IndexFreshness,
    graph: std::sync::OnceLock<Arc<olem_proto::SegmentedSemanticGraph>>,
}

impl LocalIndex {
    fn graph(&self) -> Arc<olem_proto::SegmentedSemanticGraph> {
        self.graph
            .get_or_init(|| {
                Arc::new(olem_proto::SegmentedSemanticGraph::from_indexed_snapshots(
                    &self.snapshots,
                ))
            })
            .clone()
    }
}

struct SdkBridge {
    previous_revisions: Vec<olem_proto::ChangeSnapshot>,
    pending_revisions: Mutex<Vec<olem_proto::ChangeSnapshot>>,
    local_index: Mutex<Option<Arc<LocalIndex>>>,
    worktree_root: PathBuf,
    daemon_socket: Option<PathBuf>,
    db_path: Option<PathBuf>,
    deadline: Instant,
    cancel_flag: Arc<AtomicBool>,
    sdk_calls: AtomicUsize,
    warnings: Mutex<Vec<String>>,
    #[cfg(any(debug_assertions, test, feature = "test-hooks"))]
    retained_native: Mutex<Vec<Vec<u8>>>,
    eval_armed: AtomicBool,
    interrupted: AtomicBool,
    counters: Arc<JsQuotaCounters>,
}

fn read_local_slice(
    root: &std::path::Path,
    req: &olem_proto::SliceRequest,
    snapshot: Option<&SourceSnapshot>,
) -> Result<Option<olem_proto::FileSliceResult>> {
    let rel = &req.path;
    let (path, bytes) = if let Some(tree) = snapshot {
        let path = normalize_path(rel)?;
        if tree.file(&path).is_some_and(|entry| entry.sensitive) {
            return Ok(None);
        }
        let bytes = tree.read(&path, olem_proto::MAX_EXPLORE_FILE_BYTES)?;
        (PathBuf::from(path), bytes)
    } else {
        anyhow::ensure!(
            !olem_proto::is_drive_relative_path(rel),
            "drive-relative path"
        );
        let path = olem_proto::try_normalize_canon_path(&root.join(rel))?;
        anyhow::ensure!(
            olem_proto::strip_prefix_platform(&path, root).is_some(),
            "path escapes worktree root"
        );
        if is_sensitive_path(&path) {
            return Ok(None);
        }
        let bytes = olem_proto::read_regular_file(&path)?;
        (path, bytes)
    };
    let text = DecodedFile::decode_text_owned(bytes);
    let offsets = olem_graph::outline::build_bounded_line_offsets(&text, usize::MAX)?;
    let total_lines = offsets.len();
    let (start_line, end_line) = if let Some(symbol) = req.symbol.as_deref() {
        let grammar = GrammarId::from_path(&path);
        if matches!(symbol, "imports" | "__imports__") {
            olem_graph::find_import_block_span(grammar, &text)
                .map_or((1, total_lines.min(15)), |span| {
                    (span.start_line, span.end_line.min(total_lines))
                })
        } else {
            let span = olem_graph::find_symbol_spans(grammar, &text, symbol)
                .into_iter()
                .next()
                .with_context(|| format!("symbol '{symbol}' not found"))?;
            let (_, start) = olem_graph::outline::leading_attributed_start_byte_with_offsets(
                &text,
                &offsets,
                span.start_byte,
            );
            (start, span.end_line.min(total_lines))
        }
    } else {
        req.check_start_line(total_lines)?;
        let start = req.start_line.unwrap_or(1);
        let last = if req.full {
            total_lines
        } else {
            start.saturating_add(399)
        };
        (start, req.end_line.unwrap_or(last).min(total_lines))
    };
    let content = olem_firewall::ContextRedactor::redact_lines_in_memory(
        rel, &text, &offsets, start_line, end_line,
    );
    Ok(Some(olem_proto::FileSliceResult {
        path: rel.clone(),
        start_line,
        end_line,
        total_lines,
        content,
        ..Default::default()
    }))
}

impl SdkBridge {
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline || self.cancel_flag.load(Ordering::Acquire)
    }

    fn bump_call(&self) -> Result<()> {
        self.check_deadline()?;
        self.sdk_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn check_deadline(&self) -> Result<()> {
        anyhow::ensure!(
            !self.expired(),
            "code_mode interrupted at absolute deadline"
        );
        Ok(())
    }

    fn send_daemon(&self, req: &DaemonRequest) -> Result<DaemonResponse> {
        let Some(ref sock) = self.daemon_socket else {
            anyhow::bail!("no daemon socket configured");
        };
        self.check_deadline()?;
        send_daemon_sync_cancellable(sock, req, self.deadline, Some(&self.cancel_flag))
    }

    fn explore_json(&self, req_json: &str) -> Result<String> {
        let invalid = |e| {
            anyhow::anyhow!(
                "olem.explore expects a valid ExploreRequest JSON/object: {e}. {EXPLORE_USAGE_HINT}"
            )
        };
        let mut val = serde_json::from_str(req_json).map_err(invalid)?;
        normalize_sandbox_explore_value(&mut val)?;
        let req: ExploreRequest = serde_json::from_value(val).map_err(invalid)?;
        anyhow::ensure!(
            !req.queries.is_empty()
                || !req.outline_paths.is_empty()
                || !req.read_files.is_empty()
                || !req.read_slices.is_empty(),
            "olem.explore requires at least one query, read_files, read_slices, or outline_paths target. {EXPLORE_USAGE_HINT}"
        );
        self.explore_req(req)
    }

    fn explore_result(&self, resp: &olem_proto::ExploreResponse) -> Result<String> {
        let call = self.sdk_calls.load(Ordering::Relaxed);
        let mut warnings = self.warnings.lock();
        resp.for_each_problem(|index, message| {
            if warnings.len() == MAX_WARNINGS {
                return;
            }
            let location = index.map_or_else(|| "read".to_owned(), |i| format!("q#{i}"));
            let safe = olem_firewall::redact_secrets(message).0;
            let mut warning = format!("SDK #{call} {location}: {safe}");
            if warning.len() > MAX_WARNING_BYTES {
                let split = MAX_WARNING_BYTES / 2 - 2;
                warning.replace_range(
                    warning.floor_char_boundary(split)
                        ..warning.ceil_char_boundary(warning.len() - split),
                    "…",
                );
            }
            warnings.push(warning);
        });
        Ok(serde_json::to_string(resp)?)
    }

    fn explore_req(&self, mut req: ExploreRequest) -> Result<String> {
        self.bump_call()?;
        req.worktree_root = Some(self.worktree_root.clone());
        for query in &req.queries {
            if let ExploreQuery::Outline { paths } = query {
                anyhow::ensure!(
                    !paths.is_empty(),
                    "outline query requires at least one path"
                );
            }
        }
        anyhow::ensure!(
            req.checked_outline_paths()?
                .all(|path| !path.trim().is_empty()),
            "outline path must be non-empty"
        );
        let mut slices = req.checked_slices()?;
        if self.daemon_socket.is_some() {
            // Scripts consume each slice independently. Only the script's return value
            // reaches the caller, so SDK reads must not share the display cache.
            req.read_context = olem_proto::ReadContext::Unbound;
            req.internal_peek = true;
            for slice in &mut slices {
                slice.fresh = true;
            }
            req.read_files.clear();
            req.read_slices = slices;
            match self.send_daemon(&DaemonRequest::Explore(req))? {
                DaemonResponse::Explore(resp) => return self.explore_result(&resp),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }
        let snapshot = req
            .snapshot_ref()
            .map(|reference| {
                let paths = olem_proto::git_snapshot::request_paths(
                    &req.queries,
                    slices
                        .iter()
                        .map(|s| s.path.as_str())
                        .chain(req.checked_outline_paths()?.map(String::as_str)),
                );
                SourceSnapshot::open_ref(&self.worktree_root, reference, &paths)
            })
            .transpose()?;
        let mut resp = match &snapshot {
            Some(tree) => olem_graph::search::execute_explore_with_snapshot(
                &self.worktree_root,
                &req,
                tree,
                Some(&self.cancel_flag),
                Some(self.deadline),
            )?,
            None => execute_explore_cancellable(
                &self.worktree_root,
                &req,
                Some(&self.cancel_flag),
                Some(self.deadline),
            )?,
        };
        // The graph skips spill queries and appends grouped outlines after all
        // indexed results. Restore each page at its position among those results.
        for (position, (index, query)) in req
            .queries
            .iter()
            .enumerate()
            .filter(|(_, q)| !matches!(q, ExploreQuery::Outline { .. }))
            .enumerate()
        {
            if let ExploreQuery::Spill {
                spill_id,
                query,
                offset,
                limit,
            } = query
            {
                self.check_deadline()?;
                let item = match self.read_spill(spill_id, query.as_deref(), *offset, *limit) {
                    Ok(page) => ExploreResultItem::Spill(page),
                    Err(err) => ExploreResultItem::Error {
                        query_index: index,
                        message: format!("{err:#}"),
                    },
                };
                resp.results.insert(position, item);
            }
        }
        if !slices.is_empty() {
            // Standalone calls have always returned read_files before read_slices.
            slices.rotate_right(req.read_files.len());
            let root = olem_proto::normalize_canon_path(&self.worktree_root);
            let mut results = Vec::with_capacity(slices.len());
            let mut remaining = Vec::new();
            for slice in slices {
                self.check_deadline()?;
                match read_local_slice(&root, &slice, snapshot.as_ref()) {
                    Ok(Some(result)) => {
                        if snapshot.is_some()
                            && slice.symbol.is_none()
                            && slice.end_line.is_none()
                            && result.end_line < result.total_lines
                        {
                            remaining.push(olem_proto::query_args::read_range(
                                &slice.path,
                                result.end_line + 1,
                                result.total_lines,
                            ));
                        }
                        results.push(result);
                    }
                    Ok(None) => {
                        if !resp.redacted_paths.contains(&slice.path) {
                            resp.redacted_paths.push(slice.path);
                        }
                    }
                    Err(err) => results.push(olem_proto::FileSliceResult {
                        content: format!("[Error] {}: {err:#}", slice.path),
                        path: slice.path,
                        ..Default::default()
                    }),
                }
            }
            if !results.is_empty() {
                resp.results
                    .push(olem_proto::ExploreResultItem::Slices { slices: results });
            }
            if !remaining.is_empty() {
                let request = olem_proto::query_args::read_request(resp.snapshot_id(), &remaining);
                resp.results.push(olem_proto::ExploreResultItem::Note {
                    text: format!("[continue with {request}]"),
                });
            }
        }
        let mut context_redactor = olem_firewall::ContextRedactor::new();
        let mut seeded = std::collections::HashSet::new();
        for item in &mut resp.results {
            self.check_deadline()?;
            context_redactor.redact_search_item(&self.worktree_root, item, |redactor, path| {
                self.check_deadline()?;
                if seeded.contains(path) {
                    return Ok(true);
                }
                if let Some(tree) = &snapshot {
                    match tree.read(path, olem_proto::MAX_EXPLORE_FILE_BYTES) {
                        Ok(bytes) => {
                            seeded.insert(path.to_owned());
                            redactor.seed_in_memory(path, &DecodedFile::decode_text_owned(bytes));
                        }
                        Err(err) => {
                            olem_proto::log_daemon_event(
                                "warn",
                                "redact_search_context",
                                &format!("path={path}: {err}"),
                            );
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            })?;
        }
        self.explore_result(&resp)
    }

    fn ast_search_json(
        &self,
        pattern: &str,
        lang: Option<String>,
        path: Option<String>,
    ) -> Result<String> {
        let req = ExploreRequest {
            worktree_root: Some(self.worktree_root.clone()),
            queries: vec![ExploreQuery::Ast {
                pattern: pattern.to_string(),
                lang,
                path,
                glob: None,
                max_results: Some(40),
            }],
            ..Default::default()
        };
        self.explore_req(req)
    }

    fn outline_json(&self, paths_json: &str) -> Result<String> {
        let val: serde_json::Value = serde_json::from_str(paths_json)
            .context("olem.outline expects an array of relative file paths")?;
        let paths: Vec<String> = match val {
            serde_json::Value::String(s) => vec![s],
            serde_json::Value::Array(_) => serde_json::from_value(val)
                .context("olem.outline expects an array of relative file paths")?,
            _ => anyhow::bail!("olem.outline expects an array of relative file paths"),
        };
        let req = ExploreRequest {
            worktree_root: Some(self.worktree_root.clone()),
            outline_paths: paths,
            ..Default::default()
        };
        anyhow::ensure!(
            !req.outline_paths.is_empty() && req.outline_paths.iter().all(|p| !p.trim().is_empty()),
            "olem.outline expects at least one relative file path"
        );
        self.explore_req(req)
    }

    fn callers_json(
        &self,
        method: &str,
        arg_json: &str,
        options: Option<&str>,
        render: impl FnOnce(&mut olem_proto::ImpactResponse, &olem_proto::CallQuery) -> Result<String>,
    ) -> Result<String> {
        self.bump_call()?;
        let mut val: serde_json::Value = serde_json::from_str(arg_json)?;
        if let Some(symbol) = val.as_str() {
            val = serde_json::json!({"symbol":symbol});
        }
        let args = val
            .as_object_mut()
            .context("expected a symbol or call query")?;
        if let Some(raw) = options {
            let extra: serde_json::Map<String, serde_json::Value> = serde_json::from_str(raw)?;
            for (key, value) in extra {
                anyhow::ensure!(!args.contains_key(&key), "duplicate call option {key}");
                args.insert(key, value);
            }
        }
        if method == "callPath" {
            take_alias(args, "symbol", "from");
            take_alias(args, "file", "fromFile");
            take_alias(args, "symbol_id", "fromId");
            anyhow::ensure!(
                args.contains_key("to") || args.contains_key("toId") || args.contains_key("to_id"),
                "callPath needs a destination"
            );
        }
        normalize_sandbox_impact_value(&mut val);
        let args = val.as_object_mut().unwrap();
        let tests = if method == "tests" {
            let expand = args
                .remove("expand")
                .map(serde_json::from_value::<bool>)
                .transpose()?
                .unwrap_or(false);
            let limit = args
                .remove("limit")
                .map(serde_json::from_value::<usize>)
                .transpose()?;
            Some((expand, limit))
        } else {
            None
        };
        let mut call = serde_json::Map::new();
        for key in [
            "depth",
            "direction",
            "limit",
            "cursor",
            "includeTotal",
            "include_total",
            "scope",
            "includeTests",
            "includeGenerated",
            "includeDependencies",
            "includeReferences",
            "includeSource",
            "includeContracts",
            "include_references",
            "include_source",
            "include_contracts",
            "format",
            "maxTokens",
            "max_tokens",
            "include_tests",
            "include_generated",
            "include_dependencies",
            "signature",
            "symbolId",
            "symbol_id",
            "to",
            "toFile",
            "toId",
            "toSignature",
            "to_file",
            "to_id",
            "to_signature",
        ] {
            if let Some(v) = args.remove(key) {
                call.insert(key.into(), v);
            }
        }
        let compact = args
            .remove("compact")
            .map(serde_json::from_value::<bool>)
            .transpose()?
            .unwrap_or(false);
        if tests.is_some() {
            anyhow::ensure!(
                call.is_empty() && !compact && !args.contains_key("calls"),
                "tests accepts impact selectors, expand and limit"
            );
        } else if method != "callers" || !call.is_empty() || compact {
            call.insert("compact".into(), compact.into());
            if method != "callChain" {
                let direction = if method == "callers" {
                    "callers"
                } else {
                    "callees"
                };
                anyhow::ensure!(
                    call.get("direction").is_none_or(|v| v == direction),
                    "use callChain to select a direction"
                );
                call.insert("direction".into(), direction.into());
            } else {
                call.entry("direction").or_insert("both".into());
            }
            call.entry("depth").or_insert(
                match method {
                    "callPath" => 8,
                    "callChain" => 3,
                    _ => 1,
                }
                .into(),
            );
            anyhow::ensure!(!args.contains_key("calls"), "duplicate call options");
            args.insert("calls".into(), call.into());
        }
        let mut req: ImpactRequest = serde_json::from_value(val)?;
        anyhow::ensure!(
            req.changes.is_none(),
            "use olem.changes for a revision query"
        );
        req.worktree_root = Some(self.worktree_root.clone());
        req.run_checks = false;
        req.validate_calls()?;

        if self.daemon_socket.is_some() {
            let query = req.calls.clone();
            match self.send_daemon(&DaemonRequest::Impact(req))? {
                DaemonResponse::Impact(mut resp) => {
                    if let Some(q) = query {
                        return render(&mut resp, &q);
                    }
                    if let Some((expand, limit)) = tests {
                        return olem_graph::related_tests(&resp, expand, limit);
                    }
                    return Ok(serde_json::to_string(&resp)?);
                }
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }

        let index = self.local_index()?;
        if let Some(query) = &req.calls {
            let mut resp = olem_graph::calls::query_calls(
                &self.worktree_root,
                vec![index.graph()],
                &req,
                &index.freshness,
                olem_firewall::redact_secrets_keep_lines,
            )?;
            return render(&mut resp, query);
        }
        let mut resp = analyze_impact(ImpactInput {
            worktree_root: &self.worktree_root,
            snapshots: &index.snapshots,
            prev_exports: &[],
            symbols: &req.symbols,
            paths: &req.paths,
            line: req.line,
            var: req.var.as_deref(),
        })?;
        index.freshness.annotate(&req, &mut resp);
        if let Some((expand, limit)) = tests {
            return olem_graph::related_tests(&resp, expand, limit);
        }
        if let Some(ref mut sl) = resp.slice {
            redact_slice_lines(sl);
        }
        Ok(serde_json::to_string(&resp)?)
    }

    fn local_index(&self) -> Result<Arc<LocalIndex>> {
        let mut cache = self.local_index.lock();
        if let Some(snaps) = cache.as_ref() {
            return Ok(snaps.clone());
        }
        let wt = discover_repo(&self.worktree_root);
        let mut snaps = Vec::new();
        type WorktreeIndexer =
            fn(&std::path::Path, &str) -> Result<olem_proto::SemanticIndexSnapshot>;
        let indexers: [WorktreeIndexer; 8] = [
            index_rust_worktree,
            index_typescript_worktree,
            index_go_worktree,
            index_java_worktree,
            index_python_worktree,
            index_cpp_worktree,
            index_gdscript_worktree,
            index_php_worktree,
        ];
        for indexer in indexers {
            self.check_deadline()?;
            let snap = indexer(&self.worktree_root, &wt.worktree_id)?;
            if snap.parse_issue.is_some() || !snap.edges.is_empty() || !snap.exports.is_empty() {
                snaps.push(snap);
            }
        }
        self.check_deadline()?;
        let (scip, freshness) =
            index_external_scip_with_freshness(&self.worktree_root, &wt.worktree_id)?;
        if let Some(scip) = scip
            && !scip.edges.is_empty()
        {
            snaps.push(scip);
        }
        self.check_deadline()?;
        let index = Arc::new(LocalIndex {
            snapshots: snaps,
            freshness,
            graph: Default::default(),
        });
        *cache = Some(index.clone());
        Ok(index)
    }

    fn changes_json(&self, raw: &str) -> Result<String> {
        self.bump_call()?;
        let mut options: serde_json::Map<String, serde_json::Value> = serde_json::from_str(raw)?;
        let since = options
            .remove("since")
            .map(serde_json::from_value::<String>)
            .transpose()?;
        let retain = options
            .remove("retain")
            .map(serde_json::from_value::<bool>)
            .transpose()?
            .unwrap_or(false);
        let summary = options
            .remove("summary")
            .map(serde_json::from_value::<bool>)
            .transpose()?
            .unwrap_or(false);
        let mut scope: olem_proto::ChangeScope = serde_json::from_value(options.into())?;
        let mut pending = self.pending_revisions.lock();
        let previous = if let Some(id) = since {
            let Some(view) = pending
                .iter()
                .rev()
                .chain(self.previous_revisions.iter().rev())
                .find(|view| id == "previous_revision" || id == view.revision)
            else {
                return Ok(r#"{"status":"expired"}"#.into());
            };
            if scope.paths.is_empty() {
                scope.paths.clone_from(&view.scope.paths);
            }
            if scope.include.is_empty() {
                scope.include.clone_from(&view.scope.include);
            }
            if scope.symbols.is_empty() {
                scope.symbols.clone_from(&view.scope.symbols);
            }
            Some(view)
        } else {
            None
        };
        scope.normalize()?;
        if previous.is_some_and(|view| view.scope != scope) {
            return Ok(r#"{"status":"scope_mismatch"}"#.into());
        }
        let mut current = if self.daemon_socket.is_some() {
            let request = ImpactRequest {
                worktree_root: Some(self.worktree_root.clone()),
                changes: Some(scope),
                ..Default::default()
            };
            match self.send_daemon(&DaemonRequest::Impact(request))? {
                DaemonResponse::Impact(resp) => resp.revision.context("missing change snapshot")?,
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        } else {
            let graph = self.local_index()?.graph();
            Box::new(olem_proto::ChangeSnapshot::collect(&[graph], scope)?)
        };
        let output = current.report(previous, summary)?;
        current.retain = retain;
        pending.retain(|v| v.retain);
        if pending.len() == olem_proto::REVISION_HISTORY_LIMIT {
            pending.remove(0);
        }
        pending.push(*current);
        Ok(output)
    }

    fn slice_json(&self, path: &str, line: usize, var: Option<String>) -> Result<String> {
        self.bump_call()?;
        let canon_root =
            fs::canonicalize(&self.worktree_root).unwrap_or_else(|_| self.worktree_root.clone());
        let abs = canon_root.join(path);
        let canon_abs =
            fs::canonicalize(&abs).with_context(|| format!("file not found: {path}"))?;
        if !canon_abs.starts_with(&canon_root) {
            anyhow::bail!("path '{path}' escapes worktree root");
        }
        if is_sensitive_path(&canon_abs) {
            anyhow::bail!("path '{path}' is blocked by sensitivity policy");
        }
        let bytes = olem_proto::read_regular_file(&canon_abs)?;
        let text = DecodedFile::decode_text(&bytes);
        let grammar = GrammarId::from_path(&canon_abs);
        let mut sl = backward_slice(path, grammar, &text, line, var.as_deref())?;
        redact_slice_lines(&mut sl);
        Ok(serde_json::to_string(&sl)?)
    }

    fn cochange_json(&self, paths_json: &str) -> Result<String> {
        self.bump_call()?;
        let val: serde_json::Value = serde_json::from_str(paths_json)?;
        let paths: Vec<String> = if let Some(s) = val.as_str() {
            vec![s.to_string()]
        } else {
            serde_json::from_value(val)?
        };
        // The worker has no network access or permission to write the daemon's cache.
        let (mut matches, notices) = if self.daemon_socket.is_some() {
            let request = ImpactRequest {
                worktree_root: Some(self.worktree_root.clone()),
                paths,
                cochange_only: true,
                ..Default::default()
            };
            match self.send_daemon(&DaemonRequest::Impact(request))? {
                DaemonResponse::Impact(resp) => (resp.co_changes, resp.warnings),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        } else {
            let mut notices = Vec::new();
            let pairs = olem_graph::cochange::compute_cochanges_with_warnings(
                &self.worktree_root,
                &paths,
                &mut notices,
            )?;
            (pairs, notices)
        };
        let mut warnings = self.warnings.lock();
        for notice in notices {
            if warnings.len() == MAX_WARNINGS {
                break;
            }
            let mut safe = olem_firewall::redact_secrets(&notice).0;
            safe.truncate(safe.floor_char_boundary(MAX_WARNING_BYTES));
            warnings.push(safe);
        }
        for example in matches.iter_mut().flat_map(|m| &mut m.examples) {
            example.subject = olem_firewall::redact_secrets(&example.subject).0;
            example.lines = olem_firewall::redact_line_texts(
                &example.lines.iter().map(String::as_str).collect::<Vec<_>>(),
            );
        }
        Ok(serde_json::to_string(&matches)?)
    }

    fn query_spill_json(
        &self,
        spill_id: &str,
        query: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<String> {
        self.bump_call()?;
        let page = if self.daemon_socket.is_some() {
            let req = ExploreRequest {
                worktree_root: Some(self.worktree_root.clone()),
                read_context: olem_proto::ReadContext::Unbound,
                internal_peek: true,
                queries: vec![ExploreQuery::Spill {
                    spill_id: spill_id.to_owned(),
                    query,
                    offset,
                    limit,
                }],
                ..Default::default()
            };
            match self.send_daemon(&DaemonRequest::Explore(req))? {
                DaemonResponse::Explore(resp) => match resp.results.into_iter().next() {
                    Some(ExploreResultItem::Spill(page)) => page,
                    Some(ExploreResultItem::Error { message, .. }) => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected spill result: {other:?}"),
                },
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        } else {
            self.read_spill(spill_id, query.as_deref(), offset, limit)?
        };
        Ok(serde_json::to_string(&page)?)
    }

    fn read_spill(
        &self,
        spill_id: &str,
        query: Option<&str>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<olem_proto::SpillPage> {
        let db = self
            .db_path
            .clone()
            .unwrap_or_else(|| discover_repo(&self.worktree_root).db_path());
        olem_store::query_spill_readonly(
            &db,
            spill_id,
            query,
            offset.unwrap_or(0),
            limit.unwrap_or(5),
        )
    }

    /// Parses `source` natively (Tree-sitter + retained Rust heap payload) and holds the resulting
    /// native allocations in the worker's managed Rust heap so combined JS + native `128 MB` quota
    /// enforcement is deterministic and fallible (never `SIGABRT`).
    #[cfg(any(debug_assertions, test, feature = "test-hooks"))]
    fn retain_native_parse(&self, source: &str, repeat_mb: usize) -> Result<usize> {
        self.bump_call()?;
        // Actually run a native Tree-sitter parse so real native parser work executes
        let _ = olem_graph::parse_tree(GrammarId::TypeScript, source);
        let chunk_bytes = 1024 * 1024usize;
        let mut guard = self.retained_native.lock();
        let limit = self.counters.managed_limit;

        for _ in 0..repeat_mb.max(1) {
            self.check_deadline()?;
            if !self.counters.try_reserve_native(chunk_bytes) {
                anyhow::bail!(
                    "OLEM_MANAGED_QUOTA_EXCEEDED: combined JS + native managed heap exceeded {limit} bytes"
                );
            }
            let mut buf = Vec::<u8>::new();
            if buf.try_reserve_exact(chunk_bytes).is_err() {
                self.counters.managed_tripped.store(true, Ordering::Release);
                anyhow::bail!(
                    "OLEM_MANAGED_QUOTA_EXCEEDED: fallible native allocation rejected at {limit} bytes"
                );
            }
            let src_b = source.as_bytes();
            let fill = if src_b.is_empty() { 0x5Au8 } else { src_b[0] };
            buf.resize(chunk_bytes, fill);
            guard.push(buf);
        }
        Ok(guard.len())
    }
}

fn redact_slice_lines(slice: &mut olem_proto::ProgramSlice) {
    let texts: Vec<&str> = slice.lines.iter().map(|l| l.text.as_str()).collect();
    let safe = olem_firewall::redact_line_texts(&texts);
    for (line, text) in slice.lines.iter_mut().zip(safe) {
        line.text = text;
    }
}

fn value_to_json_string<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> rquickjs::Result<String> {
    if let Some(s) = val.as_string() {
        let raw = s.to_string()?;
        let trimmed = raw.trim();
        if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
            && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok()
        {
            return Ok(raw);
        }
        return Ok(serde_json::to_string(&raw).unwrap_or_else(|_| "\"\"".to_string()));
    }
    match ctx.json_stringify(val)? {
        Some(js_str) => js_str.to_string(),
        None => Ok("null".to_string()),
    }
}

fn throw_js_error<'js>(ctx: &Ctx<'js>, msg: impl std::fmt::Display) -> JsError {
    ctx.throw(
        rquickjs::String::from_str(ctx.clone(), &format!("{msg:#}"))
            .map(|s| s.into_value())
            .unwrap_or_else(|_| Value::new_undefined(ctx.clone())),
    )
}

fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) -> bool {
    let truncated = s.len() > max_bytes;
    s.truncate(s.floor_char_boundary(max_bytes));
    truncated
}

// A private, captured-intrinsics serializer: never materialize the full JSON result.
// Each native emission is at most 256 UTF-16 units (1538 bytes when JSON escaped).
// Stop at the first over-budget chunk, without visiting the rest of a large graph.
// User getters/toJSON still run under the runtime interrupt and heap quota.
const BOUNDED_SERIALIZER: &str = r#"
(() => {
    'use strict'; // Do not expose private callbacks through legacy caller/arguments access.
    const apply = Reflect.apply, keys = Object.keys, isArray = Array.isArray;
    const stringify = JSON.stringify, slice = String.prototype.slice;
    const charCodeAt = String.prototype.charCodeAt, StringCtor = String;
    const numberValue = Number.prototype.valueOf, stringValue = String.prototype.valueOf;
    const booleanValue = Boolean.prototype.valueOf, bigintValue = BigInt.prototype.valueOf;
    const SetCtor = Set, setHas = Set.prototype.has, setAdd = Set.prototype.add, setDelete = Set.prototype.delete;
    const TypeErrorCtor = TypeError, floor = Math.floor, min = Math.min, max = Math.max;
    return (root, emit, errorMode) => {
        const stop = {}, seen = new SetCtor();
        function put(s) { if (!emit(s)) throw stop; }
        function chunks(s, quoted) {
            if (quoted) put('"');
            for (let i = 0; i < s.length;) {
                let end = min(i + 256, s.length);
                const last = apply(charCodeAt, s, [end - 1]);
                if (end < s.length && last >= 0xD800 && last <= 0xDBFF) end--;
                const part = apply(slice, s, [i, end]);
                if (quoted) {
                    const escaped = stringify(part);
                    put(apply(slice, escaped, [1, escaped.length - 1]));
                } else put(part);
                i = end;
            }
            if (quoted) put('"');
        }
        function prepare(v, key) {
            if ((v !== null && (typeof v === 'object' || typeof v === 'function')) || typeof v === 'bigint') {
                const toJSON = v.toJSON;
                if (typeof toJSON === 'function') v = apply(toJSON, v, [key]);
            }
            if (v !== null && typeof v === 'object') {
                // Test internal boxed-primitive slots without consulting Symbol.toStringTag.
                let kind = 0, unboxed;
                try { unboxed = apply(numberValue, v, []); kind = 1; } catch (_) {}
                if (!kind) try { unboxed = apply(stringValue, v, []); kind = 2; } catch (_) {}
                if (!kind) try { unboxed = apply(booleanValue, v, []); kind = 3; } catch (_) {}
                if (!kind) try { unboxed = apply(bigintValue, v, []); kind = 4; } catch (_) {}
                if (kind === 1) v = +v;
                else if (kind === 2) v = StringCtor(v);
                else if (kind) v = unboxed;
            }
            return v;
        }
        function omitted(v) { return typeof v === 'undefined' || typeof v === 'function' || typeof v === 'symbol'; }
        function visit(v) {
            if (typeof v === 'string') { chunks(v, true); return; }
            if (typeof v === 'bigint') throw new TypeErrorCtor('BigInt cannot be serialized to JSON');
            if (v === null || typeof v !== 'object') { put(stringify(v)); return; }
            if (apply(setHas, seen, [v])) throw new TypeErrorCtor('circular JSON value');
            apply(setAdd, seen, [v]);
            if (isArray(v)) {
                const length = min(max(floor(+v.length) || 0, 0), 9007199254740991);
                put('[');
                for (let i = 0; i < length; i++) {
                    if (i) put(',');
                    const item = prepare(v[i], StringCtor(i));
                    if (omitted(item)) put('null'); else visit(item);
                }
                put(']');
            } else {
                const names = keys(v);
                let first = true;
                put('{');
                for (let i = 0; i < names.length; i++) {
                    const key = names[i], item = prepare(v[key], key);
                    if (omitted(item)) continue;
                    if (!first) put(',');
                    first = false;
                    chunks(key, true); put(':'); visit(item);
                }
                put('}');
            }
            apply(setDelete, seen, [v]);
        }
        try {
            if (errorMode) {
                let message = root;
                if (typeof message !== 'string') message = root == null ? undefined : root.message;
                chunks(typeof message === 'string' ? message : 'script evaluation or serialization failed', false);
            } else if (typeof root === 'string') chunks(root, false);
            else if (typeof root === 'undefined') put('undefined');
            else {
                const value = prepare(root, '');
                if (omitted(value)) put('null'); else visit(value);
            }
        } catch (e) { if (e !== stop) throw e; }
    };
})()
"#;

fn serialize_bounded<'js>(
    ctx: &Ctx<'js>,
    serializer: &Function<'js>,
    value: Value<'js>,
    limit: usize,
    error_mode: bool,
) -> rquickjs::Result<(String, bool)> {
    let output = std::rc::Rc::new(std::cell::RefCell::new((String::new(), false)));
    let target = std::rc::Rc::clone(&output);
    let emit = Function::new(
        ctx.clone(),
        move |chunk: rquickjs::String<'js>| -> rquickjs::Result<bool> {
            let raw = chunk.to_string_lossy()?;
            let mut out = target.borrow_mut();
            let cut = raw.floor_char_boundary(limit.saturating_sub(out.0.len()));
            let truncated = cut != raw.len();
            out.0.push_str(&raw[..cut]);
            out.1 |= truncated;
            Ok(!truncated)
        },
    )?;
    let structured = !error_mode && !value.is_string() && !value.is_undefined();
    serializer.call::<_, ()>((value, emit, error_mode))?;
    let mut output = output.borrow_mut();
    if structured && output.1 {
        let spare = limit - output.0.len();
        olem_proto::json_frame::close_json_prefix(&mut output.0, spare);
    }
    Ok((std::mem::take(&mut output.0), output.1))
}

/// Runs one isolated Code Mode execution inside the current process, enforcing per-runtime
/// `QuotaRustAllocator` JS + managed native memory ceilings and cooperative deadlines.
pub fn execute_worker_envelope(
    envelope: WorkerEnvelope,
    _arm_global_allocator: bool,
    external_cancel: Option<Arc<AtomicBool>>,
) -> CodeModeResponse {
    execute_worker_envelope_at(envelope, external_cancel, Instant::now())
}

fn effective_coop_timeout_ms(envelope: &WorkerEnvelope, coop_timeout_ms: u64) -> u64 {
    let mut effective = envelope
        .remaining_coop_ms
        .map_or(coop_timeout_ms, |rem| rem.min(coop_timeout_ms));
    if let Some(parent_start_ms) = envelope.started_at_epoch_ms {
        let now_ms = now_epoch_ms();
        if now_ms > parent_start_ms {
            let wall_elapsed = now_ms - parent_start_ms;
            // Guard against large forward clock jumps while deducting genuine spawn/AV delay.
            if wall_elapsed <= MAX_TIMEOUT_MS {
                effective = effective.min(coop_timeout_ms.saturating_sub(wall_elapsed));
            }
        }
    }
    effective
}

fn execute_worker_envelope_at(
    envelope: WorkerEnvelope,
    external_cancel: Option<Arc<AtomicBool>>,
    started: Instant,
) -> CodeModeResponse {
    let req = &envelope.request;
    if let Err(error) = validate_request(req) {
        return failure_response(started, CodeModeStatus::RuntimeError, &error.to_string());
    }
    let js_quota = req.js_quota_bytes.unwrap_or(DEFAULT_JS_QUOTA_BYTES);
    let managed_quota = req
        .managed_quota_bytes
        .unwrap_or(DEFAULT_MANAGED_QUOTA_BYTES);
    let coop_timeout_ms = req.coop_timeout_ms.unwrap_or(DEFAULT_COOP_TIMEOUT_MS);
    let effective_coop_ms = effective_coop_timeout_ms(&envelope, coop_timeout_ms);
    let max_output_bytes = req.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);

    let coop_deadline = started + Duration::from_millis(effective_coop_ms);
    let cancel_flag = external_cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let expired = || Instant::now() >= coop_deadline || cancel_flag.load(Ordering::Acquire);
    if expired() {
        return failure_response(
            started,
            CodeModeStatus::TimedOutCooperative,
            "interrupted before transpilation",
        );
    }
    // The tree-sitter transpiler uses infallible allocations: bound its source BEFORE invoking it rather than
    // arming a null-returning global allocator around it. The parent's absolute kill
    // deadline and OS RSS sampling also cover this native, non-interruptible phase.
    let transpiled = transpile_with_diagnostics(&req.code);
    if expired() {
        return failure_response(
            started,
            CodeModeStatus::TimedOutCooperative,
            "interrupted during transpilation",
        );
    }
    let (js_code, warnings) = match transpiled {
        Ok(js) => js,
        Err(e) => return failure_response(started, CodeModeStatus::TranspileError, &e.to_string()),
    };

    let counters = JsQuotaCounters::new(js_quota, managed_quota);
    let bridge = Arc::new(SdkBridge {
        previous_revisions: envelope.request.previous_revisions,
        pending_revisions: Mutex::default(),
        local_index: Mutex::default(),
        worktree_root: envelope.worktree_root,
        daemon_socket: envelope.daemon_socket,
        db_path: envelope.db_path,
        deadline: coop_deadline,
        cancel_flag,
        counters,
        sdk_calls: AtomicUsize::new(0),
        warnings: Mutex::new(warnings),
        #[cfg(any(debug_assertions, test, feature = "test-hooks"))]
        retained_native: Mutex::new(Vec::new()),
        eval_armed: AtomicBool::new(false),
        interrupted: AtomicBool::new(false),
    });
    let (output, truncated, error) = match run_script(
        &bridge,
        &js_code,
        max_output_bytes,
        envelope.request.host_envelope_cap,
    ) {
        Ok((output, truncated)) => (output, truncated, None),
        Err((error, truncated)) => (String::new(), truncated, Some(error)),
    };
    let status = if bridge.counters.is_managed_tripped() {
        CodeModeStatus::ManagedQuotaExceeded
    } else if bridge.counters.is_js_tripped() {
        CodeModeStatus::JsQuotaExceeded
    } else if let Some(message) = &error {
        if message.contains("OLEM_MANAGED_QUOTA_EXCEEDED") {
            CodeModeStatus::ManagedQuotaExceeded
        } else {
            CodeModeStatus::RuntimeError
        }
    } else {
        CodeModeStatus::Ok
    };
    // Measure RSS before dropping the retained native allocations.
    let mut response = CodeModeResponse {
        revisions: std::mem::take(&mut *bridge.pending_revisions.lock()),
        warnings: std::mem::take(&mut *bridge.warnings.lock()),
        status,
        output,
        truncated,
        js_heap_peak_bytes: bridge.counters.js_peak_bytes(),
        managed_heap_peak_bytes: bridge.counters.managed_peak_bytes(),
        rss_bytes: current_process_rss_bytes(),
        duration_ms: started.elapsed().as_millis() as u64,
        sdk_calls: bridge.sdk_calls.load(Ordering::Relaxed),
        error,
    };
    let interrupted = bridge.expired() || bridge.interrupted.load(Ordering::Acquire);
    drop(bridge);
    if interrupted {
        response.status = CodeModeStatus::TimedOutCooperative;
        response.output.clear();
        let detail = response
            .error
            .as_deref()
            .filter(|e| {
                !e.is_empty()
                    && !e.contains("interrupted at code_mode absolute deadline")
                    && !e.contains("code_mode interrupted at absolute deadline")
            })
            .map(|e| format!("interrupted at code_mode absolute deadline ({e})"));
        response.error = Some(
            detail.unwrap_or_else(|| "interrupted at code_mode absolute deadline".to_string()),
        );
    }
    limit_response(&mut response, max_output_bytes);
    response
}

/// Both output and exceptions are bounded. Keep the truncation flag for either.
fn run_script(
    bridge: &Arc<SdkBridge>,
    code: &str,
    limit: usize,
    host_cap: Option<usize>,
) -> Result<(String, bool), (String, bool)> {
    let rt = Runtime::new_with_alloc(QuotaRustAllocator::new(Arc::clone(&bridge.counters)))
        .map_err(|e| (format!("failed to initialize QuickJS runtime: {e}"), false))?;
    rt.set_max_stack_size(512 * 1024);
    let watch = Arc::clone(bridge);
    rt.set_interrupt_handler(Some(Box::new(move || {
        let interrupt = watch.eval_armed.load(Ordering::Acquire) && watch.expired();
        if interrupt {
            watch.interrupted.store(true, Ordering::Release);
        }
        interrupt
    })));
    let ctx = JsContext::full(&rt)
        .map_err(|e| (format!("failed to initialize fresh JS context: {e}"), false))?;
    ctx.with(|ctx| {
        let (drain_logs, direct_page) = install_readonly_sdk(&ctx, bridge, limit, host_cap)
            .map_err(|e| (format!("failed to install olem SDK: {e}"), false))?;
        if bridge.expired() {
            return Err(("interrupted before script eval".into(), false));
        }
        // Capture intrinsics before user code and keep the interrupt armed
        // through serialization and exception message getters.
        bridge.eval_armed.store(true, Ordering::Release);
        let serializer = ctx
            .eval::<Function<'_>, _>(BOUNDED_SERIALIZER)
            .map_err(|err| {
                let detail = ctx.catch();
                (
                    format!("failed to initialize bounded serializer: {err} ({detail:?})"),
                    false,
                )
            })?;
        ctx.eval::<Value<'_>, _>(code).and_then(|value| {
            if value.is_promise() {
                return Err(throw_js_error(
                    &ctx,
                    "olem_code_mode is synchronous: return values directly, without Promise.all or async functions",
                ));
            }
            let value = if value.is_undefined() { drain_logs.call(())? } else { value };
            if value.is_proxy()
                && let Some(page) = direct_page.call::<_, Option<Object>>((&value,))?
            {
                if let Some(error) = page.get::<_, Option<String>>("error")? {
                    return Err(throw_js_error(&ctx, error));
                }
                return Ok((page.get("json")?, false));
            }
            serialize_bounded(&ctx, &serializer, value, limit, false)
        }).map_err(|err| {
            let caught = ctx.catch();
            let error = serialize_bounded(&ctx, &serializer, caught, MAX_ERROR_BYTES, true)
                .unwrap_or_else(|_| (err.to_string(), false));
            // Clear any secondary exception from a throwing message getter.
            let _ = ctx.catch();
            error
        })
    })
}

fn sdk_result<'js>(ctx: &Ctx<'js>, result: Result<String>) -> rquickjs::Result<Value<'js>> {
    let json = result.map_err(|e| throw_js_error(ctx, olem_proto::format_concise_error(&e)))?;
    ctx.json_parse(json)
}

fn sdk_slice<'js>(
    ctx: &Ctx<'js>,
    bridge: &SdkBridge,
    arg1: Value<'js>,
    arg2: Opt<Value<'js>>,
    arg3: Opt<Value<'js>>,
) -> rquickjs::Result<Value<'js>> {
    let val_as_usize = |v: &Value<'js>| -> Option<usize> {
        if let Some(i) = v.as_int() {
            usize::try_from(i).ok()
        } else if let Some(f) = v.as_float() {
            (f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= usize::MAX as f64)
                .then_some(f as usize)
        } else {
            None
        }
    };
    if arg1.is_object() {
        let raw = value_to_json_string(ctx, arg1)?;
        let mut val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| throw_js_error(ctx, format!("invalid olem.slice object: {e}")))?;
        if let Some(obj) = val.as_object_mut() {
            normalize_sandbox_slice_obj(obj);
        }
        let sr: olem_proto::SliceRequest = serde_json::from_value(val)
            .map_err(|e| throw_js_error(ctx, format!("invalid olem.slice object: {e}")))?;
        let req = ExploreRequest {
            read_slices: vec![sr],
            ..Default::default()
        };
        return sdk_result(ctx, bridge.explore_req(req));
    }
    let Some(s1) = arg1.as_string() else {
        return Err(throw_js_error(
            ctx,
            "olem.slice expects (path, startLine, endLine), (path, line, var?), ('path:start-end'), or ({path, start_line, end_line})",
        ));
    };
    let path = s1.to_string()?;
    let arg2_val = arg2.0.filter(|v| !v.is_undefined() && !v.is_null());
    let arg3_val = arg3.0.filter(|v| !v.is_undefined() && !v.is_null());
    let Some(v2) = arg2_val else {
        let req = ExploreRequest {
            read_files: vec![path],
            ..Default::default()
        };
        return sdk_result(ctx, bridge.explore_req(req));
    };
    let Some(line_or_start) = val_as_usize(&v2) else {
        return Err(throw_js_error(
            ctx,
            "olem.slice expects a line number as its second argument",
        ));
    };
    if let Some(v3) = arg3_val {
        if let Some(end_line) = val_as_usize(&v3) {
            let req = ExploreRequest {
                read_slices: vec![olem_proto::SliceRequest {
                    path,
                    start_line: Some(line_or_start),
                    end_line: Some(end_line),
                    symbol: None,
                    fresh: false,
                    ..Default::default()
                }],
                ..Default::default()
            };
            return sdk_result(ctx, bridge.explore_req(req));
        }
        let Some(s3) = v3.as_string() else {
            return Err(throw_js_error(
                ctx,
                "olem.slice third argument must be an end line number or variable name string",
            ));
        };
        let var_name = s3.to_string()?;
        return sdk_result(ctx, bridge.slice_json(&path, line_or_start, Some(var_name)));
    }
    sdk_result(ctx, bridge.slice_json(&path, line_or_start, None))
}

// Only oversized call pages need a continuation. Compile the tracker on first
// use and wrap children on access, without scanning or copying the whole page.
fn track_call_page<'js>(
    ctx: &Ctx<'js>,
    api: Object<'js>,
    value: Value<'js>,
    direct: Result<String>,
) -> rquickjs::Result<Value<'js>> {
    const FACTORY: &str = r#"((api, isProxy) => {
        'use strict';
        const { get, own, ProxyCtor, hasOwn, store } = api;
        return function track(root, json, error) {
            let clean = true;
            function changed() {
                clean = false;
                delete handler.get;
                delete handler.getOwnPropertyDescriptor;
            }
            // Until the first edit, only this tracker can introduce a proxy
            // into parsed JSON. Store it in place so repeated reads agree.
            function child(target, key, value) {
                if (value !== null && typeof value === 'object' && !isProxy(value)) {
                    value = new ProxyCtor(value, handler);
                    target[key] = value;
                }
                return value;
            }
            const handler = {
                __proto__: null,
                get(target, key, receiver) {
                    if (!hasOwn(target, key)) return get(target, key, receiver);
                    const value = target[key];
                    return typeof value === 'object' ? child(target, key, value) : value;
                },
                getOwnPropertyDescriptor(target, key) {
                    const d = own(target, key);
                    if (d) d.value = child(target, key, d.value);
                    return d;
                },
                // Leave the traps undefined so QuickJS performs the original
                // operation itself, including writes to Array.length.
                get set() { changed(); },
                get defineProperty() { changed(); },
                get deleteProperty() { changed(); },
                get setPrototypeOf() { changed(); },
            };
            const page = new ProxyCtor(root, handler);
            store(page, { __proto__: null, json, error, clean: () => clean });
            return page;
        };
    })"#;
    let track: Function = if let Some(track) = api.get("track")? {
        track
    } else {
        let is_proxy = Function::new(ctx.clone(), |v: Value<'js>| v.is_proxy())?;
        let factory: Function = ctx.eval(FACTORY)?;
        let track: Function = factory.call((api.clone(), is_proxy))?;
        api.set("track", track.clone())?;
        track
    };
    match direct {
        Ok(json) => track.call((value, json)),
        Err(error) => track.call((value, rquickjs::Null, error.to_string())),
    }
}

fn install_readonly_sdk<'js>(
    ctx: &Ctx<'js>,
    bridge: &Arc<SdkBridge>,
    max_output_bytes: usize,
    host_cap: Option<usize>,
) -> rquickjs::Result<(Function<'js>, Function<'js>)> {
    let globals = ctx.globals();
    // Explicitly remove dynamic code execution entrypoints; no fs/net/process globals exist.
    let _ = globals.remove("eval");

    let olem = Object::new(ctx.clone())?;
    for name in ["explore", "search"] {
        let b = Arc::clone(bridge);
        olem.set(
            name,
            Func::from(move |ctx: Ctx<'js>, arg: Opt<Value<'js>>| {
                let arg = arg.0.unwrap_or_else(|| Value::new_undefined(ctx.clone()));
                // Search treats any string as a literal, even if it looks like JSON.
                let raw = if name == "search"
                    && let Some(s) = arg.as_string()
                {
                    let pattern = s.to_string()?;
                    if pattern.trim().is_empty() {
                        return Err(throw_js_error(
                            &ctx,
                            format!(
                                "olem.search requires a non-empty pattern. {EXPLORE_USAGE_HINT}"
                            ),
                        ));
                    }
                    serde_json::to_string(&pattern).map_err(|e| throw_js_error(&ctx, e))?
                } else {
                    value_to_json_string(&ctx, arg)?
                };
                sdk_result(&ctx, b.explore_json(&raw))
            }),
        )?;
    }

    let b = Arc::clone(bridge);
    olem.set(
        "astSearch",
        Func::from(
            move |ctx: Ctx<'js>, pattern: String, lang: Opt<String>, path: Opt<String>| {
                sdk_result(&ctx, b.ast_search_json(&pattern, lang.0, path.0))
            },
        ),
    )?;

    let json_call = |call: fn(&SdkBridge, &str) -> Result<String>| {
        let b = Arc::clone(bridge);
        Func::from(move |ctx: Ctx<'js>, arg: Value<'js>| {
            let raw = value_to_json_string(&ctx, arg)?;
            sdk_result(&ctx, call(&b, &raw))
        })
    };
    olem.set("outline", json_call(SdkBridge::outline_json))?;
    let b = Arc::clone(bridge);
    olem.set(
        "changes",
        Func::from(move |ctx: Ctx<'js>, arg: Value<'js>| {
            let raw = value_to_json_string(&ctx, arg)?;
            sdk_result(&ctx, b.changes_json(&raw))
        }),
    )?;

    // Capture intrinsics before user code, even when the tracker is loaded later.
    let pages: Object = ctx.eval(
        r#"(() => {
            'use strict';
            const pages = new WeakMap(), lookup = pages.get.bind(pages);
            const object = Object.prototype, array = Array.prototype, proto = Object.getPrototypeOf;
            const api = { __proto__: null, store: pages.set.bind(pages), get: Reflect.get,
                own: Reflect.getOwnPropertyDescriptor, ProxyCtor: Proxy, hasOwn: Object.hasOwn };
            function direct(page) {
                const record = lookup(page);
                // Inherited toJSON hooks also affect otherwise untouched pages.
                if (record && record.clean() && proto(array) === object && !('toJSON' in array)) return record;
            }
            return { bind: fn => fn.bind(null, api), get: direct };
        })()"#,
    )?;
    let bind: Function = pages.get("bind")?;
    for method in ["callers", "callees", "callChain", "callPath", "tests"] {
        let b = Arc::clone(bridge);
        let native = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, api: Object<'js>, arg: Value<'js>, opts: Opt<Value<'js>>| {
                let raw = value_to_json_string(&ctx, arg)?;
                let opts = opts.0.map(|v| value_to_json_string(&ctx, v)).transpose()?;
                let mut direct = None;
                let json = b
                    .callers_json(method, &raw, opts.as_deref(), |resp, query| {
                        let full = resp.call_json(usize::MAX, query)?;
                        if resp.traversal.as_ref().unwrap().page.is_some() {
                            // Reserve the fixed response fields, counters and current warnings.
                            let mut cap = max_output_bytes;
                            if let Some(host) = host_cap {
                                let warnings =
                                    olem_proto::json_frame::encoded_len(&*b.warnings.lock())?;
                                cap = cap.min(host.saturating_sub(256 + warnings));
                            }
                            if full.len() > cap
                                || olem_proto::json_frame::encoded_len(&full)? - 2 > cap
                            {
                                direct = Some(resp.call_json_for_script(cap, query, &full));
                            }
                        }
                        Ok(full)
                    })
                    .map_err(|e| throw_js_error(&ctx, e))?;
                let value = ctx.json_parse(json.as_bytes())?;
                if let Some(direct) = direct {
                    return track_call_page(&ctx, api, value, direct);
                }
                Ok::<_, JsError>(value)
            },
        )?;
        olem.set(method, bind.call::<_, Function>((native,))?)?;
    }

    let b = Arc::clone(bridge);
    olem.set(
        "slice",
        Func::from(
            move |ctx: Ctx<'js>,
                  first: Value<'js>,
                  second: Opt<Value<'js>>,
                  third: Opt<Value<'js>>| { sdk_slice(&ctx, &b, first, second, third) },
        ),
    )?;

    let b = Arc::clone(bridge);
    olem.set(
        "read",
        Func::from(move |ctx: Ctx<'js>, arg: Value<'js>| {
            let read_files = if let Some(s) = arg.as_string() {
                vec![s.to_string()?]
            } else {
                let raw = value_to_json_string(&ctx, arg)?;
                serde_json::from_str(&raw).map_err(|e| {
                    throw_js_error(
                        &ctx,
                        format!("olem.read expects a path string or array of paths: {e}"),
                    )
                })?
            };
            sdk_result(
                &ctx,
                b.explore_req(ExploreRequest {
                    read_files,
                    ..Default::default()
                }),
            )
        }),
    )?;

    olem.set("cochange", json_call(SdkBridge::cochange_json))?;
    let b = Arc::clone(bridge);
    olem.set(
        "querySpill",
        Func::from(
            move |ctx: Ctx<'js>,
                  id: String,
                  query: Opt<Option<String>>,
                  offset: Opt<Option<usize>>,
                  limit: Opt<Option<usize>>| {
                sdk_result(
                    &ctx,
                    b.query_spill_json(
                        &id,
                        query.0.flatten(),
                        offset.0.flatten(),
                        limit.0.flatten(),
                    ),
                )
            },
        ),
    )?;

    // Test hooks are available in debug builds and through the explicit test-hooks
    // feature used by release-mode host integration tests, never by normal releases.
    #[cfg(any(debug_assertions, test, feature = "test-hooks"))]
    if std::env::var("OLEM_SANDBOX_TEST_HOOKS").ok().as_deref() == Some("1") {
        let b = Arc::clone(bridge);
        olem.set(
            "retainNativeParse",
            Func::from(
                move |ctx: Ctx<'js>, source: String, repeat_mb: Opt<usize>| {
                    b.retain_native_parse(&source, repeat_mb.0.unwrap_or(1))
                        .map_err(|e| throw_js_error(&ctx, e))
                },
            ),
        )?;
        olem.set(
            "__testNativeBlock",
            Func::from(|ms: u64| std::thread::sleep(Duration::from_millis(ms))),
        )?;
    }
    globals.set("olem", olem)?;
    // Freeze `olem` object so user scripts cannot mutate or tamper with SDK handles
    let _: Value<'_> = ctx.eval("Object.freeze(globalThis.olem);")?;
    // Install pure in-memory, OS-stdio-free `console` and `log` helpers capped by `max_output_bytes`.
    let log_limit = max_output_bytes.min(MAX_OUTPUT_BYTES);
    let console_init = format!(
        r#"(function(limit) {{
            const Freeze = Object.freeze;
            const Stringify = JSON.stringify;
            const Str = String;
            const buf = [];
            let bytes = 0;
            function fmt(a) {{
                if (typeof a === 'string') return a;
                if (a === undefined) return 'undefined';
                if (a === null) return 'null';
                try {{
                    const s = Stringify(a);
                    return s === undefined ? Str(a) : s;
                }} catch (_) {{
                    try {{ return Str(a); }} catch (__) {{ return '[unprintable]'; }}
                }}
            }}
            function emit() {{
                if (bytes >= limit) return;
                let line = '';
                for (let i = 0; i < arguments.length; i++) {{
                    if (i > 0) line += ' ';
                    line += fmt(arguments[i]);
                    if (bytes + line.length > limit + 64) break;
                }}
                if (buf.length > 0) bytes += 1;
                buf.push(line);
                bytes += line.length;
            }}
            globalThis.console = Freeze({{ log: emit, info: emit, warn: emit, error: emit, debug: emit }});
            globalThis.log = emit;
            return function() {{ return buf.length > 0 ? buf.join('\n') : undefined; }};
        }})({log_limit})"#
    );
    Ok((
        ctx.eval::<Function<'js>, _>(console_init.as_str())?,
        pages.get("get")?,
    ))
}

fn prepare_worker(reader: &mut impl BufRead) -> Result<WorkerEnvelope> {
    let envelope = read_envelope(reader)?;
    // Change directory before the sandbox removes access to the caller's home.
    std::env::set_current_dir(&envelope.worktree_root)
        .with_context(|| format!("stage=worker_cwd root={}", envelope.worktree_root.display()))?;
    #[cfg(target_os = "macos")]
    if std::env::var("OLEM_DISABLE_WORKER_SANDBOX").ok().as_deref() != Some("1") {
        crate::supervisor::apply_macos_worker_seatbelt(
            &envelope.worktree_root,
            envelope.daemon_socket.as_deref(),
            envelope.db_path.as_deref(),
        )
        .context("stage=worker_sandbox backend=seatbelt")?;
    }
    Ok(envelope)
}

/// Entrypoint for the hidden `olem __code-mode-worker` subprocess.
/// Reads 1 JSON line `WorkerEnvelope` from stdin, watches stdin EOF for supervisor-triggered
/// cooperative cancellation, executes in an isolated `Runtime::new_with_alloc`, and writes 1 JSON
/// line `CodeModeResponse` to stdout.
pub fn run_worker_stdio() -> Result<()> {
    let started = Instant::now();
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin);
    let envelope = match prepare_worker(&mut reader) {
        Ok(envelope) => envelope,
        Err(error) => {
            let response =
                failure_response(started, CodeModeStatus::RuntimeError, &format!("{error:#}"));
            return write_worker_response(&response);
        }
    };

    // Background watcher: when parent supervisor drops child stdin at `coop_timeout_ms`,
    // `read` returns 0 (EOF) immediately and flips `cancel_flag`!
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_watcher = Arc::clone(&cancel_flag);
    std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        let _ = reader.read(&mut buf);
        cancel_watcher.store(true, Ordering::Release);
    });

    let resp = execute_worker_envelope_at(envelope, Some(cancel_flag), started);
    write_worker_response(&resp)
}

fn write_worker_response(resp: &CodeModeResponse) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    // Response fields are already capped; stream the escaping rather than building another String.
    // The supervisor's original hard deadline remains active during this write and process teardown.
    serde_json::to_writer(&mut stdout, resp)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
#[path = "../../test-support/git.rs"]
mod test_git;

#[cfg(test)]
mod tests {
    use super::*;
    use olem_proto::{MAX_EXPLORE_OUTLINES, TempDirGuard};
    use std::path::Path;

    fn worker_request(root: &Path, code: &str) -> WorkerEnvelope {
        WorkerEnvelope {
            worktree_root: root.to_owned(),
            daemon_socket: None,
            db_path: None,
            started_at_epoch_ms: None,
            remaining_coop_ms: None,
            request: CodeModeRequest {
                code: code.to_owned(),
                ..Default::default()
            },
        }
    }

    fn envelope(code: &str) -> WorkerEnvelope {
        let mut job = worker_request(Path::new("."), code);
        job.request.coop_timeout_ms = Some(3000);
        job.request.kill_timeout_ms = Some(3500);
        job
    }

    fn python_project() -> TempDirGuard {
        let dir = TempDirGuard::new("olem-worker").unwrap();
        fs::write(
            dir.path().join("demo.py"),
            "BONUS_RATE = 1.5\ndef calc(x):\n    return x * BONUS_RATE\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn rejects_oversized_envelope_before_reading_the_stream_to_end() {
        struct Endless {
            read: usize,
        }
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b' ');
                self.read += buf.len();
                Ok(buf.len())
            }
        }
        let mut reader = BufReader::with_capacity(128, Endless { read: 0 });
        assert!(
            read_envelope(&mut reader)
                .unwrap_err()
                .to_string()
                .contains("byte limit")
        );
        assert!(reader.get_ref().read <= MAX_ENVELOPE_BYTES + 128);
    }

    #[test]
    fn rejects_code_and_caller_controlled_limit_overrides_without_transpiling() {
        let mut request = envelope(&"x".repeat(MAX_CODE_BYTES + 1));
        assert!(encode_envelope(&request).is_err());
        // The worker reader independently rejects a bounded but oversized code field.
        let raw = serde_json::to_vec(&request).unwrap();
        assert!(raw.len() < MAX_ENVELOPE_BYTES);
        assert!(read_envelope(&mut std::io::Cursor::new(raw)).is_err());
        let response = execute_worker_envelope(request.clone(), false, None);
        assert_eq!(response.status, CodeModeStatus::RuntimeError);
        assert_eq!(response.js_heap_peak_bytes, 0);
        request.request.code = "1".to_owned();
        request.request.kill_timeout_ms = Some(u64::MAX);
        assert!(validate_request(&request.request).is_err());
        request.request.kill_timeout_ms = None;
        request.request.js_quota_bytes = Some(usize::MAX);
        assert!(validate_request(&request.request).is_err());
        request.request.js_quota_bytes = None;
        request.request.max_output_bytes = Some(usize::MAX);
        assert!(validate_request(&request.request).is_err());
    }

    #[test]
    fn envelope_cap_includes_escaping_and_non_code_fields() {
        let request = envelope(&"\0".repeat(MAX_CODE_BYTES));
        let bytes = encode_envelope(&request).unwrap();
        assert_eq!(
            read_envelope(&mut std::io::Cursor::new(bytes))
                .unwrap()
                .request
                .code,
            request.request.code
        );
        let mut request = envelope("1");
        request.db_path = Some(PathBuf::from("x".repeat(MAX_ENVELOPE_BYTES)));
        assert!(encode_envelope(&request).is_err());
    }

    #[test]
    fn serialization_and_exception_getters_remain_interruptible() {
        for code in [
            "({ toJSON() { while (true) {} } })",
            "({ get value() { while (true) {} } })",
            "throw { get message() { while (true) {} } };",
        ] {
            let mut request = envelope(code);
            request.request.coop_timeout_ms = Some(100);
            let started = Instant::now();
            let response = execute_worker_envelope(request, false, None);
            assert_eq!(
                response.status,
                CodeModeStatus::TimedOutCooperative,
                "{response:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(2));
        }
    }

    #[test]
    fn output_and_errors_are_byte_bounded_before_full_materialization() {
        for code in [
            "'中'.repeat(1000000)",
            "({ first: '中'.repeat(1000000), get neverVisit() { while (true) {} } })",
            "new Array(1000000).fill('large')",
        ] {
            let mut request = envelope(code);
            request.request.max_output_bytes = Some(127);
            let response = execute_worker_envelope(request, false, None);
            assert_eq!(response.status, CodeModeStatus::Ok, "{response:?}");
            assert!(response.truncated);
            assert!(response.output.len() <= 127);
        }
        for code in [
            "throw '中'.repeat(1000000)",
            "throw new Error('x'.repeat(1000000))",
        ] {
            let response = execute_worker_envelope(envelope(code), false, None);
            assert_eq!(response.status, CodeModeStatus::RuntimeError);
            assert!(response.truncated);
            assert!(response.error.as_ref().unwrap().len() <= MAX_ERROR_BYTES);
        }
        let mut request = envelope("'nonempty'");
        request.request.max_output_bytes = Some(0);
        let response = execute_worker_envelope(request, false, None);
        assert!(response.output.is_empty() && response.truncated);
    }

    #[test]
    fn truncated_containers_keep_complete_json_values() {
        use serde_json::json;

        for (code, expected) in [
            (r#"[1, 'a,]}', '中'.repeat(1000)]"#, json!([1, "a,]}"])),
            (
                r#"({ok: true, rows: [1, 2, 'x'.repeat(1000)]})"#,
                json!({"ok": true, "rows": [1, 2]}),
            ),
        ] {
            let mut request = envelope(code);
            request.request.max_output_bytes = Some(63);
            let response = execute_worker_envelope(request, false, None);
            assert_eq!(response.status, CodeModeStatus::Ok, "{response:?}");
            assert!(response.truncated && response.output.len() <= 63);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&response.output).unwrap(),
                expected
            );
        }
        let mut request = envelope("'[plain text]'.repeat(20)");
        request.request.max_output_bytes = Some(6);
        let response = execute_worker_envelope(request, false, None);
        assert_eq!(response.output, "[plain");
    }

    #[test]
    fn bounded_serialization_preserves_json_semantics_and_captured_intrinsics() {
        let rt = Runtime::new().unwrap();
        let ctx = JsContext::full(&rt).unwrap();
        ctx.with(|ctx| {
            let serializer: Function<'_> = ctx.eval(BOUNDED_SERIALIZER).unwrap();
            for code in [
                "({ a: undefined, b: [undefined, NaN, Infinity], c: -0, d: true })",
                "({ a: new Number(3), b: new String('text'), c: new Boolean(false) })",
                "({ toJSON(key) { return { key, value: 'date' }; } })",
                "({ a: 'x'.repeat(255) + '\\ud83d\\ude00' + '\\ud800', b: '\\n\\t\\u0000' })",
            ] {
                let value: Value<'_> = ctx.eval(code).unwrap();
                let expected = ctx.json_stringify(value.clone()).unwrap().unwrap().to_string().unwrap();
                let (actual, truncated) = serialize_bounded(&ctx, &serializer, value, MAX_OUTPUT_BYTES, false).unwrap();
                assert_eq!(actual, expected);
                assert!(!truncated);
            }
            let value: Value<'_> = ctx.eval("JSON.stringify = () => 'wrong'; String.prototype.slice = () => 'wrong'; ({ a: 'yes' })").unwrap();
            assert_eq!(serialize_bounded(&ctx, &serializer, value, 100, false).unwrap().0, "{\"a\":\"yes\"}");
        });
        let error = execute_worker_envelope(
            envelope("({ toJSON() { throw 'bad JSON'; } })"),
            false,
            None,
        );
        assert_eq!(error.status, CodeModeStatus::RuntimeError);
        assert_eq!(error.error.as_deref(), Some("bad JSON"));
    }

    #[test]
    fn deadline_includes_time_before_worker_execution_and_runtime_is_fresh() {
        let started = Instant::now() - Duration::from_secs(4);
        let response =
            execute_worker_envelope_at(envelope("not valid ! typescript"), None, started);
        assert_eq!(response.status, CodeModeStatus::TimedOutCooperative);
        let first =
            execute_worker_envelope(envelope("globalThis.privateValue = 42; 1"), false, None);
        assert_eq!(first.status, CodeModeStatus::Ok);
        let second =
            execute_worker_envelope(envelope("typeof globalThis.privateValue"), false, None);
        assert_eq!(second.output, "undefined");
    }

    #[test]
    fn promise_results_are_not_reported_as_successful_empty_objects() {
        for code in ["return Promise.all([1, 2]);", "(async () => 1)()"] {
            let response = execute_worker_envelope(envelope(code), false, None);
            assert_eq!(
                response.status,
                CodeModeStatus::RuntimeError,
                "{response:?}"
            );
            assert!(response.error.unwrap().contains("synchronous"));
        }
        let plain = execute_worker_envelope(envelope("return {};"), false, None);
        assert_eq!(plain.status, CodeModeStatus::Ok);
        assert_eq!(plain.output, "{}");
    }

    #[test]
    fn outline_and_explore_bounds_are_rejected_before_scan() {
        let empty = execute_worker_envelope(envelope("return olem.outline([]);"), false, None);
        assert_eq!(empty.status, CodeModeStatus::RuntimeError, "{empty:?}");
        assert!(empty.error.unwrap().contains("at least one"));

        let too_many = (0..=MAX_EXPLORE_OUTLINES)
            .map(|i| format!("'src/file_{i}.rs'"))
            .collect::<Vec<_>>()
            .join(",");
        let code = format!("return olem.outline([{too_many}]);");
        let response = execute_worker_envelope(envelope(&code), false, None);
        assert_eq!(
            response.status,
            CodeModeStatus::RuntimeError,
            "{response:?}"
        );
        assert!(response.error.unwrap().contains("too many outline paths"));
    }

    #[test]
    fn explore_cannot_drop_a_malformed_git_request_from_a_read_batch() {
        let response = execute_worker_envelope(
            envelope("return olem.explore({read_files:['Cargo.toml'], git_args:['status']});"),
            false,
            None,
        );
        assert_eq!(
            response.status,
            CodeModeStatus::RuntimeError,
            "{response:?}"
        );
        assert!(response.error.unwrap().contains("git_args"));
    }

    #[test]
    fn read_batch_rejects_an_invalid_member_before_returning_partial_data() {
        let response = execute_worker_envelope(
            envelope("return olem.explore({queries:[{kind:'read',paths:['Cargo.toml',null]}]});"),
            false,
            None,
        );
        assert_eq!(
            response.status,
            CodeModeStatus::RuntimeError,
            "{response:?}"
        );
        assert!(
            response
                .error
                .unwrap()
                .contains("queries[0] file at index 1")
        );
    }

    #[test]
    fn standalone_git_ref_uses_committed_files_for_search_outlines_slices_and_redaction() {
        let dir = TempDirGuard::new("olem-sdk-git-ref").unwrap();
        let root = dir.path();
        let git = |args: &[&str]| assert!(test_git::run(root, args).success());
        git(&["init", "-q"]);
        fs::write(root.join("old.rs"), "pub fn old_value() {}\n").unwrap();
        fs::write(
            root.join("notes.txt"),
            "Bearer\nexampleValue1234567890\nafter\n",
        )
        .unwrap();
        fs::write(root.join(".env"), "EXAMPLE_KEY=unavailable_value\n").unwrap();
        git(&["add", "-f", "."]);
        git(&[
            "-c",
            "user.name=Olem",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "initial",
        ]);
        fs::remove_file(root.join("old.rs")).unwrap();
        fs::write(root.join("notes.txt"), "current only\n").unwrap();
        let mut job = envelope(
            r#"
            const hits = olem.search({git_ref:'HEAD', pattern:'old_value'});
            const batch = olem.explore({git_ref:'HEAD', queries:[{kind:'lexical',pattern:'exampleValue'}],
                outline_paths:['old.rs'], read_files:['old.rs#old_value','notes.txt:2-3','.env']});
            return [hits, batch];"#,
        );
        job.worktree_root = root.to_path_buf();
        let result = execute_worker_envelope(job, false, None);
        assert_eq!(result.status, CodeModeStatus::Ok, "{result:?}");
        let data: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert!(data[0]["git_commit"].is_string());
        assert_eq!(data[0]["git_commit"], data[1]["git_commit"]);
        assert_eq!(data[0]["results"][0]["total_matches"], 1);
        assert!(
            result.output.contains("1|pub fn old_value()") && result.output.contains("3|after")
        );
        assert!(result.output.contains(olem_firewall::REDACTED_MARKER));
        assert!(
            !result.output.contains("exampleValue123")
                && !result.output.contains("unavailable_value")
        );
    }

    #[test]
    fn standalone_reads_report_missing_inputs_and_redact_partial_secrets() {
        let dir = TempDirGuard::new("olem-sdk-read").unwrap();
        let root = dir.path();
        fs::write(root.join("lib.rs"), "fn skip() {}\nfn wanted() {}\n").unwrap();
        fs::write(root.join("long.txt"), "x\n".repeat(401)).unwrap();
        fs::write(
            root.join("notes.txt"),
            "-----BEGIN PRIVATE KEY-----\nABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789+/\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let mut job = envelope(
            r#"return olem.explore({outline_paths:['missing.rs'], read_files:['lib.rs#wanted','notes.txt:2-2','absent.txt','lib.rs:3-4','long.txt?full']});"#,
        );
        job.worktree_root = root.to_path_buf();
        let result = execute_worker_envelope(job, false, None);
        fs::remove_dir_all(dir.keep()).unwrap();
        assert_eq!(result.status, CodeModeStatus::Ok, "{result:?}");
        assert!(result.output.contains("missing.rs"), "{}", result.output);
        assert!(result.output.contains("absent.txt"), "{}", result.output);
        assert!(result.output.contains("2|fn wanted()"));
        assert!(result.output.contains("start_line=3 is past EOF"));
        assert!(result.output.contains("401|x"));
        assert!(!result.output.contains("fn skip()"));
        assert!(!result.output.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        assert!(result.output.contains(olem_firewall::REDACTED_MARKER));
    }

    #[test]
    fn olem_search_alias_works_for_string_and_object_queries() {
        let project = TempDirGuard::new("olem-search-alias").unwrap();
        let dir = project.path().canonicalize().unwrap();
        fs::create_dir(dir.join(".git")).unwrap();
        fs::write(dir.join("demo.py"), "BONUS_RATE = 2\n").unwrap();
        let run = |code: &str| {
            let mut job = worker_request(&dir, code);
            job.request.coop_timeout_ms = Some(15_000);
            job.request.kill_timeout_ms = Some(16_000);
            execute_worker_envelope(job, false, None)
        };
        let r1 = run("olem.search('BONUS_RATE')");
        assert_eq!(r1.status, CodeModeStatus::Ok, "{r1:?}");
        assert!(r1.output.contains("demo.py"), "{}", r1.output);
        let r2 = run("return olem.search({ pattern: 'BONUS_RATE' });");
        assert_eq!(r2.status, CodeModeStatus::Ok, "{r2:?}");
        assert!(r2.output.contains("demo.py"), "{}", r2.output);

        // Strings delimited by `[...]` or `{...}` (e.g. character classes or JSON-like literals)
        // must be searched literally rather than misparsed as raw ExploreRequest JSON!
        std::fs::write(
            dir.join("brackets.txt"),
            "pattern [A-Z]+ and [1,2] and {tag}\n",
        )
        .unwrap();
        for q in ["'[A-Z]+'", "'[1,2]'", "'{tag}'"] {
            let rq = run(&format!("return olem.search({q});"));
            assert_eq!(rq.status, CodeModeStatus::Ok, "failed for {q}: {rq:?}");
            assert!(
                rq.output.contains("brackets.txt"),
                "missing hit for {q}: {}",
                rq.output
            );
        }
        // Test hook `retainNativeParse` is hidden unless `OLEM_SANDBOX_TEST_HOOKS=1`
        let hook_type = run("typeof (olem as any).retainNativeParse");
        assert_eq!(hook_type.output, "undefined");

        // `olem.outline` accepts both a single relative path string and an array of paths
        let out_str = run("return olem.outline('demo.py');");
        assert_eq!(out_str.status, CodeModeStatus::Ok, "{out_str:?}");
        assert!(out_str.output.contains("demo.py"), "{}", out_str.output);
        let out_arr = run("return olem.outline(['demo.py']);");
        assert_eq!(out_arr.status, CodeModeStatus::Ok, "{out_arr:?}");
        assert!(out_arr.output.contains("demo.py"), "{}", out_arr.output);
        let out_bad = run("return olem.outline(123);");
        assert_eq!(out_bad.status, CodeModeStatus::RuntimeError, "{out_bad:?}");
        assert!(
            out_bad
                .error
                .as_deref()
                .unwrap_or("")
                .contains("olem.outline expects"),
            "{out_bad:?}"
        );

        // `olem.slice` supports (path, startLine, endLine), ('path:start-end'), ({path, start_line, end_line}), and backward (path, line, var?)
        let sl_range = run("return olem.slice('demo.py', 1, 2);");
        assert_eq!(sl_range.status, CodeModeStatus::Ok, "{sl_range:?}");
        assert!(
            sl_range.output.contains("BONUS_RATE"),
            "{}",
            sl_range.output
        );

        let sl_spec = run("return olem.slice('demo.py:1-2');");
        assert_eq!(sl_spec.status, CodeModeStatus::Ok, "{sl_spec:?}");
        assert!(sl_spec.output.contains("BONUS_RATE"), "{}", sl_spec.output);

        let sl_read = run("return olem.read(['demo.py:1-2']);");
        assert_eq!(sl_read.status, CodeModeStatus::Ok, "{sl_read:?}");
        assert!(sl_read.output.contains("BONUS_RATE"), "{}", sl_read.output);

        let sl_back = run("return olem.slice('demo.py', 1, 'BONUS_RATE');");
        assert_eq!(sl_back.status, CodeModeStatus::Ok, "{sl_back:?}");
    }

    #[test]
    fn console_and_log_capture_output_when_script_returns_undefined() {
        let r_console = execute_worker_envelope(
            envelope("console.log('hi', { a: 1 }); console.info('second');"),
            false,
            None,
        );
        assert_eq!(r_console.status, CodeModeStatus::Ok, "{r_console:?}");
        assert_eq!(r_console.output, "hi {\"a\":1}\nsecond");

        let r_log = execute_worker_envelope(envelope("log('ok', 42);"), false, None);
        assert_eq!(r_log.status, CodeModeStatus::Ok, "{r_log:?}");
        assert_eq!(r_log.output, "ok 42");

        let r_ret =
            execute_worker_envelope(envelope("console.log('ignored'); return 99;"), false, None);
        assert_eq!(r_ret.status, CodeModeStatus::Ok, "{r_ret:?}");
        assert_eq!(r_ret.output, "99");

        let r_undef = execute_worker_envelope(envelope("let x = 1;"), false, None);
        assert_eq!(r_undef.status, CodeModeStatus::Ok, "{r_undef:?}");
        assert_eq!(r_undef.output, "undefined");
    }

    #[test]
    fn direct_call_pages_fit_the_wire_without_limiting_script_data() {
        let dir = TempDirGuard::new("olem-call-pages").unwrap();
        let mut source = String::from("export function pay() {}\n");
        for n in 2..=41 {
            source.push_str(&format!("export function f{n}() {{ pay(); }}\n"));
        }
        fs::write(dir.path().join("app.ts"), source).unwrap();
        let run = |code: &str, limit| {
            let mut req = worker_request(dir.path(), code);
            req.request.max_output_bytes = Some(limit);
            execute_worker_envelope(req, false, None)
        };
        let script = "return olem.callers('pay', {limit:40})";
        let first = run(script, 1400);
        assert_eq!(first.status, CodeModeStatus::Ok, "{first:?}");
        assert!(!first.truncated);
        assert!(olem_proto::json_frame::encoded_len(&first.output).unwrap() - 2 <= 1400);
        let page: serde_json::Value = serde_json::from_str(&first.output).unwrap();
        let rows = page["edges"].as_array().unwrap();
        assert!(page["has_more"] == true && !rows.is_empty());
        assert_eq!(page["returned"], rows.len());
        let next = run(
            &format!(
                "return olem.callers('pay', {{cursor:{}}})",
                page["next_cursor"]
            ),
            1400,
        );
        let next: serde_json::Value = serde_json::from_str(&next.output).unwrap();
        assert_eq!(next["edges"][0]["from_line"], rows.len() + 2);
        assert_eq!(run(&format!("{script}.edges.length"), 4).output, "40");
        let inspected = run(
            "globalThis.Proxy = null; Object.hasOwn = null; Reflect.get = null;
             const other = olem.callers('pay', {limit:40});
             const p = olem.callers('pay', {limit:40});
             other.edges[39].hop = 9;
             const row = Object.getOwnPropertyDescriptor(p.edges, '39').value;
             if (row !== p.edges[39] || row.from_line !== 41) throw Error('row identity');
             return p",
            1400,
        );
        assert_eq!(inspected.output, first.output, "{inspected:?}");
        let inherited = run(
            "const p = olem.callers('pay', {limit:40});
             Object.prototype.toJSON = () => 'custom'; return p",
            1400,
        );
        assert_eq!(inherited.output, r#""custom""#);
        let edited = run(
            "const p = olem.callers('pay', {limit:40}); p.edges = []; return p",
            1400,
        );
        let edited: serde_json::Value = serde_json::from_str(&edited.output).unwrap();
        assert_eq!(edited["edges"], serde_json::json!([]));
        // A write beyond the cutoff must invalidate the original continuation.
        for edit in [
            "p.has_more = false",
            "delete p.next_cursor",
            "p.edges.pop()",
            "p.edges[34].from_line = 999",
            "delete p.edges[34].from_file",
            "p.edges[34] = p.edges[0]",
            "Object.defineProperty(p.edges[34], 'hop', {value: 9})",
            "Object.getOwnPropertyDescriptor(p.edges, '34').value.hop = 9",
            "Object.setPrototypeOf(p.edges[34], {toJSON() {return 9}})",
            "Object.defineProperty(p.edges, 'length', {value: 32})",
            "Object.defineProperty(p.edges[34], 'hop', {get() {throw Error('past cutoff')}})",
        ] {
            let code = format!("const p = olem.callers('pay', {{limit:35}}); {edit}; return p");
            let edited = run(&code, 1400);
            assert_eq!(edited.status, CodeModeStatus::Ok, "{edit}: {edited:?}");
            assert!(edited.truncated, "{edit}: {edited:?}");
        }
        let compact = run(
            "const p = olem.callers('pay', {compact:true, limit:40});
             const last = p.edges[39].from; last[2] = 999;
             if (p.edges[39].from !== last) throw Error('lost row after write');
             return p",
            1400,
        );
        assert_eq!(compact.status, CodeModeStatus::Ok, "{compact:?}");
        assert!(compact.truncated, "{compact:?}");
        let too_small = run(script, 30);
        assert!(too_small.error.unwrap().contains("output budget"));
    }

    #[test]
    fn standalone_callers_reports_a_truncated_semantic_index() {
        let root = TempDirGuard::new("olem-sdk-index").unwrap();
        fs::write(root.path().join("index.scip"), [0x12, 0x7f]).unwrap();
        let mut job = envelope("return olem.callers('calc');");
        job.worktree_root = root.path().to_owned();
        let result = execute_worker_envelope(job, false, None);
        assert_eq!(result.status, CodeModeStatus::RuntimeError, "{result:?}");
        assert!(result.error.unwrap().contains("index.scip"));
    }

    #[test]
    fn sandbox_sdk_normalizes_cwd_budget_and_query_aliases() {
        let dir = python_project();
        let run =
            |code: &str| execute_worker_envelope(worker_request(dir.path(), code), false, None);

        // 1. olem.explore with cwd, max_output_tokens, query/limit aliases, omitted kind, outline path
        let r_exp = run(
            "return olem.explore({ queries: [{ kind: 'lexical', query: 'BONUS_RATE', limit: 5 }, { pattern: 'calc' }, { kind: 'outline', path: 'demo.py' }], cwd: '/tmp/ignored', max_output_tokens: 2000 });",
        );
        assert_eq!(r_exp.status, CodeModeStatus::Ok, "{r_exp:?}");
        assert!(r_exp.output.contains("demo.py"), "{}", r_exp.output);

        // 2. olem.explore with top-level path shorthand
        let r_path = run("return olem.explore({ path: 'demo.py:1-2', cwd: '/tmp/ignored' });");
        assert_eq!(r_path.status, CodeModeStatus::Ok, "{r_path:?}");
        assert!(r_path.output.contains("BONUS_RATE"), "{}", r_path.output);

        // 3. olem.search object with cwd / query / limit / file aliases (ExploreQuery has deny_unknown_fields)
        let r_search = run(
            "return olem.search({ query: 'BONUS_RATE', file: 'demo.py', limit: 5, cwd: '/tmp/ignored' });",
        );
        assert_eq!(r_search.status, CodeModeStatus::Ok, "{r_search:?}");
        assert!(r_search.output.contains("demo.py"), "{}", r_search.output);

        // 4. olem.slice object with file/start/end/cwd aliases (SliceRequest has deny_unknown_fields)
        let r_slice =
            run("return olem.slice({ file: 'demo.py', start: 1, end: 2, cwd: '/tmp/ignored' });");
        assert_eq!(r_slice.status, CodeModeStatus::Ok, "{r_slice:?}");
        assert!(r_slice.output.contains("BONUS_RATE"), "{}", r_slice.output);

        // 5. olem.callers with singular symbol/file/cwd aliases
        let r_callers =
            run("return olem.callers({ symbol: 'calc', file: 'demo.py', cwd: '/tmp/ignored' });");
        assert_eq!(r_callers.status, CodeModeStatus::Ok, "{r_callers:?}");
    }

    #[test]
    fn olem_explore_normalizes_shorthands_and_exposes_self_healing_errors() {
        let dir = python_project();
        let run =
            |code: &str| execute_worker_envelope(worker_request(dir.path(), code), false, None);

        // String shorthand, single-query object, array shorthand, single-string list fields, and file alias.
        for code in [
            "return olem.explore('BONUS_RATE');",
            "return olem.explore({ pattern: 'BONUS_RATE', path: 'demo.py' });",
            "return olem.explore(['BONUS_RATE', { pattern: 'calc', path: 'demo.py' }]);",
            "return olem.explore({ queries: ['BONUS_RATE'] });",
            "return olem.explore({ read_files: 'demo.py:1-2' });",
            "return olem.explore({ outline_paths: 'demo.py' });",
            "return olem.explore({ file: 'demo.py:1-2' });",
        ] {
            let r = run(code);
            assert_eq!(r.status, CodeModeStatus::Ok, "failed for `{code}`: {r:?}");
            assert!(
                r.output.contains("demo.py") || r.output.contains("BONUS_RATE"),
                "unexpected empty output for `{code}`: {}",
                r.output
            );
            assert_eq!(r.sdk_calls, 1, "expected 1 sdk_call for `{code}`");
        }

        // Empty or unknown-only requests must fail explicitly instead of silently returning empty results.
        for bad in [
            "return olem.explore({});",
            "return olem.explore({ bogus: 1 });",
            "return olem.explore();",
        ] {
            let r = run(bad);
            assert_eq!(r.status, CodeModeStatus::RuntimeError, "{bad}: {r:?}");
            assert_eq!(r.sdk_calls, 0, "{bad}: {r:?}");
            let err = r.error.unwrap_or_default();
            assert!(
                err.contains("Usage: olem.explore") && err.contains("SDK:"),
                "missing self-healing usage hint for `{bad}`: {err}"
            );
        }

        // Underlying serde field errors must NOT be swallowed by anyhow .to_string().
        let bad_field = run(
            "return olem.explore({ queries: [{ kind: 'lexical', pattern: 'BONUS_RATE', extra_bad: 1 }] });",
        );
        assert_eq!(
            bad_field.status,
            CodeModeStatus::RuntimeError,
            "{bad_field:?}"
        );
        let err = bad_field.error.unwrap_or_default();
        assert!(
            err.contains("unknown field")
                && err.contains("extra_bad")
                && err.contains("Usage: olem.explore"),
            "underlying serde cause was swallowed: {err}"
        );
    }

    #[test]
    fn parent_spawn_clock_skew_is_deducted_from_worker_coop_deadline() {
        let mut stale = envelope("return 1 + 1;");
        stale.request.coop_timeout_ms = Some(2_000);
        stale.request.kill_timeout_ms = Some(2_500);
        stale.started_at_epoch_ms = Some(now_epoch_ms().saturating_sub(2_500));
        assert_eq!(effective_coop_timeout_ms(&stale, 2_000), 0);
        let resp = execute_worker_envelope(stale, false, None);
        assert_eq!(resp.status, CodeModeStatus::TimedOutCooperative, "{resp:?}");

        let mut tighter = envelope("return 1;");
        tighter.remaining_coop_ms = Some(150);
        assert_eq!(effective_coop_timeout_ms(&tighter, 5_000), 150);

        // Implausibly large forward clock jump (> MAX_TIMEOUT_MS) is ignored safely.
        let mut ntp_jump = envelope("return 1;");
        ntp_jump.started_at_epoch_ms = Some(now_epoch_ms().saturating_sub(MAX_TIMEOUT_MS + 10_000));
        assert_eq!(effective_coop_timeout_ms(&ntp_jump, 3_000), 3_000);
    }
}
