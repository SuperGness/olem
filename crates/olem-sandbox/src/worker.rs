use anyhow::{Context as AnyhowContext, Result};
use olem_graph::{
    ImpactInput, analyze_impact, backward_slice, compute_cochanges,
    execute_explore_indexed_cancellable, extract_outline, index_cpp_worktree,
    index_external_scip_worktree, index_go_worktree, index_java_worktree, index_python_worktree,
    index_rust_worktree, index_typescript_worktree, is_sensitive_path,
};
use olem_proto::{
    CodeModeRequest, CodeModeResponse, CodeModeStatus, DaemonRequest, DaemonResponse, DecodedFile,
    ExploreQuery, ExploreRequest, GrammarId, ImpactRequest, Lock as Mutex, MAX_EXPLORE_OUTLINES,
    MAX_EXPLORE_QUERIES, MAX_EXPLORE_SLICES, discover_repo, now_epoch_ms,
    send_daemon_sync_cancellable,
};
use rquickjs::function::Opt;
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
use crate::transpile::transpile_typescript;

pub const DEFAULT_COOP_TIMEOUT_MS: u64 = 5_000;
pub(crate) const DEFAULT_KILL_GRACE_MS: u64 = 500;
pub const DEFAULT_KILL_TIMEOUT_MS: u64 = DEFAULT_COOP_TIMEOUT_MS + DEFAULT_KILL_GRACE_MS;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 6 * 1024;
pub const MAX_CODE_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_BYTES: usize = 6 * MAX_CODE_BYTES + 16 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_ERROR_BYTES: usize = 4 * 1024;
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

fn validate_explore_bounds(req: &ExploreRequest) -> Result<()> {
    anyhow::ensure!(
        req.queries.len() <= MAX_EXPLORE_QUERIES,
        "too many queries ({}): max supported per request is {}",
        req.queries.len(),
        MAX_EXPLORE_QUERIES
    );
    let slice_count = req.read_slices.len().saturating_add(req.read_files.len());
    anyhow::ensure!(
        slice_count <= MAX_EXPLORE_SLICES,
        "too many read_slices/read_files ({}): max supported per request is {}",
        slice_count,
        MAX_EXPLORE_SLICES
    );
    let mut outline_count = req.outline_paths.len();
    for query in &req.queries {
        if let ExploreQuery::Outline { paths } = query {
            anyhow::ensure!(
                !paths.is_empty(),
                "outline query requires at least one path"
            );
            outline_count = outline_count.saturating_add(paths.len());
        }
    }
    anyhow::ensure!(
        outline_count <= MAX_EXPLORE_OUTLINES,
        "too many outline paths ({}): max supported per request is {}",
        outline_count,
        MAX_EXPLORE_OUTLINES
    );
    for path in &req.outline_paths {
        anyhow::ensure!(!path.trim().is_empty(), "outline path must be non-empty");
    }
    for paths in req.queries.iter().filter_map(|query| match query {
        ExploreQuery::Outline { paths } => Some(paths),
        _ => None,
    }) {
        for path in paths {
            anyhow::ensure!(!path.trim().is_empty(), "outline path must be non-empty");
        }
    }
    Ok(())
}

pub(crate) fn limit_response(resp: &mut CodeModeResponse, max_output: usize) {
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
    let (error, truncated) = truncate_utf8(message, MAX_ERROR_BYTES);
    CodeModeResponse {
        status,
        output: String::new(),
        truncated,
        js_heap_peak_bytes: 0,
        managed_heap_peak_bytes: 0,
        rss_bytes: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        sdk_calls: 0,
        error: Some(error),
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

#[derive(Clone)]
struct SdkBridge {
    worktree_root: PathBuf,
    daemon_socket: Option<PathBuf>,
    db_path: Option<PathBuf>,
    deadline: Instant,
    cancel_flag: Arc<AtomicBool>,
    sdk_calls: Arc<AtomicUsize>,
    retained_native: Arc<Mutex<Vec<Vec<u8>>>>,
    counters: Arc<JsQuotaCounters>,
}

impl SdkBridge {
    fn bump_call(&self) -> Result<()> {
        self.remaining_timeout()?;
        self.sdk_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn remaining_timeout(&self) -> Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(
            !remaining.is_zero() && !self.cancel_flag.load(Ordering::Acquire),
            "code_mode interrupted at absolute deadline"
        );
        Ok(remaining)
    }

    fn send_daemon(&self, req: &DaemonRequest) -> Result<DaemonResponse> {
        let Some(ref sock) = self.daemon_socket else {
            anyhow::bail!("no daemon socket configured");
        };
        self.remaining_timeout()?;
        send_daemon_sync_cancellable(sock, req, self.deadline, Some(&self.cancel_flag))
    }

    fn explore_json(&self, req_json: &str) -> Result<String> {
        let req: ExploreRequest = serde_json::from_str(req_json)
            .context("olem.explore expects a valid ExploreRequest JSON/object")?;
        self.explore_req(req)
    }

    fn explore_req(&self, mut req: ExploreRequest) -> Result<String> {
        self.bump_call()?;
        req.worktree_root = Some(self.worktree_root.clone());
        validate_explore_bounds(&req)?;
        if self.daemon_socket.is_some() {
            match self.send_daemon(&DaemonRequest::Explore(req))? {
                DaemonResponse::Explore(resp) => return Ok(serde_json::to_string(&resp)?),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }
        // In-process read-only fallback when invoked standalone without a daemon
        let indexed: Vec<(usize, ExploreQuery)> = req
            .queries
            .iter()
            .cloned()
            .enumerate()
            .filter(|(_, q)| {
                !matches!(q, ExploreQuery::Outline { .. } | ExploreQuery::Spill { .. })
            })
            .collect();
        let mut resp = execute_explore_indexed_cancellable(
            &self.worktree_root,
            &indexed,
            Some(&self.cancel_flag),
        )?;
        // Also handle outlines locally if requested
        let mut outline_paths = req.outline_paths.clone();
        for q in &req.queries {
            if let ExploreQuery::Outline { paths } = q {
                outline_paths.extend(paths.iter().cloned());
            }
        }
        if !outline_paths.is_empty() {
            let canon_root = fs::canonicalize(&self.worktree_root)
                .unwrap_or_else(|_| self.worktree_root.clone());
            let mut outlines = Vec::new();
            for rel in outline_paths {
                self.remaining_timeout()?;
                let abs = canon_root.join(&rel);
                let Ok(canon_abs) = fs::canonicalize(&abs) else {
                    continue;
                };
                if !canon_abs.starts_with(&canon_root) || is_sensitive_path(&canon_abs) {
                    continue;
                }
                if let Ok(bytes) = fs::read(&canon_abs) {
                    let text = DecodedFile::decode_text(&bytes);
                    outlines.push(extract_outline(
                        &rel,
                        GrammarId::from_path(&canon_abs),
                        &text,
                    ));
                }
            }
            resp.results
                .push(olem_proto::ExploreResultItem::Outlines { outlines });
        }
        // Also handle read_files / read_slices locally when invoked standalone without a daemon
        if !req.read_files.is_empty() || !req.read_slices.is_empty() {
            let canon_root = olem_proto::normalize_canon_path(&self.worktree_root);
            let mut specs: Vec<(String, Option<usize>, Option<usize>)> = Vec::new();
            for raw_spec in &req.read_files {
                let trimmed = raw_spec.trim();
                let no_q = trimmed
                    .rsplit_once('?')
                    .filter(|(p, _)| !p.is_empty() && !p.ends_with(r"\\") && !p.ends_with("//"))
                    .map_or(trimmed, |(p, _)| p)
                    .trim();
                let (path_part, range_part) = no_q
                    .rsplit_once(':')
                    .filter(|(_, r)| {
                        !r.is_empty() && r.chars().all(|c| c.is_ascii_digit() || c == '-')
                    })
                    .map_or((no_q, None), |(p, r)| (p, Some(r)));
                let (s_opt, e_opt) = if let Some(r) = range_part {
                    if let Some((a, b)) = r.split_once('-') {
                        (a.parse::<usize>().ok(), b.parse::<usize>().ok())
                    } else {
                        let ln = r.parse::<usize>().ok();
                        (ln, ln)
                    }
                } else {
                    (None, None)
                };
                specs.push((path_part.to_string(), s_opt, e_opt));
            }
            for sr in &req.read_slices {
                specs.push((sr.path.clone(), sr.start_line, sr.end_line));
            }
            let mut slices = Vec::new();
            for (rel, start_opt, end_opt) in specs {
                self.remaining_timeout()?;
                if olem_proto::is_drive_relative_path(&rel) {
                    continue;
                }
                let abs = canon_root.join(&rel);
                let Ok(canon_abs) = olem_proto::try_normalize_canon_path(&abs) else {
                    continue;
                };
                if olem_proto::strip_prefix_platform(&canon_abs, &canon_root).is_none() {
                    continue;
                }
                if is_sensitive_path(&canon_abs) {
                    if !resp.redacted_paths.contains(&rel) {
                        resp.redacted_paths.push(rel);
                    }
                    continue;
                }
                if let Ok(bytes) = fs::read(&canon_abs) {
                    let text = DecodedFile::decode_text(&bytes);
                    let all_lines: Vec<&str> = text.lines().collect();
                    let total_lines = all_lines.len();
                    let start_l = start_opt.unwrap_or(1).max(1).min(total_lines.max(1));
                    let end_l = end_opt
                        .unwrap_or(total_lines.min(start_l.saturating_add(399)))
                        .max(start_l)
                        .min(total_lines);
                    let content = if total_lines == 0 {
                        String::new()
                    } else {
                        all_lines[(start_l - 1)..end_l]
                            .iter()
                            .enumerate()
                            .map(|(idx, line)| format!("{}|{line}", start_l + idx))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    slices.push(olem_proto::FileSliceResult {
                        path: rel,
                        start_line: start_l,
                        end_line: end_l,
                        total_lines,
                        cache_hit: false,
                        saved_bytes: 0,
                        content,
                        rev: None,
                        scope: None,
                    });
                }
            }
            if !slices.is_empty() {
                resp.results
                    .push(olem_proto::ExploreResultItem::Slices { slices });
            }
        }
        let mut context_redactor = olem_firewall::ContextRedactor::new();
        for item in &mut resp.results {
            match item {
                olem_proto::ExploreResultItem::Matches { matches, .. } => {
                    for m in matches {
                        let (redacted, changed) = olem_firewall::redact_secrets(&m.text);
                        m.text = redacted;
                        if changed == 0
                            && let Some(safe) = context_redactor.redact_match(
                                &self.worktree_root,
                                &m.path,
                                m.line,
                                &m.text,
                            )
                        {
                            m.text = safe;
                        }
                    }
                }
                olem_proto::ExploreResultItem::Slices { slices } => {
                    for s in slices {
                        let (redacted, _) = olem_firewall::redact_secrets_keep_lines(&s.content);
                        s.content = redacted;
                    }
                }
                olem_proto::ExploreResultItem::Outlines { outlines } => {
                    for o in outlines {
                        for sym in &mut o.symbols {
                            let (redacted, _) = olem_firewall::redact_secrets(&sym.signature);
                            sym.signature = redacted;
                        }
                    }
                }
                olem_proto::ExploreResultItem::Git { output, .. } => {
                    let (redacted, _) = olem_firewall::redact_secrets(output);
                    *output = redacted;
                }
                olem_proto::ExploreResultItem::Error { message, .. } => {
                    let (redacted, _) = olem_firewall::redact_secrets(message);
                    *message = redacted;
                }
                olem_proto::ExploreResultItem::Spilled { summary, .. } => {
                    let (redacted, _) = olem_firewall::redact_secrets(summary);
                    *summary = redacted;
                }
                _ => {}
            }
        }
        Ok(serde_json::to_string(&resp)?)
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
            !req.outline_paths.is_empty()
                && req.outline_paths.iter().all(|p| !p.trim().is_empty()),
            "olem.outline expects at least one relative file path"
        );
        validate_explore_bounds(&req)?;
        self.explore_req(req)
    }

    fn callers_json(&self, arg_json: &str) -> Result<String> {
        self.bump_call()?;
        let val: serde_json::Value = serde_json::from_str(arg_json)?;
        let req = if let Some(sym) = val.as_str() {
            ImpactRequest {
                worktree_root: Some(self.worktree_root.clone()),
                symbols: vec![sym.to_string()],
                ..Default::default()
            }
        } else {
            let mut ir: ImpactRequest = serde_json::from_value(val)?;
            ir.worktree_root = Some(self.worktree_root.clone());
            ir.run_checks = false; // Code Mode SDK is strictly read-only!
            ir
        };

        if self.daemon_socket.is_some() {
            match self.send_daemon(&DaemonRequest::Impact(req))? {
                DaemonResponse::Impact(resp) => return Ok(serde_json::to_string(&resp)?),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }

        let wt = discover_repo(&self.worktree_root);
        let mut snaps = Vec::new();
        type WorktreeIndexer =
            fn(&std::path::Path, &str) -> Result<olem_proto::SemanticIndexSnapshot>;
        let indexers: [WorktreeIndexer; 6] = [
            index_rust_worktree,
            index_typescript_worktree,
            index_go_worktree,
            index_java_worktree,
            index_python_worktree,
            index_cpp_worktree,
        ];
        for indexer in indexers {
            self.remaining_timeout()?;
            if let Ok(snap) = indexer(&self.worktree_root, &wt.worktree_id)
                && (!snap.edges.is_empty() || !snap.exports.is_empty())
            {
                snaps.push(snap);
            }
        }
        self.remaining_timeout()?;
        if let Ok(Some(scip)) = index_external_scip_worktree(&self.worktree_root, &wt.worktree_id)
            && !scip.edges.is_empty()
        {
            snaps.push(scip);
        }
        self.remaining_timeout()?;
        let resp = analyze_impact(ImpactInput {
            worktree_root: &self.worktree_root,
            snapshots: &snaps,
            prev_exports: &[],
            symbols: &req.symbols,
            paths: &req.paths,
            line: req.line,
            var: req.var.as_deref(),
        })?;
        let mut resp = resp;
        if let Some(ref mut sl) = resp.slice {
            redact_slice_lines(sl);
        }
        Ok(serde_json::to_string(&resp)?)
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
        let bytes = fs::read(&canon_abs)?;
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
        let matches = compute_cochanges(&self.worktree_root, &paths)?;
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
        if self.daemon_socket.is_some() {
            let req = ExploreRequest {
                worktree_root: Some(self.worktree_root.clone()),
                queries: vec![ExploreQuery::Spill {
                    spill_id: spill_id.to_string(),
                    query,
                    offset,
                    limit,
                }],
                ..Default::default()
            };
            match self.send_daemon(&DaemonRequest::Explore(req))? {
                DaemonResponse::Explore(resp) => return Ok(serde_json::to_string(&resp)?),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }
        let db = self
            .db_path
            .clone()
            .unwrap_or_else(|| discover_repo(&self.worktree_root).db_path());
        let page = olem_store::query_spill_readonly(
            &db,
            spill_id,
            query.as_deref(),
            offset.unwrap_or(0),
            limit.unwrap_or(5),
        )?;
        Ok(serde_json::to_string(&page)?)
    }

    /// Parses `source` natively (Tree-sitter + retained Rust heap payload) and holds the resulting
    /// native allocations in the worker's managed Rust heap so combined JS + native `128 MB` quota
    /// enforcement is deterministic and fallible (never `SIGABRT`).
    fn retain_native_parse(&self, source: &str, repeat_mb: usize) -> Result<usize> {
        self.bump_call()?;
        // Actually run a native Tree-sitter parse so real native parser work executes
        let _ = olem_graph::parse_tree(GrammarId::TypeScript, source);
        let chunk_bytes = 1024 * 1024usize;
        let mut guard = self.retained_native.lock();
        let limit = self.counters.managed_limit;

        for _ in 0..repeat_mb.max(1) {
            self.remaining_timeout()?;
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
        rquickjs::String::from_str(ctx.clone(), &msg.to_string())
            .map(|s| s.into_value())
            .unwrap_or_else(|_| Value::new_undefined(ctx.clone())),
    )
}

#[inline]
fn utf8_cut_len(s: &str, max_bytes: usize) -> (usize, bool) {
    if s.len() <= max_bytes {
        return (s.len(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (cut, true)
}

fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) -> bool {
    let (cut, truncated) = utf8_cut_len(s, max_bytes);
    if truncated {
        s.truncate(cut);
    }
    truncated
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    let (cut, truncated) = utf8_cut_len(s, max_bytes);
    (s[..cut].to_string(), truncated)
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
            let (cut, truncated) = utf8_cut_len(&raw, limit.saturating_sub(out.0.len()));
            out.0.push_str(&raw[..cut]);
            out.1 |= truncated;
            Ok(!truncated)
        },
    )?;
    serializer.call::<_, ()>((value, emit, error_mode))?;
    let mut output = output.borrow_mut();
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
    // Oxc uses infallible allocations: bound its source BEFORE invoking it rather than
    // arming a null-returning global allocator around it. The parent's absolute kill
    // deadline and OS RSS sampling also cover this native, non-interruptible phase.
    let transpiled = transpile_typescript(&req.code);
    if expired() {
        return failure_response(
            started,
            CodeModeStatus::TimedOutCooperative,
            "interrupted during transpilation",
        );
    }
    let js_code = match transpiled {
        Ok(js) => js,
        Err(e) => return failure_response(started, CodeModeStatus::TranspileError, &e.to_string()),
    };

    let counters = JsQuotaCounters::new(js_quota, managed_quota);
    let eval_armed = Arc::new(AtomicBool::new(false));
    let coop_triggered = Arc::new(AtomicBool::new(false));
    let sdk_calls = Arc::new(AtomicUsize::new(0));
    let retained_native = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));

    let (status, output, truncated, error) = {
        let rt_res = Runtime::new_with_alloc(QuotaRustAllocator::new(Arc::clone(&counters)));
        match rt_res {
            Err(e) => (
                CodeModeStatus::RuntimeError,
                String::new(),
                false,
                Some(format!("failed to initialize QuickJS runtime: {e}")),
            ),
            Ok(rt) => {
                rt.set_max_stack_size(512 * 1024);
                let cancel_for_ih = Arc::clone(&cancel_flag);
                let eval_armed_for_ih = Arc::clone(&eval_armed);
                let coop_for_ih = Arc::clone(&coop_triggered);
                rt.set_interrupt_handler(Some(Box::new(move || {
                    if eval_armed_for_ih.load(Ordering::Acquire)
                        && (Instant::now() >= coop_deadline
                            || cancel_for_ih.load(Ordering::Acquire))
                    {
                        coop_for_ih.store(true, Ordering::Release);
                        true
                    } else {
                        false
                    }
                })));

                let ctx_res = JsContext::full(&rt);
                match ctx_res {
                    Err(e) => (
                        CodeModeStatus::RuntimeError,
                        String::new(),
                        false,
                        Some(format!("failed to initialize fresh JS context: {e}")),
                    ),
                    Ok(ctx) => {
                        let bridge = SdkBridge {
                            worktree_root: envelope.worktree_root.clone(),
                            daemon_socket: envelope.daemon_socket.clone(),
                            db_path: envelope.db_path.clone(),
                            deadline: coop_deadline,
                            cancel_flag: Arc::clone(&cancel_flag),
                            sdk_calls: Arc::clone(&sdk_calls),
                            retained_native: Arc::clone(&retained_native),
                            counters: Arc::clone(&counters),
                        };

                        ctx.with(|ctx| {
                            // Bind strictly read-only `globalThis.olem` SDK and bounded in-memory `console`/`log` before arming interrupt handler
                            let drain_logs = match install_readonly_sdk(&ctx, &bridge, max_output_bytes) {
                                Ok(drain) => drain,
                                Err(e) => {
                                    return (
                                        CodeModeStatus::RuntimeError,
                                        String::new(),
                                        false,
                                        Some(format!("failed to install olem SDK: {e}")),
                                    );
                                }
                            };

                            if Instant::now() >= coop_deadline
                                || cancel_flag.load(Ordering::Acquire)
                            {
                                return (
                                    CodeModeStatus::TimedOutCooperative,
                                    String::new(),
                                    false,
                                    Some("interrupted before script eval".to_string()),
                                );
                            }

                            // Capture intrinsics before user code can replace them. Keep the
                            // interrupt armed through serialization AND exception message getters.
                            eval_armed.store(true, Ordering::Release);
                            let serializer = match ctx.eval::<Function<'_>, _>(BOUNDED_SERIALIZER) {
                                Ok(serializer) => serializer,
                                Err(_) => {
                                    return (
                                        CodeModeStatus::RuntimeError,
                                        String::new(),
                                        false,
                                        Some("failed to initialize bounded serializer".to_string()),
                                    );
                                }
                            };
                            let result =
                                ctx.eval::<Value<'_>, _>(js_code.as_str())
                                    .and_then(|value| {
                                        if value.is_promise() {
                                            return Err(throw_js_error(
                                                &ctx,
                                                "olem_code_mode is synchronous: return values directly, without Promise.all or async functions",
                                            ));
                                        }
                                        let effective = if value.is_undefined() {
                                            drain_logs.call::<_, Value<'_>>(())?
                                        } else {
                                            value
                                        };
                                        serialize_bounded(
                                            &ctx,
                                            &serializer,
                                            effective,
                                            max_output_bytes,
                                            false,
                                        )
                                    });
                            match result {
                                Ok((out, trunc)) => (CodeModeStatus::Ok, out, trunc, None),
                                Err(err) => {
                                    let caught = ctx.catch();
                                    let (err_msg, truncated) = serialize_bounded(
                                        &ctx,
                                        &serializer,
                                        caught,
                                        MAX_ERROR_BYTES,
                                        true,
                                    )
                                    .unwrap_or_else(|_| (err.to_string(), false));
                                    // Clear any secondary exception (e.g. a throwing message getter).
                                    let _ = ctx.catch();
                                    let status = if counters.is_managed_tripped()
                                        || err_msg.contains("OLEM_MANAGED_QUOTA_EXCEEDED")
                                    {
                                        CodeModeStatus::ManagedQuotaExceeded
                                    } else if counters.is_js_tripped() {
                                        CodeModeStatus::JsQuotaExceeded
                                    } else if coop_triggered.load(Ordering::Acquire) || expired() {
                                        CodeModeStatus::TimedOutCooperative
                                    } else {
                                        CodeModeStatus::RuntimeError
                                    };
                                    (status, String::new(), truncated, Some(err_msg))
                                }
                            }
                        })
                    }
                }
            }
        }
    };

    // Sample peak metrics and OS RSS BEFORE releasing buffers so JSON serialization succeeds cleanly!
    let js_heap_peak_bytes = counters.js_peak_bytes();
    let managed_heap_peak_bytes = counters.managed_peak_bytes();
    let rss_bytes = current_process_rss_bytes();

    retained_native.lock().clear();

    let mut response = CodeModeResponse {
        status,
        output,
        truncated,
        js_heap_peak_bytes,
        managed_heap_peak_bytes,
        rss_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        sdk_calls: sdk_calls.load(Ordering::Relaxed),
        error,
    };
    if counters.is_managed_tripped() {
        response.status = CodeModeStatus::ManagedQuotaExceeded;
    } else if counters.is_js_tripped() {
        response.status = CodeModeStatus::JsQuotaExceeded;
    }
    if expired() || coop_triggered.load(Ordering::Acquire) {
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
        response.error = Some(detail.unwrap_or_else(|| {
            "interrupted at code_mode absolute deadline".to_string()
        }));
    }
    limit_response(&mut response, max_output_bytes);
    response
}

fn install_readonly_sdk<'js>(
    ctx: &Ctx<'js>,
    bridge: &SdkBridge,
    max_output_bytes: usize,
) -> rquickjs::Result<Function<'js>> {
    let globals = ctx.globals();
    // Explicitly remove dynamic code execution entrypoints; no fs/net/process globals exist.
    let _ = globals.remove("eval");

    let olem = Object::new(ctx.clone())?;

    {
        let b = bridge.clone();
        olem.set(
            "explore",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, arg: Value<'js>| -> rquickjs::Result<Value<'js>> {
                    let raw = value_to_json_string(&ctx, arg)?;
                    match b.explore_json(&raw) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "search",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, arg: Value<'js>| -> rquickjs::Result<Value<'js>> {
                    if let Some(s) = arg.as_string() {
                        let pat = s.to_string()?;
                        let req = ExploreRequest {
                            queries: vec![ExploreQuery::Lexical {
                                pattern: pat,
                                path: None,
                                glob: None,
                                case_sensitive: None,
                                word: None,
                                output_mode: None,
                                max_results: None,
                            }],
                            ..Default::default()
                        };
                        return match b.explore_req(req) {
                            Ok(resp) => ctx.json_parse(resp.as_str()),
                            Err(e) => Err(throw_js_error(&ctx, e)),
                        };
                    }
                    let raw = value_to_json_string(&ctx, arg)?;
                    let normalized = match serde_json::from_str::<serde_json::Value>(&raw) {
                        Ok(serde_json::Value::String(pat)) => serde_json::json!({
                            "queries": [{ "kind": "lexical", "pattern": pat }]
                        })
                        .to_string(),
                        Ok(serde_json::Value::Object(mut obj)) => {
                            if obj.contains_key("queries") {
                                serde_json::Value::Object(obj).to_string()
                            } else {
                                if !obj.contains_key("kind") {
                                    obj.insert(
                                        "kind".into(),
                                        serde_json::Value::String("lexical".into()),
                                    );
                                }
                                serde_json::json!({ "queries": [serde_json::Value::Object(obj)] })
                                    .to_string()
                            }
                        }
                        _ => raw,
                    };
                    match b.explore_json(&normalized) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "astSearch",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>,
                      pattern: String,
                      lang: Opt<String>,
                      path: Opt<String>|
                      -> rquickjs::Result<Value<'js>> {
                    match b.ast_search_json(&pattern, lang.0, path.0) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "outline",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, paths: Value<'js>| -> rquickjs::Result<Value<'js>> {
                    let raw = value_to_json_string(&ctx, paths)?;
                    match b.outline_json(&raw) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "callers",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, arg: Value<'js>| -> rquickjs::Result<Value<'js>> {
                    let raw = value_to_json_string(&ctx, arg)?;
                    match b.callers_json(&raw) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "slice",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>,
                      arg1: Value<'js>,
                      arg2: Opt<Value<'js>>,
                      arg3: Opt<Value<'js>>|
                      -> rquickjs::Result<Value<'js>> {
                    let val_as_usize = |v: &Value<'js>| -> Option<usize> {
                        if let Some(i) = v.as_int() {
                            usize::try_from(i).ok()
                        } else if let Some(f) = v.as_float() {
                            (f.is_finite()
                                && f >= 0.0
                                && f.fract() == 0.0
                                && f <= usize::MAX as f64)
                                .then_some(f as usize)
                        } else {
                            None
                        }
                    };
                    if arg1.is_object() {
                        let raw = value_to_json_string(&ctx, arg1)?;
                        let sr: olem_proto::SliceRequest = serde_json::from_str(&raw)
                            .map_err(|e| throw_js_error(&ctx, format!("invalid olem.slice object: {e}")))?;
                        let req = ExploreRequest {
                            read_slices: vec![sr],
                            ..Default::default()
                        };
                        return match b.explore_req(req) {
                            Ok(resp) => ctx.json_parse(resp.as_str()),
                            Err(e) => Err(throw_js_error(&ctx, e)),
                        };
                    }
                    let Some(s1) = arg1.as_string() else {
                        return Err(throw_js_error(
                            &ctx,
                            "olem.slice expects (path, startLine, endLine), (path, line, var?), ('path:start-end'), or ({path, start_line, end_line})",
                        ));
                    };
                    let path = s1.to_string()?;
                    let arg2_val = arg2
                        .0
                        .filter(|v| !v.is_undefined() && !v.is_null());
                    let arg3_val = arg3
                        .0
                        .filter(|v| !v.is_undefined() && !v.is_null());
                    let Some(v2) = arg2_val else {
                        let req = ExploreRequest {
                            read_files: vec![path],
                            ..Default::default()
                        };
                        return match b.explore_req(req) {
                            Ok(resp) => ctx.json_parse(resp.as_str()),
                            Err(e) => Err(throw_js_error(&ctx, e)),
                        };
                    };
                    let Some(line_or_start) = val_as_usize(&v2) else {
                        return Err(throw_js_error(
                            &ctx,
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
                            return match b.explore_req(req) {
                                Ok(resp) => ctx.json_parse(resp.as_str()),
                                Err(e) => Err(throw_js_error(&ctx, e)),
                            };
                        }
                        let Some(s3) = v3.as_string() else {
                            return Err(throw_js_error(
                                &ctx,
                                "olem.slice third argument must be an end line number or variable name string",
                            ));
                        };
                        let var_name = s3.to_string()?;
                        return match b.slice_json(&path, line_or_start, Some(var_name)) {
                            Ok(resp) => ctx.json_parse(resp.as_str()),
                            Err(e) => Err(throw_js_error(&ctx, e)),
                        };
                    }
                    match b.slice_json(&path, line_or_start, None) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "read",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, arg: Value<'js>| -> rquickjs::Result<Value<'js>> {
                    let read_files: Vec<String> = if let Some(s) = arg.as_string() {
                        vec![s.to_string()?]
                    } else {
                        let raw = value_to_json_string(&ctx, arg)?;
                        serde_json::from_str(&raw).map_err(|e| {
                            throw_js_error(&ctx, format!("olem.read expects a path string or array of paths: {e}"))
                        })?
                    };
                    let req = ExploreRequest {
                        read_files,
                        ..Default::default()
                    };
                    match b.explore_req(req) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "cochange",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, arg: Value<'js>| -> rquickjs::Result<Value<'js>> {
                    let raw = value_to_json_string(&ctx, arg)?;
                    match b.cochange_json(&raw) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
        let b = bridge.clone();
        olem.set(
            "querySpill",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>,
                      spill_id: String,
                      query: Opt<String>,
                      offset: Opt<usize>,
                      limit: Opt<usize>|
                      -> rquickjs::Result<Value<'js>> {
                    match b.query_spill_json(&spill_id, query.0, offset.0, limit.0) {
                        Ok(resp) => ctx.json_parse(resp.as_str()),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }

    // Env-gated test hooks for managed-quota and 650ms hard-SIGKILL verification (not exposed to normal scripts)
    if std::env::var("OLEM_SANDBOX_TEST_HOOKS").ok().as_deref() == Some("1") {
        let b = bridge.clone();
        olem.set(
            "retainNativeParse",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>,
                      source: String,
                      repeat_mb: Opt<usize>|
                      -> rquickjs::Result<usize> {
                    match b.retain_native_parse(&source, repeat_mb.0.unwrap_or(1)) {
                        Ok(n) => Ok(n),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
        olem.set(
            "__testNativeBlock",
            Function::new(ctx.clone(), move |ms: u64| -> rquickjs::Result<()> {
                std::thread::sleep(Duration::from_millis(ms));
                Ok(())
            })?,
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
    ctx.eval::<Function<'js>, _>(console_init.as_str())
}

/// Entrypoint for the hidden `olem __code-mode-worker` subprocess.
/// Reads 1 JSON line `WorkerEnvelope` from stdin, watches stdin EOF for supervisor-triggered
/// cooperative cancellation, executes in an isolated `Runtime::new_with_alloc`, and writes 1 JSON
/// line `CodeModeResponse` to stdout.
pub fn run_worker_stdio() -> Result<()> {
    let started = Instant::now();
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin);
    let envelope = match read_envelope(&mut reader) {
        Ok(envelope) => envelope,
        Err(error) => {
            let response =
                failure_response(started, CodeModeStatus::RuntimeError, &error.to_string());
            return write_worker_response(&response);
        }
    };

    // Pin worker CWD to `worktree_root` BEFORE entering OS sandbox so `std::env::current_dir()`
    // never hits `EPERM` when the parent process started from an unallowed `$HOME` directory.
    let _ = std::env::set_current_dir(&envelope.worktree_root);

    #[cfg(target_os = "macos")]
    if std::env::var("OLEM_DISABLE_WORKER_SANDBOX").ok().as_deref() != Some("1") {
        crate::supervisor::apply_macos_worker_seatbelt(
            &envelope.worktree_root,
            envelope.daemon_socket.as_deref(),
            envelope.db_path.as_deref(),
        );
    }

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
mod tests {
    use super::*;

    fn envelope(code: &str) -> WorkerEnvelope {
        WorkerEnvelope {
            worktree_root: PathBuf::from("."),
            daemon_socket: None,
            db_path: None,
            started_at_epoch_ms: None,
            remaining_coop_ms: None,
            request: CodeModeRequest {
                code: code.to_owned(),
                coop_timeout_ms: Some(3000),
                kill_timeout_ms: Some(3500),
                ..Default::default()
            },
        }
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
    fn olem_search_alias_works_for_string_and_object_queries() {
        let dir = std::env::temp_dir().join(format!(
            "olem-search-alias-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        std::fs::write(dir.join("demo.py"), "BONUS_RATE = 2\n").unwrap();
        let make = |code: &str| WorkerEnvelope {
            worktree_root: dir.clone(),
            daemon_socket: None,
            db_path: None,
            started_at_epoch_ms: None,
            remaining_coop_ms: None,
            request: CodeModeRequest {
                code: code.to_owned(),
                coop_timeout_ms: Some(15_000),
                kill_timeout_ms: Some(16_000),
                ..Default::default()
            },
        };
        let r1 = execute_worker_envelope(make("olem.search('BONUS_RATE')"), false, None);
        assert_eq!(r1.status, CodeModeStatus::Ok, "{r1:?}");
        assert!(r1.output.contains("demo.py"), "{}", r1.output);
        let r2 = execute_worker_envelope(
            make("return olem.search({ pattern: 'BONUS_RATE' });"),
            false,
            None,
        );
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
            let rq =
                execute_worker_envelope(make(&format!("return olem.search({q});")), false, None);
            assert_eq!(rq.status, CodeModeStatus::Ok, "failed for {q}: {rq:?}");
            assert!(
                rq.output.contains("brackets.txt"),
                "missing hit for {q}: {}",
                rq.output
            );
        }
        // Test hook `retainNativeParse` is hidden unless `OLEM_SANDBOX_TEST_HOOKS=1`
        let hook_type =
            execute_worker_envelope(make("typeof (olem as any).retainNativeParse"), false, None);
        assert_eq!(hook_type.output, "undefined");

        // `olem.outline` accepts both a single relative path string and an array of paths
        let out_str =
            execute_worker_envelope(make("return olem.outline('demo.py');"), false, None);
        assert_eq!(out_str.status, CodeModeStatus::Ok, "{out_str:?}");
        assert!(out_str.output.contains("demo.py"), "{}", out_str.output);
        let out_arr =
            execute_worker_envelope(make("return olem.outline(['demo.py']);"), false, None);
        assert_eq!(out_arr.status, CodeModeStatus::Ok, "{out_arr:?}");
        assert!(out_arr.output.contains("demo.py"), "{}", out_arr.output);
        let out_bad = execute_worker_envelope(make("return olem.outline(123);"), false, None);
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
        let sl_range = execute_worker_envelope(
            make("return olem.slice('demo.py', 1, 2);"),
            false,
            None,
        );
        assert_eq!(sl_range.status, CodeModeStatus::Ok, "{sl_range:?}");
        assert!(sl_range.output.contains("BONUS_RATE"), "{}", sl_range.output);

        let sl_spec = execute_worker_envelope(
            make("return olem.slice('demo.py:1-2');"),
            false,
            None,
        );
        assert_eq!(sl_spec.status, CodeModeStatus::Ok, "{sl_spec:?}");
        assert!(sl_spec.output.contains("BONUS_RATE"), "{}", sl_spec.output);

        let sl_read = execute_worker_envelope(
            make("return olem.read(['demo.py:1-2']);"),
            false,
            None,
        );
        assert_eq!(sl_read.status, CodeModeStatus::Ok, "{sl_read:?}");
        assert!(sl_read.output.contains("BONUS_RATE"), "{}", sl_read.output);

        let sl_back = execute_worker_envelope(
            make("return olem.slice('demo.py', 1, 'BONUS_RATE');"),
            false,
            None,
        );
        assert_eq!(sl_back.status, CodeModeStatus::Ok, "{sl_back:?}");

        let _ = std::fs::remove_dir_all(&dir);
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

        let r_ret = execute_worker_envelope(
            envelope("console.log('ignored'); return 99;"),
            false,
            None,
        );
        assert_eq!(r_ret.status, CodeModeStatus::Ok, "{r_ret:?}");
        assert_eq!(r_ret.output, "99");

        let r_undef = execute_worker_envelope(envelope("let x = 1;"), false, None);
        assert_eq!(r_undef.status, CodeModeStatus::Ok, "{r_undef:?}");
        assert_eq!(r_undef.output, "undefined");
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
