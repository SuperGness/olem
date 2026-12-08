use anyhow::{Context as AnyhowContext, Result};
use olem_graph::{
    ImpactInput, analyze_impact, backward_slice, compute_cochanges,
    execute_explore_indexed_cancellable, extract_outline, index_rust_worktree,
    index_typescript_worktree, is_sensitive_path,
};
use olem_proto::{
    CodeModeRequest, CodeModeResponse, CodeModeStatus, DaemonRequest, DaemonResponse, DecodedFile,
    ExploreQuery, ExploreRequest, GrammarId, ImpactRequest, discover_repo, send_daemon_sync,
};
use parking_lot::Mutex;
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
    DEFAULT_JS_QUOTA_BYTES, DEFAULT_MANAGED_QUOTA_BYTES, EnterFallibleAlloc, JsQuotaCounters,
    QuotaRustAllocator, arm_managed_quota, current_process_rss_bytes, disarm_managed_quota,
    managed_heap_current, managed_heap_limit, managed_heap_peak, managed_is_armed,
    mark_managed_tripped,
};
use crate::transpile::transpile_typescript;

pub const DEFAULT_COOP_TIMEOUT_MS: u64 = 500;
pub const DEFAULT_KILL_TIMEOUT_MS: u64 = 650;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 6 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerEnvelope {
    pub worktree_root: PathBuf,
    #[serde(default)]
    pub daemon_socket: Option<PathBuf>,
    #[serde(default)]
    pub db_path: Option<PathBuf>,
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
    /// Fallback native byte counter used when `ManagedTrackingAllocator` is not the active global allocator (e.g. direct unit tests).
    native_retained_bytes: Arc<AtomicUsize>,
    counters: Arc<JsQuotaCounters>,
}

impl SdkBridge {
    fn bump_call(&self) {
        self.sdk_calls.fetch_add(1, Ordering::Relaxed);
    }

    fn remaining_timeout(&self) -> Duration {
        let now = Instant::now();
        if now >= self.deadline {
            Duration::from_millis(5)
        } else {
            self.deadline
                .duration_since(now)
                .max(Duration::from_millis(5))
        }
    }

    fn send_daemon(&self, req: &DaemonRequest) -> Result<DaemonResponse> {
        let Some(ref sock) = self.daemon_socket else {
            anyhow::bail!("no daemon socket configured");
        };
        send_daemon_sync(sock, req, self.remaining_timeout())
    }

    fn explore_json(&self, req_json: &str) -> Result<String> {
        self.bump_call();
        let mut req: ExploreRequest = serde_json::from_str(req_json)
            .context("olem.explore expects a valid ExploreRequest JSON/object")?;
        req.worktree_root = Some(self.worktree_root.clone());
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
                let abs = canon_root.join(&rel);
                let Ok(canon_abs) = fs::canonicalize(&abs) else {
                    continue;
                };
                if !canon_abs.starts_with(&canon_root) || is_sensitive_path(&canon_abs) {
                    continue;
                }
                if let Ok(bytes) = fs::read(&canon_abs) {
                    let dec = DecodedFile::from_bytes(&bytes);
                    outlines.push(extract_outline(
                        &rel,
                        GrammarId::from_path(&canon_abs),
                        &dec.text,
                    ));
                }
            }
            resp.results
                .push(olem_proto::ExploreResultItem::Outlines { outlines });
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
        let raw = serde_json::to_string(&req)?;
        self.explore_json(&raw)
    }

    fn outline_json(&self, paths_json: &str) -> Result<String> {
        let paths: Vec<String> = serde_json::from_str(paths_json)
            .context("olem.outline expects an array of relative file paths")?;
        let req = ExploreRequest {
            worktree_root: Some(self.worktree_root.clone()),
            outline_paths: paths,
            ..Default::default()
        };
        let raw = serde_json::to_string(&req)?;
        self.explore_json(&raw)
    }

    fn callers_json(&self, arg_json: &str) -> Result<String> {
        self.bump_call();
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
        if let Ok(rs) = index_rust_worktree(&self.worktree_root, &wt.worktree_id)
            && (!rs.edges.is_empty() || !rs.exports.is_empty())
        {
            snaps.push(rs);
        }
        if let Ok(ts) = index_typescript_worktree(&self.worktree_root, &wt.worktree_id)
            && (!ts.edges.is_empty() || !ts.exports.is_empty())
        {
            snaps.push(ts);
        }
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
        self.bump_call();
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
        let text = DecodedFile::from_bytes(&bytes).text;
        let grammar = GrammarId::from_path(&canon_abs);
        let mut sl = backward_slice(path, grammar, &text, line, var.as_deref())?;
        redact_slice_lines(&mut sl);
        Ok(serde_json::to_string(&sl)?)
    }

    fn cochange_json(&self, paths_json: &str) -> Result<String> {
        self.bump_call();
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
        self.bump_call();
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
        self.bump_call();
        // Actually run a native Tree-sitter parse so real native parser work executes
        let _ = olem_graph::parse_tree(GrammarId::TypeScript, source);
        let chunk_bytes = 1024 * 1024usize;
        let mut guard = self.retained_native.lock();
        let limit = if managed_is_armed() {
            managed_heap_limit()
        } else {
            self.counters.managed_limit
        };

        for _ in 0..repeat_mb.max(1) {
            let current_total = if managed_is_armed() {
                managed_heap_current()
            } else {
                self.counters
                    .js_current_bytes()
                    .saturating_add(self.native_retained_bytes.load(Ordering::Relaxed))
            };
            if current_total.saturating_add(chunk_bytes) > limit {
                self.counters.managed_tripped.store(true, Ordering::Release);
                mark_managed_tripped();
                anyhow::bail!(
                    "OLEM_MANAGED_QUOTA_EXCEEDED: combined JS + native managed heap exceeded {limit} bytes"
                );
            }
            let mut buf = Vec::<u8>::new();
            {
                let _fallible = EnterFallibleAlloc::new();
                if buf.try_reserve_exact(chunk_bytes).is_err() {
                    self.counters.managed_tripped.store(true, Ordering::Release);
                    mark_managed_tripped();
                    anyhow::bail!(
                        "OLEM_MANAGED_QUOTA_EXCEEDED: fallible native allocation rejected at {limit} bytes"
                    );
                }
            }
            let src_b = source.as_bytes();
            let fill = if src_b.is_empty() { 0x5Au8 } else { src_b[0] };
            buf.resize(chunk_bytes, fill);
            self.native_retained_bytes
                .fetch_add(chunk_bytes, Ordering::Relaxed);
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
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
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

fn json_string_to_value<'js>(ctx: &Ctx<'js>, raw: &str) -> rquickjs::Result<Value<'js>> {
    ctx.json_parse(raw)
}

fn throw_js_error<'js>(ctx: &Ctx<'js>, msg: impl std::fmt::Display) -> JsError {
    ctx.throw(
        rquickjs::String::from_str(ctx.clone(), &msg.to_string())
            .map(|s| s.into_value())
            .unwrap_or_else(|_| Value::new_undefined(ctx.clone())),
    )
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (s[..cut].to_string(), true)
}

/// Runs one isolated Code Mode execution inside the current process.
/// When called from `olem __code-mode-worker`, `arm_global_allocator` should be `true` so
/// `ManagedTrackingAllocator` tracks both QuickJS (`RustAllocator`) and native Rust allocations.
pub fn execute_worker_envelope(
    envelope: WorkerEnvelope,
    arm_global_allocator: bool,
    external_cancel: Option<Arc<AtomicBool>>,
) -> CodeModeResponse {
    let started = Instant::now();
    let req = &envelope.request;
    let js_quota = req.js_quota_bytes.unwrap_or(DEFAULT_JS_QUOTA_BYTES);
    let managed_quota = req
        .managed_quota_bytes
        .unwrap_or(DEFAULT_MANAGED_QUOTA_BYTES)
        .max(js_quota);
    let coop_timeout_ms = req.coop_timeout_ms.unwrap_or(DEFAULT_COOP_TIMEOUT_MS);
    let max_output_bytes = req.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);

    // 1. Transpile TypeScript -> ES2022 JS via Oxc BEFORE arming JS execution runtime
    let js_code = match transpile_typescript(&req.code) {
        Ok(js) => js,
        Err(e) => {
            return CodeModeResponse {
                status: CodeModeStatus::TranspileError,
                output: String::new(),
                truncated: false,
                js_heap_peak_bytes: 0,
                managed_heap_peak_bytes: 0,
                rss_bytes: current_process_rss_bytes(),
                duration_ms: started.elapsed().as_millis() as u64,
                sdk_calls: 0,
                error: Some(e.to_string()),
            };
        }
    };

    if arm_global_allocator {
        arm_managed_quota(managed_quota);
    }

    let counters = JsQuotaCounters::new(js_quota, managed_quota);
    let cancel_flag = external_cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let eval_armed = Arc::new(AtomicBool::new(false));
    let coop_triggered = Arc::new(AtomicBool::new(false));
    let sdk_calls = Arc::new(AtomicUsize::new(0));
    let retained_native = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let native_retained_bytes = Arc::new(AtomicUsize::new(0));
    let coop_deadline = started + Duration::from_millis(coop_timeout_ms);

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
                            native_retained_bytes: Arc::clone(&native_retained_bytes),
                            counters: Arc::clone(&counters),
                        };

                        ctx.with(|ctx| {
                            // Bind strictly read-only `globalThis.olem` SDK before arming interrupt handler
                            if let Err(e) = install_readonly_sdk(&ctx, &bridge) {
                                return (
                                    CodeModeStatus::RuntimeError,
                                    String::new(),
                                    false,
                                    Some(format!("failed to install olem SDK: {e}")),
                                );
                            }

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

                            eval_armed.store(true, Ordering::Release);
                            let eval_res = ctx.eval::<Value<'_>, _>(js_code.as_str());
                            eval_armed.store(false, Ordering::Release);

                            match eval_res {
                                Ok(val) => {
                                    let serialized = if val.is_undefined() {
                                        "undefined".to_string()
                                    } else if let Some(s) = val.as_string() {
                                        s.to_string().unwrap_or_default()
                                    } else {
                                        match ctx.json_stringify(val) {
                                            Ok(Some(js_s)) => js_s.to_string().unwrap_or_default(),
                                            Ok(None) => "null".to_string(),
                                            Err(_) => String::new(),
                                        }
                                    };
                                    let (out, trunc) = truncate_utf8(&serialized, max_output_bytes);
                                    (CodeModeStatus::Ok, out, trunc, None)
                                }
                                Err(err) => {
                                    let caught = ctx.catch();
                                    let err_msg = caught
                                        .as_exception()
                                        .and_then(|ex| ex.message())
                                        .or_else(|| {
                                            caught.as_string().and_then(|s| s.to_string().ok())
                                        })
                                        .unwrap_or_else(|| err.to_string());

                                    let status = if counters.is_managed_tripped()
                                        || err_msg.contains("OLEM_MANAGED_QUOTA_EXCEEDED")
                                    {
                                        CodeModeStatus::ManagedQuotaExceeded
                                    } else if counters.is_js_tripped() {
                                        CodeModeStatus::JsQuotaExceeded
                                    } else if coop_triggered.load(Ordering::Acquire)
                                        || err_msg.to_ascii_lowercase().contains("interrupted")
                                    {
                                        CodeModeStatus::TimedOutCooperative
                                    } else {
                                        CodeModeStatus::RuntimeError
                                    };
                                    (status, String::new(), false, Some(err_msg))
                                }
                            }
                        })
                    }
                }
            }
        }
    };

    // Sample peak metrics and OS RSS BEFORE releasing buffers, then free & disarm so JSON serialization succeeds cleanly!
    let js_heap_peak_bytes = counters.js_peak_bytes();
    let managed_heap_peak_bytes = if arm_global_allocator {
        managed_heap_peak().max(js_heap_peak_bytes)
    } else {
        js_heap_peak_bytes.saturating_add(native_retained_bytes.load(Ordering::Relaxed))
    };
    let rss_bytes = current_process_rss_bytes();

    retained_native.lock().clear();
    if arm_global_allocator {
        disarm_managed_quota();
    }

    CodeModeResponse {
        status,
        output,
        truncated,
        js_heap_peak_bytes,
        managed_heap_peak_bytes,
        rss_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        sdk_calls: sdk_calls.load(Ordering::Relaxed),
        error,
    }
}

fn install_readonly_sdk<'js>(ctx: &Ctx<'js>, bridge: &SdkBridge) -> rquickjs::Result<()> {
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
                        Ok(resp) => json_string_to_value(&ctx, &resp),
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
                        Ok(resp) => json_string_to_value(&ctx, &resp),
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
                        Ok(resp) => json_string_to_value(&ctx, &resp),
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
                        Ok(resp) => json_string_to_value(&ctx, &resp),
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
                      path: String,
                      line: usize,
                      var: Opt<String>|
                      -> rquickjs::Result<Value<'js>> {
                    match b.slice_json(&path, line, var.0) {
                        Ok(resp) => json_string_to_value(&ctx, &resp),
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
                        Ok(resp) => json_string_to_value(&ctx, &resp),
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
                        Ok(resp) => json_string_to_value(&ctx, &resp),
                        Err(e) => Err(throw_js_error(&ctx, e)),
                    }
                },
            )?,
        )?;
    }
    {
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
    }

    // Env-gated test hook to simulate a non-cooperative native stall for 650ms SIGKILL verification
    if std::env::var("OLEM_SANDBOX_TEST_HOOKS").ok().as_deref() == Some("1") {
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
    Ok(())
}

/// Entrypoint for the hidden `olem __code-mode-worker` subprocess.
/// Reads 1 JSON line `WorkerEnvelope` from stdin, watches stdin EOF for supervisor-triggered
/// cooperative cancellation, executes in an isolated `Runtime::new_with_alloc`, and writes 1 JSON
/// line `CodeModeResponse` to stdout.
pub fn run_worker_stdio() -> Result<()> {
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line)?;
    if n == 0 || first_line.trim().is_empty() {
        anyhow::bail!("empty worker envelope on stdin");
    }
    let envelope: WorkerEnvelope =
        serde_json::from_str(first_line.trim()).context("invalid WorkerEnvelope JSON on stdin")?;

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

    let resp = execute_worker_envelope(envelope, true, Some(cancel_flag));
    let mut stdout = std::io::stdout().lock();
    let encoded = serde_json::to_string(&resp)?;
    stdout.write_all(encoded.as_bytes())?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}
