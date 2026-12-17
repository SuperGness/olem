use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::backward_slice;
use olem_proto::{
    DapFrameView, DapVariable, DiagnosticSource, FailureDiagnosticSnapshot, GrammarId,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
    BufReader as AsyncBufReader,
};

pub const MAX_DAP_FRAMES: usize = 5;
pub const MAX_DAP_VAR_DEPTH: usize = 2;
pub const MAX_SNAPSHOT_BYTES: usize = 1_536;
const DAP_SESSION_TIMEOUT: Duration = Duration::from_secs(4);
const BACKTRACE_TIMEOUT: Duration = Duration::from_secs(3);
const DAP_PROBE_MAX_EXECUTABLES: usize = 8;
const DAP_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct DapAdapterSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub label: String,
}

#[derive(Debug, Clone)]
pub enum DapProbeOutcome {
    Available(DapAdapterSpec),
    Unavailable(String),
}

/// Probes whether a safe, non-blocking DAP adapter is available in the current environment.
///
/// Order:
/// 1. `OLEM_DISABLE_DAP=1` -> immediate fallback.
/// 2. `OLEM_DAP_ADAPTER_BIN` (+ optional `OLEM_DAP_ADAPTER_ARGS`) -> explicit adapter.
/// 3. On macOS, verify cached `DevToolsSecurity -status` reports `"enabled"` before touching `lldb-dap`.
/// 4. Search `PATH` and CommandLineTools for `lldb-dap`, `lldb-vscode`, or `codelldb`.
pub fn probe_dap_adapter() -> DapProbeOutcome {
    if std::env::var("OLEM_DISABLE_DAP")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return DapProbeOutcome::Unavailable("DAP disabled via OLEM_DISABLE_DAP".to_string());
    }

    if let Ok(explicit) = std::env::var("OLEM_DAP_ADAPTER_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.exists() {
                let args: Vec<String> = std::env::var("OLEM_DAP_ADAPTER_ARGS")
                    .ok()
                    .map(|raw| raw.split_whitespace().map(String::from).collect())
                    .unwrap_or_default();
                let label = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("custom-dap")
                    .to_string();
                return DapProbeOutcome::Available(DapAdapterSpec {
                    program: p,
                    args,
                    label,
                });
            }
            return DapProbeOutcome::Unavailable(format!(
                "OLEM_DAP_ADAPTER_BIN does not exist: {}",
                p.display()
            ));
        }
    }

    if macos_developer_mode_enabled() == Some(false) {
        return DapProbeOutcome::Unavailable(
            "macOS DevToolsSecurity developer mode is disabled; falling back to backtrace + static slice"
                .to_string(),
        );
    }

    let candidates: &[&str] = &[
        "lldb-dap",
        "lldb-vscode",
        "codelldb",
        #[cfg(target_os = "macos")]
        "/Library/Developer/CommandLineTools/usr/bin/lldb-dap",
    ];
    for &cand in candidates {
        if let Some(found) = resolve_executable(cand) {
            let label = found
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(cand)
                .to_string();
            return DapProbeOutcome::Available(DapAdapterSpec {
                program: found,
                args: Vec::new(),
                label,
            });
        }
    }

    DapProbeOutcome::Unavailable(
        "no DAP adapter (lldb-dap/lldb-vscode/codelldb) available in environment".to_string(),
    )
}

#[cfg(any(target_os = "macos", test))]
const DEVTOOLS_DISABLED_RECHECK: Duration = Duration::from_secs(60);

#[cfg(any(target_os = "macos", test))]
fn devtools_cache_is_valid(enabled: bool, age: Duration) -> bool {
    enabled || age < DEVTOOLS_DISABLED_RECHECK
}

/// Reports whether macOS developer mode (`DevToolsSecurity -status`) is enabled; `None` off macOS.
/// An enabled result is cached for the process lifetime, a disabled one for 60 seconds.
pub fn macos_developer_mode_enabled() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        use std::time::Instant;
        static CACHE: std::sync::Mutex<Option<(Instant, bool)>> = std::sync::Mutex::new(None);
        let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, enabled)) = *guard
            && devtools_cache_is_valid(enabled, at.elapsed())
        {
            return Some(enabled);
        }
        let enabled = std::process::Command::new("DevToolsSecurity")
            .arg("-status")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| {
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )
                .to_ascii_lowercase()
                .contains("enabled")
            });
        *guard = Some((Instant::now(), enabled));
        Some(enabled)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn resolve_executable(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }
    #[cfg(windows)]
    {
        olem_proto::resolve_windows_command_program(name, Path::new("."))
    }
    #[cfg(not(windows))]
    {
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }
}

pub(crate) async fn capture_failure_diagnostic(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    toolchain: &str,
    combined_raw: &str,
    executed_targets: &[String],
) -> FailureDiagnosticSnapshot {
    // Only probe native Rust DAP adapters for cargo toolchains (or explicit mock adapter overrides).
    let probe = if toolchain == "cargo"
        || std::env::var("OLEM_DAP_ADAPTER_BIN")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    {
        probe_dap_adapter()
    } else {
        DapProbeOutcome::Unavailable(format!(
            "DAP capture not configured for toolchain '{toolchain}'; using backtrace + static slice"
        ))
    };
    capture_failure_diagnostic_with_probe(
        sandbox_spec,
        snap_path,
        canon_target_dir,
        toolchain,
        combined_raw,
        executed_targets,
        probe,
        DAP_SESSION_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn capture_failure_diagnostic_with_probe(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    toolchain: &str,
    combined_raw: &str,
    executed_targets: &[String],
    probe: DapProbeOutcome,
    session_timeout: Duration,
) -> FailureDiagnosticSnapshot {
    let failed_test = extract_failed_test_name(toolchain, combined_raw);

    let fallback_reason = match probe {
        DapProbeOutcome::Available(spec) => {
            let program_to_debug = resolve_debug_program(
                sandbox_spec,
                snap_path,
                canon_target_dir,
                toolchain,
                &spec,
                failed_test.as_deref(),
                executed_targets,
            )
            .await;

            let capture = if let Some(prog) = program_to_debug.as_deref() {
                run_dap_subprocess(
                    sandbox_spec,
                    &spec,
                    snap_path,
                    canon_target_dir,
                    prog,
                    failed_test.as_deref(),
                    session_timeout,
                )
                .await
            } else {
                Err(anyhow::anyhow!(
                    "no unambiguous test artifact in the original plan"
                ))
            };
            match capture {
                Ok(mut snap) if !snap.frames.is_empty() => {
                    if snap.source_slice.is_empty()
                        && let Some((f, l)) = snap
                            .frames
                            .first()
                            .and_then(|fr| fr.file.as_deref().zip(fr.line))
                    {
                        let (slice_lines, extra_redactions, meta) =
                            extract_redacted_source_slice(snap_path, f, l);
                        snap.source_slice = slice_lines;
                        if let Some(m) = meta {
                            snap.source_file = Some(m.file);
                            snap.source_start_line = Some(m.start_line);
                            snap.source_end_line = Some(m.end_line);
                            snap.source_total_lines = Some(m.total_lines);
                            snap.source_rev = Some(m.rev);
                        }
                        snap.redacted_fields += extra_redactions;
                    }
                    compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
                    return snap;
                }
                Ok(_) => {
                    "DAP adapter produced 0 stack frames; fell back to backtrace + static slice"
                        .to_string()
                }
                Err(e) => format!(
                    "DAP capture failed ({}); fell back to backtrace + static slice",
                    truncate_str(&redact_secrets(&e.to_string()).0, 120)
                ),
            }
        }
        DapProbeOutcome::Unavailable(reason) => reason,
    };

    capture_via_backtrace_and_slice(
        sandbox_spec,
        snap_path,
        canon_target_dir,
        toolchain,
        combined_raw,
        failed_test,
        Some(fallback_reason),
        executed_targets,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn capture_via_backtrace_and_slice(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    toolchain: &str,
    combined_raw: &str,
    failed_test: Option<String>,
    fallback_reason: Option<String>,
    executed_targets: &[String],
) -> FailureDiagnosticSnapshot {
    let mut diagnostic_text = combined_raw.to_string();

    if toolchain == "cargo"
        && !combined_raw.contains("stack backtrace:")
        && let Some(original) = executed_targets.last()
        && let Some(test_name) = failed_test.as_deref()
        && let Some(cmd_str) = cargo_single_test_command(original, test_name)
    {
        let mut spec = sandbox_spec.clone();
        spec.client_env.insert("RUST_BACKTRACE".into(), "1".into());
        if let Ok(out) = crate::execute_command_with_limits(
            &spec,
            &cmd_str,
            snap_path,
            canon_target_dir,
            BACKTRACE_TIMEOUT,
        )
        .await
        {
            diagnostic_text.push('\n');
            diagnostic_text.push_str(&String::from_utf8_lossy(&out.stdout));
            diagnostic_text.push('\n');
            diagnostic_text.push_str(&String::from_utf8_lossy(&out.stderr));
        }
    }

    let mut redacted_fields = 0usize;
    let (reason, n) = redact_secrets(&extract_failure_reason(&diagnostic_text));
    redacted_fields += n;

    let mut frames = parse_backtrace_frames(&diagnostic_text, snap_path);
    for fr in &mut frames {
        let (clean, n) = redact_secrets(&fr.function);
        fr.function = clean;
        redacted_fields += n;
    }
    frames.truncate(MAX_DAP_FRAMES);

    let (source_slice, source_meta) =
        match frames.iter().find_map(|fr| fr.file.as_deref().zip(fr.line)) {
            Some((file, line)) => {
                let (lines, n, meta) = extract_redacted_source_slice(snap_path, file, line);
                redacted_fields += n;
                (lines, meta)
            }
            None => (Vec::new(), None),
        };
    let failed_test = failed_test.map(|t| {
        let (ct, n) = redact_secrets(&t);
        redacted_fields += n;
        ct
    });
    let fallback_reason = fallback_reason.map(|r| {
        let (cr, n) = redact_secrets(&r);
        redacted_fields += n;
        cr
    });

    let mut snap = FailureDiagnosticSnapshot {
        diagnostic_source: DiagnosticSource::FallbackBacktraceSlice,
        adapter: None,
        fallback_reason,
        failed_test,
        reason,
        frames,
        source_slice,
        source_file: source_meta.as_ref().map(|m| m.file.clone()),
        source_start_line: source_meta.as_ref().map(|m| m.start_line),
        source_end_line: source_meta.as_ref().map(|m| m.end_line),
        source_total_lines: source_meta.as_ref().map(|m| m.total_lines),
        source_rev: source_meta.map(|m| m.rev),
        redacted_fields,
        serialized_bytes: 0,
        truncated: false,
    };
    compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
    snap
}

async fn resolve_debug_program(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    toolchain: &str,
    spec: &DapAdapterSpec,
    failed_test: Option<&str>,
    executed_targets: &[String],
) -> Option<String> {
    if spec.args.iter().any(|a| a == "__mock-dap-adapter") {
        return Some(failed_test.unwrap_or("mock_test_bin").to_string());
    }
    if toolchain != "cargo" {
        return None;
    }
    let failed_test = failed_test?;
    let original = executed_targets.last()?;
    let build_cmd = cargo_diagnostic_build_command(original)?;
    let output = crate::execute_command_with_limits(
        sandbox_spec,
        &build_cmd,
        snap_path,
        canon_target_dir,
        BACKTRACE_TIMEOUT,
    )
    .await
    .ok()?;
    if !output.passed {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut executables = Vec::new();
    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line)
            && v.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
            && v.get("profile")
                .and_then(|p| p.get("test"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && let Some(exe) = v.get("executable").and_then(Value::as_str)
        {
            executables.push(exe.to_string());
        }
    }
    executables.sort();
    executables.dedup();
    if executables.len() <= 1 {
        return executables.pop();
    }
    let expected_line = format!("{failed_test}: test");
    for exe in executables.into_iter().take(DAP_PROBE_MAX_EXECUTABLES) {
        let probe_cmd = format!(
            "{} {} --exact --list --format=terse",
            quote_shell_arg(&exe),
            quote_shell_arg(failed_test),
        );
        if let Ok(out) = crate::execute_command_with_limits(
            sandbox_spec,
            &probe_cmd,
            snap_path,
            canon_target_dir,
            DAP_PROBE_TIMEOUT,
        )
        .await
            && out.passed
            && String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|l| l.trim() == expected_line)
        {
            return Some(exe);
        }
    }
    None
}

async fn run_dap_subprocess(
    sandbox_spec: &crate::SandboxSpec,
    spec: &DapAdapterSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    program: &str,
    failed_test: Option<&str>,
    session_timeout: Duration,
) -> Result<FailureDiagnosticSnapshot> {
    let mut cmd =
        crate::build_sandboxed_argv_command(sandbox_spec, spec.program.as_os_str(), &spec.args);
    crate::apply_spec_env(&mut cmd, sandbox_spec, canon_target_dir);
    cmd.current_dir(snap_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn DAP adapter {}", spec.program.display()))?;
    let mut tree_guard =
        crate::VerifyProcessGuard::new(&child, olem_proto::JobQuotaLimits::default());
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("DAP adapter stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("DAP adapter stdout unavailable"))?;

    let test_args: Vec<String> = match failed_test {
        Some(t) => vec![
            t.to_string(),
            "--exact".to_string(),
            "--nocapture".to_string(),
        ],
        None => Vec::new(),
    };
    let res = tokio::time::timeout(
        session_timeout,
        run_dap_protocol(
            stdin,
            stdout,
            &spec.label,
            program,
            &test_args,
            snap_path,
            failed_test,
        ),
    )
    .await;

    tree_guard.inner.kill_tree();
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
    tree_guard.disarm();

    match res {
        Ok(inner) => inner,
        Err(_) => anyhow::bail!(
            "DAP session timed out after {}ms",
            session_timeout.as_millis()
        ),
    }
}

/// Executes a bounded DAP JSON-RPC session (`<= 5` frames, depth `<= 2`, `<= 1.5 KB`, redacted).
pub async fn run_dap_protocol<W, R>(
    mut writer: W,
    reader: R,
    adapter_label: &str,
    program: &str,
    test_args: &[String],
    snap_path: &Path,
    failed_test: Option<&str>,
) -> Result<FailureDiagnosticSnapshot>
where
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
{
    let mut buf_reader = AsyncBufReader::new(reader);
    let mut seq = 0u64;
    let mut next_seq = || {
        seq += 1;
        seq
    };
    let mut pending_events: Vec<Value> = Vec::new();

    // 1. initialize
    let init_seq = next_seq();
    write_dap_message(&mut writer, &json!({
        "seq": init_seq, "type": "request", "command": "initialize",
        "arguments": { "clientID": "olem", "adapterID": "olem-dap", "linesStartAt1": true, "columnsStartAt1": true, "pathFormat": "path" }
    })).await?;
    ensure_dap_success(
        &read_dap_response(&mut buf_reader, init_seq, &mut pending_events).await?,
        "initialize",
    )?;

    // 2. launch
    let launch_seq = next_seq();
    write_dap_message(&mut writer, &json!({
        "seq": launch_seq, "type": "request", "command": "launch",
        "arguments": { "program": program, "args": test_args, "cwd": snap_path.to_string_lossy(), "stopOnEntry": false }
    })).await?;
    ensure_dap_success(
        &read_dap_response(&mut buf_reader, launch_seq, &mut pending_events).await?,
        "launch",
    )?;

    // 3. setExceptionBreakpoints + 4. configurationDone
    let exc_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": exc_seq, "type": "request", "command": "setExceptionBreakpoints",
            "arguments": { "filters": ["rust_panic", "all"] }
        }),
    )
    .await?;
    let _ = read_dap_response(&mut buf_reader, exc_seq, &mut pending_events).await;

    let cfg_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": cfg_seq, "type": "request", "command": "configurationDone", "arguments": {}
        }),
    )
    .await?;
    let _ = read_dap_response(&mut buf_reader, cfg_seq, &mut pending_events).await;

    // 5. Wait for `stopped` event
    let stopped = wait_for_stopped_event(&mut buf_reader, &mut pending_events).await?;
    let thread_id = stopped
        .pointer("/body/threadId")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let raw_reason = stopped
        .pointer("/body/description")
        .or_else(|| stopped.pointer("/body/text"))
        .or_else(|| stopped.pointer("/body/reason"))
        .and_then(Value::as_str)
        .unwrap_or("exception");
    let (clean_reason, mut redacted_fields) = redact_secrets(raw_reason);

    // 6. stackTrace (capped at MAX_DAP_FRAMES) + locals for top 2 frames
    let st_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": st_seq, "type": "request", "command": "stackTrace",
            "arguments": { "threadId": thread_id, "startFrame": 0, "levels": MAX_DAP_FRAMES }
        }),
    )
    .await?;
    let st_resp = read_dap_response(&mut buf_reader, st_seq, &mut pending_events).await?;
    ensure_dap_success(&st_resp, "stackTrace")?;

    let raw_frames = st_resp
        .pointer("/body/stackFrames")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut frames = Vec::new();
    for (idx, rf) in raw_frames.into_iter().take(MAX_DAP_FRAMES).enumerate() {
        let frame_id = rf.get("id").and_then(Value::as_i64).unwrap_or(0);
        let (fn_name, fn_red) = redact_secrets(
            rf.get("name")
                .and_then(Value::as_str)
                .unwrap_or("<unknown>"),
        );
        redacted_fields += fn_red;
        let file = rf
            .pointer("/source/path")
            .or_else(|| rf.pointer("/source/name"))
            .and_then(Value::as_str)
            .map(|p| normalize_frame_path(p, snap_path));
        let line = rf
            .get("line")
            .and_then(Value::as_u64)
            .filter(|&l| l > 0)
            .map(|l| l as usize);

        let mut locals = Vec::new();
        if idx < 2 && frame_id > 0 {
            let scopes_seq = next_seq();
            write_dap_message(&mut writer, &json!({
                "seq": scopes_seq, "type": "request", "command": "scopes", "arguments": { "frameId": frame_id }
            })).await?;
            if let Ok(scopes_resp) =
                read_dap_response(&mut buf_reader, scopes_seq, &mut pending_events).await
            {
                let scopes = scopes_resp
                    .pointer("/body/scopes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let chosen_ref = scopes
                    .iter()
                    .find(|s| {
                        s.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| n.eq_ignore_ascii_case("locals"))
                    })
                    .or_else(|| {
                        scopes
                            .iter()
                            .find(|s| !s.get("expensive").and_then(Value::as_bool).unwrap_or(false))
                    })
                    .and_then(|s| s.get("variablesReference"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if chosen_ref > 0 {
                    locals = fetch_dap_variables(
                        &mut writer,
                        &mut buf_reader,
                        &mut next_seq,
                        &mut pending_events,
                        chosen_ref,
                        0,
                        &mut redacted_fields,
                    )
                    .await;
                }
            }
        }
        frames.push(DapFrameView {
            function: fn_name,
            file,
            line,
            locals,
        });
    }

    // 7. disconnect
    let disc_seq = next_seq();
    let _ = write_dap_message(&mut writer, &json!({
        "seq": disc_seq, "type": "request", "command": "disconnect", "arguments": { "terminateDebuggee": true }
    })).await;

    let mut snap = FailureDiagnosticSnapshot {
        diagnostic_source: DiagnosticSource::DapSnapshot,
        adapter: Some(adapter_label.to_string()),
        fallback_reason: None,
        failed_test: failed_test.map(|s| redact_secrets(s).0),
        reason: clean_reason,
        frames,
        source_slice: Vec::new(),
        source_file: None,
        source_start_line: None,
        source_end_line: None,
        source_total_lines: None,
        source_rev: None,
        redacted_fields,
        serialized_bytes: 0,
        truncated: false,
    };
    compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
    Ok(snap)
}

#[allow(clippy::too_many_arguments)]
fn fetch_dap_variables<'a, W, R, F>(
    writer: &'a mut W,
    buf_reader: &'a mut AsyncBufReader<R>,
    next_seq: &'a mut F,
    pending_events: &'a mut Vec<Value>,
    var_ref: i64,
    depth: usize,
    redacted_fields: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DapVariable>> + Send + 'a>>
where
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
    F: FnMut() -> u64 + Send,
{
    Box::pin(async move {
        if depth > MAX_DAP_VAR_DEPTH || var_ref <= 0 {
            return Vec::new();
        }
        let max_items = match depth {
            0 => 8,
            1 => 6,
            _ => 4,
        };
        let req_seq = next_seq();
        if write_dap_message(
            writer,
            &json!({
                "seq": req_seq, "type": "request", "command": "variables",
                "arguments": { "variablesReference": var_ref, "count": max_items }
            }),
        )
        .await
        .is_err()
        {
            return Vec::new();
        }
        let Ok(resp) = read_dap_response(buf_reader, req_seq, pending_events).await else {
            return Vec::new();
        };
        let raw_vars = resp
            .pointer("/body/variables")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for rv in raw_vars.into_iter().take(max_items) {
            let name = rv
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("<var>")
                .to_string();
            let raw_val = rv
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let var_type = rv
                .get("type")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| truncate_str(s, 32));
            let child_ref = rv
                .get("variablesReference")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if is_sensitive_variable_name(&name) {
                *redacted_fields += 1;
                out.push(DapVariable {
                    name,
                    value: "[REDACTED]".into(),
                    var_type,
                    redacted: true,
                    children: Vec::new(),
                });
                continue;
            }
            let (clean_val, n_red) = redact_secrets(&raw_val);
            let is_redacted = n_red > 0;
            *redacted_fields += n_red;
            let children = if depth < MAX_DAP_VAR_DEPTH && child_ref > 0 && !is_redacted {
                fetch_dap_variables(
                    writer,
                    buf_reader,
                    next_seq,
                    pending_events,
                    child_ref,
                    depth + 1,
                    redacted_fields,
                )
                .await
            } else {
                Vec::new()
            };
            out.push(DapVariable {
                name,
                value: truncate_str(&clean_val, 80),
                var_type,
                redacted: is_redacted,
                children,
            });
        }
        out
    })
}

async fn write_dap_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_dap_message<R: AsyncRead + Unpin>(reader: &mut AsyncBufReader<R>) -> Result<Value> {
    let mut content_len: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            anyhow::bail!("unexpected EOF while reading DAP header");
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if content_len.is_some() {
                break;
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("Content-Length")
        {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let len = content_len.ok_or_else(|| anyhow::anyhow!("missing Content-Length in DAP header"))?;
    anyhow::ensure!(
        len <= 4 * 1024 * 1024,
        "DAP message exceeds 4MB safety limit ({len} bytes)"
    );
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

async fn read_dap_response<R: AsyncRead + Unpin>(
    reader: &mut AsyncBufReader<R>,
    request_seq: u64,
    pending_events: &mut Vec<Value>,
) -> Result<Value> {
    for _ in 0..64 {
        let msg = read_dap_message(reader).await?;
        match msg.get("type").and_then(Value::as_str) {
            Some("response")
                if msg.get("request_seq").and_then(Value::as_u64) == Some(request_seq) =>
            {
                return Ok(msg);
            }
            Some("event") => pending_events.push(msg),
            _ => {}
        }
    }
    anyhow::bail!("did not receive DAP response for request_seq={request_seq}")
}

async fn wait_for_stopped_event<R: AsyncRead + Unpin>(
    reader: &mut AsyncBufReader<R>,
    pending_events: &mut Vec<Value>,
) -> Result<Value> {
    if let Some(pos) = pending_events
        .iter()
        .position(|e| e.get("event").and_then(Value::as_str) == Some("stopped"))
    {
        return Ok(pending_events.remove(pos));
    }
    for _ in 0..128 {
        let msg = read_dap_message(reader).await?;
        if msg.get("type").and_then(Value::as_str) == Some("event") {
            match msg.get("event").and_then(Value::as_str) {
                Some("stopped") => return Ok(msg),
                Some("terminated" | "exited") => {
                    anyhow::bail!("debuggee exited before stopping on failure")
                }
                _ => {}
            }
        }
    }
    anyhow::bail!("timed out waiting for DAP stopped event")
}

fn ensure_dap_success(resp: &Value, cmd: &str) -> Result<()> {
    if resp
        .get("success")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        Ok(())
    } else {
        let msg = resp
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        anyhow::bail!("DAP `{cmd}` failed: {msg}")
    }
}

fn cargo_diagnostic_build_command(original: &str) -> Option<String> {
    Some(format!(
        "{} --no-run --message-format=json",
        cargo_test_invocation(original)?
    ))
}

fn cargo_single_test_command(original: &str, failed_test: &str) -> Option<String> {
    Some(format!(
        "{} -- {} --exact --nocapture",
        cargo_test_invocation(original)?,
        quote_shell_arg(failed_test)
    ))
}

pub(crate) fn quote_shell_arg(arg: &str) -> String {
    quote_shell_arg_for_platform(arg, cfg!(windows))
}

fn quote_shell_arg_for_platform(arg: &str, windows: bool) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        arg.to_string()
    } else if windows {
        // Safely quote an argument destined for `cmd.exe /d /s /c` + MSVC CRT argv parsing:
        // - Neutralize `%VAR%` expansion via `"^%"` outside quotes (doubling preceding `\`).
        // - Track `cmd.exe`'s quote-parity across `\"` so metacharacters cannot execute unquoted.
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        let mut cmd_in_quotes = true;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                    cmd_in_quotes = !cmd_in_quotes;
                }
                '%' => {
                    if cmd_in_quotes {
                        for _ in 0..(backslashes * 2) {
                            out.push('\\');
                        }
                        out.push_str(r#""^%""#);
                    } else {
                        for _ in 0..backslashes {
                            out.push('\\');
                        }
                        out.push_str("^%");
                    }
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    if !cmd_in_quotes
                        && matches!(ch, '&' | '|' | '<' | '>' | '(' | ')' | '^' | '!')
                    {
                        out.push('^');
                    }
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn cargo_flag_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-p" | "--package"
            | "--exclude"
            | "--bin"
            | "--test"
            | "--bench"
            | "--example"
            | "-F"
            | "--features"
            | "--profile"
            | "--target"
            | "--target-dir"
            | "--manifest-path"
            | "--color"
            | "-j"
            | "--jobs"
            | "--config"
            | "-Z"
    )
}

fn cargo_test_invocation(original: &str) -> Option<String> {
    if !original.starts_with("cargo test ") && original != "cargo test" {
        return None;
    }
    let tree = olem_graph::parse_tree(GrammarId::Bash, original)?;
    let root = tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        return None;
    }
    let command = root.named_child(0)?;
    if command.kind() != "command" {
        return None;
    }
    let mut cursor = command.walk();
    let mut tokens = Vec::new();
    for child in command.children(&mut cursor) {
        if matches!(
            child.kind(),
            "file_redirect" | "heredoc_redirect" | "herestring_redirect"
        ) {
            return None;
        }
        let text = &original[child.byte_range()];
        if !text.is_empty() {
            tokens.push(text);
        }
    }
    if tokens.get(..2) != Some(&["cargo", "test"]) {
        return None;
    }
    let (mut kept, mut i) = (vec!["cargo", "test"], 2usize);
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            break;
        }
        if matches!(tok, "--doc" | "--no-run" | "--message-format")
            || tok.starts_with("--message-format=")
        {
            return None;
        }
        if cargo_flag_takes_value(tok) {
            let value = *tokens.get(i + 1)?;
            if value == "--" {
                return None;
            }
            kept.extend([tok, value]);
            i += 2;
        } else {
            if tok.starts_with('-') {
                kept.push(tok);
            }
            i += 1;
        }
    }
    Some(kept.join(" "))
}

struct SourceSliceMeta {
    file: String,
    start_line: usize,
    end_line: usize,
    total_lines: usize,
    rev: String,
}

fn extract_redacted_source_slice(
    snap_path: &Path,
    rel_or_abs: &str,
    line: usize,
) -> (Vec<String>, usize, Option<SourceSliceMeta>) {
    let candidate = if Path::new(rel_or_abs).is_absolute() {
        PathBuf::from(rel_or_abs)
    } else {
        snap_path.join(rel_or_abs)
    };
    let Ok(raw_bytes) = std::fs::read(&candidate) else {
        return (Vec::new(), 0, None);
    };
    let Ok(source) = std::str::from_utf8(&raw_bytes) else {
        return (Vec::new(), 0, None);
    };
    let all: Vec<&str> = source.lines().collect();
    if all.is_empty() || line == 0 {
        return (Vec::new(), 0, None);
    }
    let rev = olem_store::blake3_hex(&raw_bytes)[..6].to_string();
    let canon_snap = std::fs::canonicalize(snap_path).unwrap_or_else(|_| snap_path.to_path_buf());
    let canon_cand = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
    let rel_file = canon_cand
        .strip_prefix(&canon_snap)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| rel_or_abs.replace('\\', "/"));

    let mut start_line = line.saturating_sub(4).max(1);
    let mut end_line = (line + 4).min(all.len());
    let grammar = GrammarId::from_path(&candidate);
    if grammar != GrammarId::PlainText
        && let Ok(slice) = backward_slice(&rel_file, grammar, source, line, None)
        && !slice.lines.is_empty()
    {
        let min_l = slice
            .lines
            .iter()
            .map(|l| l.line)
            .min()
            .unwrap_or(start_line);
        let max_l = slice.lines.iter().map(|l| l.line).max().unwrap_or(end_line);
        if max_l.saturating_sub(min_l) < 12 {
            start_line = min_l.clamp(1, all.len());
            end_line = max_l.clamp(start_line, all.len());
        }
    }

    let mut redactions = 0usize;
    let out = (start_line..=end_line)
        .map(|ln| {
            let (clean, n) = redact_secrets(all[ln - 1].trim_end());
            redactions += n;
            format!("{ln}|{}", truncate_str(&clean, 100))
        })
        .collect();
    let meta = SourceSliceMeta {
        file: rel_file,
        start_line,
        end_line,
        total_lines: all.len(),
        rev,
    };
    (out, redactions, Some(meta))
}

fn extract_failed_test_name(toolchain: &str, output: &str) -> Option<String> {
    match toolchain {
        "cargo" => output
            .lines()
            .find_map(|l| {
                let (name, status) = l.trim().strip_prefix("test ")?.split_once(" ... ")?;
                status
                    .trim()
                    .starts_with("FAILED")
                    .then(|| name.trim().to_string())
            })
            .or_else(|| {
                output.lines().find_map(|l| {
                    let after = &l[l.find("thread '")? + 8..];
                    let name = &after[..after.find('\'')?];
                    (!name.is_empty() && name != "main").then(|| name.to_string())
                })
            }),
        "pytest" => output.lines().find_map(|l| {
            l.trim()
                .strip_prefix("FAILED ")?
                .split_whitespace()
                .next()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        }),
        "node" => output.lines().find_map(|l| {
            l.trim()
                .strip_prefix("not ok ")
                .map(|r| truncate_str(r.trim(), 80))
        }),
        "go" => output.lines().find_map(|l| {
            l.trim()
                .strip_prefix("--- FAIL: ")?
                .split_whitespace()
                .next()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        }),
        "maven" | "gradle" => output.lines().find_map(|l| {
            let t = l.trim();
            if let Some(before) = t.strip_suffix(" FAILED").filter(|b| b.contains(" > ")) {
                return Some(truncate_str(before.trim(), 80));
            }
            let tok = t.strip_prefix("[ERROR]")?.split_whitespace().next()?;
            let is_win_drive = tok.len() >= 3
                && tok.as_bytes()[0].is_ascii_alphabetic()
                && tok.as_bytes()[1] == b':'
                && matches!(tok.as_bytes()[2], b'\\' | b'/');
            (!is_win_drive && tok.contains('.') && tok.contains(':'))
                .then(|| {
                    tok.split(':')
                        .next()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .flatten()
        }),
        "ctest" => {
            let mut after = false;
            for line in output.lines() {
                let t = line.trim();
                if t.contains("The following tests FAILED:") {
                    after = true;
                } else if after
                    && let Some((_, rest)) = t.split_once(" - ")
                    && let Some(name) = rest.split_whitespace().next().filter(|s| !s.is_empty())
                {
                    return Some(name.to_string());
                }
            }
            None
        }
        _ => None,
    }
}

fn is_verify_cmd_echo_line(line: &str) -> bool {
    line.starts_with("$ ")
}

fn extract_failure_reason(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .filter(|l| !is_verify_cmd_echo_line(l))
        .collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.contains("panicked at") {
            let next = lines
                .get(idx + 1)
                .map(|l| l.trim())
                .filter(|l| {
                    !l.is_empty() && !l.starts_with("note:") && !l.starts_with("stack backtrace")
                })
                .unwrap_or("");
            return if next.is_empty() {
                truncate_str(line.trim(), 180)
            } else {
                truncate_str(&format!("{} | {}", line.trim(), next), 180)
            };
        }
        if line.trim_start().starts_with("assertion") || line.trim_start().starts_with("error[E") {
            return truncate_str(line.trim(), 180);
        }
    }
    lines
        .iter()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("fail") || low.contains("error") || low.contains("assert")
        })
        .map_or_else(
            || "test verification failed".into(),
            |l| truncate_str(l.trim(), 180),
        )
}

fn parse_backtrace_frames(output: &str, snap_path: &Path) -> Vec<DapFrameView> {
    let (mut ws_frames, mut other_frames, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    let lines: Vec<&str> = output
        .lines()
        .filter(|l| !is_verify_cmd_echo_line(l))
        .collect();

    for line in &lines {
        if let Some(pos) = line.find("panicked at ")
            && let Some((path, ln)) = parse_file_line(line[pos + 12..].trim().trim_end_matches(':'))
        {
            let norm = normalize_frame_path(&path, snap_path);
            if seen.insert((norm.clone(), ln)) {
                let fr = DapFrameView {
                    function: "panic_site".into(),
                    file: Some(norm.clone()),
                    line: Some(ln),
                    locals: Vec::new(),
                };
                if is_workspace_source(&norm, snap_path) {
                    ws_frames.push(fr);
                } else {
                    other_frames.push(fr);
                }
            }
        }
    }

    for i in 0..lines.len() {
        if let Some((num_s, fn_part)) = lines[i].trim().split_once(':')
            && !num_s.is_empty()
            && num_s.bytes().all(|b| b.is_ascii_digit())
            && let Some(at_rest) = lines.get(i + 1).and_then(|l| l.trim().strip_prefix("at "))
            && let Some((p, ln)) = parse_file_line(at_rest)
        {
            let (f, fn_name) = (normalize_frame_path(&p, snap_path), fn_part.trim());
            if seen.insert((f.clone(), ln)) {
                let fr = DapFrameView {
                    function: truncate_str(fn_name, 72),
                    file: Some(f.clone()),
                    line: Some(ln),
                    locals: Vec::new(),
                };
                if is_workspace_source(&f, snap_path) {
                    ws_frames.push(fr);
                } else if !["std::", "core::", "__rust_", "test::"]
                    .iter()
                    .any(|p| fn_name.starts_with(p))
                {
                    other_frames.push(fr);
                }
            }
        }
    }

    if ws_frames.is_empty() {
        let mut push_frame = |func: String, raw_path: &str, ln: usize| {
            let norm = normalize_frame_path(raw_path, snap_path);
            let resolved = if is_workspace_source(&norm, snap_path) {
                Some(norm)
            } else {
                resolve_workspace_suffix_path(snap_path, &norm)
            };
            if let Some(path) = resolved
                && seen.insert((path.clone(), ln))
            {
                ws_frames.push(DapFrameView {
                    function: truncate_str(&func, 72),
                    file: Some(path),
                    line: Some(ln),
                    locals: Vec::new(),
                });
            }
        };
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("--> ")
                && let Some((p, ln)) = parse_file_line(rest)
            {
                push_frame("diagnostic_site".into(), &p, ln);
            } else if let Some(rest) = trimmed.strip_prefix("File \"")
                && let Some((path, after_q)) = rest.split_once("\", line ")
                && let Ok(ln) = after_q
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("")
                    .parse::<usize>()
            {
                let fn_name = after_q
                    .split_once(", in ")
                    .map(|(_, f)| f.trim())
                    .filter(|f| !f.is_empty())
                    .unwrap_or("python_frame");
                push_frame(fn_name.into(), path, ln);
            } else if let Some(rest) = trimmed.strip_prefix("at ")
                && let Some(open) = rest.rfind('(')
                && let Some(close) = rest[open + 1..].find(')')
                && let Some((file_part, ln)) = parse_file_line(&rest[open + 1..open + 1 + close])
            {
                let fn_part = rest[..open].trim();
                if file_part.ends_with(".java") && fn_part.contains('.') {
                    let mut segs: Vec<&str> = fn_part.split('.').collect();
                    if segs.len() >= 2 {
                        segs.truncate(segs.len() - 2);
                    }
                    let pkg_rel = if segs.is_empty() {
                        file_part
                    } else {
                        format!("{}/{file_part}", segs.join("/"))
                    };
                    push_frame(fn_part.into(), &pkg_rel, ln);
                } else if matches!(
                    Path::new(&file_part).extension().and_then(|e| e.to_str()),
                    Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
                ) {
                    let clean = strip_file_uri(&file_part);
                    push_frame(fn_part.into(), &clean, ln);
                }
            } else if let Some(rest) = trimmed.strip_prefix("at ")
                && !rest.contains('(')
                && let Some((p, ln)) = parse_file_line(rest)
            {
                let clean = strip_file_uri(&p);
                push_frame("js_frame".into(), &clean, ln);
            } else if let Some((p, ln)) = parse_go_frame_line(trimmed) {
                let fn_name = i
                    .checked_sub(1)
                    .and_then(|pi| lines.get(pi))
                    .map(|p| p.trim())
                    .filter(|p| {
                        !p.is_empty()
                            && !p.starts_with("---")
                            && !p.contains(".go:")
                            && p.contains('(')
                    })
                    .map_or("go_frame", |p| p.split('(').next().unwrap_or(p).trim());
                push_frame(fn_name.into(), &p, ln);
            } else if trimmed.starts_with('#')
                && let Some(at_idx) = trimmed.find(" at ")
                && let Some((p, ln)) = parse_file_line(&trimmed[at_idx + 4..])
            {
                let fn_name = trimmed
                    .split_once(" in ")
                    .and_then(|(_, r)| r.split_once(" at "))
                    .map_or("cpp_frame", |(f, _)| f.trim());
                push_frame(fn_name.into(), &p, ln);
            } else if let Some((p, ln)) = parse_cpp_diagnostic_line(trimmed) {
                push_frame("cpp_diagnostic".into(), &p, ln);
            }
        }
    }

    ws_frames.extend(other_frames);
    ws_frames.truncate(MAX_DAP_FRAMES);
    ws_frames
}

fn resolve_workspace_suffix_path(snap_path: &Path, candidate: &str) -> Option<String> {
    let cand = candidate
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    if cand.is_empty()
        || cand.starts_with('/')
        || Path::new(&cand).is_absolute()
        || Path::new(&cand).has_root()
    {
        return None;
    }
    if snap_path.join(&cand).is_file() {
        return Some(cand);
    }
    for prefix in ["src/main/java/", "src/test/java/"] {
        let rel = format!("{prefix}{cand}");
        if snap_path.join(&rel).is_file() {
            return Some(rel);
        }
    }
    let suffix = format!("/{cand}");
    let mut matched = None;
    let root_buf = snap_path.to_path_buf();
    let has_root_gi = olem_proto::root_has_gitignore_coverage(snap_path);
    let extra_ignore = std::sync::Arc::new(olem_proto::load_workspace_ignore_config(snap_path));
    let extra_patterns = olem_graph::build_extra_ignore_matcher(snap_path, &extra_ignore);
    let mut walker = ignore::WalkBuilder::new(snap_path);
    walker
        .hidden(true)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .max_depth(Some(12));
    if let Some(g) = olem_proto::resolve_global_gitignore() {
        let _ = walker.add_ignore(g);
    }
    walker.filter_entry(move |e| {
        if e.depth() == 0 {
            return true;
        }
        let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
        if let Some(ref pat_gi) = extra_patterns
            && pat_gi.matched(e.path(), is_dir).is_ignore()
        {
            return false;
        }
        let name = e.file_name().to_string_lossy();
        !olem_proto::should_prune_walk_entry(
            &root_buf,
            e.path(),
            name.as_ref(),
            is_dir,
            &root_buf,
            has_root_gi,
            Some(&extra_ignore),
        )
    });
    for entry in walker.build().flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(snap_path) else {
            continue;
        };
        let norm = rel.to_string_lossy().replace('\\', "/");
        if norm == cand || norm.ends_with(&suffix) {
            if matched.is_some() {
                return None;
            }
            matched = Some(norm);
        }
    }
    matched
}

fn parse_file_line(s: &str) -> Option<(String, usize)> {
    let trimmed = s.trim().trim_matches(['\'', '"']);
    let parts: Vec<&str> = trimmed.rsplitn(3, ':').collect();
    if parts.len() == 3
        && let (Ok(_), Ok(ln)) = (parts[0].parse::<usize>(), parts[1].parse::<usize>())
    {
        return Some((parts[2].to_string(), ln));
    }
    if parts.len() >= 2
        && let Ok(ln) = parts[0].parse::<usize>()
    {
        return Some((trimmed.rsplit_once(':')?.0.to_string(), ln));
    }
    None
}

fn strip_file_uri(raw: &str) -> String {
    if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("file://") {
        if let Some(p) = olem_proto::parse_file_uri_or_path(raw) {
            return p.to_string_lossy().into_owned();
        }
        return raw[7..].to_string();
    }
    raw.to_string()
}

fn parse_go_frame_line(trimmed: &str) -> Option<(String, usize)> {
    let idx = trimmed.find(".go:")?;
    let after = &trimmed[idx + 4..];
    let digits_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    if let Some(next) = after.as_bytes().get(digits_len)
        && !matches!(next, b':' | b' ' | b'\t')
    {
        return None;
    }
    let ln = after[..digits_len].parse::<usize>().ok()?;
    let raw_path = trimmed[..idx + 3].rsplit('\t').next()?.trim();
    if raw_path.is_empty() || raw_path.contains(": ") {
        return None;
    }
    Some((raw_path.to_string(), ln))
}

fn is_cpp_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp"
    )
}

fn parse_cpp_diagnostic_line(trimmed: &str) -> Option<(String, usize)> {
    // 1. MSVC format: `C:\Users\John Doe\src\main.cpp(42): error C2065:` or `(42,5):`
    if let Some(close_idx) = trimmed.find("):") {
        let prefix_with_paren = &trimmed[..close_idx];
        if let Some(open_idx) = prefix_with_paren.rfind('(') {
            let loc = &prefix_with_paren[open_idx + 1..];
            let line_str = loc.split_once(',').map_or(loc, |(l, c)| {
                if !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()) {
                    l
                } else {
                    ""
                }
            });
            if !line_str.is_empty()
                && line_str.bytes().all(|b| b.is_ascii_digit())
                && let Ok(ln) = line_str.parse::<usize>()
            {
                let path = prefix_with_paren[..open_idx].trim();
                if let Some(ext) = Path::new(path).extension().and_then(|e| e.to_str())
                    && is_cpp_ext(ext)
                {
                    return Some((path.to_string(), ln));
                }
            }
        }
    }
    // 2. GCC / Clang format (including Windows paths containing spaces): `path.cpp:42:5: error:`
    let lower = trimmed.to_ascii_lowercase();
    for needle in [".cpp:", ".cxx:", ".hpp:", ".cc:", ".c:", ".h:"] {
        if let Some(idx) = lower.find(needle) {
            let ext_end = idx + needle.len() - 1;
            let after = &trimmed[ext_end + 1..];
            let digits_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits_len == 0 {
                continue;
            }
            if let Some(next) = after.as_bytes().get(digits_len)
                && !matches!(next, b':' | b' ' | b'\t')
            {
                continue;
            }
            if let Ok(ln) = after[..digits_len].parse::<usize>() {
                let path = trimmed[..ext_end].trim();
                if !path.is_empty() && !path.contains(": ") {
                    return Some((path.to_string(), ln));
                }
            }
        }
    }
    None
}

fn strip_windows_verbatim(p: &str) -> std::borrow::Cow<'_, str> {
    if p.len() >= 8 && p[..8].eq_ignore_ascii_case("//?/UNC/") {
        std::borrow::Cow::Owned(format!("//{}", &p[8..]))
    } else if p.len() >= 4 && p[..4].eq_ignore_ascii_case("//?/") {
        std::borrow::Cow::Borrowed(&p[4..])
    } else {
        std::borrow::Cow::Borrowed(p)
    }
}

fn strip_prefix_platform_slash<'a>(path: &'a str, prefix: &str, windows: bool) -> Option<&'a str> {
    if windows {
        if path.len() >= prefix.len()
            && path.is_char_boundary(prefix.len())
            && path[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            Some(&path[prefix.len()..])
        } else {
            None
        }
    } else {
        path.strip_prefix(prefix)
    }
}

fn normalize_frame_path(raw: &str, snap_path: &Path) -> String {
    let raw_slash = raw.trim().replace('\\', "/");
    let cleaned_cow = strip_windows_verbatim(&raw_slash);
    let cleaned = cleaned_cow.trim_start_matches("./");
    let snap_slash = snap_path.to_string_lossy().replace('\\', "/");
    let snap_clean_cow = strip_windows_verbatim(&snap_slash);
    let snap_clean = snap_clean_cow.trim_end_matches('/');
    strip_prefix_platform_slash(cleaned, snap_clean, cfg!(windows))
        .and_then(|r| r.strip_prefix('/'))
        .unwrap_or(cleaned)
        .to_string()
}

fn is_workspace_source(norm_path: &str, snap_path: &Path) -> bool {
    if norm_path.starts_with("/rustc/") || norm_path.contains("/.cargo/registry/") {
        return false;
    }
    let is_win_abs = norm_path.len() >= 3
        && norm_path.as_bytes()[0].is_ascii_alphabetic()
        && norm_path.as_bytes()[1] == b':'
        && norm_path.as_bytes()[2] == b'/';
    if Path::new(norm_path).is_absolute() || is_win_abs {
        let snap_slash = snap_path.to_string_lossy().replace('\\', "/");
        let snap_clean_cow = strip_windows_verbatim(&snap_slash);
        let snap_clean = snap_clean_cow.trim_end_matches('/');
        return strip_prefix_platform_slash(norm_path, snap_clean, cfg!(windows))
            .is_some_and(|r| r.is_empty() || r.starts_with('/'))
            || olem_proto::strip_prefix_platform(Path::new(norm_path), snap_path).is_some();
    }
    snap_path.join(norm_path).is_file()
}

pub fn is_sensitive_variable_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        "secret",
        "token",
        "password",
        "passwd",
        "pwd",
        "api_key",
        "apikey",
        "auth",
        "bearer",
        "cookie",
        "credential",
        "private_key",
        "privkey",
        "access_key",
        "client_secret",
        "jwt",
        "session_key",
        "dsn",
        "connection_string",
    ]
    .iter()
    .any(|p| low.contains(p))
}

fn trim_var_depth(vars: &mut [DapVariable], keep_depth: usize, current: usize) {
    for v in vars.iter_mut() {
        if current >= keep_depth {
            v.children.clear();
        } else {
            trim_var_depth(&mut v.children, keep_depth, current + 1);
        }
    }
}

pub fn compact_snapshot_to_budget(snap: &mut FailureDiagnosticSnapshot, max_bytes: usize) {
    if snap.frames.len() > MAX_DAP_FRAMES {
        snap.frames.truncate(MAX_DAP_FRAMES);
        snap.truncated = true;
    }
    for fr in &mut snap.frames {
        trim_var_depth(&mut fr.locals, MAX_DAP_VAR_DEPTH, 0);
    }
    let measure = |s: &mut FailureDiagnosticSnapshot| -> usize {
        s.serialized_bytes = serde_json::to_string(s).map_or(0, |j| j.len());
        s.serialized_bytes = serde_json::to_string(s).map_or(s.serialized_bytes, |j| j.len());
        s.serialized_bytes
    };
    if measure(snap) <= max_bytes {
        return;
    }
    snap.truncated = true;
    snap.reason = truncate_str(&snap.reason, 120);
    for line in &mut snap.source_slice {
        *line = truncate_str(line, 64);
    }
    for fr in snap.frames.iter_mut().skip(1) {
        fr.locals.clear();
    }
    if measure(snap) <= max_bytes {
        return;
    }
    for keep in [5usize, 2, 0] {
        snap.source_slice.truncate(keep);
        if keep == 0 {
            snap.source_start_line = None;
            snap.source_end_line = None;
        } else if let Some(s) = snap.source_start_line {
            snap.source_end_line = Some(s + keep - 1);
        }
        if measure(snap) <= max_bytes {
            return;
        }
    }
    while snap.frames.len() > 1 && measure(snap) > max_bytes {
        snap.frames.pop();
    }
    if measure(snap) > max_bytes {
        snap.reason = truncate_str(&snap.reason, 64);
        snap.fallback_reason = snap.fallback_reason.as_deref().map(|f| truncate_str(f, 48));
        measure(snap);
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

pub fn format_snapshot_summary_line(snap: &FailureDiagnosticSnapshot) -> String {
    let src = match snap.diagnostic_source {
        DiagnosticSource::DapSnapshot => "dap_snapshot",
        DiagnosticSource::FallbackBacktraceSlice => "fallback_backtrace_slice",
    };
    let top_loc = snap.frames.first().map_or_else(
        || "none".into(),
        |f| match (&f.file, f.line) {
            (Some(file), Some(line)) => format!("{} ({file}:{line})", f.function),
            _ => f.function.clone(),
        },
    );
    format!(
        "[Diagnostic | diagnostic_source={src} | frames={} | redacted={} | bytes={}/{}] top={top_loc}\n",
        snap.frames.len(),
        snap.redacted_fields,
        snap.serialized_bytes,
        MAX_SNAPSHOT_BYTES
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn devtools_cache_keeps_enabled_forever_and_disabled_for_a_minute() {
        assert!(devtools_cache_is_valid(true, Duration::from_secs(86_400)));
        assert!(devtools_cache_is_valid(false, Duration::from_secs(59)));
        assert!(!devtools_cache_is_valid(false, Duration::from_secs(60)));
    }

    #[test]
    fn parses_multilang_backtraces_and_enforces_snapshot_budget() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/calc.rs"),
            "pub fn add(a: i32) -> i32 { a + 1 }\n",
        )
        .unwrap();
        std::fs::write(root.join("src/app.py"), "def run():\n    return 1 / 0\n").unwrap();

        let rust_frames = parse_backtrace_frames(
            "thread 't1' panicked at src/calc.rs:1:1:\nassertion failed",
            root,
        );
        assert_eq!(rust_frames[0].file.as_deref(), Some("src/calc.rs"));

        let py_frames = parse_backtrace_frames(
            "File \"src/app.py\", line 2, in run\nZeroDivisionError",
            root,
        );
        assert_eq!(py_frames[0].file.as_deref(), Some("src/app.py"));
        assert_eq!(py_frames[0].function, "run");

        let mut big = FailureDiagnosticSnapshot {
            diagnostic_source: DiagnosticSource::FallbackBacktraceSlice,
            adapter: None,
            fallback_reason: None,
            failed_test: Some("t1".into()),
            reason: "x".repeat(2000),
            frames: (0..8)
                .map(|i| DapFrameView {
                    function: format!("f_{i}"),
                    file: Some("src/calc.rs".into()),
                    line: Some(i + 1),
                    locals: vec![],
                })
                .collect(),
            source_slice: (0..10)
                .map(|i| format!("L{i}: {}", "y".repeat(200)))
                .collect(),
            source_file: Some("src/calc.rs".into()),
            source_start_line: Some(1),
            source_end_line: Some(10),
            source_total_lines: Some(20),
            source_rev: Some("abcdef".into()),
            redacted_fields: 0,
            serialized_bytes: 0,
            truncated: false,
        };
        compact_snapshot_to_budget(&mut big, MAX_SNAPSHOT_BYTES);
        assert!(
            big.serialized_bytes <= MAX_SNAPSHOT_BYTES
                && big.frames.len() <= MAX_DAP_FRAMES
                && big.truncated
        );
    }

    #[tokio::test]
    async fn dap_protocol_collects_frames_locals_redacts_secrets_and_enforces_depth() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/calc.rs"),
            "pub fn compute(x: i32) -> i32 {\n    assert_eq!(x, 42);\n    x\n}\n",
        )
        .unwrap();

        let (client_w, adapter_r) = tokio::io::duplex(64 * 1024);
        let (adapter_w, client_r) = tokio::io::duplex(64 * 1024);
        let src_path = root.join("src/calc.rs").to_string_lossy().into_owned();

        let mock_adapter = tokio::spawn(async move {
            let mut reader = AsyncBufReader::new(adapter_r);
            let mut writer = adapter_w;
            let mut seq = 100u64;
            while let Ok(req) = read_dap_message(&mut reader).await {
                let req_seq = req["seq"].as_u64().unwrap_or(0);
                let cmd = req["command"].as_str().unwrap_or("");
                seq += 1;
                match cmd {
                    "initialize" => {
                        write_dap_message(&mut writer, &json!({"seq": seq, "type": "response", "request_seq": req_seq, "success": true, "command": cmd, "body": {}})).await.unwrap();
                    }
                    "launch" | "setExceptionBreakpoints" => {
                        write_dap_message(&mut writer, &json!({"seq": seq, "type": "response", "request_seq": req_seq, "success": true, "command": cmd})).await.unwrap();
                    }
                    "configurationDone" => {
                        write_dap_message(&mut writer, &json!({"seq": seq, "type": "response", "request_seq": req_seq, "success": true, "command": cmd})).await.unwrap();
                        seq += 1;
                        write_dap_message(&mut writer, &json!({"seq": seq, "type": "event", "event": "stopped", "body": {"reason": "exception", "description": "assertion failed: x != 42", "threadId": 7}})).await.unwrap();
                    }
                    "stackTrace" => {
                        write_dap_message(&mut writer, &json!({
                            "seq": seq, "type": "response", "request_seq": req_seq, "success": true, "command": cmd,
                            "body": {"stackFrames": [
                                {"id": 1, "name": "calc::compute", "source": {"path": src_path}, "line": 2},
                                {"id": 2, "name": "calc::tests::it_fails", "source": {"path": src_path}, "line": 1}
                            ]}
                        })).await.unwrap();
                    }
                    "scopes" => {
                        let fid = req["arguments"]["frameId"].as_i64().unwrap_or(0);
                        let vref = if fid == 1 { 10 } else { 0 };
                        write_dap_message(&mut writer, &json!({
                            "seq": seq, "type": "response", "request_seq": req_seq, "success": true, "command": cmd,
                            "body": {"scopes": [{"name": "Locals", "variablesReference": vref, "expensive": false}]}
                        })).await.unwrap();
                    }
                    "variables" => {
                        let vref = req["arguments"]["variablesReference"].as_i64().unwrap_or(0);
                        let vars = match vref {
                            10 => json!([
                                {"name": "x", "value": "13", "type": "i32", "variablesReference": 0},
                                {"name": "api_token", "value": "super-secret-token", "type": "&str", "variablesReference": 0},
                                {"name": "nested", "value": "Node", "type": "Node", "variablesReference": 11}
                            ]),
                            11 => json!([{"name": "lvl1", "value": "A", "variablesReference": 12}]),
                            12 => json!([{"name": "lvl2", "value": "B", "variablesReference": 13}]),
                            _ => {
                                json!([{"name": "too_deep", "value": "C", "variablesReference": 0}])
                            }
                        };
                        write_dap_message(&mut writer, &json!({
                            "seq": seq, "type": "response", "request_seq": req_seq, "success": true, "command": cmd,
                            "body": {"variables": vars}
                        })).await.unwrap();
                    }
                    "disconnect" => break,
                    _ => {}
                }
            }
        });

        let snap = run_dap_protocol(
            client_w,
            client_r,
            "mock-lldb-dap",
            "target/debug/deps/calc",
            &["it_fails".into()],
            &root,
            Some("it_fails"),
        )
        .await
        .unwrap();
        mock_adapter.await.unwrap();

        assert_eq!(snap.diagnostic_source, DiagnosticSource::DapSnapshot);
        assert_eq!(snap.adapter.as_deref(), Some("mock-lldb-dap"));
        assert_eq!(snap.frames.len(), 2);
        assert_eq!(snap.frames[0].file.as_deref(), Some("src/calc.rs"));
        assert_eq!(snap.frames[0].line, Some(2));
        let locals = &snap.frames[0].locals;
        assert!(locals.iter().any(|v| v.name == "x" && v.value == "13"));
        assert!(
            locals
                .iter()
                .any(|v| v.name == "api_token" && v.value == "[REDACTED]" && v.redacted)
        );
        assert!(snap.redacted_fields >= 1);
        assert!(snap.serialized_bytes <= MAX_SNAPSHOT_BYTES);
        // Verify depth cap: nested (depth 0) -> lvl1 (depth 1) -> lvl2 (depth 2) has no depth-3 children.
        let nested = locals.iter().find(|v| v.name == "nested").unwrap();
        assert_eq!(nested.children[0].name, "lvl1");
        assert_eq!(nested.children[0].children[0].name, "lvl2");
        assert!(nested.children[0].children[0].children.is_empty());
    }

    #[tokio::test]
    async fn capture_falls_back_cleanly_on_unavailable_or_failing_dap_adapter() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/calc.rs"),
            "pub fn fail() {\n    panic!(\"boom\");\n}\n",
        )
        .unwrap();
        let spec = crate::SandboxSpec {
            seatbelt_profile: None,
            linux_writable_dirs: vec![],
            linux_extra_read_dirs: vec![],
            linux_target_dir: PathBuf::new(),
            linux_landlock_abi: 0,
            isolated_tmpdir: None,
            write_fenced: false,
            network_isolated: false,
            label: "test".into(),
            client_env: std::collections::BTreeMap::new(),
        };
        let raw_err = "test calc::tests::it_fails ... FAILED\nthread 'calc::tests::it_fails' panicked at src/calc.rs:2:5:\nboom\nstack backtrace:\n   0: calc::fail\n             at src/calc.rs:2:5\n";

        // 1. Unavailable adapter -> clean static fallback with reason
        let snap1 = capture_failure_diagnostic_with_probe(
            &spec,
            root,
            root,
            "cargo",
            raw_err,
            &["cargo test".into()],
            DapProbeOutcome::Unavailable("no debugger installed".into()),
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(
            snap1.diagnostic_source,
            DiagnosticSource::FallbackBacktraceSlice
        );
        assert!(
            snap1
                .fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("no debugger installed"))
        );
        assert_eq!(snap1.frames[0].file.as_deref(), Some("src/calc.rs"));
        assert!(!snap1.source_slice.is_empty());

        // 2. Adapter fails to spawn/attach -> clean fallback without panicking
        let snap2 = capture_failure_diagnostic_with_probe(
            &spec,
            root,
            root,
            "cargo",
            raw_err,
            &["cargo test".into()],
            DapProbeOutcome::Available(DapAdapterSpec {
                program: root.join("nonexistent-dap-bin"),
                args: vec!["__mock-dap-adapter".into()],
                label: "broken-dap".into(),
            }),
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(
            snap2.diagnostic_source,
            DiagnosticSource::FallbackBacktraceSlice
        );
        assert!(
            snap2
                .fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("DAP capture failed"))
        );
        assert_eq!(snap2.frames[0].file.as_deref(), Some("src/calc.rs"));

        // 3. Real mock subprocess (when node is available) succeeds end-to-end through capture_failure_diagnostic_with_probe
        if std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let mock_js = root.join("mock_dap.cjs");
            let src_file = root.join("src/calc.rs");
            std::fs::write(
                &mock_js,
                format!(
                    "let buf = Buffer.alloc(0); let seq = 1;\n\
                     function send(obj) {{ const b = Buffer.from(JSON.stringify(obj)); process.stdout.write(`Content-Length: ${{b.length}}\\r\\n\\r\\n`); process.stdout.write(b); }}\n\
                     process.stdin.on('data', chunk => {{\n\
                       buf = Buffer.concat([buf, chunk]);\n\
                       while (true) {{\n\
                         const idx = buf.indexOf('\\r\\n\\r\\n'); if (idx < 0) return;\n\
                         const m = buf.slice(0, idx).toString().match(/Content-Length:\\s*(\\d+)/i); if (!m) return;\n\
                         const len = Number(m[1]); if (buf.length < idx + 4 + len) return;\n\
                         const req = JSON.parse(buf.slice(idx + 4, idx + 4 + len).toString()); buf = buf.slice(idx + 4 + len);\n\
                         if (req.command === 'initialize' || req.command === 'launch' || req.command === 'setExceptionBreakpoints') send({{seq: seq++, type: 'response', request_seq: req.seq, success: true, command: req.command}});\n\
                         else if (req.command === 'configurationDone') {{ send({{seq: seq++, type: 'response', request_seq: req.seq, success: true, command: req.command}}); send({{seq: seq++, type: 'event', event: 'stopped', body: {{reason: 'exception', description: 'panic boom', threadId: 1}}}}); }}\n\
                         else if (req.command === 'stackTrace') send({{seq: seq++, type: 'response', request_seq: req.seq, success: true, command: req.command, body: {{stackFrames: [{{id: 1, name: 'calc::fail', source: {{path: {src:?}}}, line: 2}}]}}}});\n\
                         else if (req.command === 'scopes') send({{seq: seq++, type: 'response', request_seq: req.seq, success: true, command: req.command, body: {{scopes: [{{name: 'Locals', variablesReference: 5, expensive: false}}]}}}});\n\
                         else if (req.command === 'variables') send({{seq: seq++, type: 'response', request_seq: req.seq, success: true, command: req.command, body: {{variables: [{{name: 'count', value: '99', type: 'usize', variablesReference: 0}}]}}}});\n\
                         else if (req.command === 'disconnect') process.exit(0);\n\
                       }}\n\
                     }});\n",
                    src = src_file.to_string_lossy(),
                ),
            ).unwrap();
            let snap3 = capture_failure_diagnostic_with_probe(
                &spec,
                root,
                root,
                "cargo",
                raw_err,
                &["cargo test".into()],
                DapProbeOutcome::Available(DapAdapterSpec {
                    program: PathBuf::from("node"),
                    args: vec![
                        mock_js.to_string_lossy().into_owned(),
                        "__mock-dap-adapter".into(),
                    ],
                    label: "mock-dap-subproc".into(),
                }),
                Duration::from_secs(3),
            )
            .await;
            assert_eq!(snap3.diagnostic_source, DiagnosticSource::DapSnapshot);
            assert_eq!(snap3.adapter.as_deref(), Some("mock-dap-subproc"));
            assert_eq!(snap3.frames[0].function, "calc::fail");
            assert!(
                snap3.frames[0]
                    .locals
                    .iter()
                    .any(|v| v.name == "count" && v.value == "99")
            );
            assert!(!snap3.source_slice.is_empty());
        }
    }

    #[test]
    fn fallback_diagnostics_ignore_command_echo_lines() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").unwrap();

        let silent_fail = "$ node fail.cjs\n";
        assert_eq!(
            extract_failure_reason(silent_fail),
            "test verification failed"
        );
        assert!(parse_backtrace_frames(silent_fail, root).is_empty());

        let cmd_with_panic_literal =
            "$ python -c \"print('thread panicked at src/lib.rs:1:1:')\"\n";
        assert_eq!(
            extract_failure_reason(cmd_with_panic_literal),
            "test verification failed"
        );
        assert!(parse_backtrace_frames(cmd_with_panic_literal, root).is_empty());
    }

    #[test]
    fn windows_dap_helpers_handle_unc_uri_msvc_go_and_cmd_quoting() {
        assert_eq!(
            strip_windows_verbatim("//?/UNC/server/share/repo/src/lib.rs"),
            "//server/share/repo/src/lib.rs"
        );
        assert_eq!(strip_windows_verbatim("//?/C:/repo/src/lib.rs"), "C:/repo/src/lib.rs");
        assert_eq!(
            strip_prefix_platform_slash("c:/Repo/src/lib.rs", "C:/repo", true),
            Some("/src/lib.rs")
        );
        assert_eq!(
            parse_go_frame_line("\tC:\\Users\\John Doe\\repo\\pkg\\foo.go:42 +0x1a"),
            Some((r"C:\Users\John Doe\repo\pkg\foo.go".to_string(), 42))
        );
        assert_eq!(
            parse_cpp_diagnostic_line(
                r"C:\Users\John Doe\repo\src\main.cpp(12,5): error C2065: 'x'"
            ),
            Some((r"C:\Users\John Doe\repo\src\main.cpp".to_string(), 12))
        );
        assert_eq!(
            parse_cpp_diagnostic_line(r"C:\Users\John Doe\repo\src\main.cpp:42:5: error: boom"),
            Some((r"C:\Users\John Doe\repo\src\main.cpp".to_string(), 42))
        );
        assert_eq!(
            extract_failed_test_name(
                "maven",
                "[ERROR] C:\\repo\\src\\Foo.java:[12,5] cannot find symbol\n"
            ),
            None
        );
        assert_eq!(
            quote_shell_arg_for_platform(r"foo%PATH%bar", true),
            r#""foo"^%"PATH"^%"bar""#
        );
        assert_eq!(
            quote_shell_arg_for_platform(r#"a"b&calc"#, true),
            r#""a\"b^&calc""#
        );
    }
}
