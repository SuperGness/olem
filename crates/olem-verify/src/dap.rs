use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::backward_slice;
use olem_proto::{
    DapFrameView, DapVariable, DiagnosticSource, FailureDiagnosticSnapshot, GrammarId,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
    BufReader as AsyncBufReader,
};

pub const MAX_DAP_FRAMES: usize = 5;
pub const MAX_DAP_VAR_DEPTH: usize = 2;
pub const MAX_SNAPSHOT_BYTES: usize = 1_536; // 1.5 KB hard cap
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
/// 3. On macOS, verify `DevToolsSecurity -status` reports `"enabled"` before touching `lldb-dap`
///    (otherwise `debugserver` may fail or block on an interactive authorization dialog).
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

    #[cfg(target_os = "macos")]
    {
        static DEVTOOLS_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let dev_enabled = *DEVTOOLS_ENABLED.get_or_init(|| {
            std::process::Command::new("DevToolsSecurity")
                .arg("-status")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                    .to_ascii_lowercase();
                    text.contains("enabled")
                })
                .unwrap_or(false)
        });
        if !dev_enabled {
            return DapProbeOutcome::Unavailable(
                "macOS DevToolsSecurity developer mode is disabled; falling back to backtrace + static slice"
                    .to_string(),
            );
        }
    }

    let candidates = [
        "lldb-dap",
        "lldb-vscode",
        "codelldb",
        "/Library/Developer/CommandLineTools/usr/bin/lldb-dap",
    ];
    for cand in candidates {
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

fn resolve_executable(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let cand_exe = dir.join(format!("{name}.exe"));
            if cand_exe.is_file() {
                return Some(cand_exe);
            }
        }
    }
    None
}

/// Captures a failure diagnostic snapshot (`<= 5` frames, depth `<= 2`, `<= 1.5 KB`, redacted)
/// using a live DAP adapter when available, falling back deterministically to backtrace + static slice.
pub(crate) async fn capture_failure_diagnostic(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    toolchain: &str,
    combined_raw: &str,
    executed_targets: &[String],
) -> FailureDiagnosticSnapshot {
    let failed_test = extract_failed_test_name(toolchain, combined_raw);

    let fallback_reason = match probe_dap_adapter() {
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

            let capture = if program_to_debug.is_some() {
                run_dap_subprocess(
                    sandbox_spec,
                    &spec,
                    snap_path,
                    canon_target_dir,
                    program_to_debug.as_deref(),
                    failed_test.as_deref(),
                )
                .await
            } else {
                Err(anyhow::anyhow!(
                    "no unambiguous test artifact in the original plan"
                ))
            };
            match capture {
                Ok(mut snap) if !snap.frames.is_empty() => {
                    // Attach concise static slice for the top workspace frame if available and budget allows
                    if snap.source_slice.is_empty()
                        && let Some((f, l)) = snap
                            .frames
                            .first()
                            .and_then(|fr| fr.file.as_deref().zip(fr.line))
                    {
                        let (slice_lines, extra_redactions) =
                            extract_redacted_source_slice(snap_path, f, l);
                        snap.source_slice = slice_lines;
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

    let mut fallback = capture_via_backtrace_and_slice(
        sandbox_spec,
        snap_path,
        canon_target_dir,
        toolchain,
        combined_raw,
        failed_test,
        fallback_reason,
        executed_targets,
    )
    .await;
    compact_snapshot_to_budget(&mut fallback, MAX_SNAPSHOT_BYTES);
    fallback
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
        {
            let is_test = v
                .get("profile")
                .and_then(|p| p.get("test"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if is_test && let Some(exe) = v.get("executable").and_then(Value::as_str) {
                executables.push(exe.to_string());
            }
        }
    }
    select_debug_executable_for_test(
        sandbox_spec,
        snap_path,
        canon_target_dir,
        executables,
        failed_test,
    )
    .await
}

async fn select_debug_executable_for_test(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    mut executables: Vec<String>,
    failed_test: &str,
) -> Option<String> {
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
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.lines().any(|line| line.trim() == expected_line) {
                return Some(exe);
            }
        }
    }
    None
}

fn cargo_diagnostic_build_command(original: &str) -> Option<String> {
    Some(format!(
        "{} --no-run --message-format=json",
        cargo_test_invocation(original)?
    ))
}

// The failing test alone, in the package/targets/features of the command that failed.
fn cargo_single_test_command(original: &str, failed_test: &str) -> Option<String> {
    Some(format!(
        "{} -- {} --exact --nocapture",
        cargo_test_invocation(original)?,
        quote_shell_arg(failed_test)
    ))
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
    if tokens.len() < 2 || tokens[0] != "cargo" || tokens[1] != "test" {
        return None;
    }

    let mut kept = vec!["cargo", "test"];
    let mut i = 2usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            break;
        }
        if matches!(tok, "--doc" | "--no-run")
            || tok == "--message-format"
            || tok.starts_with("--message-format=")
        {
            return None;
        }
        if cargo_flag_takes_value(tok) {
            let value = *tokens.get(i + 1)?;
            if value == "--" {
                return None;
            }
            kept.push(tok);
            kept.push(value);
            i += 2;
        } else if tok.starts_with('-') {
            kept.push(tok);
            i += 1;
        } else {
            // Strip positional `[TESTNAME]` filters before `--` so single-test reruns
            // only pass `-- <failed_test> --exact --nocapture`.
            i += 1;
        }
    }
    Some(kept.join(" "))
}

async fn run_dap_subprocess(
    sandbox_spec: &crate::SandboxSpec,
    spec: &DapAdapterSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    program: Option<&str>,
    failed_test: Option<&str>,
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
    let tree_guard = crate::VerifyProcessGuard(olem_proto::ProcessTreeGuard::attach_tokio_child(
        &child,
        olem_proto::JobQuotaLimits::default(),
    ));
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("DAP adapter stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("DAP adapter stdout unavailable"))?;

    let prog = program.unwrap_or("test_target");
    let test_args: Vec<String> = match failed_test {
        Some(t) => vec![
            t.to_string(),
            "--exact".to_string(),
            "--nocapture".to_string(),
        ],
        None => Vec::new(),
    };

    let res = tokio::time::timeout(
        DAP_SESSION_TIMEOUT,
        run_dap_protocol(
            stdin,
            stdout,
            &spec.label,
            prog,
            &test_args,
            snap_path,
            failed_test,
        ),
    )
    .await;

    tree_guard.0.kill_tree();
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;

    match res {
        Ok(inner) => inner,
        Err(_) => anyhow::bail!(
            "DAP session timed out after {}ms",
            DAP_SESSION_TIMEOUT.as_millis()
        ),
    }
}

/// Executes the DAP JSON-RPC framed session over any async reader/writer pair.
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
    let mut seq: u64 = 0;
    let mut next_seq = || {
        seq += 1;
        seq
    };

    let mut pending_events: Vec<Value> = Vec::new();

    // 1. initialize
    let init_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": init_seq,
            "type": "request",
            "command": "initialize",
            "arguments": {
                "clientID": "olem",
                "adapterID": "olem-dap",
                "linesStartAt1": true,
                "columnsStartAt1": true,
                "pathFormat": "path"
            }
        }),
    )
    .await?;
    let init_resp = read_dap_response(&mut buf_reader, init_seq, &mut pending_events).await?;
    ensure_dap_success(&init_resp, "initialize")?;

    // 2. launch
    let launch_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": launch_seq,
            "type": "request",
            "command": "launch",
            "arguments": {
                "program": program,
                "args": test_args,
                "cwd": snap_path.to_string_lossy(),
                "stopOnEntry": false
            }
        }),
    )
    .await?;
    let launch_resp = read_dap_response(&mut buf_reader, launch_seq, &mut pending_events).await?;
    ensure_dap_success(&launch_resp, "launch")?;

    // 3. setExceptionBreakpoints
    let exc_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": exc_seq,
            "type": "request",
            "command": "setExceptionBreakpoints",
            "arguments": {
                "filters": ["rust_panic", "all"]
            }
        }),
    )
    .await?;
    let _ = read_dap_response(&mut buf_reader, exc_seq, &mut pending_events).await;

    // 4. configurationDone
    let cfg_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": cfg_seq,
            "type": "request",
            "command": "configurationDone",
            "arguments": {}
        }),
    )
    .await?;
    let _ = read_dap_response(&mut buf_reader, cfg_seq, &mut pending_events).await;

    // 5. Wait for `stopped` event
    let stopped_event = wait_for_stopped_event(&mut buf_reader, &mut pending_events).await?;
    let thread_id = stopped_event
        .get("body")
        .and_then(|b| b.get("threadId"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let raw_reason = stopped_event
        .get("body")
        .and_then(|b| {
            b.get("description")
                .or_else(|| b.get("text"))
                .or_else(|| b.get("reason"))
        })
        .and_then(Value::as_str)
        .unwrap_or("exception");
    let (clean_reason, mut redacted_fields) = redact_secrets(raw_reason);

    // 6. stackTrace (hard-capped at <= 5 frames)
    let st_seq = next_seq();
    write_dap_message(
        &mut writer,
        &json!({
            "seq": st_seq,
            "type": "request",
            "command": "stackTrace",
            "arguments": {
                "threadId": thread_id,
                "startFrame": 0,
                "levels": MAX_DAP_FRAMES
            }
        }),
    )
    .await?;
    let st_resp = read_dap_response(&mut buf_reader, st_seq, &mut pending_events).await?;
    ensure_dap_success(&st_resp, "stackTrace")?;

    let raw_frames = st_resp
        .get("body")
        .and_then(|b| b.get("stackFrames"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut frames = Vec::new();
    for (idx, rf) in raw_frames.into_iter().take(MAX_DAP_FRAMES).enumerate() {
        let frame_id = rf.get("id").and_then(Value::as_i64).unwrap_or(0);
        let raw_fn = rf
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        let (fn_name, fn_red) = redact_secrets(raw_fn);
        redacted_fields += fn_red;

        let file = rf
            .get("source")
            .and_then(|s| s.get("path").or_else(|| s.get("name")))
            .and_then(Value::as_str)
            .map(|p| normalize_frame_path(p, snap_path));
        let line = rf
            .get("line")
            .and_then(Value::as_u64)
            .filter(|&l| l > 0)
            .map(|l| l as usize);

        // Fetch locals for top 2 frames (still bounded by depth <= 2 & <= 1.5 KB total)
        let mut locals = Vec::new();
        if idx < 2 && frame_id > 0 {
            let scopes_seq = next_seq();
            write_dap_message(
                &mut writer,
                &json!({
                    "seq": scopes_seq,
                    "type": "request",
                    "command": "scopes",
                    "arguments": { "frameId": frame_id }
                }),
            )
            .await?;
            if let Ok(scopes_resp) =
                read_dap_response(&mut buf_reader, scopes_seq, &mut pending_events).await
            {
                let scopes = scopes_resp
                    .get("body")
                    .and_then(|b| b.get("scopes"))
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

    // 7. disconnect cleanly
    let disc_seq = next_seq();
    let _ = write_dap_message(
        &mut writer,
        &json!({
            "seq": disc_seq,
            "type": "request",
            "command": "disconnect",
            "arguments": { "terminateDebuggee": true }
        }),
    )
    .await;

    let mut snap = FailureDiagnosticSnapshot {
        diagnostic_source: DiagnosticSource::DapSnapshot,
        adapter: Some(adapter_label.to_string()),
        fallback_reason: None,
        failed_test: failed_test.map(|s| redact_secrets(s).0),
        reason: clean_reason,
        frames,
        source_slice: Vec::new(),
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
                "seq": req_seq,
                "type": "request",
                "command": "variables",
                "arguments": {
                    "variablesReference": var_ref,
                    "count": max_items
                }
            }),
        )
        .await
        .is_err()
        {
            return Vec::new();
        }

        let resp = match read_dap_response(buf_reader, req_seq, pending_events).await {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let raw_vars = resp
            .get("body")
            .and_then(|b| b.get("variables"))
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
                    value: "[REDACTED]".to_string(),
                    var_type,
                    redacted: true,
                    children: Vec::new(),
                });
                continue;
            }

            let (clean_val, n_red) = redact_secrets(&raw_val);
            let is_redacted = n_red > 0;
            if is_redacted {
                *redacted_fields += n_red;
            }

            // Hard depth guard: NEVER fetch children when already at MAX_DAP_VAR_DEPTH!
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
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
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
    if len > 4 * 1024 * 1024 {
        anyhow::bail!("DAP message exceeds 4MB safety limit ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let val: Value = serde_json::from_slice(&body)?;
    Ok(val)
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

pub(crate) fn quote_shell_arg(arg: &str) -> String {
    if cfg!(windows) {
        format!("\"{}\"", arg.replace('"', ""))
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// Deterministic fallback: captures backtrace + static `backward_slice` when DAP is unavailable.
#[allow(clippy::too_many_arguments)]
async fn capture_via_backtrace_and_slice(
    sandbox_spec: &crate::SandboxSpec,
    snap_path: &Path,
    canon_target_dir: &Path,
    toolchain: &str,
    combined_raw: &str,
    failed_test: Option<String>,
    fallback_reason: String,
    executed_targets: &[String],
) -> FailureDiagnosticSnapshot {
    let mut diagnostic_text = combined_raw.to_string();

    // Re-run only the failing test, retaining the failed command's package/targets/features.
    if toolchain == "cargo"
        && !combined_raw.contains("stack backtrace:")
        && let Some(original) = executed_targets.last()
        && let Some(test_name) = failed_test.as_deref()
        && let Some(cmd_str) = cargo_single_test_command(original, test_name)
    {
        let mut spec = sandbox_spec.clone();
        spec.client_env
            .insert("RUST_BACKTRACE".to_string(), "1".to_string());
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
    let raw_reason = extract_failure_reason(&diagnostic_text);
    let (clean_reason, r_red) = redact_secrets(&raw_reason);
    redacted_fields += r_red;

    let mut frames = parse_backtrace_frames(&diagnostic_text, snap_path);
    for fr in &mut frames {
        let (clean_fn, n_red) = redact_secrets(&fr.function);
        fr.function = clean_fn;
        redacted_fields += n_red;
    }
    frames.truncate(MAX_DAP_FRAMES);

    let mut source_slice = Vec::new();
    if let Some((file, line)) = frames.iter().find_map(|fr| fr.file.as_deref().zip(fr.line)) {
        let (lines, s_red) = extract_redacted_source_slice(snap_path, file, line);
        source_slice = lines;
        redacted_fields += s_red;
    }

    let clean_test = failed_test.map(|t| {
        let (ct, n) = redact_secrets(&t);
        redacted_fields += n;
        ct
    });

    FailureDiagnosticSnapshot {
        diagnostic_source: DiagnosticSource::FallbackBacktraceSlice,
        adapter: None,
        fallback_reason: Some(redact_secrets(&fallback_reason).0),
        failed_test: clean_test,
        reason: clean_reason,
        frames,
        source_slice,
        redacted_fields,
        serialized_bytes: 0,
        truncated: false,
    }
}

fn extract_redacted_source_slice(
    snap_path: &Path,
    rel_or_abs: &str,
    line: usize,
) -> (Vec<String>, usize) {
    let candidate = if Path::new(rel_or_abs).is_absolute() {
        PathBuf::from(rel_or_abs)
    } else {
        snap_path.join(rel_or_abs)
    };
    let Ok(source) = std::fs::read_to_string(&candidate) else {
        return (Vec::new(), 0);
    };
    let mut redactions = 0usize;
    let grammar = GrammarId::from_path(&candidate);
    if grammar != GrammarId::PlainText
        && let Ok(slice) = backward_slice(rel_or_abs, grammar, &source, line, None)
        && !slice.lines.is_empty()
    {
        let mut out = Vec::new();
        for sl in slice.lines.into_iter().take(8) {
            let (clean, n) = redact_secrets(sl.text.trim_end());
            redactions += n;
            out.push(format!("L{}: {}", sl.line, truncate_str(&clean, 88)));
        }
        return (out, redactions);
    }
    // Lightweight context window fallback for non-sliced grammars
    let all_lines: Vec<&str> = source.lines().collect();
    if all_lines.is_empty() || line == 0 {
        return (Vec::new(), 0);
    }
    let start = line.saturating_sub(3).max(1);
    let end = (line + 2).min(all_lines.len());
    let mut out = Vec::new();
    for ln in start..=end {
        let (clean, n) = redact_secrets(all_lines[ln - 1].trim_end());
        redactions += n;
        out.push(format!("L{ln}: {}", truncate_str(&clean, 88)));
    }
    (out, redactions)
}

fn extract_failed_test_name(toolchain: &str, output: &str) -> Option<String> {
    if toolchain == "cargo" {
        // e.g. `test billing::tests::discount_fails ... FAILED`
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("test ")
                && let Some((name, status)) = rest.split_once(" ... ")
                && status.trim().starts_with("FAILED")
            {
                return Some(name.trim().to_string());
            }
        }
        // e.g. `thread 'billing::tests::discount_fails' panicked at ...`
        for line in output.lines() {
            if let Some(idx) = line.find("thread '") {
                let after = &line[idx + 8..];
                if let Some(end) = after.find('\'') {
                    let name = &after[..end];
                    if !name.is_empty() && name != "main" {
                        return Some(name.to_string());
                    }
                }
            }
        }
    } else if toolchain == "pytest" {
        for line in output.lines() {
            if let Some(rest) = line.trim().strip_prefix("FAILED ") {
                let name = rest.split_whitespace().next().unwrap_or("").trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    } else if toolchain == "node" {
        for line in output.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("not ok ") {
                return Some(truncate_str(rest.trim(), 80));
            }
        }
    } else if toolchain == "go" {
        for line in output.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("--- FAIL: ") {
                let name = rest.split_whitespace().next().unwrap_or("").trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    } else if toolchain == "maven" || toolchain == "gradle" {
        for line in output.lines() {
            let t = line.trim();
            // Gradle: `com.acme.OrderTest > testCalc() FAILED`
            if let Some(before) = t.strip_suffix(" FAILED")
                && before.contains(" > ")
            {
                return Some(truncate_str(before.trim(), 80));
            }
            // Surefire: `[ERROR]   OrderTest.testCalc:42 ...`
            if let Some(rest) = t.strip_prefix("[ERROR]") {
                let tok = rest.split_whitespace().next().unwrap_or("");
                if tok.contains('.') && tok.contains(':') {
                    let test_sym = tok.split(':').next().unwrap_or(tok);
                    if !test_sym.is_empty() {
                        return Some(test_sym.to_string());
                    }
                }
            }
        }
    } else if toolchain == "ctest" {
        let mut after_header = false;
        for line in output.lines() {
            let t = line.trim();
            if t.contains("The following tests FAILED:") {
                after_header = true;
                continue;
            }
            if after_header
                && let Some((_, rest)) = t.split_once(" - ")
            {
                let name = rest.split_whitespace().next().unwrap_or("").trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

fn extract_failure_reason(output: &str) -> String {
    let lines: Vec<&str> = output.lines().collect();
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
        .map(|l| truncate_str(l.trim(), 180))
        .unwrap_or_else(|| "test verification failed".to_string())
}

fn parse_backtrace_frames(output: &str, snap_path: &Path) -> Vec<DapFrameView> {
    let mut workspace_frames: Vec<DapFrameView> = Vec::new();
    let mut other_frames: Vec<DapFrameView> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // 1. Direct panic location: `thread '...' panicked at src/foo.rs:42:9:`
    for line in output.lines() {
        if let Some(pos) = line.find("panicked at ") {
            let rest = line[pos + "panicked at ".len()..]
                .trim()
                .trim_end_matches(':');
            if let Some((path, ln)) = parse_file_line(rest) {
                let norm = normalize_frame_path(&path, snap_path);
                let key = (norm.clone(), ln);
                if seen.insert(key) {
                    let frame = DapFrameView {
                        function: "panic_site".to_string(),
                        file: Some(norm.clone()),
                        line: Some(ln),
                        locals: Vec::new(),
                    };
                    if is_workspace_source(&norm, snap_path) {
                        workspace_frames.push(frame);
                    } else {
                        other_frames.push(frame);
                    }
                }
            }
        }
    }

    // 2. Rust backtrace pairs:
    //    `   4: my_crate::billing::compute`
    //    `             at ./src/billing.rs:42:9`
    let lines: Vec<&str> = output.lines().collect();
    for i in 0..lines.len() {
        let trimmed = lines[i].trim();
        if let Some((num_s, fn_part)) = trimmed.split_once(':')
            && !num_s.is_empty()
            && num_s.chars().all(|c| c.is_ascii_digit())
        {
            let fn_name = fn_part.trim().to_string();
            let mut file_opt = None;
            let mut line_opt = None;
            if let Some(next_line) = lines.get(i + 1) {
                let nt = next_line.trim();
                if let Some(at_rest) = nt.strip_prefix("at ")
                    && let Some((p, ln)) = parse_file_line(at_rest)
                {
                    file_opt = Some(normalize_frame_path(&p, snap_path));
                    line_opt = Some(ln);
                }
            }
            if let (Some(f), Some(l)) = (file_opt.clone(), line_opt) {
                let key = (f.clone(), l);
                if !seen.insert(key) {
                    continue;
                }
                let frame = DapFrameView {
                    function: truncate_str(&fn_name, 72),
                    file: Some(f.clone()),
                    line: Some(l),
                    locals: Vec::new(),
                };
                if is_workspace_source(&f, snap_path) {
                    workspace_frames.push(frame);
                } else if !fn_name.starts_with("std::")
                    && !fn_name.starts_with("core::")
                    && !fn_name.starts_with("__rust_")
                    && !fn_name.starts_with("test::")
                {
                    other_frames.push(frame);
                }
            }
        }
    }

    // 3. Multi-language compiler / runtime / test stack frames
    if workspace_frames.is_empty() {
        let lines: Vec<&str> = output.lines().collect();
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
                workspace_frames.push(DapFrameView {
                    function: truncate_str(&func, 72),
                    file: Some(path),
                    line: Some(ln),
                    locals: Vec::new(),
                });
            }
        };

        for i in 0..lines.len() {
            let line = lines[i];
            let trimmed = line.trim();

            // 3a. Rust compiler `--> src/foo.rs:12:5`
            if let Some(rest) = trimmed.strip_prefix("--> ")
                && let Some((p, ln)) = parse_file_line(rest)
            {
                push_frame("diagnostic_site".to_string(), &p, ln);
                continue;
            }

            // 3b. Python traceback: `File "src/app.py", line 42, in compute`
            if let Some(rest) = trimmed.strip_prefix("File \"")
                && let Some((path, after_q)) = rest.split_once("\", line ")
            {
                let ln_str = after_q
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("");
                if let Ok(ln) = ln_str.parse::<usize>() {
                    let fn_name = after_q
                        .split_once(", in ")
                        .map(|(_, f)| f.trim())
                        .filter(|f| !f.is_empty())
                        .unwrap_or("python_frame");
                    push_frame(fn_name.to_string(), path, ln);
                    continue;
                }
            }

            // 3c. Java stack frame: `at com.acme.OrderService.calc(OrderService.java:42)`
            if let Some(rest) = trimmed.strip_prefix("at ")
                && let Some(open) = rest.rfind('(')
                && let Some(close) = rest[open + 1..].find(')')
            {
                let inside = &rest[open + 1..open + 1 + close];
                let fn_part = rest[..open].trim();
                if let Some((file_part, ln)) = parse_file_line(inside) {
                    if file_part.ends_with(".java") && fn_part.contains('.') {
                        // Derive relative package path `com/acme/OrderService.java`
                        let mut segs: Vec<&str> = fn_part.split('.').collect();
                        if segs.len() >= 2 {
                            segs.pop(); // method name
                            segs.pop(); // class name (file_part has outer class filename)
                        }
                        let pkg_rel = if segs.is_empty() {
                            file_part.clone()
                        } else {
                            format!("{}/{file_part}", segs.join("/"))
                        };
                        push_frame(fn_part.to_string(), &pkg_rel, ln);
                        continue;
                    } else if matches!(
                        Path::new(&file_part).extension().and_then(|e| e.to_str()),
                        Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
                    ) {
                        // 3d. Node / V8 / Vitest / Jest: `at fnName (src/foo.ts:42:13)`
                        let clean_p = file_part.strip_prefix("file://").unwrap_or(&file_part);
                        push_frame(fn_part.to_string(), clean_p, ln);
                        continue;
                    }
                }
            }

            // 3d-alt. Bare Node/V8 frame: `at src/foo.js:42:5`
            if let Some(rest) = trimmed.strip_prefix("at ")
                && !rest.contains('(')
                && let Some((p, ln)) = parse_file_line(rest)
            {
                let clean_p = p.strip_prefix("file://").unwrap_or(&p);
                push_frame("js_frame".to_string(), clean_p, ln);
                continue;
            }

            // 3e. Go panic frame: `\t/abs/or/rel/file.go:42 +0x3c` or Go testing: `foo_test.go:42: msg`
            if trimmed.contains(".go:") {
                let first_tok = trimmed.split_whitespace().next().unwrap_or("");
                let clean_tok = first_tok.trim_end_matches(':');
                if let Some((p, ln)) = parse_file_line(clean_tok)
                    && p.ends_with(".go")
                {
                    let fn_name = i
                        .checked_sub(1)
                        .and_then(|pi| lines.get(pi))
                        .map(|prev| prev.trim())
                        .filter(|prev| {
                            !prev.is_empty()
                                && !prev.starts_with("---")
                                && !prev.contains(".go:")
                                && prev.contains('(')
                        })
                        .map(|prev| prev.split('(').next().unwrap_or(prev).trim())
                        .unwrap_or("go_frame");
                    push_frame(fn_name.to_string(), &p, ln);
                    continue;
                }
            }

            // 3f. C / C++ GDB/ASan (`#0 0x... in fn at src/a.cpp:42`) or GCC/Clang/GTest (`src/a.cpp:42:10: error:` / `src/a.cpp:42: Failure`)
            if let Some(at_idx) = trimmed.find(" at ")
                && trimmed.starts_with('#')
                && let Some((p, ln)) = parse_file_line(&trimmed[at_idx + 4..])
            {
                let fn_name = trimmed
                    .split_once(" in ")
                    .and_then(|(_, r)| r.split_once(" at "))
                    .map(|(f, _)| f.trim())
                    .unwrap_or("cpp_frame");
                push_frame(fn_name.to_string(), &p, ln);
                continue;
            }
            if let Some(first_tok) = trimmed.split_whitespace().next() {
                let clean_tok = first_tok.trim_end_matches(':');
                if let Some((p, ln)) = parse_file_line(clean_tok)
                    && matches!(
                        Path::new(&p).extension().and_then(|e| e.to_str()),
                        Some("c" | "cc" | "cpp" | "cxx" | "h" | "hpp")
                    )
                {
                    push_frame("cpp_diagnostic".to_string(), &p, ln);
                }
            }
        }
    }

    workspace_frames.extend(other_frames);
    workspace_frames.truncate(MAX_DAP_FRAMES);
    workspace_frames
}

/// Resolves a package-relative or filename-only frame path (e.g. `com/acme/Order.java` or `pay_test.go`)
/// against files inside `snap_path`.
fn resolve_workspace_suffix_path(snap_path: &Path, candidate: &str) -> Option<String> {
    let cand = candidate.trim().replace('\\', "/").trim_start_matches("./").to_string();
    if cand.is_empty() || Path::new(&cand).is_absolute() {
        return None;
    }
    if snap_path.join(&cand).is_file() {
        return Some(cand);
    }
    // Common Java Maven/Gradle roots first
    for prefix in ["src/main/java/", "src/test/java/"] {
        let rel = format!("{prefix}{cand}");
        if snap_path.join(&rel).is_file() {
            return Some(rel);
        }
    }
    let suffix = format!("/{cand}");
    let mut matched: Option<String> = None;
    for entry in ignore::WalkBuilder::new(snap_path)
        .hidden(true)
        .git_ignore(true)
        .max_depth(Some(12))
        .build()
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(snap_path) else {
            continue;
        };
        let norm = rel.to_string_lossy().replace('\\', "/");
        if norm == cand || norm.ends_with(&suffix) {
            if matched.is_some() {
                return None; // ambiguous filename
            }
            matched = Some(norm);
        }
    }
    matched
}

fn parse_file_line(s: &str) -> Option<(String, usize)> {
    let trimmed = s.trim().trim_matches('\'').trim_matches('"');
    let parts: Vec<&str> = trimmed.rsplitn(3, ':').collect();
    // Handle `path:line:col` or `path:line`
    if parts.len() == 3
        && let (Ok(_col), Ok(ln)) = (parts[0].parse::<usize>(), parts[1].parse::<usize>())
    {
        return Some((parts[2].to_string(), ln));
    }
    if parts.len() >= 2
        && let Ok(ln) = parts[0].parse::<usize>()
    {
        let path_part = trimmed.rsplit_once(':')?.0;
        return Some((path_part.to_string(), ln));
    }
    None
}

fn strip_windows_verbatim(p: &str) -> &str {
    p.strip_prefix("//?/UNC/")
        .or_else(|| p.strip_prefix("//?/"))
        .unwrap_or(p)
}

fn normalize_frame_path(raw: &str, snap_path: &Path) -> String {
    let raw_slash = raw.trim().replace('\\', "/");
    let raw_clean = strip_windows_verbatim(&raw_slash);
    let cleaned = raw_clean.trim_start_matches("./");

    let snap_slash = snap_path.to_string_lossy().replace('\\', "/");
    let snap_clean = strip_windows_verbatim(&snap_slash).trim_end_matches('/');

    if let Some(rest) = cleaned.strip_prefix(snap_clean)
        && let Some(rel) = rest.strip_prefix('/')
    {
        return rel.to_string();
    }
    #[cfg(windows)]
    if cleaned.len() > snap_clean.len()
        && cleaned.is_char_boundary(snap_clean.len())
        && cleaned.as_bytes()[snap_clean.len()] == b'/'
        && cleaned[..snap_clean.len()].eq_ignore_ascii_case(snap_clean)
    {
        return cleaned[snap_clean.len() + 1..].to_string();
    }
    cleaned.to_string()
}

fn is_workspace_source(norm_path: &str, snap_path: &Path) -> bool {
    if norm_path.starts_with("/rustc/") || norm_path.contains("/.cargo/registry/") {
        return false;
    }
    if Path::new(norm_path).is_absolute() {
        let snap_slash = snap_path.to_string_lossy().replace('\\', "/");
        let snap_clean = strip_windows_verbatim(&snap_slash).trim_end_matches('/');
        if norm_path.starts_with(snap_clean) {
            return true;
        }
        #[cfg(windows)]
        if norm_path.len() >= snap_clean.len()
            && norm_path.is_char_boundary(snap_clean.len())
            && norm_path[..snap_clean.len()].eq_ignore_ascii_case(snap_clean)
        {
            return true;
        }
        return Path::new(norm_path).starts_with(snap_path);
    }
    snap_path.join(norm_path).is_file()
}

pub fn is_sensitive_variable_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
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
    ];
    PATTERNS.iter().any(|p| low.contains(p))
}

fn enforce_var_depth(vars: &mut [DapVariable], depth: usize) {
    for v in vars.iter_mut() {
        if depth >= MAX_DAP_VAR_DEPTH {
            v.children.clear();
        } else {
            enforce_var_depth(&mut v.children, depth + 1);
        }
    }
}

fn truncate_var_values(vars: &mut [DapVariable], max_chars: usize) {
    for v in vars.iter_mut() {
        v.value = truncate_str(&v.value, max_chars);
        truncate_var_values(&mut v.children, max_chars);
    }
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

/// Progressively compacts a `FailureDiagnosticSnapshot` until its exact JSON length is `<= max_bytes`
/// while preserving `frames <= 5` and variable depth `<= 2`.
pub fn compact_snapshot_to_budget(snap: &mut FailureDiagnosticSnapshot, max_bytes: usize) {
    if snap.frames.len() > MAX_DAP_FRAMES {
        snap.frames.truncate(MAX_DAP_FRAMES);
        snap.truncated = true;
    }
    for fr in &mut snap.frames {
        enforce_var_depth(&mut fr.locals, 0);
    }

    let measure = |s: &mut FailureDiagnosticSnapshot| -> usize {
        // Two-pass fixpoint so `serialized_bytes` matches the exact serialized UTF-8 byte length.
        let l1 = serde_json::to_string(s).map(|j| j.len()).unwrap_or(0);
        s.serialized_bytes = l1;
        let l2 = serde_json::to_string(s).map(|j| j.len()).unwrap_or(l1);
        s.serialized_bytes = l2;
        l2
    };

    if measure(snap) <= max_bytes {
        return;
    }

    snap.truncated = true;

    // Pass 1: tighten value & line lengths
    for max_len in [48usize, 28, 16] {
        for fr in &mut snap.frames {
            truncate_var_values(&mut fr.locals, max_len);
        }
        for line in &mut snap.source_slice {
            *line = truncate_str(line, max_len + 24);
        }
        snap.reason = truncate_str(&snap.reason, 120);
        if measure(snap) <= max_bytes {
            return;
        }
    }

    // Pass 2: trim nested variable children (depth 2 -> depth 1 -> depth 0)
    for keep_depth in [1usize, 0] {
        for fr in &mut snap.frames {
            trim_var_depth(&mut fr.locals, keep_depth, 0);
        }
        if measure(snap) <= max_bytes {
            return;
        }
    }

    // Pass 3: drop locals on non-top frames and shrink source_slice
    for fr in snap.frames.iter_mut().skip(1) {
        fr.locals.clear();
    }
    if measure(snap) <= max_bytes {
        return;
    }

    for keep_slice in [5usize, 3, 1, 0] {
        snap.source_slice.truncate(keep_slice);
        if measure(snap) <= max_bytes {
            return;
        }
    }

    // Pass 4: shrink locals on top frame & lower frames
    for keep_locals in [4usize, 2, 1, 0] {
        if let Some(top) = snap.frames.first_mut() {
            top.locals.truncate(keep_locals);
        }
        if measure(snap) <= max_bytes {
            return;
        }
    }

    while snap.frames.len() > 1 && measure(snap) > max_bytes {
        snap.frames.pop();
    }
    if measure(snap) > max_bytes {
        if let Some(ref mut fb) = snap.fallback_reason {
            *fb = truncate_str(fb, 64);
        }
        snap.reason = truncate_str(&snap.reason, 64);
        measure(snap);
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

/// Formats a compact single-line summary of the diagnostic snapshot for human/agent log output.
pub fn format_snapshot_summary_line(snap: &FailureDiagnosticSnapshot) -> String {
    let src = match snap.diagnostic_source {
        DiagnosticSource::DapSnapshot => "dap_snapshot",
        DiagnosticSource::FallbackBacktraceSlice => "fallback_backtrace_slice",
    };
    let top_loc = snap
        .frames
        .first()
        .map(|f| match (&f.file, f.line) {
            (Some(file), Some(line)) => format!("{} ({file}:{line})", f.function),
            _ => f.function.clone(),
        })
        .unwrap_or_else(|| "none".to_string());
    format!(
        "[Diagnostic | diagnostic_source={src} | frames={} | redacted={} | bytes={}/{}] top={top_loc}\n",
        snap.frames.len(),
        snap.redacted_fields,
        snap.serialized_bytes,
        MAX_SNAPSHOT_BYTES
    )
}

/// Built-in deterministic mock DAP adapter invoked via `olem __mock-dap-adapter` for testing.
/// Speaks standard `Content-Length` framed DAP over stdio, emitting 8 stack frames, 4-level deep
/// variables, and sensitive credentials so tests prove strict <=5 frames, <=2 depth, redaction, and <=1.5KB caps.
pub fn run_mock_dap_adapter_stdio() -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut out_seq: u64 = 1;

    let mut send = |w: &mut std::io::StdoutLock<'_>, mut payload: Value| -> Result<()> {
        payload["seq"] = json!(out_seq);
        out_seq += 1;
        let body = serde_json::to_vec(&payload)?;
        write!(w, "Content-Length: {}\r\n\r\n", body.len())?;
        w.write_all(&body)?;
        w.flush()?;
        Ok(())
    };

    loop {
        let Some(req) = read_dap_message_sync(&mut reader)? else {
            break;
        };
        let req_seq = req.get("seq").and_then(Value::as_u64).unwrap_or(0);
        let cmd = req.get("command").and_then(Value::as_str).unwrap_or("");

        match cmd {
            "initialize" => {
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "initialize",
                        "body": { "supportsConfigurationDoneRequest": true }
                    }),
                )?;
                send(
                    &mut writer,
                    json!({
                        "type": "event",
                        "event": "initialized"
                    }),
                )?;
            }
            "launch" => {
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "launch"
                    }),
                )?;
            }
            "setExceptionBreakpoints" => {
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "setExceptionBreakpoints"
                    }),
                )?;
            }
            "configurationDone" => {
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "configurationDone"
                    }),
                )?;
                send(
                    &mut writer,
                    json!({
                        "type": "event",
                        "event": "stopped",
                        "body": {
                            "reason": "exception",
                            "description": "panic in compute_total with leaked key sk-ant-api03-1234567890abcdefghijklmnop",
                            "threadId": 1,
                            "allThreadsStopped": true
                        }
                    }),
                )?;
            }
            "stackTrace" => {
                // Deliberately return 8 frames to verify the client enforces MAX_DAP_FRAMES = 5!
                let frames = (0..8)
                    .map(|i| {
                        json!({
                            "id": 100 + i,
                            "name": format!("frame_fn_{i}"),
                            "source": { "path": format!("src/mod_{i}.rs") },
                            "line": 10 + i * 7,
                            "column": 1
                        })
                    })
                    .collect::<Vec<_>>();
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "stackTrace",
                        "body": { "stackFrames": frames, "totalFrames": 8 }
                    }),
                )?;
            }
            "scopes" => {
                let frame_id = req
                    .get("arguments")
                    .and_then(|a| a.get("frameId"))
                    .and_then(Value::as_i64)
                    .unwrap_or(100);
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "scopes",
                        "body": {
                            "scopes": [{
                                "name": "Locals",
                                "variablesReference": frame_id * 10,
                                "expensive": false
                            }]
                        }
                    }),
                )?;
            }
            "variables" => {
                let var_ref = req
                    .get("arguments")
                    .and_then(|a| a.get("variablesReference"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let vars = match var_ref {
                    1000 => vec![
                        json!({"name": "order", "value": "Order { id: 42 }", "type": "Order", "variablesReference": 2000}),
                        json!({"name": "api_token", "value": "ghp_SecretTokenValue1234567890abcdef", "type": "String", "variablesReference": 0}),
                        json!({"name": "db_password", "value": "super-secret-password-999", "type": "String", "variablesReference": 0}),
                        json!({"name": "note", "value": "token sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678", "type": "String", "variablesReference": 0}),
                    ],
                    2000 => vec![
                        json!({"name": "total_cents", "value": "9900", "type": "i64", "variablesReference": 0}),
                        json!({"name": "nested", "value": "Nested { depth: 1 }", "type": "Nested", "variablesReference": 3000}),
                        json!({"name": "client_secret", "value": "nested-secret-xyz", "type": "String", "variablesReference": 0}),
                    ],
                    3000 => vec![
                        json!({"name": "discount", "value": "1500", "type": "i64", "variablesReference": 0}),
                        json!({"name": "deep_node", "value": "Deep { depth: 2 }", "type": "Deep", "variablesReference": 4000}),
                    ],
                    4000 => vec![
                        json!({"name": "forbidden_depth3", "value": "MUST_NOT_APPEAR", "type": "String", "variablesReference": 0}),
                    ],
                    _ => vec![
                        json!({"name": "caller_flag", "value": "true", "type": "bool", "variablesReference": 0}),
                    ],
                };
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "variables",
                        "body": { "variables": vars }
                    }),
                )?;
            }
            "disconnect" => {
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": "disconnect"
                    }),
                )?;
                break;
            }
            _ => {
                send(
                    &mut writer,
                    json!({
                        "type": "response",
                        "request_seq": req_seq,
                        "success": true,
                        "command": cmd
                    }),
                )?;
            }
        }
    }
    Ok(())
}

fn read_dap_message_sync<R: BufRead>(reader: &mut R) -> Result<Option<Value>> {
    let mut content_len: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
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
    let len = content_len.unwrap_or(0);
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run_verify;
    use olem_proto::{VerifyRequest, VerifyScope};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn diagnostic_build_preserves_package_targets_features_and_filter() {
        let original = "cargo test -p api --test checkout --features 'strict tracing' --no-default-features billing -- --exact --nocapture";
        assert_eq!(
            cargo_diagnostic_build_command(original).unwrap(),
            "cargo test -p api --test checkout --features 'strict tracing' --no-default-features --no-run --message-format=json"
        );
        let batched = "cargo test -p api --bin worker --test checkout";
        assert_eq!(
            cargo_diagnostic_build_command(batched).unwrap(),
            format!("{batched} --no-run --message-format=json")
        );
    }

    #[test]
    fn diagnostic_build_refuses_doctests_and_ambiguous_shell_plans() {
        for command in [
            "cargo test -p api --doc",
            "cargo check --all-targets",
            "cargo test --lib && cargo test --workspace",
            "cargo test --lib; cargo test --workspace",
        ] {
            assert!(
                cargo_diagnostic_build_command(command).is_none(),
                "{command}"
            );
        }
    }

    #[test]
    fn backtrace_rerun_runs_only_the_failed_test_within_the_failed_command() {
        assert_eq!(
            cargo_single_test_command(
                "cargo test -p api --lib billing -- --test-threads=1",
                "billing::tests::rounds_up"
            )
            .unwrap(),
            format!(
                "cargo test -p api --lib -- {} --exact --nocapture",
                quote_shell_arg("billing::tests::rounds_up")
            )
        );
        assert_eq!(
            cargo_single_test_command(
                "cargo test --package api --bin worker --test checkout --bench perf --example demo --features 'a b' --profile fast --target x86_64-unknown-linux-gnu --manifest-path api/Cargo.toml --bins --tests --all-targets --all-features --no-default-features stale_filter",
                "checkout::tests::fails"
            )
            .unwrap(),
            format!(
                "cargo test --package api --bin worker --test checkout --bench perf --example demo --features 'a b' --profile fast --target x86_64-unknown-linux-gnu --manifest-path api/Cargo.toml --bins --tests --all-targets --all-features --no-default-features -- {} --exact --nocapture",
                quote_shell_arg("checkout::tests::fails")
            )
        );
        assert_eq!(
            cargo_single_test_command(
                "cargo test -p api --lib -- billing other",
                "other::tests::edge"
            )
            .unwrap(),
            format!(
                "cargo test -p api --lib -- {} --exact --nocapture",
                quote_shell_arg("other::tests::edge")
            )
        );
        assert!(cargo_single_test_command("cargo test -p api --doc", "rounds_up").is_none());
    }

    static DAP_ENV_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn max_var_depth(vars: &[DapVariable], current: usize) -> usize {
        let mut best = current;
        for v in vars {
            if !v.children.is_empty() {
                best = best.max(max_var_depth(&v.children, current + 1));
            }
        }
        best
    }

    #[tokio::test]
    async fn dap_protocol_enforces_frame_depth_redaction_and_1536b_budget() {
        let _lock = DAP_ENV_GUARD.lock().await;
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"dap_live_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            r#"pub fn fail_billing(x: i64) -> i64 {
    assert_eq!(x, 42, "billing mismatch");
    x
}

#[cfg(test)]
mod tests {
    #[test]
    fn billing_panics() {
        super::fail_billing(7);
    }
}
"#,
        )
        .unwrap();

        // Locate compiled `olem` binary from current_exe sibling or workspace target/{debug,release}
        let bin_name = format!("olem{}", std::env::consts::EXE_SUFFIX);
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap().parent().unwrap();
        let mut candidates = Vec::new();
        if let Ok(cur) = std::env::current_exe()
            && let Some(parent) = cur.parent()
        {
            candidates.push(parent.join(&bin_name));
            if let Some(grand) = parent.parent() {
                candidates.push(grand.join(&bin_name));
            }
        }
        candidates.push(ws_root.join("target/debug").join(&bin_name));
        candidates.push(ws_root.join("target/release").join(&bin_name));
        let olem_bin = candidates
            .into_iter()
            .find(|p| p.is_file())
            .expect("build `olem-cli` before running dap live test (`cargo build -p olem-cli`)");

        // SAFETY: serialized via DAP_ENV_GUARD across DAP tests in this process
        unsafe {
            std::env::remove_var("OLEM_DISABLE_DAP");
            std::env::set_var("OLEM_DAP_ADAPTER_BIN", &olem_bin);
            std::env::set_var("OLEM_DAP_ADAPTER_ARGS", "__mock-dap-adapter");
        }

        let resp = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        unsafe {
            std::env::remove_var("OLEM_DAP_ADAPTER_BIN");
            std::env::remove_var("OLEM_DAP_ADAPTER_ARGS");
        }

        assert!(!resp.passed, "failing test should fail verify");
        let snap = resp
            .diagnostic_snapshot
            .as_ref()
            .expect("diagnostic_snapshot must be captured on test failure");
        assert_eq!(snap.diagnostic_source, DiagnosticSource::DapSnapshot);
        assert!(
            snap.frames.len() <= MAX_DAP_FRAMES && !snap.frames.is_empty(),
            "frames must be 1..=5, got {}",
            snap.frames.len()
        );
        for fr in &snap.frames {
            if !fr.locals.is_empty() {
                assert!(
                    max_var_depth(&fr.locals, 0) <= MAX_DAP_VAR_DEPTH,
                    "variable depth exceeded 2: {:?}",
                    fr.locals
                );
            }
        }
        let json_str = serde_json::to_string(snap).unwrap();
        assert!(
            json_str.len() <= MAX_SNAPSHOT_BYTES,
            "snapshot JSON {} bytes exceeded 1.5KB cap: {json_str}",
            json_str.len()
        );
        assert_eq!(snap.serialized_bytes, json_str.len());
        assert!(
            snap.redacted_fields >= 4,
            "expected >=4 redacted fields: {snap:?}"
        );
        for forbidden in [
            "ghp_SecretTokenValue",
            "super-secret-password",
            "sk-proj-",
            "sk-ant-api03",
            "nested-secret-xyz",
            "MUST_NOT_APPEAR",
            "forbidden_depth3",
        ] {
            assert!(
                !json_str.contains(forbidden),
                "leaked forbidden value `{forbidden}` in snapshot: {json_str}"
            );
        }
    }

    #[tokio::test]
    async fn dap_fallback_captures_backtrace_and_static_slice_under_budget() {
        let _lock = DAP_ENV_GUARD.lock().await;
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"dap_fallback_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            r#"pub fn compute_discount(price: i64, rate: i64) -> i64 {
    let adjusted = price - rate;
    assert_eq!(adjusted, 999, "unexpected adjusted total with key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678");
    adjusted
}

#[cfg(test)]
mod tests {
    #[test]
    fn discount_panics() {
        super::compute_discount(100, 10);
    }
}
"#,
        )
        .unwrap();

        unsafe {
            std::env::set_var("OLEM_DISABLE_DAP", "1");
            std::env::remove_var("OLEM_DAP_ADAPTER_BIN");
            std::env::remove_var("OLEM_DAP_ADAPTER_ARGS");
        }

        let resp = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        unsafe {
            std::env::remove_var("OLEM_DISABLE_DAP");
        }

        assert!(!resp.passed);
        let snap = resp
            .diagnostic_snapshot
            .as_ref()
            .expect("fallback diagnostic_snapshot must be populated");
        assert_eq!(
            snap.diagnostic_source,
            DiagnosticSource::FallbackBacktraceSlice
        );
        assert!(snap.fallback_reason.is_some());
        assert!(!snap.frames.is_empty() && snap.frames.len() <= MAX_DAP_FRAMES);
        assert!(
            !snap.source_slice.is_empty(),
            "fallback must include static source slice: {snap:?}"
        );
        let json_str = serde_json::to_string(snap).unwrap();
        assert!(
            json_str.len() <= MAX_SNAPSHOT_BYTES,
            "fallback snapshot {} bytes exceeded 1.5KB: {json_str}",
            json_str.len()
        );
        assert!(!json_str.contains("sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        assert!(snap.redacted_fields >= 1);
    }

    #[test]
    fn normalize_frame_path_handles_windows_verbatim_and_relative_backslashes() {
        let snap = Path::new(r"\\?\C:\Users\runner\AppData\Local\Temp\snap-1");
        assert_eq!(normalize_frame_path(r".\src\lib.rs", snap), "src/lib.rs");
        assert_eq!(
            normalize_frame_path(
                r"C:\Users\runner\AppData\Local\Temp\snap-1\src\lib.rs",
                snap
            ),
            "src/lib.rs"
        );
        assert_eq!(
            normalize_frame_path(
                r"\\?\C:\Users\runner\AppData\Local\Temp\snap-1\tests\checkout.rs",
                snap
            ),
            "tests/checkout.rs"
        );
    }

    #[tokio::test]
    async fn resolve_debug_program_probes_multi_target_executables_for_failed_test() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"dap_multi_target\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "#[cfg(test)]\nmod lib_tests { #[test] fn lib_unit() { assert_eq!(1, 1); } }\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/alpha.rs"),
            "#[test]\nfn alpha_only() { assert_eq!(2, 2); }\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/beta.rs"),
            "#[test]\nfn beta_target_failure() { assert_eq!(3, 4); }\n",
        )
        .unwrap();

        let target_dir = tempdir().unwrap();
        let canon_target = fs::canonicalize(target_dir.path()).unwrap();
        let warmed = std::process::Command::new("cargo")
            .args(["test", "--all-targets", "--no-run"])
            .env("CARGO_TARGET_DIR", &canon_target)
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(warmed.success(), "pre-warming multi-target test binaries failed");
        let repo = olem_proto::discover_repo(&root);
        let sandbox = crate::build_sandbox_spec(
            &root,
            &repo.common_dir,
            &root,
            &canon_target,
            "test-multi",
        );
        let adapter = DapAdapterSpec {
            program: PathBuf::from("lldb-dap"),
            args: Vec::new(),
            label: "lldb-dap".to_string(),
        };
        let executed = vec!["cargo test --all-targets".to_string()];

        let resolved_beta = resolve_debug_program(
            &sandbox,
            &root,
            &canon_target,
            "cargo",
            &adapter,
            Some("beta_target_failure"),
            &executed,
        )
        .await;
        let beta_path = resolved_beta
            .as_deref()
            .expect("multi-target probe must select the executable containing beta_target_failure");
        let beta_name = Path::new(beta_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        assert!(
            beta_name.starts_with("beta"),
            "expected beta test executable, got {beta_path}"
        );

        let resolved_lib = resolve_debug_program(
            &sandbox,
            &root,
            &canon_target,
            "cargo",
            &adapter,
            Some("lib_tests::lib_unit"),
            &executed,
        )
        .await;
        let lib_path = resolved_lib
            .as_deref()
            .expect("multi-target probe must select the lib test executable");
        let lib_name = Path::new(lib_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        assert!(
            lib_name.starts_with("dap_multi_target"),
            "expected lib test executable, got {lib_path}"
        );

        let resolved_missing = resolve_debug_program(
            &sandbox,
            &root,
            &canon_target,
            "cargo",
            &adapter,
            Some("nonexistent_test_name"),
            &executed,
        )
        .await;
        assert!(
            resolved_missing.is_none(),
            "unknown test name must not match any executable"
        );
    }

    #[test]
    fn parses_multilang_failed_tests_stack_frames_and_source_slices() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path();

        // Java
        fs::create_dir_all(snap.join("src/main/java/com/acme")).unwrap();
        fs::write(
            snap.join("src/main/java/com/acme/Order.java"),
            "package com.acme;\nclass Order {\n    int calc(int x) {\n        int y = x + 1;\n        return y;\n    }\n}\n",
        )
        .unwrap();
        let java_log = "java.lang.IllegalStateException: boom\n\tat com.acme.Order.calc(Order.java:5)\n[ERROR]   OrderTest.testCalc:12 expected 2\n";
        assert_eq!(
            extract_failed_test_name("maven", java_log).as_deref(),
            Some("OrderTest.testCalc")
        );
        let j_frames = parse_backtrace_frames(java_log, snap);
        assert_eq!(j_frames.len(), 1, "{j_frames:?}");
        assert_eq!(
            j_frames[0].file.as_deref(),
            Some("src/main/java/com/acme/Order.java")
        );
        assert_eq!(j_frames[0].line, Some(5));
        let (j_slice, _) = extract_redacted_source_slice(snap, "src/main/java/com/acme/Order.java", 5);
        assert!(j_slice.iter().any(|l| l.contains("int y = x + 1")), "{j_slice:?}");

        // Go
        fs::create_dir_all(snap.join("pkg/pay")).unwrap();
        fs::write(
            snap.join("pkg/pay/pay.go"),
            "package pay\nfunc Calc(x int) int {\n    y := x * 2\n    return y\n}\n",
        )
        .unwrap();
        let go_log = format!(
            "--- FAIL: TestCalc (0.00s)\npanic: bad\nexample.com/pay.Calc(0x1)\n\t{}/pkg/pay/pay.go:4 +0x12\n",
            snap.display()
        );
        assert_eq!(
            extract_failed_test_name("go", &go_log).as_deref(),
            Some("TestCalc")
        );
        let g_frames = parse_backtrace_frames(&go_log, snap);
        assert_eq!(g_frames.len(), 1, "{g_frames:?}");
        assert_eq!(g_frames[0].file.as_deref(), Some("pkg/pay/pay.go"));
        assert_eq!(g_frames[0].line, Some(4));

        // Python
        fs::write(
            snap.join("app.py"),
            "def run(x):\n    y = x + 3\n    return y\n",
        )
        .unwrap();
        let py_log = "Traceback (most recent call last):\n  File \"app.py\", line 3, in run\nAssertionError\n";
        let p_frames = parse_backtrace_frames(py_log, snap);
        assert_eq!(p_frames.len(), 1, "{p_frames:?}");
        assert_eq!(p_frames[0].file.as_deref(), Some("app.py"));
        assert_eq!(p_frames[0].function, "run");

        // Node / TS
        fs::write(snap.join("calc.ts"), "export function f(x: number) {\n  return x + 1;\n}\n").unwrap();
        let js_log = "Error: fail\n    at f (calc.ts:2:3)\n";
        let n_frames = parse_backtrace_frames(js_log, snap);
        assert_eq!(n_frames.len(), 1, "{n_frames:?}");
        assert_eq!(n_frames[0].file.as_deref(), Some("calc.ts"));
        assert_eq!(n_frames[0].line, Some(2));

        // C++ / CTest
        fs::write(snap.join("eng.cpp"), "int f(int x) {\n    return x + 1;\n}\n").unwrap();
        let cpp_log = "eng.cpp:2:5: Failure\nThe following tests FAILED:\n\t  1 - engine_test (Failed)\n";
        assert_eq!(
            extract_failed_test_name("ctest", cpp_log).as_deref(),
            Some("engine_test")
        );
        let c_frames = parse_backtrace_frames(cpp_log, snap);
        assert_eq!(c_frames.len(), 1, "{c_frames:?}");
        assert_eq!(c_frames[0].file.as_deref(), Some("eng.cpp"));
        assert_eq!(c_frames[0].line, Some(2));
    }
}
