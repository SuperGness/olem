use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::backward_slice;
use olem_proto::encoding::truncate_chars;
use olem_proto::json_frame::{self, Framing};
use olem_proto::proc_exec::quote_shell_arg;
#[cfg(test)]
use olem_proto::proc_exec::quote_shell_arg_for_platform;
use olem_proto::{
    DapFrameView, DapVariable, DiagnosticSource, FailureDiagnosticSnapshot, GrammarId,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader as AsyncBufReader};

pub const MAX_DAP_FRAMES: usize = 5;
pub const MAX_DAP_VAR_DEPTH: usize = 2;
const VARIABLES_PER_LEVEL: [usize; MAX_DAP_VAR_DEPTH + 1] = [8, 6, 4];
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
    let finish = |mut snap: FailureDiagnosticSnapshot| {
        attach_source_slice(snap_path, &mut snap);
        compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
        snap
    };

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
                Ok(snap) if !snap.frames.is_empty() => return finish(snap),
                Ok(_) => {
                    "DAP adapter produced 0 stack frames; fell back to backtrace + static slice"
                        .to_string()
                }
                Err(e) => format!(
                    "DAP capture failed ({}); fell back to backtrace + static slice",
                    truncate_chars(&redact_secrets(&format!("{e:#}")).0, 120, "...")
                ),
            }
        }
        DapProbeOutcome::Unavailable(reason) => reason,
    };

    let mut diagnostic_text = std::borrow::Cow::Borrowed(combined_raw);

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
            let diagnostic_text = diagnostic_text.to_mut();
            diagnostic_text.push('\n');
            diagnostic_text.push_str(&String::from_utf8_lossy(&out.stdout));
            diagnostic_text.push('\n');
            diagnostic_text.push_str(&String::from_utf8_lossy(&out.stderr));
        }
    }

    let snap_owned = snap_path.to_path_buf();
    let reason = extract_failure_reason(&diagnostic_text);
    let diag_owned = diagnostic_text.into_owned();
    let failed_owned = failed_test.clone();
    let fallback_owned = fallback_reason.clone();
    tokio::task::spawn_blocking(move || {
        let frames = parse_backtrace_frames(&diag_owned, &snap_owned);
        let mut snap = diagnostic_snapshot(
            &reason,
            frames,
            failed_owned.as_deref(),
            None,
            Some(&fallback_owned),
            0,
        );
        attach_source_slice(&snap_owned, &mut snap);
        compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
        snap
    })
    .await
    .unwrap_or_else(|_| {
        diagnostic_snapshot(
            &extract_failure_reason(combined_raw),
            Vec::new(),
            failed_test.as_deref(),
            None,
            Some(&fallback_reason),
            0,
        )
    })
}

fn diagnostic_snapshot(
    reason: &str,
    mut frames: Vec<DapFrameView>,
    failed_test: Option<&str>,
    adapter: Option<&str>,
    fallback_reason: Option<&str>,
    mut redacted_fields: usize,
) -> FailureDiagnosticSnapshot {
    let mut redact = |value: &str| {
        let (clean, count) = redact_secrets(value);
        redacted_fields += count;
        clean
    };
    for frame in &mut frames {
        frame.function = redact(&frame.function);
    }
    FailureDiagnosticSnapshot {
        diagnostic_source: if adapter.is_some() {
            DiagnosticSource::DapSnapshot
        } else {
            DiagnosticSource::FallbackBacktraceSlice
        },
        adapter: adapter.map(&mut redact),
        fallback_reason: fallback_reason.map(&mut redact),
        failed_test: failed_test.map(&mut redact),
        reason: redact(reason),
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
    }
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

fn child_wait_succeeded<T>(
    result: &Result<Result<T, std::io::Error>, tokio::time::error::Elapsed>,
) -> bool {
    matches!(result, Ok(Ok(_)))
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
        crate::build_sandboxed_argv_command(sandbox_spec, spec.program.as_os_str(), &spec.args)?;
    crate::apply_spec_env(&mut cmd, sandbox_spec, canon_target_dir);
    cmd.current_dir(snap_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // `VerifyProcessGuard` owns kill/reap on drop; enabling `kill_on_drop` would signal a
    // PID already reaped by `VerifyProcessGuard::drop` (PID reuse hazard).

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
    let res = DapSession::new(stdin, stdout)
        .capture(
            &spec.label,
            program,
            &test_args,
            snap_path,
            failed_test,
            session_timeout,
        )
        .await;

    tree_guard.inner.kill_tree();
    let _ = child.start_kill();
    let wait = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
    if child_wait_succeeded(&wait) {
        tree_guard.disarm();
    }

    res
}

/// Executes a bounded DAP JSON-RPC session (`<= 5` frames, depth `<= 2`, `<= 1.5 KB`, redacted).
pub async fn run_dap_protocol<W, R>(
    writer: W,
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
    let mut snap = DapSession::new(writer, reader)
        .capture(
            adapter_label,
            program,
            test_args,
            snap_path,
            failed_test,
            DAP_SESSION_TIMEOUT,
        )
        .await?;
    compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
    Ok(snap)
}

struct DapInput<R> {
    reader: AsyncBufReader<R>,
    initialized: bool,
    launch: Option<u64>,
    stopped: Option<Value>,
}

impl<R: AsyncRead + Unpin> DapInput<R> {
    // Only the launch reply can arrive during another request. Retain the
    // first stop, not every console-output event emitted by the debuggee.
    async fn receive(&mut self, seq_expected: u64) -> Result<Option<Value>> {
        let mut msg = read_dap_message(&mut self.reader).await?;
        match msg["type"].as_str() {
            Some("response") => {
                let seq = msg["request_seq"]
                    .as_u64()
                    .context("missing DAP request_seq")?;
                if self.launch == Some(seq) {
                    self.launch = None;
                    ensure_dap_success(&msg, "launch")?;
                } else if seq == seq_expected {
                    return Ok(Some(msg));
                }
            }
            Some("event") => match msg["event"].as_str() {
                Some("initialized") => self.initialized = true,
                Some("stopped") if self.stopped.is_none() => {
                    self.stopped = Some(msg["body"].take())
                }
                Some("terminated" | "exited") if self.stopped.is_none() => {
                    anyhow::bail!("debuggee exited before stopping on failure")
                }
                _ => {}
            },
            _ => {}
        }
        Ok(None)
    }

    async fn reply(&mut self, command: &str, seq: u64) -> Result<Value> {
        if command == "disconnect" {
            return Ok(Value::Null);
        }
        // Some adapters defer their launch response until configurationDone.
        if command == "launch" {
            self.launch = Some(seq);
            while self.launch.is_some() && !self.initialized {
                self.receive(seq).await?;
            }
            return Ok(Value::Null);
        }
        loop {
            let Some(mut response) = self.receive(seq).await? else {
                continue;
            };
            // Not all adapters support configuring exceptions or enumerating
            // variables. Only an explicit rejection is optional, never an I/O failure.
            if response["success"] == false
                && matches!(
                    command,
                    "setExceptionBreakpoints" | "configurationDone" | "scopes" | "variables"
                )
            {
                return Ok(Value::Null);
            }
            ensure_dap_success(&response, command)?;
            return Ok(response["body"].take());
        }
    }
}

struct DapSession<W, R> {
    writer: W,
    input: DapInput<R>,
    seq: u64,
    command: &'static str,
    truncated: bool,
    redacted: usize,
}

impl<W: AsyncWrite + Unpin + Send, R: AsyncRead + Unpin + Send> DapSession<W, R> {
    fn new(writer: W, reader: R) -> Self {
        Self {
            writer,
            input: DapInput {
                reader: AsyncBufReader::new(reader),
                initialized: false,
                launch: None,
                stopped: None,
            },
            seq: 0,
            command: "initialize",
            truncated: false,
            redacted: 0,
        }
    }

    async fn request(&mut self, command: &'static str, arguments: Value) -> Result<Value> {
        self.seq += 1;
        self.command = command;
        let message = json!({
            "seq": self.seq, "type": "request", "command": command, "arguments": arguments
        });
        // Drain output as we write: an adapter may be finishing its previous
        // reply while waiting for us to empty its pipe before reading again.
        let (_, reply) = tokio::try_join!(
            write_dap_message(&mut self.writer, &message),
            self.input.reply(command, self.seq)
        )
        .with_context(|| format!("stage=dap_exchange command={command} seq={}", self.seq))?;
        Ok(reply)
    }

    async fn capture(
        mut self,
        adapter: &str,
        program: &str,
        args: &[String],
        root: &Path,
        failed: Option<&str>,
        timeout: Duration,
    ) -> Result<FailureDiagnosticSnapshot> {
        let session = async {
            self.request(
                "initialize",
                json!({
                    "clientID": "olem", "adapterID": "olem-dap",
                    "linesStartAt1": true, "columnsStartAt1": true, "pathFormat": "path"
                }),
            )
            .await?;
            self.request(
                "launch",
                json!({
                    "program": program, "args": args,
                    "cwd": root.to_string_lossy(), "stopOnEntry": false
                }),
            )
            .await?;
            self.request(
                "setExceptionBreakpoints",
                json!({"filters": ["rust_panic", "all"]}),
            )
            .await?;
            self.request("configurationDone", json!({})).await?;
            self.command = "stopped";
            while self.input.stopped.is_none() || self.input.launch.is_some() {
                self.input
                    .receive(self.seq)
                    .await
                    .context("stage=dap_stop")?;
            }
            let stopped = self.input.stopped.take().unwrap();
            let reason = ["description", "text", "reason"]
                .iter()
                .find_map(|key| stopped[*key].as_str())
                .unwrap_or("exception");
            let thread = stopped["threadId"].as_i64().unwrap_or(1);
            let frames = self.frames(root, thread).await?;
            // The adapter may already have exited after sending the stack.
            if let Err(e) = self
                .request("disconnect", json!({"terminateDebuggee": true}))
                .await
            {
                olem_proto::log_daemon_event("warn", "dap_disconnect", &format!("{e:#}"));
            }
            let mut snap =
                diagnostic_snapshot(reason, frames, failed, Some(adapter), None, self.redacted);
            snap.truncated = self.truncated;
            Ok(snap)
        };
        tokio::time::timeout(timeout, session)
            .await
            .with_context(|| {
                format!(
                    "stage=dap_timeout command={} seq={} after {}ms",
                    self.command,
                    self.seq,
                    timeout.as_millis()
                )
            })?
    }

    async fn frames(&mut self, root: &Path, thread: i64) -> Result<Vec<DapFrameView>> {
        let trace = self
            .request(
                "stackTrace",
                json!({
                    "threadId": thread, "startFrame": 0, "levels": MAX_DAP_FRAMES
                }),
            )
            .await?;
        let raw = trace["stackFrames"]
            .as_array()
            .context("missing DAP stackFrames")?;
        self.truncated |= raw.len() > MAX_DAP_FRAMES;
        let mut frames = Vec::new();
        for (index, frame) in raw.iter().take(MAX_DAP_FRAMES).enumerate() {
            let source = &frame["source"];
            let file = source["path"]
                .as_str()
                .or_else(|| source["name"].as_str())
                .map(|p| normalize_frame_path(p, root));
            let locals = if index < 2
                && let Some(id) = frame["id"].as_i64()
            {
                self.locals(id).await?
            } else {
                Vec::new()
            };
            frames.push(DapFrameView {
                function: frame["name"].as_str().unwrap_or("<unknown>").into(),
                file,
                line: frame["line"]
                    .as_u64()
                    .filter(|&n| n > 0)
                    .map(|n| n as usize),
                locals,
            });
        }
        Ok(frames)
    }

    async fn locals(&mut self, id: i64) -> Result<Vec<DapVariable>> {
        let reply = self.request("scopes", json!({"frameId": id})).await?;
        let Some(scopes) = reply["scopes"].as_array() else {
            return Ok(Vec::new());
        };
        let scope = scopes
            .iter()
            .find(|s| {
                s["name"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("locals"))
            })
            .or_else(|| scopes.iter().find(|s| s["expensive"] != true));
        if let Some(reference) = scope
            .and_then(|s| s["variablesReference"].as_i64())
            .filter(|&r| r > 0)
        {
            self.variables(reference, 0).await
        } else {
            Ok(Vec::new())
        }
    }

    async fn variables(&mut self, reference: i64, depth: usize) -> Result<Vec<DapVariable>> {
        let count = VARIABLES_PER_LEVEL[depth];
        let reply = self
            .request(
                "variables",
                json!({"variablesReference": reference, "count": count}),
            )
            .await?;
        let mut vars = Vec::new();
        let Some(items) = reply["variables"].as_array() else {
            return Ok(vars);
        };
        self.truncated |= items.len() > count;
        for var in items.iter().take(count) {
            let name = var["name"].as_str().unwrap_or("<var>");
            let (value, n) = if is_sensitive_variable_name(name) {
                ("[REDACTED]".into(), 1)
            } else {
                redact_secrets(var["value"].as_str().unwrap_or(""))
            };
            self.redacted += n;
            let children = if n == 0
                && depth < MAX_DAP_VAR_DEPTH
                && let Some(child) = var["variablesReference"].as_i64().filter(|&r| r > 0)
            {
                Box::pin(self.variables(child, depth + 1)).await?
            } else {
                Vec::new()
            };
            vars.push(DapVariable {
                name: name.into(),
                value: truncate_chars(&value, 80, "..."),
                var_type: var["type"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| truncate_chars(s, 32, "...")),
                redacted: n > 0,
                children,
            });
        }
        Ok(vars)
    }
}

async fn write_dap_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let bytes = json_frame::encode_jsonrpc_frame(msg, Framing::ContentLength)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_dap_message<R: AsyncRead + Unpin>(reader: &mut AsyncBufReader<R>) -> Result<Value> {
    let (body, framing) = json_frame::read(reader, 4 * 1024 * 1024)
        .await?
        .context("unexpected EOF reading DAP message")?;
    anyhow::ensure!(
        framing == Framing::ContentLength,
        "missing DAP Content-Length"
    );
    Ok(serde_json::from_str(&body)?)
}

fn ensure_dap_success(resp: &Value, cmd: &str) -> Result<()> {
    if resp["success"] == true {
        return Ok(());
    }
    let message = resp["message"].as_str().unwrap_or("unknown error");
    anyhow::bail!("DAP {cmd} failed: {}", redact_secrets(message).0)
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

fn attach_source_slice(snap_path: &Path, snap: &mut FailureDiagnosticSnapshot) {
    if !snap.source_slice.is_empty() {
        return;
    }
    let frames = match snap.diagnostic_source {
        DiagnosticSource::DapSnapshot => &snap.frames[..snap.frames.len().min(1)],
        DiagnosticSource::FallbackBacktraceSlice => &snap.frames,
    };
    let Some((rel_or_abs, line)) = frames.iter().find_map(|fr| fr.file.as_deref().zip(fr.line))
    else {
        return;
    };
    if olem_proto::is_sensitive_path(Path::new(rel_or_abs)) {
        return;
    }
    let Ok(candidate) = snap_path.join(rel_or_abs).canonicalize() else {
        return;
    };
    let Ok(root) = snap_path.canonicalize() else {
        return;
    };
    let Ok(rel) = candidate.strip_prefix(&root) else {
        return;
    };
    if olem_proto::is_sensitive_path(rel) {
        return;
    }
    let Ok(bytes) = olem_proto::read_regular_file(&candidate) else {
        return;
    };
    let Ok(source) = std::str::from_utf8(&bytes) else {
        return;
    };
    let total = source.lines().count();
    if !(1..=total).contains(&line) {
        return;
    }
    let rel_file = olem_proto::git::slash_path(rel);
    let mut start_line = line.saturating_sub(4).max(1);
    let mut end_line = (line + 4).min(total);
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
            start_line = min_l.clamp(1, total);
            end_line = max_l.clamp(start_line, total);
        }
    }

    // A selected line may belong to a YAML block or a key that began before
    // the slice. Redact with the original context and preserve line numbers.
    let (safe, count) = olem_firewall::redact_secrets_keep_lines_cow(source);
    snap.redacted_fields += count;
    snap.source_slice = safe
        .lines()
        .enumerate()
        .take(end_line)
        .skip(start_line - 1)
        .map(|(i, line)| format!("{}|{}", i + 1, truncate_chars(line.trim_end(), 100, "...")))
        .collect();
    snap.source_file = Some(rel_file);
    snap.source_start_line = Some(start_line);
    snap.source_end_line = Some(end_line);
    snap.source_total_lines = Some(total);
    snap.source_rev = Some(olem_store::blake3_hex(source.as_bytes())[..6].to_owned());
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
                .map(|r| truncate_chars(r.trim(), 80, "..."))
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
                return Some(truncate_chars(before.trim(), 80, "..."));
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
                truncate_chars(line.trim(), 180, "...")
            } else {
                truncate_chars(&format!("{} | {}", line.trim(), next), 180, "...")
            };
        }
        if line.trim_start().starts_with("assertion")
            || line.contains("AssertionError:")
            || line.trim_start().starts_with("error[E")
        {
            return truncate_chars(line.trim(), 180, "...");
        }
    }
    lines
        .iter()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("fail") || low.contains("error") || low.contains("assert")
        })
        .or_else(|| lines.iter().rev().find(|line| !line.trim().is_empty()))
        .map_or_else(
            || "test verification failed".into(),
            |l| truncate_chars(l.trim(), 180, "..."),
        )
}

fn parse_backtrace_frames(output: &str, snap_path: &Path) -> Vec<DapFrameView> {
    let (mut ws_frames, mut other_frames, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    let lines: Vec<&str> = output
        .lines()
        .filter(|l| !is_verify_cmd_echo_line(l))
        .collect();

    let panics = lines.iter().filter_map(|line| {
        let (_, tail) = line.split_once("panicked at ")?;
        let (file, line) = parse_file_line(tail.trim().trim_end_matches(':'))?;
        Some(("panic_site", file, line))
    });
    let calls = lines.windows(2).filter_map(|pair| {
        let (index, function) = pair[0].trim().split_once(':')?;
        if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (file, line) = parse_file_line(pair[1].trim().strip_prefix("at ")?)?;
        Some((function.trim(), file, line))
    });
    for (function, file, line) in panics.chain(calls) {
        let file = normalize_frame_path(file, snap_path);
        if !seen.insert((file.clone(), line)) {
            continue;
        }
        let frames = if is_workspace_source(&file, snap_path) {
            &mut ws_frames
        } else if ["std::", "core::", "__rust_", "test::"]
            .iter()
            .any(|p| function.starts_with(p))
        {
            continue;
        } else {
            &mut other_frames
        };
        frames.push(DapFrameView {
            function: truncate_chars(function, 72, "..."),
            file: Some(file),
            line: Some(line),
            locals: Vec::new(),
        });
    }

    if ws_frames.is_empty() {
        let mut suffix_index = SuffixIndex::new(snap_path);
        let mut push_frame = |func: &str, raw_path: &str, ln: usize| -> bool {
            let norm = normalize_frame_path(raw_path, snap_path);
            let resolved = if is_workspace_source(&norm, snap_path) {
                Some(norm)
            } else {
                suffix_index.resolve(&norm)
            };
            if let Some(path) = resolved
                && seen.insert((path.clone(), ln))
            {
                ws_frames.push(DapFrameView {
                    function: truncate_chars(func, 72, "..."),
                    file: Some(path),
                    line: Some(ln),
                    locals: Vec::new(),
                });
            }
            ws_frames.len() >= MAX_DAP_FRAMES
        };
        let mut full = false;
        for (i, line) in lines.iter().enumerate() {
            if full {
                break;
            }
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("--> ")
                && let Some((p, ln)) = parse_file_line(rest)
            {
                full = push_frame("diagnostic_site", p, ln);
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
                full = push_frame(fn_name, path, ln);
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
                        file_part.to_string()
                    } else {
                        format!("{}/{file_part}", segs.join("/"))
                    };
                    full = push_frame(fn_part, &pkg_rel, ln);
                } else if matches!(
                    Path::new(file_part).extension().and_then(|e| e.to_str()),
                    Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
                ) {
                    full = push_frame(fn_part, file_part, ln);
                }
            } else if let Some(rest) = trimmed.strip_prefix("at ")
                && !rest.contains('(')
                && let Some((p, ln)) = parse_file_line(rest)
            {
                full = push_frame("js_frame", p, ln);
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
                full = push_frame(fn_name, &p, ln);
            } else if trimmed.starts_with('#')
                && let Some(at_idx) = trimmed.find(" at ")
                && let Some((p, ln)) = parse_file_line(&trimmed[at_idx + 4..])
            {
                let fn_name = trimmed
                    .split_once(" in ")
                    .and_then(|(_, r)| r.split_once(" at "))
                    .map_or("cpp_frame", |(f, _)| f.trim());
                full = push_frame(fn_name, p, ln);
            } else if let Some((p, ln)) = parse_cpp_diagnostic_line(trimmed) {
                full = push_frame("cpp_diagnostic", &p, ln);
            }
        }
    }

    ws_frames.extend(other_frames);
    ws_frames.truncate(MAX_DAP_FRAMES);
    ws_frames
}

struct SuffixIndex<'a> {
    snap_path: &'a Path,
    by_basename: Option<Option<HashMap<String, Vec<String>>>>,
}

impl<'a> SuffixIndex<'a> {
    fn new(snap_path: &'a Path) -> Self {
        Self {
            snap_path,
            by_basename: None,
        }
    }

    fn ensure_built(&mut self) -> Option<&HashMap<String, Vec<String>>> {
        if self.by_basename.is_none() {
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            let mut ok = true;
            for entry in super::verification_walk(self.snap_path, super::VerifyWalk::Sources) {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        olem_proto::log_daemon_event("warn", "dap_source_walk", &error.to_string());
                        ok = false;
                        break;
                    }
                };
                if !entry.path().is_file() {
                    continue;
                }
                let Ok(rel) = entry.path().strip_prefix(self.snap_path) else {
                    continue;
                };
                let norm = olem_proto::git::slash_path(rel);
                let base = norm.rsplit('/').next().unwrap_or(&norm).to_owned();
                map.entry(base).or_default().push(norm);
            }
            self.by_basename = Some(ok.then_some(map));
        }
        self.by_basename.as_ref().and_then(Option::as_ref)
    }

    fn resolve(&mut self, candidate: &str) -> Option<String> {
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
        if self.snap_path.join(&cand).is_file() {
            return Some(cand);
        }
        for prefix in ["src/main/java/", "src/test/java/"] {
            let rel = format!("{prefix}{cand}");
            if self.snap_path.join(&rel).is_file() {
                return Some(rel);
            }
        }
        let by_basename = self.ensure_built()?;
        let base = cand.rsplit('/').next().unwrap_or(&cand);
        let candidates = by_basename.get(base)?;
        let suffix = format!("/{cand}");
        let mut matched = None;
        for norm in candidates {
            if norm == &cand || norm.ends_with(&suffix) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(norm.clone());
            }
        }
        matched
    }
}

fn parse_file_line(s: &str) -> Option<(&str, usize)> {
    let (file, number) = s.trim().trim_matches(['\'', '"']).rsplit_once(':')?;
    let number = number.parse().ok()?;
    if let Some((path, line)) = file.rsplit_once(':')
        && let Ok(line) = line.parse()
    {
        return Some((path, line));
    }
    Some((file, number))
}

fn diagnostic_line(after: &str) -> Option<usize> {
    let end = after.bytes().take_while(u8::is_ascii_digit).count();
    match after.as_bytes().get(end) {
        None | Some(b':' | b' ' | b'\t') => after[..end].parse().ok(),
        _ => None,
    }
}

fn parse_go_frame_line(trimmed: &str) -> Option<(String, usize)> {
    let idx = trimmed.find(".go:")?;
    let ln = diagnostic_line(&trimmed[idx + 4..])?;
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
            if let Some(ln) = diagnostic_line(&trimmed[ext_end + 1..]) {
                let path = trimmed[..ext_end].trim();
                if !path.is_empty() && !path.contains(": ") {
                    return Some((path.to_string(), ln));
                }
            }
        }
    }
    None
}

fn normalize_frame_path(raw: &str, snap_path: &Path) -> String {
    let decoded = olem_proto::git::parse_file_uri_str_for_platform(raw, cfg!(windows));
    let raw_slash = super::request_path(snap_path, decoded.as_deref().unwrap_or(raw.trim()));
    let cleaned_owned = olem_proto::strip_windows_verbatim_prefix_str(&raw_slash);
    let cleaned = cleaned_owned
        .as_deref()
        .unwrap_or(&raw_slash)
        .trim_start_matches("./");
    let snap_slash = olem_proto::git::slash_path(snap_path);
    let snap_clean_owned = olem_proto::strip_windows_verbatim_prefix_str(&snap_slash);
    let snap_clean = snap_clean_owned
        .as_deref()
        .unwrap_or(&snap_slash)
        .trim_end_matches('/');
    olem_proto::strip_prefix_platform_str(cleaned, snap_clean, cfg!(windows))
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
        let snap_slash = olem_proto::git::slash_path(snap_path);
        let snap_clean_owned = olem_proto::strip_windows_verbatim_prefix_str(&snap_slash);
        let snap_clean = snap_clean_owned
            .as_deref()
            .unwrap_or(&snap_slash)
            .trim_end_matches('/');
        return olem_proto::strip_prefix_platform_str(norm_path, snap_clean, cfg!(windows))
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

fn trim_var_depth(vars: &mut [DapVariable], depth: usize) -> bool {
    let mut trimmed = false;
    for var in vars {
        if depth == MAX_DAP_VAR_DEPTH {
            trimmed |= !var.children.is_empty();
            var.children.clear();
        } else {
            trimmed |= trim_var_depth(&mut var.children, depth + 1);
        }
    }
    trimmed
}

fn snapshot_bytes(snap: &mut FailureDiagnosticSnapshot) -> usize {
    snap.serialized_bytes = 0;
    let base = json_frame::encoded_len(snap).expect("diagnostic fields are JSON values") - 1;
    // The byte count itself is a decimal field. Adding its digits can cross
    // a power of ten, so settle the width without serializing the frame again.
    let mut size = base;
    loop {
        let next = base + size.ilog10() as usize + 1;
        if next == size {
            snap.serialized_bytes = size;
            return size;
        }
        size = next;
    }
}

fn narrow_source(snap: &mut FailureDiagnosticSnapshot, keep: usize) {
    if snap.source_slice.len() <= keep {
        return;
    }
    let mut offset = 0;
    if let Some(start) = snap.source_start_line {
        let line = snap
            .frames
            .iter()
            .find(|frame| frame.file == snap.source_file)
            .and_then(|frame| frame.line)
            .unwrap_or(start);
        offset = line
            .saturating_sub(start + keep / 2)
            .min(snap.source_slice.len() - keep);
        snap.source_start_line = Some(start + offset);
        snap.source_end_line = Some(start + offset + keep - 1);
    }
    snap.source_slice.drain(..offset);
    snap.source_slice.truncate(keep);
}

pub fn compact_snapshot_to_budget(snap: &mut FailureDiagnosticSnapshot, max_bytes: usize) {
    snap.truncated |= snap.frames.len() > MAX_DAP_FRAMES;
    snap.frames.truncate(MAX_DAP_FRAMES);
    for frame in &mut snap.frames {
        snap.truncated |= trim_var_depth(&mut frame.locals, 0);
    }
    if snapshot_bytes(snap) <= max_bytes {
        return;
    }
    snap.truncated = true;
    snap.reason = truncate_chars(&snap.reason, 120, "...");
    for line in &mut snap.source_slice {
        *line = truncate_chars(line, 64, "...");
    }
    for frame in snap.frames.iter_mut().skip(1) {
        frame.locals.clear();
    }
    for keep in [5, 2] {
        if snapshot_bytes(snap) <= max_bytes {
            return;
        }
        narrow_source(snap, keep);
    }
    while snap.frames.len() > 1 && snapshot_bytes(snap) > max_bytes {
        snap.frames.pop();
    }
    if snapshot_bytes(snap) <= max_bytes {
        return;
    }
    // Preserve the fault location and source line before large variable trees.
    if let Some(first) = snap.frames.first_mut() {
        first.locals.truncate(VARIABLES_PER_LEVEL[0]);
        for var in &mut first.locals {
            var.children.clear();
        }
        loop {
            if snapshot_bytes(snap) <= max_bytes {
                return;
            }
            if snap.frames[0].locals.pop().is_none() {
                break;
            }
        }
    }
    snap.source_slice.clear();
    snap.source_start_line = None;
    snap.source_end_line = None;
    snap.source_file = None;
    snap.source_rev = None;
    snap.source_total_lines = None;
    snap.reason = truncate_chars(&snap.reason, 64, "...");
    snap.fallback_reason = snap
        .fallback_reason
        .as_deref()
        .map(|f| truncate_chars(f, 48, "..."));
    if snapshot_bytes(snap) <= max_bytes {
        return;
    }
    snap.failed_test = None;
    snap.fallback_reason = None;
    snap.adapter = None;
    if let Some(first) = snap.frames.first_mut() {
        first.function = truncate_chars(&first.function, 72, "...");
        if snapshot_bytes(snap) > max_bytes {
            snap.frames[0].file = None;
        }
    }
    if snapshot_bytes(snap) > max_bytes {
        snap.frames.clear();
        if snapshot_bytes(snap) > max_bytes {
            let mut reason = std::mem::take(&mut snap.reason);
            let minimum = snapshot_bytes(snap);
            if max_bytes < minimum {
                olem_proto::log_daemon_event(
                    "warn",
                    "dap_snapshot_budget",
                    &format!("required={minimum} limit={max_bytes}"),
                );
                return;
            }
            let extra_digits = max_bytes.ilog10() - minimum.ilog10();
            let mut room = max_bytes - minimum - extra_digits as usize;
            json_frame::trim_string(&mut reason, &mut room);
            snap.reason = reason;
            snapshot_bytes(snap);
        }
    }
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

    #[tokio::test]
    async fn dap_cleanup_disarms_guard_only_after_successful_wait() {
        let success: Result<Result<(), std::io::Error>, tokio::time::error::Elapsed> = Ok(Ok(()));
        assert!(child_wait_succeeded(&success));

        let failed: Result<Result<(), std::io::Error>, tokio::time::error::Elapsed> = Ok(Err(
            std::io::Error::new(std::io::ErrorKind::Other, "wait failed"),
        ));
        assert!(!child_wait_succeeded(&failed));

        let timed_out = tokio::time::timeout(
            Duration::ZERO,
            std::future::pending::<Result<(), std::io::Error>>(),
        )
        .await;
        assert!(!child_wait_succeeded(&timed_out));
    }

    #[test]
    fn devtools_cache_keeps_enabled_forever_and_disabled_for_a_minute() {
        assert!(devtools_cache_is_valid(true, Duration::from_secs(86_400)));
        assert!(devtools_cache_is_valid(false, Duration::from_secs(59)));
        assert!(!devtools_cache_is_valid(false, Duration::from_secs(60)));
    }

    #[test]
    fn backtrace_handles_non_ascii_paths_and_file_uris() {
        let dir = tempdir().unwrap();
        let name = "计费系统.rs";
        std::fs::write(dir.path().join(name), "fn main() {}\n").unwrap();
        let frames =
            parse_backtrace_frames("thread 'job' panicked at 计费系统.rs:1:4:", dir.path());
        assert_eq!(frames[0].file.as_deref(), Some(name));
        let js = "计费系统.js";
        std::fs::write(dir.path().join(js), "run();\n").unwrap();
        let uri = format!(
            "at run (file://{}/计费系统.js:1:2)",
            dir.path().to_string_lossy().replace('\\', "/")
        );
        for line in ["at run (计费系统.js:1:2)", &uri] {
            let frames = parse_backtrace_frames(line, dir.path());
            assert_eq!(frames[0].file.as_deref(), Some(js));
        }
    }

    #[test]
    fn diagnostic_source_never_exposes_excluded_files_or_multiline_values() {
        let ws = tempdir().unwrap();
        for (file, data, line) in [
            (".env", "ORDINARY_SETTING=fixture_value\n", 1),
            (
                "app.yaml",
                "password: |\n  a\n  b\n  c\n  d\n  e\n  fixture_value\nport: 42\n",
                7,
            ),
        ] {
            std::fs::write(ws.path().join(file), data).unwrap();
            let mut snap: FailureDiagnosticSnapshot = serde_json::from_value(json!({
                "diagnostic_source":"dap_snapshot", "reason":"failed", "serialized_bytes":0,
                "frames":[{"function":"run","file":file,"line":line}]
            }))
            .unwrap();
            attach_source_slice(ws.path(), &mut snap);
            assert!(
                !snap.source_slice.join("\n").contains("fixture_value"),
                "{file}"
            );
            if file == ".env" {
                assert!(snap.source_slice.is_empty());
            } else {
                assert!(snap.redacted_fields > 0);
                assert!(snap.source_slice.iter().any(|s| s.contains("port: 42")));
            }
        }
    }

    fn adapter_reply(request: &Value, seq: u64) -> Value {
        json!({
            "type": "response", "seq": seq, "success": true,
            "request_seq": request["seq"], "command": request["command"]
        })
    }

    #[tokio::test]
    async fn adapter_can_delay_launch_reply_until_configuration_and_stop_early() {
        let dir = tempdir().unwrap();
        for delayed in [false, true] {
            let (client, server) = tokio::io::duplex(16);
            let (r, w) = tokio::io::split(client);
            let (r2, mut w2) = tokio::io::split(server);
            let mut reader = AsyncBufReader::new(r2);
            let adapter = async {
                let mut launch = None;
                for expected in [
                    "initialize",
                    "launch",
                    "setExceptionBreakpoints",
                    "configurationDone",
                    "stackTrace",
                    "scopes",
                    "disconnect",
                ] {
                    let request = read_dap_message(&mut reader).await.unwrap();
                    assert_eq!(request["command"], expected);
                    let mut reply = adapter_reply(&request, request["seq"].as_u64().unwrap());
                    match expected {
                        "disconnect" => break,
                        "launch" => {
                            let ready = json!({"type": "event", "event": "initialized"});
                            write_dap_message(&mut w2, &ready).await.unwrap();
                            if delayed {
                                launch = Some(reply);
                                continue;
                            }
                        }
                        "configurationDone" => {
                            let stop = json!({
                                "type": "event", "event": "stopped",
                                "body": {"reason": "breakpoint", "threadId": 5}
                            });
                            write_dap_message(&mut w2, &stop).await.unwrap();
                            if let Some(late) = launch.take() {
                                write_dap_message(&mut w2, &late).await.unwrap();
                            }
                        }
                        "stackTrace" => {
                            assert_eq!(request["arguments"]["threadId"], 5);
                            reply["body"] =
                                json!({"stackFrames": [{"id": 0, "name": "run", "line": 2}]});
                        }
                        "scopes" | "setExceptionBreakpoints" => reply["success"] = json!(false),
                        _ => {}
                    }
                    write_dap_message(&mut w2, &reply).await.unwrap();
                }
            };
            let session = run_dap_protocol(w, r, "mock", "app", &[], dir.path(), None);
            let (_, snap) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(adapter, session)
            })
            .await
            .expect("launch deadlocked with configurationDone");
            let snap = snap.unwrap();
            assert_eq!(snap.reason, "breakpoint");
            assert_eq!(snap.frames[0].function, "run");
        }
    }

    #[test]
    fn snapshot_counts_its_own_size_when_the_digit_count_changes() {
        let mut snap: FailureDiagnosticSnapshot = serde_json::from_value(json!({
            "diagnostic_source": "dap_snapshot", "reason": "", "serialized_bytes": 0
        }))
        .unwrap();
        let base = serde_json::to_vec(&snap).unwrap().len();
        snap.reason = "x".repeat(998 - base);
        compact_snapshot_to_budget(&mut snap, 1000);
        let wire = serde_json::to_vec(&snap).unwrap();
        assert_eq!(snap.serialized_bytes, wire.len());
        assert!(wire.len() <= 1000 && snap.truncated);
        compact_snapshot_to_budget(&mut snap, 1000);
        assert_eq!(serde_json::to_vec(&snap).unwrap(), wire);
    }

    #[test]
    fn nested_locals_cannot_overflow_the_budget_or_hide_the_failure_site() {
        let locals = (0..8)
            .map(|i| {
                json!({
                    "name":format!("arg_{i}"), "value":"界".repeat(80),
                    "children":[{"name":"arg", "value":"\\\"".repeat(40)}]
                })
            })
            .collect::<Vec<_>>();
        let mut snap: FailureDiagnosticSnapshot = serde_json::from_value(json!({
            "diagnostic_source": "dap_snapshot", "reason": "assertion failed", "serialized_bytes": 0,
            "frames":[{"function":"run", "file":"src/lib.rs", "line":62, "locals":locals}],
            "source_file":"src/lib.rs", "source_start_line":58, "source_end_line":62,
            "source_slice":["58|a","59|b","60|c","61|d","62|panic!()"]
        })).unwrap();
        compact_snapshot_to_budget(&mut snap, MAX_SNAPSHOT_BYTES);
        let bytes = serde_json::to_vec(&snap).unwrap().len();
        assert_eq!(snap.serialized_bytes, bytes);
        assert!(snap.truncated && bytes <= MAX_SNAPSHOT_BYTES, "{bytes}");
        assert_eq!(snap.frames[0].line, Some(62));
        assert_eq!(snap.frames[0].file.as_deref(), Some("src/lib.rs"));
        assert!(snap.source_slice.iter().any(|s| s.starts_with("62|")));
        assert_eq!(snap.source_end_line, Some(62));
    }

    #[tokio::test]
    async fn duplicate_or_broken_dap_length_cannot_consume_the_next_reply() {
        for first in ["Content-Length: 2", "Content-Length: bad"] {
            let frame = format!("{first}\r\nContent-Length: 2\r\n\r\n{{}}");
            let mut reader = AsyncBufReader::new(frame.as_bytes());
            let err = read_dap_message(&mut reader).await.unwrap_err();
            assert!(format!("{err:#}").contains("Content-Length"), "{err:#}");
        }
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
                let cmd = req["command"].as_str().unwrap();
                seq += 1;
                let mut reply = adapter_reply(&req, seq);
                match cmd {
                    "initialize" => reply["body"] = json!({}),
                    "launch" | "setExceptionBreakpoints" | "configurationDone" => {}
                    "stackTrace" => {
                        reply["body"] = json!({"stackFrames": [
                            {"id": 1, "name": "calc::compute", "source": {"path": src_path}, "line": 2},
                            {"id": 2, "name": "calc::tests::it_fails", "source": {"path": src_path}, "line": 1}
                        ]});
                    }
                    "scopes" => {
                        let vref = if req["arguments"]["frameId"] == 1 {
                            10
                        } else {
                            0
                        };
                        reply["body"] = json!({"scopes": [
                            {"name": "Locals", "variablesReference": vref, "expensive": false}
                        ]});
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
                        reply["body"] = json!({"variables": vars});
                    }
                    "disconnect" => break,
                    _ => panic!("unexpected adapter command: {cmd}"),
                }
                write_dap_message(&mut writer, &reply).await.unwrap();
                if cmd == "configurationDone" {
                    seq += 1;
                    let stop = json!({
                        "seq": seq, "type": "event", "event": "stopped",
                        "body": {"reason": "exception", "description": "assertion failed: x != 42", "threadId": 7}
                    });
                    write_dap_message(&mut writer, &stop).await.unwrap();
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
            label: "test".into(),
            ..Default::default()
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
    fn failed_assertion_takes_priority_over_unrelated_log_messages() {
        let log = "WARN login failed\n[ERROR] Tests run: 1, Failures: 1, Errors: 0\njava.lang.AssertionError: Status expected:<201> but was:<404>\n";
        assert_eq!(
            extract_failure_reason(log),
            "java.lang.AssertionError: Status expected:<201> but was:<404>"
        );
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
            olem_proto::strip_windows_verbatim_prefix_str("//?/UNC/server/share/repo/src/lib.rs")
                .as_deref(),
            Some("//server/share/repo/src/lib.rs")
        );
        assert_eq!(
            olem_proto::strip_windows_verbatim_prefix_str("//?/C:/repo/src/lib.rs").as_deref(),
            Some("C:/repo/src/lib.rs")
        );
        assert_eq!(
            olem_proto::strip_prefix_platform_str("c:/Repo/src/lib.rs", "C:/repo", true),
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

    #[test]
    fn parse_backtrace_frames_resolves_unique_suffix_and_skips_ambiguous() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("pkg_a")).unwrap();
        std::fs::create_dir_all(dir.path().join("pkg_b")).unwrap();
        std::fs::write(dir.path().join("pkg_a/unique.py"), "def f(): pass\n").unwrap();
        std::fs::write(dir.path().join("pkg_a/dup.py"), "def a(): pass\n").unwrap();
        std::fs::write(dir.path().join("pkg_b/dup.py"), "def b(): pass\n").unwrap();
        let mut trace = "  File \"dup.py\", line 1, in dup_fn\n".to_string();
        for ln in 1..=7 {
            trace.push_str(&format!("  File \"unique.py\", line {ln}, in u_{ln}\n"));
        }
        let frames = parse_backtrace_frames(&trace, dir.path());
        assert_eq!(frames.len(), MAX_DAP_FRAMES);
        assert!(frames.iter().all(|f| f.file.as_deref() == Some("pkg_a/unique.py")));
    }
}
