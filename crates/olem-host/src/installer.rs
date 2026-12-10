use anyhow::{Context, Result};
use olem_proto::OlemMode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};

pub const CLAUDE_BLOCK_START: &str = "<!-- OLEM_MANAGED_START -->";
pub const CLAUDE_BLOCK_END: &str = "<!-- OLEM_MANAGED_END -->";
pub const DSH_YAML_BLOCK_START: &str = "# --- OLEM_MANAGED_START ---";
pub const DSH_YAML_BLOCK_END: &str = "# --- OLEM_MANAGED_END ---";

pub const OLEM_LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" fill="none">
  <rect x="14" y="14" width="100" height="100" rx="24" fill="#0F172A" stroke="#10B981" stroke-width="6"/>
  <circle cx="64" cy="64" r="24" stroke="#38BDF8" stroke-width="8"/>
  <circle cx="64" cy="64" r="8" fill="#10B981"/>
  <path d="M64 26V34M64 94V102M26 64H34M94 64H102" stroke="#10B981" stroke-width="6" stroke-linecap="round"/>
</svg>
"##;

fn agy_plugin_manifest_json() -> Result<String> {
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "name": "olem",
            "displayName": "Olem",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Cross-host AI coding acceleration & deterministic verification engine: AST/lexical batched exploration, 2-hop impact & Git co-change analysis, syntax-gated atomic edits, and isolated CoW snapshot verification.",
            "logo": "assets/logo.svg",
            "author": {
                "name": "SuperGness",
                "url": "https://github.com/SuperGness"
            },
            "homepage": "https://github.com/SuperGness/olem",
            "repository": "https://github.com/SuperGness/olem",
            "suggestedPrompts": [
                "Explore this repository's core modules and trace callers before refactoring",
                "Analyze cross-file impact and historical Git co-changes for a target symbol",
                "Apply multi-file AST-gated edits and verify affected tests in an isolated snapshot"
            ]
        }))?
    ))
}

/// Extracts the `vX.Y.Z` stamp embedded inside an `OLEM_MANAGED` workflow heading, if present.
pub fn extract_managed_block_version(content: &str) -> Option<String> {
    let start = content.find(CLAUDE_BLOCK_START)?;
    let end = content[start..].find(CLAUDE_BLOCK_END)? + start;
    let slice = &content[start..end];
    let first_heading = slice.lines().find(|l| l.starts_with("## Olem "))?;
    let v_pos = first_heading.rfind(", v")?;
    let after_v = &first_heading[v_pos + 3..];
    let ver = after_v.split(')').next()?.trim();
    if ver.is_empty() {
        None
    } else {
        Some(ver.to_string())
    }
}

/// Extracts the `mode=<lite|full|ultra>` stamp embedded inside an `OLEM_MANAGED` workflow heading, if present.
pub fn extract_managed_block_mode(content: &str) -> Option<String> {
    let start = content.find(CLAUDE_BLOCK_START)?;
    let end = content[start..].find(CLAUDE_BLOCK_END)? + start;
    let slice = &content[start..end];
    let first_heading = slice.lines().find(|l| l.starts_with("## Olem "))?;
    let mode_pos = first_heading.find("mode=")?;
    let after = &first_heading[mode_pos + 5..];
    let mode = after.split([',', ')']).next()?.trim();
    match mode {
        "lite" | "full" | "ultra" => Some(mode.to_string()),
        _ => None,
    }
}

const CLAUDE_ALL_OLEM_TOOLS: [&str; 5] = [
    "mcp__olem__olem_explore",
    "mcp__olem__olem_apply",
    "mcp__olem__olem_verify",
    "mcp__olem__olem_impact",
    "mcp__olem__olem_code_mode",
];
const CLAUDE_HOOK_MARKER_SESSION_START: &str = " hook session-start --host claude";
const CLAUDE_HOOK_MARKER_PRE_COMPACT: &str = " hook pre-compact --host claude";
const CLAUDE_HOOK_MARKER_PRE_TOOL_USE: &str = " hook pre-tool-use --host claude";
const CLAUDE_HOOK_MARKER_POST_TOOL_USE: &str = " hook post-tool-use --host claude";
const CODEX_HOOK_MARKER_SESSION_START: &str = " hook session-start --host codex";
const CODEX_HOOK_MARKER_PRE_COMPACT: &str = " hook pre-compact --host codex";

fn active_tool_names(mode: OlemMode) -> &'static [&'static str] {
    match mode {
        OlemMode::Lite => &["olem_explore", "olem_apply", "olem_verify"],
        OlemMode::Full | OlemMode::Ultra => &[
            "olem_explore",
            "olem_apply",
            "olem_verify",
            "olem_impact",
            "olem_code_mode",
        ],
    }
}

fn claude_managed_rules(mode: OlemMode) -> String {
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature / type / schema change**: call `olem_impact` first (skip on body-only bugfixes); trust attached caller & `Git Co-Changes` slices (skip re-reads/`git log`). `olem_code_mode` for TS batches."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (mode={}, v{})

Call preloaded `mcp__olem__*` directly (never through `ToolSearch`); trust `[olem L0 map]` and skip raw shell `rg`/`grep`/test loops:
- **Tests / bugfix**: run `olem_verify` first (auto-detects tests; returns folded failures + suspect slices).
- **Locate / trace**: use `olem_explore`. Known symbol -> `queries` only (no speculative `outline_paths`/whole-file reads; decisive defs auto-attach). Batch slices for unknown modules; cite `Ldef` directly.{extra}
- **Edit**: minimal `olem_apply` (`{{path, target, replacement}}` or 15+ line `{{path, start_line, end_line, rev, replacement}}`; `verify:"affected"|"full"`, `best_effort:true` for >=3 files). Reply immediately on `verify PASSED`; fix only `failed_files` on `partially_committed`.
{CLAUDE_BLOCK_END}"#,
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn agy_managed_rules(mode: OlemMode) -> String {
    agy_managed_rules_scoped(mode, false)
}

fn agy_managed_rules_scoped(mode: OlemMode, is_global: bool) -> String {
    let eager_tools: Vec<&str> = active_tool_names(mode)
        .iter()
        .copied()
        .filter(|t| *t != "olem_code_mode")
        .collect();
    let tool_list = eager_tools.join("`, `");
    let global_cwd_hint = if is_global {
        " Pass `\"cwd\": \"<workspace_root>\"` in multi-root."
    } else {
        ""
    };
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature / type / schema change**: `olem_impact` first (skip on body-only bugfixes); trust attached caller/`Git Co-Changes` slices (skip `read_file`/`git log`). Lazy `olem_code_mode` via `call_mcp_tool`."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (Antigravity, mode={}, v{})

Eager: `{tool_list}` (pass `toolSummary`; skip `mcp/olem/*.json`). Trust `[olem L0 map]`; avoid raw shell search/tests:{global_cwd_hint}
- **Tests / bugfix**: `olem_verify` first (auto-detects tests; returns folded failures + suspect slices).
- **Locate / trace**: `mcp_olem_olem_olem_explore` (<=9.5 KB; issue deferred ranges in parallel; `read_file` for 1 known file). Known symbol -> `queries` only (no speculative outlines/whole-file reads); cite `Ldef` directly.{extra}
- **Edit**: minimal `olem_apply` (`target`/`replacement` or 15+ line `start_line`/`end_line`/`rev`; `verify:"affected"|"full"`, `best_effort:true` >=3 files). Stop on `verify PASSED`; `/compact` resets dedup.
{CLAUDE_BLOCK_END}"#,
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn codex_managed_rules(mode: OlemMode) -> String {
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature / type / schema change**: `await tools.mcp__olem__olem_impact({symbols, paths})` first (skip on body-only bugfixes); trust attached caller/`Git Co-Changes` slices (skip `git log`)."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (Codex, mode={}, v{})

Call pre-bound `tools.mcp__olem__*` directly on Turn 1 (skip `ALL_TOOLS.filter`/`SKILL.md` & raw shell `rg`/`grep`/test loops):
- **Tests / bugfix**: `await tools.mcp__olem__olem_verify({{scope:"full"|"affected"}})` first (auto-detects tests + suspect slices).
- **Locate / trace**: `await tools.mcp__olem__olem_explore({{queries:[{{kind:"lexical"|"regex"|"git", pattern, args, path, glob}}], read_files:["path","path:1-80","path#Sym"]}})` (`pattern` must be a short identifier/keyword or regex like `"(?i)(quota|timeout)"`, NEVER a multi-word sentence; known symbol -> `queries` only; cite `Ldef` directly).{extra}
- **Edit**: `await tools.mcp__olem__olem_apply({{edits:[{{path, target, replacement}}], verify:"full"|"affected", best_effort:true}})` (or 15+ line `start_line`/`end_line`/`rev`). Once `verify PASSED`, answer every part of the prompt directly (including root causes & citations) without post-verify shell commands or `git diff`; fix only `failed_files` on `partially_committed`.
{CLAUDE_BLOCK_END}"#,
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn dsh_managed_rules(mode: OlemMode) -> String {
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature / type / schema change**: `mcp__olem__olem_impact` first (skip on body-only bugfixes; trust attached caller/`Git Co-Changes` slices, skip `git log`); `mcp__olem__olem_code_mode` for TS batches."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (DeepSeek Harness, mode={}, v{})

ALWAYS call `mcp__olem__*` INSTEAD OF built-in `bash`/`read`/`grep`/`glob` (skip `skill` for `olem`) — NEVER use `bash` (`ls`/`grep`/`cat`/`git`/`cargo`) or `read` (even for 1-step lookups, `git status`/`ls-files`/`check-ignore`, or `.env` audits: `[olem L0 map]` `other:` lists files & `[Redacted sensitive paths]` lists safe `.env` keys):
- **Tests / bugfix**: `mcp__olem__olem_verify` first (auto-detects tests + suspect slices); never run tests/builds via `bash`.
- **Locate / trace**: `mcp__olem__olem_explore`. Known symbol -> `queries` only (no speculative outlines/whole-file reads; decisive defs auto-attach). Run deferred ranges in parallel; cite `Ldef`.{extra}
- **Edit**: minimal `mcp__olem__olem_apply` (`target`/`replacement` or 15+ line `start_line`/`end_line`/`rev`; `verify:"full"|"affected"`, `best_effort:true` >=3 files). Once `verify PASSED`, reply immediately (no re-reads or `git diff`); fix only `failed_files` on `partially_committed`.
{CLAUDE_BLOCK_END}"#,
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn yaml_quote_scalar(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn dsh_managed_yaml_block(olem_cmd: &str, root_arg: &str, mode: OlemMode) -> String {
    format!(
        "{DSH_YAML_BLOCK_START}\n- insert:\n    - id: mcp-olem\n      name: \"@deepseek-ai/dsh-mcp-client\"\n      config:\n        transport: stdio\n        serverName: olem\n        command: {}\n        args:\n          - \"mcp\"\n          - \"--root\"\n          - {}\n          - \"--host\"\n          - \"dsh\"\n          - \"--mode\"\n          - \"{}\"\n{DSH_YAML_BLOCK_END}",
        yaml_quote_scalar(olem_cmd),
        yaml_quote_scalar(root_arg),
        mode.as_str()
    )
}

fn is_yaml_blank_or_comment(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

fn is_yaml_empty_seq_line(line: &str) -> bool {
    let without_comment = line.split('#').next().unwrap_or(line).trim();
    without_comment
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| inner.trim().is_empty())
}

fn strip_empty_seq_placeholder_if_only_yaml(text: &str) -> String {
    let mut saw_empty_seq = false;
    for line in text.lines() {
        if is_yaml_blank_or_comment(line) {
            continue;
        }
        if is_yaml_empty_seq_line(line) {
            saw_empty_seq = true;
            continue;
        }
        // Real YAML content exists (e.g. `- id: ...`); preserve verbatim.
        return text.to_string();
    }
    if !saw_empty_seq {
        return text.to_string();
    }
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| !is_yaml_empty_seq_line(line))
        .collect();
    let joined = kept.join("\n");
    let trimmed_end = joined.trim_end_matches('\n');
    if trimmed_end.is_empty() {
        String::new()
    } else {
        format!("{trimmed_end}\n")
    }
}

fn is_dsh_profile_dir_name(name: &str) -> bool {
    !name.starts_with('.') && name != "node_modules"
}

fn upsert_yaml_managed_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end_marker)) = (
        existing.find(DSH_YAML_BLOCK_START),
        existing.find(DSH_YAML_BLOCK_END),
    ) && end_marker >= start
    {
        let end = end_marker + DSH_YAML_BLOCK_END.len();
        let before_clean = strip_empty_seq_placeholder_if_only_yaml(&existing[..start]);
        let after_clean = strip_empty_seq_placeholder_if_only_yaml(&existing[end..]);
        let mut out = String::with_capacity(before_clean.len() + block.len() + after_clean.len());
        out.push_str(&before_clean);
        out.push_str(block);
        out.push_str(&after_clean);
        return out;
    }
    let cleaned = strip_empty_seq_placeholder_if_only_yaml(existing);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        format!("{block}\n")
    } else if cleaned.ends_with('\n') {
        format!("{cleaned}\n{block}\n")
    } else {
        format!("{cleaned}\n\n{block}\n")
    }
}

fn remove_yaml_managed_block(existing: &str) -> String {
    let Some(start) = existing.find(DSH_YAML_BLOCK_START) else {
        return existing.to_string();
    };
    let Some(end_marker) = existing.find(DSH_YAML_BLOCK_END) else {
        return existing.to_string();
    };
    if end_marker < start {
        return existing.to_string();
    }
    let end = end_marker + DSH_YAML_BLOCK_END.len();
    let before = existing[..start].trim_end_matches('\n');
    let after = existing[end..].trim_start_matches('\n');
    let remaining = match (before.is_empty(), after.is_empty()) {
        (true, true) => return String::new(),
        (false, true) => format!("{before}\n"),
        (true, false) => format!("{after}\n"),
        (false, false) => format!("{before}\n\n{after}"),
    };
    let has_yaml_content = remaining
        .lines()
        .any(|line| !is_yaml_blank_or_comment(line));
    if has_yaml_content {
        remaining
    } else {
        // Only comments remain; emit `[]` so DSH's YAML array parser still receives a valid list.
        format!("{remaining}[]\n")
    }
}

fn codex_skill_md(mode: OlemMode) -> String {
    let tool_list = active_tool_names(mode)
        .iter()
        .map(|t| format!("- `{t}`"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"---
name: olem
description: Cross-host code exploration, semantic impact analysis, bounded Code Mode sandbox, and deterministic verification via Olem.
---

# Olem Skill (mode={})

## Active MCP Tools
{tool_list}

> `olem_apply` with `verify` runs the project test command in an isolated snapshot; when its result says `verify PASSED: <cmd>`, that command has passed — do not re-run it via shell unless files changed afterwards.

## CLI Fallback (`exec-slice` & `exec`)
- Backward program slice:
  `olem exec-slice --root . --path src/lib.rs --line 42 --var total`
- Distilled command execution with failure teeing:
  `olem exec --root . -- cargo test`
"#,
        mode.as_str(),
    )
}

fn dsh_skill_md(mode: OlemMode) -> String {
    let tool_list = active_tool_names(mode)
        .iter()
        .map(|t| format!("- `mcp__olem__{t}`"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"---
name: olem
description: Shell fallback (olem exec / exec-slice) ONLY when mcp__olem__* tools are absent.
---

# Olem CLI Fallback (mode={})

If `mcp__olem__*` tools exist, follow `AGENTS.md` directly:
{tool_list}

## Shell Fallback
- `olem exec-slice --root . --path src/lib.rs --line 42 --var total`
- `olem exec --root . -- cargo test`
"#,
        mode.as_str(),
    )
}

fn write_config_atomic_with_backup(path: &Path, content: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("config path {} has no parent dir", path.display()))?;
    fs::create_dir_all(parent)?;

    if path.exists() {
        let bak_name = format!(
            "{}.olem.bak",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config")
        );
        let bak_path = parent.join(bak_name);
        let _ = fs::copy(path, &bak_path);
    }

    let tmp_name = format!(
        ".olem-cfg-tmp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = parent.join(tmp_name);
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        let _ = f.sync_all();
    }
    if fs::rename(&tmp_path, path).is_err() {
        // Windows fallback if destination already exists on older filesystems
        let _ = fs::remove_file(path);
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
    }
    Ok(())
}

fn clean_olem_entries_from_claude_settings_obj(obj: &mut Map<String, Value>) -> bool {
    let mut changed = false;
    if let Some(allow_arr) = obj
        .get_mut("permissions")
        .and_then(Value::as_object_mut)
        .and_then(|p| p.get_mut("allow"))
        .and_then(Value::as_array_mut)
    {
        let before = allow_arr.len();
        allow_arr.retain(|v| {
            v.as_str()
                .is_none_or(|s| !CLAUDE_ALL_OLEM_TOOLS.contains(&s))
        });
        if allow_arr.len() != before {
            changed = true;
        }
    }
    if let Some(hooks_obj) = obj.get_mut("hooks").and_then(Value::as_object_mut) {
        changed |=
            remove_claude_hook_event(hooks_obj, "SessionStart", CLAUDE_HOOK_MARKER_SESSION_START);
        changed |=
            remove_claude_hook_event(hooks_obj, "PreCompact", CLAUDE_HOOK_MARKER_PRE_COMPACT);
        changed |=
            remove_claude_hook_event(hooks_obj, "PreToolUse", CLAUDE_HOOK_MARKER_PRE_TOOL_USE);
        changed |=
            remove_claude_hook_event(hooks_obj, "PostToolUse", CLAUDE_HOOK_MARKER_POST_TOOL_USE);
    }
    changed
}

fn hook_group_contains_marker(entry: &Value, marker: &str) -> bool {
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|h| {
                h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.contains(marker))
            })
        })
}

fn upsert_claude_hook_event(
    hooks_obj: &mut Map<String, Value>,
    event_name: &str,
    marker: &str,
    new_entry: Value,
) -> Result<()> {
    let arr_val = hooks_obj
        .entry(event_name.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = arr_val.as_array_mut().ok_or_else(|| {
        anyhow::anyhow!("hooks.{event_name} in .claude/settings.json must be an array")
    })?;
    arr.retain(|e| !hook_group_contains_marker(e, marker));
    arr.push(new_entry);
    Ok(())
}

fn remove_claude_hook_event(
    hooks_obj: &mut Map<String, Value>,
    event_name: &str,
    marker: &str,
) -> bool {
    let mut changed = false;
    let mut remove_key = false;
    if let Some(arr) = hooks_obj.get_mut(event_name).and_then(Value::as_array_mut) {
        let before = arr.len();
        arr.retain(|e| !hook_group_contains_marker(e, marker));
        if arr.len() != before {
            changed = true;
        }
        if arr.is_empty() {
            remove_key = true;
        }
    }
    if remove_key {
        hooks_obj.remove(event_name);
    }
    changed
}

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub target_dir: PathBuf,
    pub olem_binary: PathBuf,
    pub repo_root: PathBuf,
    pub mode: OlemMode,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePlanAction {
    pub path: PathBuf,
    pub action: String,
    pub applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallReport {
    pub host: String,
    pub mode: OlemMode,
    pub dry_run: bool,
    pub actions: Vec<FilePlanAction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

pub fn find_olem_in_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        #[cfg(windows)]
        let candidates = [dir.join("olem.exe"), dir.join("olem")];
        #[cfg(not(windows))]
        let candidates = [dir.join("olem")];
        for cand in candidates {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn same_canonical_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn resolve_install_command(opts: &InstallOptions) -> (String, Vec<String>) {
    if let Some(path_bin) = find_olem_in_path() {
        if opts.olem_binary.is_file() && !same_canonical_file(&opts.olem_binary, &path_bin) {
            return (opts.olem_binary.to_string_lossy().into_owned(), Vec::new());
        }
        return ("olem".to_string(), Vec::new());
    }
    if opts.olem_binary.is_file() {
        let abs = opts.olem_binary.to_string_lossy().into_owned();
        let warn = format!(
            "`olem` was not found in PATH; configured fallback binary '{}' so MCP and hooks start immediately. Install `olem` into PATH (e.g. ~/.cargo/bin or ~/.local/bin) and re-run `olem install` before committing shared MCP configs.",
            opts.olem_binary.display()
        );
        return (abs, vec![warn]);
    }
    (
        "olem".to_string(),
        vec![
            "`olem` was not found in PATH; install `olem` into PATH (e.g. `cargo install --path crates/olem-cli`) so MCP and hooks can launch."
                .to_string(),
        ],
    )
}

fn resolve_mcp_root_arg(opts: &InstallOptions) -> String {
    if opts.repo_root == opts.target_dir {
        ".".to_string()
    } else {
        opts.repo_root.to_string_lossy().into_owned()
    }
}

fn format_shell_hook_cmd(bin_cmd: &str, tail_args: &str) -> String {
    if bin_cmd == "olem" {
        return format!("olem {tail_args}");
    }
    #[cfg(windows)]
    {
        format!("\"{}\" {tail_args}", bin_cmd.replace('"', "\\\""))
    }
    #[cfg(not(windows))]
    {
        if bin_cmd
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
        {
            format!("{bin_cmd} {tail_args}")
        } else {
            format!("'{}' {tail_args}", bin_cmd.replace('\'', "'\\''"))
        }
    }
}

/// Installs Olem MCP config (`.mcp.json`), managed rules (`CLAUDE.md`), and hooks
/// (`SessionStart`, `PreToolUse`, `PostToolUse`, `PreCompact`) + mode-scoped permissions
/// into `opts.target_dir`, strictly preserving all user-defined entries.
pub fn install_claude(opts: &InstallOptions) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let mcp_path = opts.target_dir.join(".mcp.json");
    let claude_md_path = opts.target_dir.join("CLAUDE.md");

    let mut root_obj: Map<String, Value> = if mcp_path.exists() {
        let raw = fs::read_to_string(&mcp_path)
            .with_context(|| format!("failed to read {}", mcp_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", mcp_path.display()))?;
        parsed
            .as_object()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{} root must be a JSON object", mcp_path.display()))?
    } else {
        Map::new()
    };

    let servers_val = root_obj
        .entry("mcpServers".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = servers_val
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("mcpServers must be a JSON object"))?;

    let (olem_cmd, warnings) = resolve_install_command(opts);
    let root_arg = resolve_mcp_root_arg(opts);

    servers.insert(
        "olem".to_string(),
        json!({
            "command": olem_cmd,
            "args": [
                "mcp",
                "--root", root_arg,
                "--host", "claude",
                "--mode", opts.mode.as_str()
            ],
            "alwaysLoad": true
        }),
    );

    let new_mcp_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(root_obj))?
    );
    if !opts.dry_run {
        write_config_atomic_with_backup(&mcp_path, &new_mcp_json)?;
    }
    actions.push(FilePlanAction {
        path: mcp_path,
        action: format!(
            "upsert portable mcpServers.olem (mode={}, preserving key order & other entries)",
            opts.mode.as_str()
        ),
        applied: !opts.dry_run,
    });

    let existing_md = if claude_md_path.exists() {
        fs::read_to_string(&claude_md_path)?
    } else {
        String::new()
    };
    let updated_md = upsert_managed_block(&existing_md, &claude_managed_rules(opts.mode));
    if !opts.dry_run {
        write_config_atomic_with_backup(&claude_md_path, &updated_md)?;
    }
    actions.push(FilePlanAction {
        path: claude_md_path,
        action: "upsert OLEM_MANAGED block (preserving custom user content)".to_string(),
        applied: !opts.dry_run,
    });

    // Clean up any legacy machine-specific Olem entries left in shared `.claude/settings.json`
    let shared_settings_path = opts.target_dir.join(".claude").join("settings.json");
    if shared_settings_path.exists() {
        let raw = fs::read_to_string(&shared_settings_path)
            .with_context(|| format!("failed to read {}", shared_settings_path.display()))?;
        let mut parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", shared_settings_path.display()))?;
        if let Some(obj) = parsed.as_object_mut()
            && clean_olem_entries_from_claude_settings_obj(obj)
            && !opts.dry_run
        {
            let rendered = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
            write_config_atomic_with_backup(&shared_settings_path, &rendered)?;
        }
    }

    // Write machine-local hooks & permissions into `.claude/settings.local.json` using portable `olem`
    // (hooks resolve workspace root dynamically from Claude's JSON stdin `cwd` or `$CLAUDE_PROJECT_DIR`).
    let settings_path = opts.target_dir.join(".claude").join("settings.local.json");
    let mut settings_obj: Map<String, Value> = if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path)
            .with_context(|| format!("failed to read {}", settings_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", settings_path.display()))?;
        parsed.as_object().cloned().ok_or_else(|| {
            anyhow::anyhow!("{} root must be a JSON object", settings_path.display())
        })?
    } else {
        Map::new()
    };

    let perms_val = settings_obj
        .entry("permissions".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let perms_obj = perms_val.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("permissions in .claude/settings.local.json must be an object")
    })?;
    let allow_val = perms_obj
        .entry("allow".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let allow_arr = allow_val.as_array_mut().ok_or_else(|| {
        anyhow::anyhow!("permissions.allow in .claude/settings.local.json must be an array")
    })?;

    allow_arr.retain(|v| {
        v.as_str()
            .is_none_or(|s| !CLAUDE_ALL_OLEM_TOOLS.contains(&s))
    });
    for tool_name in active_tool_names(opts.mode) {
        allow_arr.push(Value::String(format!("mcp__olem__{tool_name}")));
    }

    let hooks_val = settings_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks in .claude/settings.local.json must be an object"))?;

    // Remove legacy no-op PostToolUse hook if present from older installations
    let _ = remove_claude_hook_event(hooks_obj, "PostToolUse", CLAUDE_HOOK_MARKER_POST_TOOL_USE);

    upsert_claude_hook_event(
        hooks_obj,
        "SessionStart",
        CLAUDE_HOOK_MARKER_SESSION_START,
        json!({
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(&olem_cmd, "hook session-start --host claude"),
                "timeout": 5
            }]
        }),
    )?;
    upsert_claude_hook_event(
        hooks_obj,
        "PreCompact",
        CLAUDE_HOOK_MARKER_PRE_COMPACT,
        json!({
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(&olem_cmd, "hook pre-compact --host claude"),
                "timeout": 5
            }]
        }),
    )?;
    upsert_claude_hook_event(
        hooks_obj,
        "PreToolUse",
        CLAUDE_HOOK_MARKER_PRE_TOOL_USE,
        json!({
            "matcher": "Bash",
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(&olem_cmd, "hook pre-tool-use --host claude"),
                "timeout": 5
            }]
        }),
    )?;

    let new_settings_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(settings_obj))?
    );
    if !opts.dry_run {
        write_config_atomic_with_backup(&settings_path, &new_settings_json)?;
    }
    actions.push(FilePlanAction {
        path: settings_path,
        action: "upsert .claude/settings.local.json Olem hooks (SessionStart/PreToolUse/PreCompact) & mode permissions"
            .to_string(),
        applied: !opts.dry_run,
    });

    Ok(InstallReport {
        host: "claude".to_string(),
        mode: opts.mode,
        dry_run: opts.dry_run,
        actions,
        warnings,
    })
}

/// Removes only Olem's entries from `.mcp.json`, `CLAUDE.md`, and `.claude/settings.json`.
pub fn uninstall_claude(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let mcp_path = target_dir.join(".mcp.json");
    let claude_md_path = target_dir.join("CLAUDE.md");

    if mcp_path.exists() {
        let raw = fs::read_to_string(&mcp_path)?;
        let mut parsed: Value = serde_json::from_str(&raw)?;
        let mut removed = false;
        if let Some(servers) = parsed
            .as_object_mut()
            .and_then(|o| o.get_mut("mcpServers"))
            .and_then(|s| s.as_object_mut())
        {
            removed = servers.remove("olem").is_some();
        }
        if removed {
            let rendered = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
            if !dry_run {
                write_config_atomic_with_backup(&mcp_path, &rendered)?;
            }
            actions.push(FilePlanAction {
                path: mcp_path,
                action: "remove mcpServers.olem (preserving other entries)".to_string(),
                applied: !dry_run,
            });
        }
    }

    if claude_md_path.exists() {
        let raw = fs::read_to_string(&claude_md_path)?;
        let stripped = remove_managed_block(&raw);
        if stripped != raw {
            if !dry_run {
                write_config_atomic_with_backup(&claude_md_path, &stripped)?;
            }
            actions.push(FilePlanAction {
                path: claude_md_path,
                action: "remove OLEM_MANAGED block (preserving custom user content)".to_string(),
                applied: !dry_run,
            });
        }
    }

    for rel_name in ["settings.local.json", "settings.json"] {
        let settings_path = target_dir.join(".claude").join(rel_name);
        if settings_path.exists() {
            let raw = fs::read_to_string(&settings_path)?;
            let mut parsed: Value = serde_json::from_str(&raw)?;
            let mut changed = false;
            if let Some(obj) = parsed.as_object_mut() {
                changed = clean_olem_entries_from_claude_settings_obj(obj);
            }
            if changed {
                let rendered = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
                if !dry_run {
                    write_config_atomic_with_backup(&settings_path, &rendered)?;
                }
                actions.push(FilePlanAction {
                    path: settings_path,
                    action: format!(
                        "remove Olem hooks & permissions from .claude/{rel_name} (preserving user settings)"
                    ),
                    applied: !dry_run,
                });
            }
        }
    }

    Ok(InstallReport {
        host: "claude".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

fn upsert_codex_hooks_file(
    hooks_path: &Path,
    olem_cmd: &str,
    dry_run: bool,
) -> Result<FilePlanAction> {
    let mut root_obj: Map<String, Value> = if hooks_path.exists() {
        let raw = fs::read_to_string(hooks_path)
            .with_context(|| format!("failed to read {}", hooks_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", hooks_path.display()))?;
        parsed
            .as_object()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{} root must be a JSON object", hooks_path.display()))?
    } else {
        Map::new()
    };

    let hooks_val = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("hooks in {} must be a JSON object", hooks_path.display())
    })?;

    upsert_claude_hook_event(
        hooks_obj,
        "SessionStart",
        CODEX_HOOK_MARKER_SESSION_START,
        json!({
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(olem_cmd, "hook session-start --host codex"),
                "timeout": 5
            }]
        }),
    )?;
    upsert_claude_hook_event(
        hooks_obj,
        "PreCompact",
        CODEX_HOOK_MARKER_PRE_COMPACT,
        json!({
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(olem_cmd, "hook pre-compact --host codex"),
                "timeout": 5
            }]
        }),
    )?;

    let rendered = format!("{}\n", serde_json::to_string_pretty(&Value::Object(root_obj))?);
    if !dry_run {
        write_config_atomic_with_backup(hooks_path, &rendered)?;
    }
    Ok(FilePlanAction {
        path: hooks_path.to_path_buf(),
        action: "upsert Codex hooks.json (SessionStart + PreCompact, preserving user hooks)"
            .to_string(),
        applied: !dry_run,
    })
}

fn remove_codex_hooks_file(hooks_path: &Path, dry_run: bool) -> Result<Option<FilePlanAction>> {
    if !hooks_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(hooks_path)?;
    let mut parsed: Value = serde_json::from_str(&raw)?;
    let mut changed = false;
    let mut remove_entire_file = false;
    if let Some(root_obj) = parsed.as_object_mut() {
        if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
            changed |= remove_claude_hook_event(
                hooks_obj,
                "SessionStart",
                CODEX_HOOK_MARKER_SESSION_START,
            );
            changed |=
                remove_claude_hook_event(hooks_obj, "PreCompact", CODEX_HOOK_MARKER_PRE_COMPACT);
            if hooks_obj.is_empty() {
                root_obj.remove("hooks");
            }
        }
        if changed && root_obj.is_empty() {
            remove_entire_file = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    if !dry_run {
        if remove_entire_file {
            let _ = fs::remove_file(hooks_path);
            if let Some(parent) = hooks_path.parent()
                && let Some(fname) = hooks_path.file_name().and_then(|n| n.to_str())
            {
                let _ = fs::remove_file(parent.join(format!("{fname}.olem.bak")));
            }
        } else {
            let rendered = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
            write_config_atomic_with_backup(hooks_path, &rendered)?;
        }
    }
    Ok(Some(FilePlanAction {
        path: hooks_path.to_path_buf(),
        action: if remove_entire_file {
            "remove empty Codex hooks.json after stripping Olem hooks".to_string()
        } else {
            "remove Olem hooks from Codex hooks.json (preserving user hooks)".to_string()
        },
        applied: !dry_run,
    }))
}

/// Installs Olem for Codex:
/// - Upserts `[mcp_servers.olem]` into `<target_dir>/.codex/config.toml` preserving user tables
/// - Upserts `SessionStart` + `PreCompact` hooks into `<target_dir>/.codex/hooks.json` (unless `[hooks]` exists in `config.toml`)
/// - Writes `<target_dir>/.agents/skills/olem/SKILL.md` (with `olem exec-slice` guidance)
/// - Upserts managed block into `<target_dir>/AGENTS.md` preserving user custom rules.
pub fn install_codex(opts: &InstallOptions) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let cfg_path = opts.target_dir.join(".codex").join("config.toml");
    let hooks_path = opts.target_dir.join(".codex").join("hooks.json");
    let skill_path = opts
        .target_dir
        .join(".agents")
        .join("skills")
        .join("olem")
        .join("SKILL.md");
    let agents_md_path = opts.target_dir.join("AGENTS.md");

    let mut doc: toml_edit::DocumentMut = if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read {}", cfg_path.display()))?;
        raw.parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("invalid TOML in {}", cfg_path.display()))?
    } else {
        toml_edit::DocumentMut::new()
    };

    if !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(tbl);
    }
    let servers = doc["mcp_servers"]
        .as_table_like_mut()
        .ok_or_else(|| anyhow::anyhow!("mcp_servers in .codex/config.toml must be a table"))?;

    let (olem_cmd, warnings) = resolve_install_command(opts);
    let root_arg = resolve_mcp_root_arg(opts);

    let mut olem_tbl = toml_edit::Table::new();
    olem_tbl["command"] = toml_edit::value(olem_cmd.as_str());
    let mut args_arr = toml_edit::Array::new();
    for a in [
        "mcp",
        "--root",
        root_arg.as_str(),
        "--host",
        "codex",
        "--mode",
        opts.mode.as_str(),
    ] {
        args_arr.push(a);
    }
    olem_tbl["args"] = toml_edit::value(args_arr);
    servers.insert("olem", toml_edit::Item::Table(olem_tbl));

    let rendered_toml = doc.to_string();
    let has_toml_hooks = doc.contains_key("hooks");
    if !opts.dry_run {
        write_config_atomic_with_backup(&cfg_path, &rendered_toml)?;
    }
    actions.push(FilePlanAction {
        path: cfg_path,
        action: format!(
            "upsert portable [mcp_servers.olem] in .codex/config.toml (mode={}, preserving comments & formatting)",
            opts.mode.as_str()
        ),
        applied: !opts.dry_run,
    });

    if !has_toml_hooks {
        actions.push(upsert_codex_hooks_file(
            &hooks_path,
            &olem_cmd,
            opts.dry_run,
        )?);
    }

    let skill_content = codex_skill_md(opts.mode);
    if !opts.dry_run {
        write_config_atomic_with_backup(&skill_path, &skill_content)?;
    }
    actions.push(FilePlanAction {
        path: skill_path,
        action: "write .agents/skills/olem/SKILL.md (with olem exec-slice)".to_string(),
        applied: !opts.dry_run,
    });

    let existing_agents = if agents_md_path.exists() {
        fs::read_to_string(&agents_md_path)?
    } else {
        String::new()
    };
    let updated_agents = upsert_managed_block(&existing_agents, &codex_managed_rules(opts.mode));
    if !opts.dry_run {
        write_config_atomic_with_backup(&agents_md_path, &updated_agents)?;
    }
    actions.push(FilePlanAction {
        path: agents_md_path,
        action: "upsert OLEM_MANAGED block in AGENTS.md (preserving custom user content)"
            .to_string(),
        applied: !opts.dry_run,
    });

    Ok(InstallReport {
        host: "codex".to_string(),
        mode: opts.mode,
        dry_run: opts.dry_run,
        actions,
        warnings,
    })
}

/// Removes only Olem's Codex configuration (`[mcp_servers.olem]`, `.agents/skills/olem`, and
/// managed block in `AGENTS.md`), preserving all other TOML tables and user rules verbatim.
pub fn uninstall_codex(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let cfg_path = target_dir.join(".codex").join("config.toml");
    let hooks_path = target_dir.join(".codex").join("hooks.json");
    let skill_dir = target_dir.join(".agents").join("skills").join("olem");
    let agents_md_path = target_dir.join("AGENTS.md");

    if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path)?;
        let mut doc: toml_edit::DocumentMut = raw.parse()?;
        let mut removed = false;
        if let Some(servers) = doc
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_like_mut())
        {
            removed = servers.remove("olem").is_some();
        }
        if removed {
            let rendered = doc.to_string();
            if !dry_run {
                write_config_atomic_with_backup(&cfg_path, &rendered)?;
            }
            actions.push(FilePlanAction {
                path: cfg_path,
                action: "remove [mcp_servers.olem] from .codex/config.toml (preserving comments & user settings)"
                    .to_string(),
                applied: !dry_run,
            });
        }
    }

    if let Some(act) = remove_codex_hooks_file(&hooks_path, dry_run)? {
        actions.push(act);
    }

    if skill_dir.exists() {
        if !dry_run {
            fs::remove_dir_all(&skill_dir)?;
        }
        actions.push(FilePlanAction {
            path: skill_dir,
            action: "remove .agents/skills/olem directory".to_string(),
            applied: !dry_run,
        });
    }

    if agents_md_path.exists() {
        let raw = fs::read_to_string(&agents_md_path)?;
        let stripped = remove_managed_block(&raw);
        if stripped != raw {
            if !dry_run {
                write_config_atomic_with_backup(&agents_md_path, &stripped)?;
            }
            actions.push(FilePlanAction {
                path: agents_md_path,
                action: "remove OLEM_MANAGED block from AGENTS.md (preserving custom user content)"
                    .to_string(),
                applied: !dry_run,
            });
        }
    }

    Ok(InstallReport {
        host: "codex".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

/// Installs Olem as a workspace-scoped Antigravity plugin under `<target_dir>/.agents/plugins/olem/`:
/// - `mcp_config.json` with `--host agy --mode <mode>` and `eager: true` on active tools
/// - `hooks.json` with `SessionStart` L0 map + `PreInvocation` `/compact` handler (NO `PreToolUse` Bash rewriter!)
/// - `rules/AGENTS.md` WITHOUT invalid YAML frontmatter, preserving any user custom rules via managed block.
pub fn install_agy(opts: &InstallOptions) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let plugin_dir = opts.target_dir.join(".agents").join("plugins").join("olem");
    let rules_dir = plugin_dir.join("rules");
    let assets_dir = plugin_dir.join("assets");
    let manifest_path = plugin_dir.join("plugin.json");
    let logo_path = assets_dir.join("logo.svg");
    let mcp_path = plugin_dir.join("mcp_config.json");
    let hooks_path = plugin_dir.join("hooks.json");
    let rules_path = rules_dir.join("AGENTS.md");

    let manifest_json = agy_plugin_manifest_json()?;

    let mut tools_map = Map::new();
    for tool_name in active_tool_names(opts.mode) {
        let is_eager = *tool_name != "olem_code_mode";
        tools_map.insert((*tool_name).to_string(), json!({ "eager": is_eager }));
    }

    let (olem_cmd, warnings) = resolve_install_command(opts);
    let root_arg = resolve_mcp_root_arg(opts);

    let mcp_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "olem": {
                    "command": olem_cmd,
                    "args": [
                        "mcp",
                        "--root", root_arg,
                        "--host", "agy",
                        "--mode", opts.mode.as_str()
                    ],
                    "tools": Value::Object(tools_map)
                }
            }
        }))?
    );

    let session_start_cmd = format_shell_hook_cmd(&olem_cmd, "hook session-start --host agy");
    let pre_invocation_cmd = format_shell_hook_cmd(&olem_cmd, "hook pre-invocation --host agy");

    // Antigravity hooks contract: SessionStart + PreInvocation (/compact reset + post-compact digest);
    // intentionally omits PreToolUse run_command rewriter (Antigravity PreToolUse is fail-closed on `{}`).
    let hooks_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "olem-l0-map": {
                "SessionStart": [
                    {
                        "type": "command",
                        "command": session_start_cmd,
                        "timeout": 5
                    }
                ],
                "PreInvocation": [
                    {
                        "type": "command",
                        "command": pre_invocation_cmd,
                        "timeout": 5
                    }
                ]
            }
        }))?
    );

    let existing_rules = if rules_path.exists() {
        let raw = fs::read_to_string(&rules_path)?;
        strip_invalid_frontmatter(&raw)
    } else {
        String::new()
    };
    let updated_rules = upsert_managed_block(&existing_rules, &agy_managed_rules(opts.mode));

    if !opts.dry_run {
        fs::create_dir_all(&rules_dir)?;
        fs::create_dir_all(&assets_dir)?;
        write_config_atomic_with_backup(&manifest_path, &manifest_json)?;
        write_config_atomic_with_backup(&logo_path, OLEM_LOGO_SVG)?;
        write_config_atomic_with_backup(&mcp_path, &mcp_json)?;
        write_config_atomic_with_backup(&hooks_path, &hooks_json)?;
        write_config_atomic_with_backup(&rules_path, &updated_rules)?;
    }

    actions.push(FilePlanAction {
        path: manifest_path,
        action: "write .agents/plugins/olem/plugin.json".to_string(),
        applied: !opts.dry_run,
    });
    actions.push(FilePlanAction {
        path: logo_path,
        action: "write .agents/plugins/olem/assets/logo.svg".to_string(),
        applied: !opts.dry_run,
    });
    actions.push(FilePlanAction {
        path: mcp_path,
        action: format!(
            "write .agents/plugins/olem/mcp_config.json (--host agy --mode {}, eager: true)",
            opts.mode.as_str()
        ),
        applied: !opts.dry_run,
    });
    actions.push(FilePlanAction {
        path: hooks_path,
        action: "write .agents/plugins/olem/hooks.json (SessionStart + PreInvocation /compact)"
            .to_string(),
        applied: !opts.dry_run,
    });
    actions.push(FilePlanAction {
        path: rules_path,
        action: "upsert .agents/plugins/olem/rules/AGENTS.md (no YAML frontmatter, preserving user rules)"
            .to_string(),
        applied: !opts.dry_run,
    });

    Ok(InstallReport {
        host: "agy".to_string(),
        mode: opts.mode,
        dry_run: opts.dry_run,
        actions,
        warnings,
    })
}

/// Removes only `<target_dir>/.agents/plugins/olem/`, preserving all other workspace plugins and rules.
pub fn uninstall_agy(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let plugin_dir = target_dir.join(".agents").join("plugins").join("olem");
    if plugin_dir.exists() {
        if !dry_run {
            fs::remove_dir_all(&plugin_dir)?;
        }
        actions.push(FilePlanAction {
            path: plugin_dir,
            action: "remove .agents/plugins/olem directory (preserving other plugins)".to_string(),
            applied: !dry_run,
        });
    }
    Ok(InstallReport {
        host: "agy".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

/// Installs Olem for DeepSeek Harness (`dsh`) inside `<target_dir>`:
/// - `.dsh/olem.patch.yml`: Cordis patch overlay mounting `@deepseek-ai/dsh-mcp-client` (`--host dsh`)
/// - `.dsh/skills/olem/SKILL.md`: Rank-100 project skill discovered by `@deepseek-ai/dsh-skill-filesystem`
/// - `AGENTS.md`: Managed workflow block discovered by `@deepseek-ai/dsh-agent-instructions` (preserving user rules).
pub fn install_dsh(opts: &InstallOptions) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let dsh_dir = opts.target_dir.join(".dsh");
    let patch_path = dsh_dir.join("olem.patch.yml");
    let skill_path = dsh_dir.join("skills").join("olem").join("SKILL.md");
    let agents_md_path = opts.target_dir.join("AGENTS.md");

    let (olem_cmd, warnings) = resolve_install_command(opts);
    let root_arg = resolve_mcp_root_arg(opts);

    let patch_header = "# DeepSeek Harness (dsh) overlay managed by Olem (`dsh <profile> --patch .dsh/olem.patch.yml`).\n";
    let patch_content = format!(
        "{patch_header}{}\n",
        dsh_managed_yaml_block(&olem_cmd, &root_arg, opts.mode)
    );

    if !opts.dry_run {
        write_config_atomic_with_backup(&patch_path, &patch_content)?;
    }
    actions.push(FilePlanAction {
        path: patch_path,
        action: format!(
            "write .dsh/olem.patch.yml (@deepseek-ai/dsh-mcp-client --host dsh --mode {})",
            opts.mode.as_str()
        ),
        applied: !opts.dry_run,
    });

    let skill_md = dsh_skill_md(opts.mode);
    if !opts.dry_run {
        write_config_atomic_with_backup(&skill_path, &skill_md)?;
    }
    actions.push(FilePlanAction {
        path: skill_path,
        action: "write .dsh/skills/olem/SKILL.md (Rank-100 DSH filesystem skill)".to_string(),
        applied: !opts.dry_run,
    });

    let existing_agents = if agents_md_path.exists() {
        fs::read_to_string(&agents_md_path)?
    } else {
        String::new()
    };
    let updated_agents = upsert_managed_block(&existing_agents, &dsh_managed_rules(opts.mode));
    if !opts.dry_run {
        write_config_atomic_with_backup(&agents_md_path, &updated_agents)?;
    }
    actions.push(FilePlanAction {
        path: agents_md_path,
        action: "upsert OLEM_MANAGED block in AGENTS.md (preserving custom user content)"
            .to_string(),
        applied: !opts.dry_run,
    });

    Ok(InstallReport {
        host: "dsh".to_string(),
        mode: opts.mode,
        dry_run: opts.dry_run,
        actions,
        warnings,
    })
}

/// Idempotently upserts Olem's `@deepseek-ai/dsh-mcp-client` block into a DSH profile's
/// `<dsh_home>/profiles/<profile>/cordis.patch.yml`, preserving all existing user entries,
/// comments, and `!!js` expressions byte-for-byte.
pub fn install_dsh_profile(
    opts: &InstallOptions,
    dsh_home: &Path,
    profile: &str,
) -> Result<FilePlanAction> {
    let profile_patch = dsh_home
        .join("profiles")
        .join(profile)
        .join("cordis.patch.yml");
    let (olem_cmd, _) = resolve_install_command(opts);
    // A global profile serves sessions from any directory; bind `--root` to the explicit repo_root
    // when given or `.` when launched from the workspace directory.
    let root_arg = opts.repo_root.to_string_lossy().into_owned();
    let existing = if profile_patch.exists() {
        fs::read_to_string(&profile_patch)?
    } else {
        String::new()
    };
    let updated = upsert_yaml_managed_block(
        &existing,
        &dsh_managed_yaml_block(&olem_cmd, &root_arg, opts.mode),
    );
    if !opts.dry_run {
        write_config_atomic_with_backup(&profile_patch, &updated)?;
    }
    Ok(FilePlanAction {
        path: profile_patch,
        action: format!(
            "upsert OLEM_MANAGED block in DSH profile '{profile}' cordis.patch.yml (preserving !!js & user entries)"
        ),
        applied: !opts.dry_run,
    })
}

/// Removes Olem's workspace DSH files (`.dsh/olem.patch.yml`, `.dsh/skills/olem`, and managed
/// block in `AGENTS.md`), preserving any other files under `.dsh/` and user `AGENTS.md` content.
pub fn uninstall_dsh(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let dsh_dir = target_dir.join(".dsh");
    let patch_path = dsh_dir.join("olem.patch.yml");
    let patch_bak = dsh_dir.join("olem.patch.yml.olem.bak");
    let skill_dir = dsh_dir.join("skills").join("olem");
    let agents_md_path = target_dir.join("AGENTS.md");

    if patch_path.exists() {
        if !dry_run {
            fs::remove_file(&patch_path)?;
            let _ = fs::remove_file(&patch_bak);
        }
        actions.push(FilePlanAction {
            path: patch_path,
            action: "remove .dsh/olem.patch.yml".to_string(),
            applied: !dry_run,
        });
    }

    if skill_dir.exists() {
        if !dry_run {
            fs::remove_dir_all(&skill_dir)?;
            let skills_parent = dsh_dir.join("skills");
            if skills_parent
                .read_dir()
                .ok()
                .is_some_and(|mut it| it.next().is_none())
            {
                let _ = fs::remove_dir(&skills_parent);
            }
            if dsh_dir
                .read_dir()
                .ok()
                .is_some_and(|mut it| it.next().is_none())
            {
                let _ = fs::remove_dir(&dsh_dir);
            }
        }
        actions.push(FilePlanAction {
            path: skill_dir,
            action: "remove .dsh/skills/olem directory".to_string(),
            applied: !dry_run,
        });
    }

    if agents_md_path.exists() {
        let raw = fs::read_to_string(&agents_md_path)?;
        let stripped = remove_managed_block(&raw);
        if stripped != raw {
            if !dry_run {
                write_config_atomic_with_backup(&agents_md_path, &stripped)?;
            }
            actions.push(FilePlanAction {
                path: agents_md_path,
                action: "remove OLEM_MANAGED block from AGENTS.md (preserving custom user content)"
                    .to_string(),
                applied: !dry_run,
            });
        }
    }

    Ok(InstallReport {
        host: "dsh".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

/// Removes only Olem's managed block from `<dsh_home>/profiles/<profile>/cordis.patch.yml`.
pub fn uninstall_dsh_profile(
    dsh_home: &Path,
    profile: &str,
    dry_run: bool,
) -> Result<Option<FilePlanAction>> {
    let profile_patch = dsh_home
        .join("profiles")
        .join(profile)
        .join("cordis.patch.yml");
    if !profile_patch.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&profile_patch)?;
    let stripped = remove_yaml_managed_block(&raw);
    if stripped == raw {
        return Ok(None);
    }
    if !dry_run {
        write_config_atomic_with_backup(&profile_patch, &stripped)?;
    }
    Ok(Some(FilePlanAction {
        path: profile_patch,
        action: format!(
            "remove OLEM_MANAGED block from DSH profile '{profile}' cordis.patch.yml (preserving user entries)"
        ),
        applied: !dry_run,
    }))
}

fn strip_invalid_frontmatter(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("---\n")
        && let Some(end_idx) = rest.find("\n---\n")
    {
        return rest[end_idx + 5..].to_string();
    }
    raw.to_string()
}

fn upsert_managed_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end_marker)) = (
        existing.find(CLAUDE_BLOCK_START),
        existing.find(CLAUDE_BLOCK_END),
    ) && end_marker >= start
    {
        let end = end_marker + CLAUDE_BLOCK_END.len();
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..start]);
        out.push_str(block);
        out.push_str(&existing[end..]);
        return out;
    }
    if existing.trim().is_empty() {
        format!("{block}\n")
    } else if existing.ends_with('\n') {
        format!("{existing}\n{block}\n")
    } else {
        format!("{existing}\n\n{block}\n")
    }
}

fn remove_managed_block(existing: &str) -> String {
    let Some(start) = existing.find(CLAUDE_BLOCK_START) else {
        return existing.to_string();
    };
    let Some(end_marker) = existing.find(CLAUDE_BLOCK_END) else {
        return existing.to_string();
    };
    if end_marker < start {
        return existing.to_string();
    }
    let end = end_marker + CLAUDE_BLOCK_END.len();
    let before = existing[..start].trim_end_matches('\n');
    let after = existing[end..].trim_start_matches('\n');
    match (before.is_empty(), after.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{before}\n"),
        (true, false) => format!("{after}\n"),
        (false, false) => format!("{before}\n\n{after}"),
    }
}

/// User-level global paths for machine-wide multi-host setup (`olem setup` / `olem install --global`).
#[derive(Debug, Clone)]
pub struct GlobalHostPaths {
    pub home_dir: PathBuf,
    pub agy_config_dir: PathBuf,
    pub claude_json_path: PathBuf,
    pub claude_dir: PathBuf,
    pub codex_dir: PathBuf,
    pub dsh_dir: PathBuf,
    pub bin_install_dir: PathBuf,
}

impl GlobalHostPaths {
    pub fn under_home(home: &Path) -> Self {
        #[cfg(windows)]
        let default_bin = home.join("AppData").join("Local").join("olem").join("bin");
        #[cfg(not(windows))]
        let default_bin = home.join(".local").join("bin");

        Self {
            home_dir: home.to_path_buf(),
            agy_config_dir: home.join(".gemini").join("config"),
            claude_json_path: home.join(".claude.json"),
            claude_dir: home.join(".claude"),
            codex_dir: home.join(".codex"),
            dsh_dir: home.join(".dsh"),
            bin_install_dir: default_bin,
        }
    }

    pub fn from_env() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("cannot determine user HOME directory"))?;
        let mut paths = Self::under_home(&home);
        if let Some(gemini_home) = std::env::var_os("GEMINI_HOME")
            && !gemini_home.is_empty()
        {
            paths.agy_config_dir = PathBuf::from(gemini_home).join("config");
        }
        if let Some(claude_dir) = std::env::var_os("CLAUDE_CONFIG_DIR")
            && !claude_dir.is_empty()
        {
            paths.claude_dir = PathBuf::from(claude_dir);
        }
        if let Some(codex_home) = std::env::var_os("CODEX_HOME")
            && !codex_home.is_empty()
        {
            paths.codex_dir = PathBuf::from(codex_home);
        }
        if let Some(dsh_home) = std::env::var_os("DSH_HOME")
            && !dsh_home.is_empty()
        {
            paths.dsh_dir = PathBuf::from(dsh_home);
        }
        if let Some(install_dir) = std::env::var_os("OLEM_INSTALL_DIR")
            && !install_dir.is_empty()
        {
            paths.bin_install_dir = PathBuf::from(install_dir);
        } else {
            #[cfg(windows)]
            if let Some(local_app) = std::env::var_os("LOCALAPPDATA")
                && !local_app.is_empty()
            {
                paths.bin_install_dir = PathBuf::from(local_app).join("olem").join("bin");
            }
        }
        Ok(paths)
    }
}

pub fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        #[cfg(windows)]
        let candidates = [
            dir.join(format!("{name}.exe")),
            dir.join(format!("{name}.cmd")),
            dir.join(name),
        ];
        #[cfg(not(windows))]
        let candidates = [dir.join(name)];
        for cand in candidates {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn is_ephemeral_exec_path(exe: &Path) -> bool {
    let s = exe.to_string_lossy();
    s.contains("_npx")
        || s.contains("/npx-")
        || s.contains("\\npx-")
        || s.contains("npm-cache")
        || s.starts_with("/tmp/")
        || s.starts_with("/private/tmp/")
        || s.contains("\\AppData\\Local\\Temp\\")
}

/// Copies the self-contained `olem` binary into `paths.bin_install_dir` when executed from an
/// ephemeral `npx` / temp directory or when `olem` is absent from `PATH`, returning the permanent
/// binary path to bind in global host configs (immune to stripped macOS/Windows GUI `PATH`s).
pub fn ensure_permanent_global_binary(
    current_exe: &Path,
    paths: &GlobalHostPaths,
    dry_run: bool,
) -> Result<(PathBuf, Option<FilePlanAction>, Vec<String>)> {
    #[cfg(windows)]
    let bin_name = "olem.exe";
    #[cfg(not(windows))]
    let bin_name = "olem";

    let staged_dest = paths.bin_install_dir.join(bin_name);
    let in_path = find_olem_in_path();
    let needs_stage = current_exe.is_file()
        && (is_ephemeral_exec_path(current_exe)
            || (in_path.is_none() && current_exe != staged_dest));

    let mut warnings = Vec::new();
    if needs_stage {
        if !dry_run {
            fs::create_dir_all(&paths.bin_install_dir)?;
            let tmp_dest = paths
                .bin_install_dir
                .join(format!(".olem-bin-tmp-{}", std::process::id()));
            fs::copy(current_exe, &tmp_dest).with_context(|| {
                format!(
                    "failed to stage permanent olem binary to {}",
                    staged_dest.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755));
            }
            if fs::rename(&tmp_dest, &staged_dest).is_err() {
                let _ = fs::remove_file(&staged_dest);
                if let Err(err) = fs::rename(&tmp_dest, &staged_dest) {
                    let _ = fs::remove_file(&tmp_dest);
                    return Err(err.into());
                }
            }
        }
        if in_path.is_none() {
            warnings.push(format!(
                "Staged permanent binary to '{}'. Add '{}' to your shell PATH for direct `olem` CLI usage (global MCP & hooks are already bound to the full path).",
                staged_dest.display(),
                paths.bin_install_dir.display()
            ));
        }
        let act = FilePlanAction {
            path: staged_dest.clone(),
            action: format!(
                "stage permanent self-contained olem binary (v{})",
                env!("CARGO_PKG_VERSION")
            ),
            applied: !dry_run,
        };
        return Ok((staged_dest, Some(act), warnings));
    }

    if let Some(path_bin) = in_path
        && !is_ephemeral_exec_path(&path_bin)
    {
        return Ok((path_bin, None, warnings));
    }
    if current_exe.is_file() {
        return Ok((current_exe.to_path_buf(), None, warnings));
    }
    warnings.push(
        "`olem` binary was not found on disk; wrote portable `olem` command into global config."
            .to_string(),
    );
    Ok((PathBuf::from("olem"), None, warnings))
}

/// Detailed detection & global configuration status for a supported AI coding host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedHostInfo {
    pub id: &'static str,
    pub display_name: &'static str,
    pub detected: bool,
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_mode: Option<String>,
    pub signals: Vec<String>,
}

fn format_signal_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        let rel_str = rel.to_string_lossy();
        if rel_str.is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rel_str.replace('\\', "/"))
        }
    } else {
        path.display().to_string()
    }
}

fn json_file_has_olem_mcp(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("mcpServers")?.get("olem").cloned())
        .is_some()
}

fn toml_file_has_olem_mcp(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.parse::<toml::Table>().ok())
        .and_then(|t| t.get("mcp_servers")?.as_table()?.get("olem").cloned())
        .is_some()
}

fn dsh_profiles_have_olem_patch(dsh_dir: &Path) -> bool {
    let profiles_dir = dsh_dir.join("profiles");
    if let Ok(entries) = fs::read_dir(profiles_dir) {
        for entry in entries.flatten() {
            if !entry.path().is_dir() {
                continue;
            }
            if !entry
                .file_name()
                .to_str()
                .is_some_and(is_dsh_profile_dir_name)
            {
                continue;
            }
            let patch = entry.path().join("cordis.patch.yml");
            if fs::read_to_string(&patch)
                .ok()
                .is_some_and(|s| s.contains("mcp-olem"))
            {
                return true;
            }
        }
    }
    false
}

fn read_managed_version(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| extract_managed_block_version(&raw))
}

fn read_managed_mode(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| extract_managed_block_mode(&raw))
}

#[cfg(target_os = "macos")]
fn should_probe_system_apps(home_dir: &Path) -> bool {
    let is_real_macos_home =
        home_dir.parent() == Some(Path::new("/Users")) && home_dir.file_name().is_some();
    if !is_real_macos_home {
        return false;
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .is_some_and(|env_home| env_home == home_dir)
}

/// Inspects all supported AI coding hosts, returning detection signals and global Olem setup status.
pub fn detect_host_statuses(paths: &GlobalHostPaths) -> Vec<DetectedHostInfo> {
    let mut out = Vec::with_capacity(4);

    // 1. Google Antigravity
    {
        let mut signals = Vec::new();
        let agy_root = paths
            .agy_config_dir
            .parent()
            .unwrap_or(&paths.agy_config_dir);
        if agy_root.exists() {
            signals.push(format_signal_path(agy_root, &paths.home_dir));
        }
        if find_executable_in_path("agy").is_some() {
            signals.push("agy".to_string());
        }
        #[cfg(target_os = "macos")]
        {
            let user_app = paths
                .home_dir
                .join("Applications")
                .join("Antigravity.app");
            if user_app.exists() {
                signals.push("~/Applications/Antigravity.app".to_string());
            } else if should_probe_system_apps(&paths.home_dir)
                && Path::new("/Applications/Antigravity.app").exists()
            {
                signals.push("/Applications/Antigravity.app".to_string());
            }
        }
        let plugin_dir = paths.agy_config_dir.join("plugins").join("olem");
        let rules_path = plugin_dir.join("rules").join("AGENTS.md");
        let configured = plugin_dir.join("plugin.json").is_file()
            && json_file_has_olem_mcp(&plugin_dir.join("mcp_config.json"));
        let configured_version = if configured {
            read_managed_version(&rules_path)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&rules_path)
        } else {
            None
        };
        let detected = !signals.is_empty() || configured;
        out.push(DetectedHostInfo {
            id: "agy",
            display_name: "Google Antigravity",
            detected,
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    // 2. Claude Code
    {
        let mut signals = Vec::new();
        if paths.claude_dir.exists() {
            signals.push(format_signal_path(&paths.claude_dir, &paths.home_dir));
        }
        if paths.claude_json_path.exists() {
            signals.push(format_signal_path(&paths.claude_json_path, &paths.home_dir));
        }
        if find_executable_in_path("claude").is_some() {
            signals.push("claude".to_string());
        }
        let configured = json_file_has_olem_mcp(&paths.claude_json_path);
        let rules_path = paths.claude_dir.join("CLAUDE.md");
        let configured_version = if configured {
            read_managed_version(&rules_path)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&rules_path)
        } else {
            None
        };
        let detected = !signals.is_empty() || configured;
        out.push(DetectedHostInfo {
            id: "claude",
            display_name: "Claude Code",
            detected,
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    // 3. Codex CLI
    {
        let mut signals = Vec::new();
        if paths.codex_dir.exists() {
            signals.push(format_signal_path(&paths.codex_dir, &paths.home_dir));
        }
        if find_executable_in_path("codex").is_some() {
            signals.push("codex".to_string());
        }
        let configured = toml_file_has_olem_mcp(&paths.codex_dir.join("config.toml"));
        let rules_path = paths.codex_dir.join("AGENTS.md");
        let configured_version = if configured {
            read_managed_version(&rules_path)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&rules_path)
        } else {
            None
        };
        let detected = !signals.is_empty() || configured;
        out.push(DetectedHostInfo {
            id: "codex",
            display_name: "Codex CLI",
            detected,
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    // 4. DeepSeek Harness (dsh)
    {
        let mut signals = Vec::new();
        if paths.dsh_dir.exists() {
            signals.push(format_signal_path(&paths.dsh_dir, &paths.home_dir));
        }
        if find_executable_in_path("dsh").is_some() {
            signals.push("dsh".to_string());
        }
        let configured = dsh_profiles_have_olem_patch(&paths.dsh_dir);
        let rules_path = paths.dsh_dir.join("AGENTS.md");
        let configured_version = if configured {
            read_managed_version(&rules_path)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&rules_path)
        } else {
            None
        };
        let detected = !signals.is_empty() || configured;
        out.push(DetectedHostInfo {
            id: "dsh",
            display_name: "DeepSeek Harness (dsh)",
            detected,
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    out
}

/// Auto-detects which supported AI coding hosts are installed on this machine.
pub fn detect_installed_hosts(paths: &GlobalHostPaths) -> Vec<&'static str> {
    detect_host_statuses(paths)
        .into_iter()
        .filter(|h| h.detected)
        .map(|h| h.id)
        .collect()
}

/// Inspects a workspace directory for Olem host integrations (used by workspace-scoped uninstall).
pub fn detect_workspace_host_statuses(ws: &Path) -> Vec<DetectedHostInfo> {
    let mut out = Vec::with_capacity(4);

    // 1. Google Antigravity
    {
        let plugin_dir = ws.join(".agents").join("plugins").join("olem");
        let rules_path = plugin_dir.join("rules").join("AGENTS.md");
        let configured = plugin_dir.join("plugin.json").is_file()
            && json_file_has_olem_mcp(&plugin_dir.join("mcp_config.json"));
        let configured_version = if configured {
            read_managed_version(&rules_path)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&rules_path)
        } else {
            None
        };
        let signals = if configured {
            vec![".agents/plugins/olem".to_string()]
        } else {
            Vec::new()
        };
        out.push(DetectedHostInfo {
            id: "agy",
            display_name: "Google Antigravity",
            detected: configured || ws.join(".agents").exists(),
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    // 2. Claude Code
    {
        let mcp = ws.join(".mcp.json");
        let claude_md = ws.join("CLAUDE.md");
        let configured = json_file_has_olem_mcp(&mcp)
            || read_managed_version(&claude_md).is_some();
        let configured_version = read_managed_version(&claude_md);
        let configured_mode = read_managed_mode(&claude_md);
        let mut signals = Vec::new();
        if json_file_has_olem_mcp(&mcp) {
            signals.push(".mcp.json".to_string());
        }
        if configured_version.is_some() {
            signals.push("CLAUDE.md".to_string());
        }
        out.push(DetectedHostInfo {
            id: "claude",
            display_name: "Claude Code",
            detected: configured || ws.join(".claude").exists(),
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    // 3. Codex CLI
    {
        let cfg = ws.join(".codex").join("config.toml");
        let agents_md = ws.join("AGENTS.md");
        let configured = toml_file_has_olem_mcp(&cfg)
            || ws.join(".agents").join("skills").join("olem").exists();
        let configured_version = if configured {
            read_managed_version(&agents_md)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&agents_md)
        } else {
            None
        };
        let mut signals = Vec::new();
        if toml_file_has_olem_mcp(&cfg) {
            signals.push(".codex/config.toml".to_string());
        }
        out.push(DetectedHostInfo {
            id: "codex",
            display_name: "Codex CLI",
            detected: configured || ws.join(".codex").exists(),
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    // 4. DeepSeek Harness (dsh)
    {
        let patch = ws.join(".dsh").join("olem.patch.yml");
        let agents_md = ws.join("AGENTS.md");
        let configured = fs::read_to_string(&patch)
            .ok()
            .is_some_and(|s| s.contains("mcp-olem"))
            || ws.join(".dsh").join("skills").join("olem").exists();
        let configured_version = if configured {
            read_managed_version(&agents_md)
        } else {
            None
        };
        let configured_mode = if configured {
            read_managed_mode(&agents_md)
        } else {
            None
        };
        let mut signals = Vec::new();
        if patch.is_file() {
            signals.push(".dsh/olem.patch.yml".to_string());
        }
        out.push(DetectedHostInfo {
            id: "dsh",
            display_name: "DeepSeek Harness (dsh)",
            detected: configured || ws.join(".dsh").exists(),
            configured,
            configured_version,
            configured_mode,
            signals,
        });
    }

    out
}

fn dsh_global_managed_yaml_block(olem_cmd: &str, mode: OlemMode) -> String {
    format!(
        "{DSH_YAML_BLOCK_START}\n- insert:\n    - id: mcp-olem\n      name: \"@deepseek-ai/dsh-mcp-client\"\n      config:\n        transport: stdio\n        serverName: olem\n        command: {}\n        args:\n          - \"mcp\"\n          - \"--global\"\n          - \"--host\"\n          - \"dsh\"\n          - \"--mode\"\n          - \"{}\"\n{DSH_YAML_BLOCK_END}",
        yaml_quote_scalar(olem_cmd),
        mode.as_str()
    )
}

/// Installs Olem globally for Google Antigravity under `~/.gemini/config/plugins/olem/`
/// using `olem mcp --global --host agy` so Desktop 2.0, IDE, and `agy` CLI work across all projects.
pub fn install_agy_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (resolved_bin, staged_act, warnings) =
        ensure_permanent_global_binary(olem_binary, paths, dry_run)?;
    if let Some(act) = staged_act {
        actions.push(act);
    }
    let olem_cmd = resolved_bin.to_string_lossy().into_owned();

    let plugin_dir = paths.agy_config_dir.join("plugins").join("olem");
    let rules_dir = plugin_dir.join("rules");
    let assets_dir = plugin_dir.join("assets");
    let manifest_path = plugin_dir.join("plugin.json");
    let logo_path = assets_dir.join("logo.svg");
    let mcp_path = plugin_dir.join("mcp_config.json");
    let hooks_path = plugin_dir.join("hooks.json");
    let rules_path = rules_dir.join("AGENTS.md");

    let manifest_json = agy_plugin_manifest_json()?;
    let mut tools_map = Map::new();
    for tool_name in active_tool_names(mode) {
        let is_eager = *tool_name != "olem_code_mode";
        tools_map.insert((*tool_name).to_string(), json!({ "eager": is_eager }));
    }

    let mcp_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "olem": {
                    "command": olem_cmd,
                    "args": [
                        "mcp",
                        "--global",
                        "--host", "agy",
                        "--mode", mode.as_str()
                    ],
                    "tools": Value::Object(tools_map)
                }
            }
        }))?
    );

    let session_start_cmd = format_shell_hook_cmd(&olem_cmd, "hook session-start --host agy");
    let pre_invocation_cmd = format_shell_hook_cmd(&olem_cmd, "hook pre-invocation --host agy");
    let hooks_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "olem-l0-map": {
                "SessionStart": [
                    {
                        "type": "command",
                        "command": session_start_cmd,
                        "timeout": 5
                    }
                ],
                "PreInvocation": [
                    {
                        "type": "command",
                        "command": pre_invocation_cmd,
                        "timeout": 5
                    }
                ]
            }
        }))?
    );

    let existing_rules = if rules_path.exists() {
        let raw = fs::read_to_string(&rules_path)?;
        strip_invalid_frontmatter(&raw)
    } else {
        String::new()
    };
    let updated_rules =
        upsert_managed_block(&existing_rules, &agy_managed_rules_scoped(mode, true));

    if !dry_run {
        fs::create_dir_all(&rules_dir)?;
        fs::create_dir_all(&assets_dir)?;
        write_config_atomic_with_backup(&manifest_path, &manifest_json)?;
        write_config_atomic_with_backup(&logo_path, OLEM_LOGO_SVG)?;
        write_config_atomic_with_backup(&mcp_path, &mcp_json)?;
        write_config_atomic_with_backup(&hooks_path, &hooks_json)?;
        write_config_atomic_with_backup(&rules_path, &updated_rules)?;
    }

    actions.push(FilePlanAction {
        path: manifest_path,
        action: "write global Antigravity plugin.json".to_string(),
        applied: !dry_run,
    });
    actions.push(FilePlanAction {
        path: logo_path,
        action: "write global Antigravity assets/logo.svg".to_string(),
        applied: !dry_run,
    });
    actions.push(FilePlanAction {
        path: mcp_path,
        action: format!(
            "write global Antigravity mcp_config.json (--global --host agy --mode {})",
            mode.as_str()
        ),
        applied: !dry_run,
    });
    actions.push(FilePlanAction {
        path: hooks_path,
        action: "write global Antigravity hooks.json (SessionStart + PreInvocation)".to_string(),
        applied: !dry_run,
    });
    actions.push(FilePlanAction {
        path: rules_path,
        action: "upsert global Antigravity rules/AGENTS.md (preserving custom rules)".to_string(),
        applied: !dry_run,
    });

    Ok(InstallReport {
        host: "agy".to_string(),
        mode,
        dry_run,
        actions,
        warnings,
    })
}

pub fn uninstall_agy_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let plugin_dir = paths.agy_config_dir.join("plugins").join("olem");
    if plugin_dir.exists() {
        if !dry_run {
            fs::remove_dir_all(&plugin_dir)?;
        }
        actions.push(FilePlanAction {
            path: plugin_dir,
            action: "remove global Antigravity plugins/olem directory".to_string(),
            applied: !dry_run,
        });
    }
    Ok(InstallReport {
        host: "agy".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

/// Installs Olem globally for Claude Code across `~/.claude.json`, `~/.claude/CLAUDE.md`,
/// and `~/.claude/settings.json` while preserving all user keys, hooks, and permissions.
pub fn install_claude_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (resolved_bin, staged_act, warnings) =
        ensure_permanent_global_binary(olem_binary, paths, dry_run)?;
    if let Some(act) = staged_act {
        actions.push(act);
    }
    let olem_cmd = resolved_bin.to_string_lossy().into_owned();

    let mcp_path = &paths.claude_json_path;
    let claude_md_path = paths.claude_dir.join("CLAUDE.md");
    let settings_path = paths.claude_dir.join("settings.json");

    let mut root_obj: Map<String, Value> = if mcp_path.exists() {
        let raw = fs::read_to_string(mcp_path)
            .with_context(|| format!("failed to read {}", mcp_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", mcp_path.display()))?;
        parsed
            .as_object()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{} root must be a JSON object", mcp_path.display()))?
    } else {
        Map::new()
    };

    let servers_val = root_obj
        .entry("mcpServers".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = servers_val
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("mcpServers in ~/.claude.json must be a JSON object"))?;
    servers.insert(
        "olem".to_string(),
        json!({
            "command": olem_cmd,
            "args": [
                "mcp",
                "--global",
                "--host", "claude",
                "--mode", mode.as_str()
            ],
            "alwaysLoad": true
        }),
    );

    let new_mcp_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(root_obj))?
    );
    if !dry_run {
        write_config_atomic_with_backup(mcp_path, &new_mcp_json)?;
    }
    actions.push(FilePlanAction {
        path: mcp_path.clone(),
        action: format!(
            "upsert global mcpServers.olem in ~/.claude.json (--global --mode {})",
            mode.as_str()
        ),
        applied: !dry_run,
    });

    let existing_md = if claude_md_path.exists() {
        fs::read_to_string(&claude_md_path)?
    } else {
        String::new()
    };
    let updated_md = upsert_managed_block(&existing_md, &claude_managed_rules(mode));
    if !dry_run {
        write_config_atomic_with_backup(&claude_md_path, &updated_md)?;
    }
    actions.push(FilePlanAction {
        path: claude_md_path,
        action: "upsert OLEM_MANAGED block in global ~/.claude/CLAUDE.md".to_string(),
        applied: !dry_run,
    });

    let mut settings_obj: Map<String, Value> = if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path)
            .with_context(|| format!("failed to read {}", settings_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", settings_path.display()))?;
        parsed.as_object().cloned().ok_or_else(|| {
            anyhow::anyhow!("{} root must be a JSON object", settings_path.display())
        })?
    } else {
        Map::new()
    };

    let perms_val = settings_obj
        .entry("permissions".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let perms_obj = perms_val.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("permissions in ~/.claude/settings.json must be an object")
    })?;
    let allow_val = perms_obj
        .entry("allow".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let allow_arr = allow_val.as_array_mut().ok_or_else(|| {
        anyhow::anyhow!("permissions.allow in ~/.claude/settings.json must be an array")
    })?;
    allow_arr.retain(|v| {
        v.as_str()
            .is_none_or(|s| !CLAUDE_ALL_OLEM_TOOLS.contains(&s))
    });
    for tool_name in active_tool_names(mode) {
        allow_arr.push(Value::String(format!("mcp__olem__{tool_name}")));
    }

    let hooks_val = settings_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks in ~/.claude/settings.json must be an object"))?;
    let _ = remove_claude_hook_event(hooks_obj, "PostToolUse", CLAUDE_HOOK_MARKER_POST_TOOL_USE);

    upsert_claude_hook_event(
        hooks_obj,
        "SessionStart",
        CLAUDE_HOOK_MARKER_SESSION_START,
        json!({
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(&olem_cmd, "hook session-start --host claude"),
                "timeout": 5
            }]
        }),
    )?;
    upsert_claude_hook_event(
        hooks_obj,
        "PreCompact",
        CLAUDE_HOOK_MARKER_PRE_COMPACT,
        json!({
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(&olem_cmd, "hook pre-compact --host claude"),
                "timeout": 5
            }]
        }),
    )?;
    upsert_claude_hook_event(
        hooks_obj,
        "PreToolUse",
        CLAUDE_HOOK_MARKER_PRE_TOOL_USE,
        json!({
            "matcher": "Bash",
            "hooks": [{
                "type": "command",
                "command": format_shell_hook_cmd(&olem_cmd, "hook pre-tool-use --host claude"),
                "timeout": 5
            }]
        }),
    )?;

    let new_settings_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(settings_obj))?
    );
    if !dry_run {
        write_config_atomic_with_backup(&settings_path, &new_settings_json)?;
    }
    actions.push(FilePlanAction {
        path: settings_path,
        action: "upsert global ~/.claude/settings.json Olem hooks & permissions".to_string(),
        applied: !dry_run,
    });

    Ok(InstallReport {
        host: "claude".to_string(),
        mode,
        dry_run,
        actions,
        warnings,
    })
}

pub fn uninstall_claude_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let mcp_path = &paths.claude_json_path;
    let claude_md_path = paths.claude_dir.join("CLAUDE.md");
    let settings_path = paths.claude_dir.join("settings.json");

    if mcp_path.exists() {
        let raw = fs::read_to_string(mcp_path)?;
        let mut parsed: Value = serde_json::from_str(&raw)?;
        let mut removed = false;
        if let Some(servers) = parsed
            .as_object_mut()
            .and_then(|o| o.get_mut("mcpServers"))
            .and_then(|s| s.as_object_mut())
        {
            removed = servers.remove("olem").is_some();
        }
        if removed {
            let rendered = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
            if !dry_run {
                write_config_atomic_with_backup(mcp_path, &rendered)?;
            }
            actions.push(FilePlanAction {
                path: mcp_path.clone(),
                action: "remove mcpServers.olem from ~/.claude.json".to_string(),
                applied: !dry_run,
            });
        }
    }

    if claude_md_path.exists() {
        let raw = fs::read_to_string(&claude_md_path)?;
        let stripped = remove_managed_block(&raw);
        if stripped != raw {
            if !dry_run {
                write_config_atomic_with_backup(&claude_md_path, &stripped)?;
            }
            actions.push(FilePlanAction {
                path: claude_md_path,
                action: "remove OLEM_MANAGED block from ~/.claude/CLAUDE.md".to_string(),
                applied: !dry_run,
            });
        }
    }

    if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path)?;
        let mut parsed: Value = serde_json::from_str(&raw)?;
        let mut changed = false;
        if let Some(obj) = parsed.as_object_mut() {
            changed = clean_olem_entries_from_claude_settings_obj(obj);
        }
        if changed {
            let rendered = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
            if !dry_run {
                write_config_atomic_with_backup(&settings_path, &rendered)?;
            }
            actions.push(FilePlanAction {
                path: settings_path,
                action: "remove Olem hooks & permissions from ~/.claude/settings.json".to_string(),
                applied: !dry_run,
            });
        }
    }

    Ok(InstallReport {
        host: "claude".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

/// Installs Olem globally for Codex CLI under `~/.codex/` (`config.toml`, `AGENTS.md`, `skills/olem/SKILL.md`).
pub fn install_codex_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (resolved_bin, staged_act, warnings) =
        ensure_permanent_global_binary(olem_binary, paths, dry_run)?;
    if let Some(act) = staged_act {
        actions.push(act);
    }
    let olem_cmd = resolved_bin.to_string_lossy().into_owned();

    let cfg_path = paths.codex_dir.join("config.toml");
    let hooks_path = paths.codex_dir.join("hooks.json");
    let skill_path = paths.codex_dir.join("skills").join("olem").join("SKILL.md");
    let agents_md_path = paths.codex_dir.join("AGENTS.md");

    let mut doc: toml_edit::DocumentMut = if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read {}", cfg_path.display()))?;
        raw.parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("invalid TOML in {}", cfg_path.display()))?
    } else {
        toml_edit::DocumentMut::new()
    };

    if !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(tbl);
    }
    let servers = doc["mcp_servers"]
        .as_table_like_mut()
        .ok_or_else(|| anyhow::anyhow!("mcp_servers in ~/.codex/config.toml must be a table"))?;

    let mut olem_tbl = toml_edit::Table::new();
    olem_tbl["command"] = toml_edit::value(olem_cmd.as_str());
    let mut args_arr = toml_edit::Array::new();
    for a in [
        "mcp",
        "--global",
        "--host",
        "codex",
        "--mode",
        mode.as_str(),
    ] {
        args_arr.push(a);
    }
    olem_tbl["args"] = toml_edit::value(args_arr);
    servers.insert("olem", toml_edit::Item::Table(olem_tbl));

    let rendered_toml = doc.to_string();
    let has_toml_hooks = doc.contains_key("hooks");
    if !dry_run {
        write_config_atomic_with_backup(&cfg_path, &rendered_toml)?;
    }
    actions.push(FilePlanAction {
        path: cfg_path,
        action: format!(
            "upsert global [mcp_servers.olem] in ~/.codex/config.toml (--global --mode {})",
            mode.as_str()
        ),
        applied: !dry_run,
    });

    if !has_toml_hooks {
        actions.push(upsert_codex_hooks_file(&hooks_path, &olem_cmd, dry_run)?);
    }

    let skill_content = codex_skill_md(mode);
    if !dry_run {
        write_config_atomic_with_backup(&skill_path, &skill_content)?;
    }
    actions.push(FilePlanAction {
        path: skill_path,
        action: "write global ~/.codex/skills/olem/SKILL.md".to_string(),
        applied: !dry_run,
    });

    let existing_agents = if agents_md_path.exists() {
        fs::read_to_string(&agents_md_path)?
    } else {
        String::new()
    };
    let updated_agents = upsert_managed_block(&existing_agents, &codex_managed_rules(mode));
    if !dry_run {
        write_config_atomic_with_backup(&agents_md_path, &updated_agents)?;
    }
    actions.push(FilePlanAction {
        path: agents_md_path,
        action: "upsert OLEM_MANAGED block in global ~/.codex/AGENTS.md".to_string(),
        applied: !dry_run,
    });

    Ok(InstallReport {
        host: "codex".to_string(),
        mode,
        dry_run,
        actions,
        warnings,
    })
}

pub fn uninstall_codex_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let cfg_path = paths.codex_dir.join("config.toml");
    let hooks_path = paths.codex_dir.join("hooks.json");
    let skill_dir = paths.codex_dir.join("skills").join("olem");
    let agents_md_path = paths.codex_dir.join("AGENTS.md");

    if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path)?;
        let mut doc: toml_edit::DocumentMut = raw.parse()?;
        let mut removed = false;
        if let Some(servers) = doc
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_like_mut())
        {
            removed = servers.remove("olem").is_some();
        }
        if removed {
            let rendered = doc.to_string();
            if !dry_run {
                write_config_atomic_with_backup(&cfg_path, &rendered)?;
            }
            actions.push(FilePlanAction {
                path: cfg_path,
                action: "remove [mcp_servers.olem] from ~/.codex/config.toml".to_string(),
                applied: !dry_run,
            });
        }
    }

    if let Some(act) = remove_codex_hooks_file(&hooks_path, dry_run)? {
        actions.push(act);
    }

    if skill_dir.exists() {
        if !dry_run {
            fs::remove_dir_all(&skill_dir)?;
        }
        actions.push(FilePlanAction {
            path: skill_dir,
            action: "remove ~/.codex/skills/olem directory".to_string(),
            applied: !dry_run,
        });
    }

    if agents_md_path.exists() {
        let raw = fs::read_to_string(&agents_md_path)?;
        let stripped = remove_managed_block(&raw);
        if stripped != raw {
            if !dry_run {
                write_config_atomic_with_backup(&agents_md_path, &stripped)?;
            }
            actions.push(FilePlanAction {
                path: agents_md_path,
                action: "remove OLEM_MANAGED block from ~/.codex/AGENTS.md".to_string(),
                applied: !dry_run,
            });
        }
    }

    Ok(InstallReport {
        host: "codex".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

/// Installs Olem globally for DeepSeek Harness (`dsh`) under `~/.dsh/` (`profiles/<p>/cordis.patch.yml`,
/// `skills/olem/SKILL.md`, and `AGENTS.md`), preserving `!!js` expressions and user comments.
pub fn install_dsh_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    explicit_profile: Option<&str>,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (resolved_bin, staged_act, warnings) =
        ensure_permanent_global_binary(olem_binary, paths, dry_run)?;
    if let Some(act) = staged_act {
        actions.push(act);
    }
    let olem_cmd = resolved_bin.to_string_lossy().into_owned();

    let profiles_root = paths.dsh_dir.join("profiles");
    let mut target_profiles: Vec<String> = Vec::new();
    if let Some(p) = explicit_profile {
        target_profiles.push(p.to_string());
    } else if profiles_root.is_dir() {
        if let Ok(entries) = fs::read_dir(&profiles_root) {
            for entry in entries.flatten() {
                if entry.path().is_dir()
                    && let Some(name) = entry.file_name().to_str()
                    && is_dsh_profile_dir_name(name)
                {
                    target_profiles.push(name.to_string());
                }
            }
        }
        target_profiles.sort();
    }
    if target_profiles.is_empty() {
        target_profiles.push("desktop".to_string());
        target_profiles.push("web".to_string());
    }

    let yaml_block = dsh_global_managed_yaml_block(&olem_cmd, mode);
    for prof in &target_profiles {
        let profile_patch = profiles_root.join(prof).join("cordis.patch.yml");
        let existing = if profile_patch.exists() {
            fs::read_to_string(&profile_patch)?
        } else {
            String::new()
        };
        let updated = upsert_yaml_managed_block(&existing, &yaml_block);
        if !dry_run {
            write_config_atomic_with_backup(&profile_patch, &updated)?;
        }
        actions.push(FilePlanAction {
            path: profile_patch,
            action: format!(
                "upsert OLEM_MANAGED block in global DSH profile '{prof}' cordis.patch.yml (--global)"
            ),
            applied: !dry_run,
        });
    }

    let skill_path = paths.dsh_dir.join("skills").join("olem").join("SKILL.md");
    let skill_md = dsh_skill_md(mode);
    if !dry_run {
        write_config_atomic_with_backup(&skill_path, &skill_md)?;
    }
    actions.push(FilePlanAction {
        path: skill_path,
        action: "write global ~/.dsh/skills/olem/SKILL.md".to_string(),
        applied: !dry_run,
    });

    let agents_md_path = paths.dsh_dir.join("AGENTS.md");
    let existing_agents = if agents_md_path.exists() {
        fs::read_to_string(&agents_md_path)?
    } else {
        String::new()
    };
    let updated_agents = upsert_managed_block(&existing_agents, &dsh_managed_rules(mode));
    if !dry_run {
        write_config_atomic_with_backup(&agents_md_path, &updated_agents)?;
    }
    actions.push(FilePlanAction {
        path: agents_md_path,
        action: "upsert OLEM_MANAGED block in global ~/.dsh/AGENTS.md".to_string(),
        applied: !dry_run,
    });

    Ok(InstallReport {
        host: "dsh".to_string(),
        mode,
        dry_run,
        actions,
        warnings,
    })
}

pub fn uninstall_dsh_global(
    paths: &GlobalHostPaths,
    explicit_profile: Option<&str>,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let profiles_root = paths.dsh_dir.join("profiles");
    let mut candidate_profiles: Vec<String> = Vec::new();
    if let Some(p) = explicit_profile {
        candidate_profiles.push(p.to_string());
    } else if profiles_root.is_dir()
        && let Ok(entries) = fs::read_dir(&profiles_root)
    {
        for entry in entries.flatten() {
            if entry.path().is_dir()
                && let Some(name) = entry.file_name().to_str()
                && is_dsh_profile_dir_name(name)
            {
                candidate_profiles.push(name.to_string());
            }
        }
        candidate_profiles.sort();
    }

    for prof in &candidate_profiles {
        if let Some(act) = uninstall_dsh_profile(&paths.dsh_dir, prof, dry_run)? {
            actions.push(act);
        }
    }

    if explicit_profile.is_none() {
        let bogus_nm_patch = profiles_root.join("node_modules").join("cordis.patch.yml");
        if bogus_nm_patch.is_file()
            && let Ok(raw) = fs::read_to_string(&bogus_nm_patch)
            && (raw.contains(DSH_YAML_BLOCK_START)
                || strip_empty_seq_placeholder_if_only_yaml(&raw)
                    .trim()
                    .is_empty())
        {
            if !dry_run {
                let _ = fs::remove_file(&bogus_nm_patch);
                let _ = fs::remove_file(
                    profiles_root
                        .join("node_modules")
                        .join("cordis.patch.yml.olem.bak"),
                );
            }
            actions.push(FilePlanAction {
                path: bogus_nm_patch,
                action: "remove stray Olem-created node_modules/cordis.patch.yml".to_string(),
                applied: !dry_run,
            });
        }
    }

    let skill_dir = paths.dsh_dir.join("skills").join("olem");
    if skill_dir.exists() {
        if !dry_run {
            fs::remove_dir_all(&skill_dir)?;
        }
        actions.push(FilePlanAction {
            path: skill_dir,
            action: "remove global ~/.dsh/skills/olem directory".to_string(),
            applied: !dry_run,
        });
    }

    let agents_md_path = paths.dsh_dir.join("AGENTS.md");
    if agents_md_path.exists() {
        let raw = fs::read_to_string(&agents_md_path)?;
        let stripped = remove_managed_block(&raw);
        if stripped != raw {
            if !dry_run {
                write_config_atomic_with_backup(&agents_md_path, &stripped)?;
            }
            actions.push(FilePlanAction {
                path: agents_md_path,
                action: "remove OLEM_MANAGED block from global ~/.dsh/AGENTS.md".to_string(),
                applied: !dry_run,
            });
        }
    }

    Ok(InstallReport {
        host: "dsh".to_string(),
        mode: OlemMode::Full,
        dry_run,
        actions,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn claude_full_rules_forbid_tool_search() {
        let rules = claude_managed_rules(OlemMode::Full);
        assert!(rules.contains("never through `ToolSearch`"));
        assert!(!rules.contains("select:mcp__olem__"));
    }

    #[test]
    fn claude_install_mode_switch_dry_run_and_idempotent_uninstall_preserve_user_content() {
        let dir = tempdir().unwrap();
        let target = dir.path();

        let existing_mcp = "{\n  \"zebraFirstKey\": 1,\n  \"mcpServers\": {\n    \"user-custom-server\": { \"command\": \"node\", \"args\": [\"srv.js\"] }\n  },\n  \"alphaLastKey\": true\n}\n";
        fs::write(target.join(".mcp.json"), existing_mcp).unwrap();
        let user_md = "# My Project Rules\n\nNever delete billing tables.\n";
        fs::write(target.join("CLAUDE.md"), user_md).unwrap();
        fs::create_dir_all(target.join(".claude")).unwrap();
        let existing_local_settings = json!({
            "customSetting": "keep-me",
            "permissions": {
                "allow": ["Bash(git status)"]
            },
            "hooks": {
                "SessionStart": [
                    {
                        "hooks": [{ "type": "command", "command": "echo user-session-hook" }]
                    }
                ],
                "PostToolUse": [
                    {
                        "hooks": [{ "type": "command", "command": "olem hook post-tool-use --host claude" }]
                    }
                ]
            }
        });
        fs::write(
            target.join(".claude/settings.local.json"),
            serde_json::to_string_pretty(&existing_local_settings).unwrap(),
        )
        .unwrap();

        let opts = InstallOptions {
            target_dir: target.to_path_buf(),
            olem_binary: PathBuf::from("/machine/specific/abs/path/olem"),
            repo_root: target.to_path_buf(),
            mode: OlemMode::Full,
            dry_run: true,
        };

        // 1. Dry-run leaves files untouched
        let dry = install_claude(&opts).unwrap();
        assert!(dry.dry_run);
        assert_eq!(
            fs::read_to_string(target.join("CLAUDE.md")).unwrap(),
            user_md
        );
        assert!(
            !fs::read_to_string(target.join(".mcp.json"))
                .unwrap()
                .contains("\"olem\"")
        );

        // 2. Full install (twice for idempotency) -> 3 portable hooks (NO PostToolUse!) + 5 tool perms in settings.local.json
        let mut real_opts = opts.clone();
        real_opts.dry_run = false;
        install_claude(&real_opts).unwrap();
        install_claude(&real_opts).unwrap();

        let mcp_raw = fs::read_to_string(target.join(".mcp.json")).unwrap();
        let mcp_val: Value = serde_json::from_str(&mcp_raw).unwrap();
        assert_eq!(
            mcp_val["mcpServers"]["olem"]["alwaysLoad"],
            serde_json::json!(true)
        );
        assert!(
            !mcp_raw.contains("/machine/specific"),
            ".mcp.json must not leak machine-specific paths: {mcp_raw}"
        );
        assert!(
            mcp_raw.find("zebraFirstKey").unwrap() < mcp_raw.find("alphaLastKey").unwrap(),
            "JSON key insertion order must be preserved: {mcp_raw}"
        );
        assert!(target.join(".mcp.json.olem.bak").exists());

        let settings_raw = fs::read_to_string(target.join(".claude/settings.local.json")).unwrap();
        assert!(!settings_raw.contains("/machine/specific"));
        let settings_full: Value = serde_json::from_str(&settings_raw).unwrap();
        assert_eq!(
            settings_full["hooks"]["SessionStart"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            settings_full["hooks"]["PreCompact"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            settings_full["hooks"]["PreToolUse"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            settings_full["hooks"].get("PostToolUse").is_none(),
            "noop PostToolUse hook must be removed"
        );
        let allow_full = settings_full["permissions"]["allow"].as_array().unwrap();
        assert!(
            allow_full
                .iter()
                .any(|v| v.as_str() == Some("mcp__olem__olem_impact"))
        );
        assert!(
            allow_full
                .iter()
                .any(|v| v.as_str() == Some("mcp__olem__olem_code_mode"))
        );

        // 3. Switch mode to `lite` -> strips olem_impact & olem_code_mode perms cleanly!
        real_opts.mode = OlemMode::Lite;
        install_claude(&real_opts).unwrap();
        let settings_lite: Value = serde_json::from_str(
            &fs::read_to_string(target.join(".claude/settings.local.json")).unwrap(),
        )
        .unwrap();
        let allow_lite = settings_lite["permissions"]["allow"].as_array().unwrap();
        assert!(
            allow_lite
                .iter()
                .any(|v| v.as_str() == Some("mcp__olem__olem_explore"))
        );
        assert!(
            !allow_lite
                .iter()
                .any(|v| v.as_str() == Some("mcp__olem__olem_impact"))
        );
        assert!(
            !allow_lite
                .iter()
                .any(|v| v.as_str() == Some("mcp__olem__olem_code_mode"))
        );

        // 4. Idempotent uninstall restores user content cleanly
        uninstall_claude(target, false).unwrap();
        uninstall_claude(target, false).unwrap();
        let mcp_uninstalled: Value =
            serde_json::from_str(&fs::read_to_string(target.join(".mcp.json")).unwrap()).unwrap();
        assert!(mcp_uninstalled["mcpServers"]["user-custom-server"].is_object());
        assert!(mcp_uninstalled["mcpServers"].get("olem").is_none());
        assert_eq!(
            fs::read_to_string(target.join("CLAUDE.md")).unwrap(),
            user_md
        );
        let settings_uninstalled: Value = serde_json::from_str(
            &fs::read_to_string(target.join(".claude/settings.local.json")).unwrap(),
        )
        .unwrap();
        assert!(settings_uninstalled["hooks"].get("PostToolUse").is_none());
        assert_eq!(
            settings_uninstalled["permissions"]["allow"]
                .as_array()
                .unwrap(),
            &vec![Value::String("Bash(git status)".into())]
        );
    }

    #[test]
    fn codex_install_dry_run_and_idempotent_uninstall_preserve_toml_and_agents_md() {
        let dir = tempdir().unwrap();
        let target = dir.path();
        fs::create_dir_all(target.join(".codex")).unwrap();
        let user_toml = "# Critical user comment — do NOT strip!\nmodel = \"gpt-5-codex\"\n\n[mcp_servers.user_srv]\ncommand = \"node\" # inline user comment\n";
        fs::write(target.join(".codex/config.toml"), user_toml).unwrap();
        let user_agents = "# Custom Codex Rules\n\nAlways run migrations.\n";
        fs::write(target.join("AGENTS.md"), user_agents).unwrap();

        let opts = InstallOptions {
            target_dir: target.to_path_buf(),
            olem_binary: PathBuf::from("/usr/local/bin/olem"),
            repo_root: target.to_path_buf(),
            mode: OlemMode::Ultra,
            dry_run: true,
        };
        let dry = install_codex(&opts).unwrap();
        assert!(dry.dry_run);
        assert!(!target.join(".agents/skills/olem/SKILL.md").exists());

        let mut real = opts;
        real.dry_run = false;
        install_codex(&real).unwrap();
        install_codex(&real).unwrap();

        let raw_toml = fs::read_to_string(target.join(".codex/config.toml")).unwrap();
        assert!(
            raw_toml.contains("# Critical user comment — do NOT strip!"),
            "toml_edit must preserve top-level user comments: {raw_toml}"
        );
        assert!(
            raw_toml.contains("# inline user comment"),
            "toml_edit must preserve inline user comments: {raw_toml}"
        );
        assert!(!raw_toml.contains("/usr/local/bin/olem"));
        let parsed: toml::Table = raw_toml.parse().unwrap();
        assert_eq!(parsed["model"].as_str(), Some("gpt-5-codex"));
        assert!(parsed["mcp_servers"]["user_srv"].is_table());
        let olem_args = parsed["mcp_servers"]["olem"]["args"].as_array().unwrap();
        assert!(olem_args.iter().any(|v| v.as_str() == Some("ultra")));
        assert!(olem_args.iter().any(|v| v.as_str() == Some("codex")));

        let skill = fs::read_to_string(target.join(".agents/skills/olem/SKILL.md")).unwrap();
        assert!(skill.contains("exec-slice"));
        assert!(skill.contains("olem_impact"));

        let agents = fs::read_to_string(target.join("AGENTS.md")).unwrap();
        assert!(agents.contains("Always run migrations."));
        assert!(agents.contains("tools.mcp__olem__olem_explore"));
        assert_eq!(agents.matches(CLAUDE_BLOCK_START).count(), 1);

        let hooks_raw = fs::read_to_string(target.join(".codex/hooks.json")).unwrap();
        let hooks_val: Value = serde_json::from_str(&hooks_raw).unwrap();
        assert!(hooks_val["hooks"]["SessionStart"].is_array());
        assert!(hooks_val["hooks"]["PreCompact"].is_array());
        assert!(hooks_raw.contains("hook session-start --host codex"));

        uninstall_codex(target, false).unwrap();
        uninstall_codex(target, false).unwrap();
        let after_toml: toml::Table = fs::read_to_string(target.join(".codex/config.toml"))
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            after_toml["mcp_servers"]
                .as_table()
                .unwrap()
                .get("olem")
                .is_none()
        );
        assert!(after_toml["mcp_servers"]["user_srv"].is_table());
        assert!(!target.join(".codex/hooks.json").exists());
        assert!(!target.join(".agents/skills/olem").exists());
        assert_eq!(
            fs::read_to_string(target.join("AGENTS.md")).unwrap(),
            user_agents
        );
    }

    #[test]
    fn agy_install_strips_frontmatter_adds_pre_invocation_and_preserves_other_plugins() {
        let dir = tempdir().unwrap();
        let target = dir.path();
        let other = target.join(".agents").join("plugins").join("user-other");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("plugin.json"), r#"{"name":"user-other"}"#).unwrap();

        let opts = InstallOptions {
            target_dir: target.to_path_buf(),
            olem_binary: PathBuf::from("/usr/local/bin/olem"),
            repo_root: target.to_path_buf(),
            mode: OlemMode::Full,
            dry_run: false,
        };
        install_agy(&opts).unwrap();

        let rules =
            fs::read_to_string(target.join(".agents/plugins/olem/rules/AGENTS.md")).unwrap();
        assert!(
            !rules.starts_with("---"),
            "Antigravity AGENTS.md must NOT contain invalid YAML frontmatter: {rules}"
        );
        assert!(rules.contains(CLAUDE_BLOCK_START));

        let mcp: Value = serde_json::from_str(
            &fs::read_to_string(target.join(".agents/plugins/olem/mcp_config.json")).unwrap(),
        )
        .unwrap();
        let args = mcp["mcpServers"]["olem"]["args"].as_array().unwrap();
        assert!(args.iter().any(|v| v.as_str() == Some("agy")));
        assert_eq!(
            mcp["mcpServers"]["olem"]["tools"]["olem_impact"]["eager"],
            true
        );
        assert_eq!(
            mcp["mcpServers"]["olem"]["tools"]["olem_code_mode"]["eager"],
            false
        );

        let hooks: Value = serde_json::from_str(
            &fs::read_to_string(target.join(".agents/plugins/olem/hooks.json")).unwrap(),
        )
        .unwrap();
        assert!(hooks["olem-l0-map"]["SessionStart"].is_array());
        assert!(hooks["olem-l0-map"]["PreInvocation"].is_array());
        assert!(
            hooks["olem-l0-map"].get("PreToolUse").is_none(),
            "Antigravity must NOT register fail-closed PreToolUse Bash rewriter"
        );

        uninstall_agy(target, false).unwrap();
        uninstall_agy(target, false).unwrap();
        assert!(!target.join(".agents/plugins/olem").exists());
        assert!(other.join("plugin.json").exists());
    }

    #[test]
    fn dsh_install_profile_patch_dry_run_and_idempotent_uninstall_preserve_user_content_and_js_tags()
     {
        let dir = tempdir().unwrap();
        let target = dir.path().join("repo");
        let fake_dsh_home = dir.path().join("fake-dsh-home");
        fs::create_dir_all(target.join(".dsh")).unwrap();
        fs::write(target.join(".dsh/user-custom.yml"), "keep: true\n").unwrap();
        let user_agents = "# Team DSH Rules\n\nKeep clean commits.\n";
        fs::write(target.join("AGENTS.md"), user_agents).unwrap();

        let web_prof = fake_dsh_home.join("profiles").join("web");
        fs::create_dir_all(&web_prof).unwrap();
        let orig_profile_patch = "# User comment\n- id: sandbox-policy\n  config:\n    workspaceRoot: !!js process.cwd()\n";
        fs::write(web_prof.join("cordis.patch.yml"), orig_profile_patch).unwrap();

        let opts = InstallOptions {
            target_dir: target.clone(),
            olem_binary: PathBuf::from("/opt/bin/olem"),
            repo_root: target.clone(),
            mode: OlemMode::Full,
            dry_run: true,
        };

        let dry = install_dsh(&opts).unwrap();
        assert!(dry.dry_run);
        assert!(!target.join(".dsh/olem.patch.yml").exists());
        let _ = install_dsh_profile(&opts, &fake_dsh_home, "web").unwrap();
        assert_eq!(
            fs::read_to_string(web_prof.join("cordis.patch.yml")).unwrap(),
            orig_profile_patch
        );

        let mut real = opts;
        real.dry_run = false;
        install_dsh(&real).unwrap();
        install_dsh(&real).unwrap();
        install_dsh_profile(&real, &fake_dsh_home, "web").unwrap();
        install_dsh_profile(&real, &fake_dsh_home, "web").unwrap();

        let ws_patch = fs::read_to_string(target.join(".dsh/olem.patch.yml")).unwrap();
        assert!(ws_patch.contains("@deepseek-ai/dsh-mcp-client"));
        assert!(ws_patch.contains("\"dsh\""));
        assert!(ws_patch.contains("serverName: olem"));
        assert!(target.join(".dsh/skills/olem/SKILL.md").is_file());

        let agents = fs::read_to_string(target.join("AGENTS.md")).unwrap();
        assert!(agents.contains("Keep clean commits."));
        assert!(agents.contains("mcp__olem__olem_explore"));
        assert_eq!(agents.matches(CLAUDE_BLOCK_START).count(), 1);

        let prof_after = fs::read_to_string(web_prof.join("cordis.patch.yml")).unwrap();
        assert!(
            prof_after.contains("workspaceRoot: !!js process.cwd()"),
            "Cordis !!js tags must be preserved verbatim: {prof_after}"
        );
        assert!(prof_after.contains("# User comment"));
        assert_eq!(prof_after.matches(DSH_YAML_BLOCK_START).count(), 1);

        uninstall_dsh(&target, false).unwrap();
        uninstall_dsh(&target, false).unwrap();
        assert!(!target.join(".dsh/olem.patch.yml").exists());
        assert!(!target.join(".dsh/skills/olem").exists());
        assert!(target.join(".dsh/user-custom.yml").is_file());
        assert_eq!(
            fs::read_to_string(target.join("AGENTS.md")).unwrap(),
            user_agents
        );

        let removed = uninstall_dsh_profile(&fake_dsh_home, "web", false).unwrap();
        assert!(removed.is_some());
        assert!(
            uninstall_dsh_profile(&fake_dsh_home, "web", false)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fs::read_to_string(web_prof.join("cordis.patch.yml")).unwrap(),
            orig_profile_patch
        );
    }

    #[test]
    fn global_multi_host_install_stages_npx_binary_and_idempotently_uninstalls() {
        let dir = tempdir().unwrap();
        let fake_home = dir.path().join("home");
        fs::create_dir_all(fake_home.join(".gemini").join("config")).unwrap();
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::write(
            fake_home.join(".claude.json"),
            r#"{"numStartups":42,"mcpServers":{"keep":{"command":"echo"}}}"#,
        )
        .unwrap();
        fs::create_dir_all(fake_home.join(".codex")).unwrap();
        fs::write(
            fake_home.join(".codex/config.toml"),
            "# Keep user comment\nmodel = \"o3\"\n",
        )
        .unwrap();
        fs::create_dir_all(fake_home.join(".dsh/profiles/desktop")).unwrap();
        fs::write(
            fake_home.join(".dsh/profiles/desktop/cordis.patch.yml"),
            "- id: keep-me\n  root: !!js process.cwd()\n",
        )
        .unwrap();

        // Simulate running from an ephemeral `_npx` cache path
        let npx_dir = dir.path().join("_npx").join("12345");
        fs::create_dir_all(&npx_dir).unwrap();
        let npx_bin = npx_dir.join("olem");
        fs::write(&npx_bin, b"#!/bin/sh\necho olem\n").unwrap();

        let gpaths = GlobalHostPaths::under_home(&fake_home);
        let detected = detect_installed_hosts(&gpaths);
        assert!(detected.contains(&"agy"));
        assert!(detected.contains(&"claude"));
        assert!(detected.contains(&"codex"));
        assert!(detected.contains(&"dsh"));

        let r_agy = install_agy_global(&gpaths, &npx_bin, OlemMode::Full, false).unwrap();
        let r_claude = install_claude_global(&gpaths, &npx_bin, OlemMode::Full, false).unwrap();
        let r_codex = install_codex_global(&gpaths, &npx_bin, OlemMode::Full, false).unwrap();
        let r_dsh = install_dsh_global(&gpaths, &npx_bin, OlemMode::Full, None, false).unwrap();
        assert!(!r_agy.actions.is_empty());
        assert!(!r_claude.actions.is_empty());
        assert!(!r_codex.actions.is_empty());
        assert!(!r_dsh.actions.is_empty());

        // Ephemeral `_npx` binary MUST have been staged into permanent `~/.local/bin`!
        let staged = gpaths
            .bin_install_dir
            .join(if cfg!(windows) { "olem.exe" } else { "olem" });
        assert!(
            staged.is_file(),
            "expected staged binary at {}",
            staged.display()
        );

        // Antigravity global plugin has rich manifest, logo.svg, and `--global` MCP flag
        let agy_manifest: Value = serde_json::from_str(
            &fs::read_to_string(gpaths.agy_config_dir.join("plugins/olem/plugin.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(agy_manifest["displayName"].as_str(), Some("Olem"));
        assert_eq!(
            agy_manifest["version"].as_str(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert!(
            gpaths
                .agy_config_dir
                .join("plugins/olem/assets/logo.svg")
                .is_file()
        );
        let agy_mcp: Value = serde_json::from_str(
            &fs::read_to_string(gpaths.agy_config_dir.join("plugins/olem/mcp_config.json"))
                .unwrap(),
        )
        .unwrap();
        let claude_global: Value =
            serde_json::from_str(&fs::read_to_string(&gpaths.claude_json_path).unwrap()).unwrap();
        assert_eq!(
            claude_global["mcpServers"]["olem"]["alwaysLoad"],
            serde_json::json!(true)
        );
        let agy_args = agy_mcp["mcpServers"]["olem"]["args"].as_array().unwrap();
        assert!(agy_args.iter().any(|v| v.as_str() == Some("--global")));

        let agy_rules =
            fs::read_to_string(gpaths.agy_config_dir.join("plugins/olem/rules/AGENTS.md")).unwrap();
        assert_eq!(
            extract_managed_block_version(&agy_rules).as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );

        let codex_hooks_raw = fs::read_to_string(gpaths.codex_dir.join("hooks.json")).unwrap();
        assert!(codex_hooks_raw.contains("hook session-start --host codex"));
        assert!(codex_hooks_raw.contains("hook pre-compact --host codex"));

        // Uninstall all 4 globally and confirm user settings remain intact
        uninstall_agy_global(&gpaths, false).unwrap();
        uninstall_claude_global(&gpaths, false).unwrap();
        uninstall_codex_global(&gpaths, false).unwrap();
        uninstall_dsh_global(&gpaths, None, false).unwrap();

        assert!(!gpaths.codex_dir.join("hooks.json").exists());

        assert!(!gpaths.agy_config_dir.join("plugins/olem").exists());
        let claude_after: Value =
            serde_json::from_str(&fs::read_to_string(&gpaths.claude_json_path).unwrap()).unwrap();
        assert_eq!(claude_after["numStartups"].as_i64(), Some(42));
        assert!(claude_after["mcpServers"]["keep"].is_object());
        assert!(claude_after["mcpServers"].get("olem").is_none());

        let codex_after = fs::read_to_string(gpaths.codex_dir.join("config.toml")).unwrap();
        assert!(codex_after.contains("# Keep user comment"));
        assert!(!codex_after.contains("[mcp_servers.olem]"));

        let dsh_after =
            fs::read_to_string(gpaths.dsh_dir.join("profiles/desktop/cordis.patch.yml")).unwrap();
        assert!(dsh_after.contains("root: !!js process.cwd()"));
        assert!(!dsh_after.contains("mcp-olem"));
    }

    #[test]
    fn detect_host_statuses_reports_detection_signals_and_configured_versions() {
        let dir = tempdir().unwrap();
        let fake_home = dir.path().join("home");
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        let fake_bin = dir.path().join("olem");
        fs::write(&fake_bin, b"#!/bin/sh\necho olem\n").unwrap();

        let gpaths = GlobalHostPaths::under_home(&fake_home);
        let before = detect_host_statuses(&gpaths);
        assert_eq!(before.len(), 4);
        let claude_before = before.iter().find(|h| h.id == "claude").unwrap();
        assert!(claude_before.detected);
        assert!(!claude_before.configured);
        assert!(claude_before.signals.iter().any(|s| s == "~/.claude"));

        install_claude_global(&gpaths, &fake_bin, OlemMode::Full, false).unwrap();

        let after = detect_host_statuses(&gpaths);
        let claude_after = after.iter().find(|h| h.id == "claude").unwrap();
        assert!(claude_after.detected);
        assert!(claude_after.configured);
        assert_eq!(
            claude_after.configured_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn dsh_yaml_upsert_replaces_commented_empty_array_and_skips_node_modules() {
        let dir = tempdir().unwrap();
        let fake_home = dir.path().join("home");
        let headless = fake_home.join(".dsh/profiles/headless");
        let node_modules = fake_home.join(".dsh/profiles/node_modules");
        fs::create_dir_all(&headless).unwrap();
        fs::create_dir_all(&node_modules).unwrap();

        let default_headless = "# Your patch layer for this dsh profile:\n# a top-level YAML array.\n[]\n";
        fs::write(headless.join("cordis.patch.yml"), default_headless).unwrap();

        let fake_bin = dir.path().join("olem");
        fs::write(&fake_bin, b"#!/bin/sh\necho olem\n").unwrap();
        let gpaths = GlobalHostPaths::under_home(&fake_home);

        install_dsh_global(&gpaths, &fake_bin, OlemMode::Full, None, false).unwrap();

        // Must never pollute node_modules with a fake cordis.patch.yml
        assert!(!node_modules.join("cordis.patch.yml").exists());

        // Installed headless patch must preserve comments, strip `[]`, and contain valid YAML sequence
        let installed = fs::read_to_string(headless.join("cordis.patch.yml")).unwrap();
        assert!(installed.contains("# Your patch layer"));
        assert!(!installed.lines().any(|l| l.trim() == "[]"));
        assert!(installed.contains("- insert:"));
        assert_eq!(installed.matches(DSH_YAML_BLOCK_START).count(), 1);

        // Re-installing over a previously corrupted file (`[]` + managed block) repairs it
        let corrupted = format!("{default_headless}\n{}", dsh_global_managed_yaml_block("/bin/olem", OlemMode::Full));
        let repaired = upsert_yaml_managed_block(
            &corrupted,
            &dsh_global_managed_yaml_block("/bin/olem", OlemMode::Full),
        );
        assert!(repaired.contains("# Your patch layer"));
        assert!(!repaired.lines().any(|l| l.trim() == "[]"));
        assert_eq!(repaired.matches(DSH_YAML_BLOCK_START).count(), 1);

        // Uninstalling restores a valid empty YAML array `[]` below the comments
        uninstall_dsh_global(&gpaths, None, false).unwrap();
        let uninstalled = fs::read_to_string(headless.join("cordis.patch.yml")).unwrap();
        assert_eq!(uninstalled, default_headless);
    }

    #[test]
    fn resolve_install_command_honors_explicit_binary_different_from_path() {
        let dir = tempdir().unwrap();
        let custom_bin = dir.path().join("custom-olem");
        fs::write(&custom_bin, b"#!/bin/sh\necho custom\n").unwrap();
        let opts = InstallOptions {
            target_dir: dir.path().to_path_buf(),
            olem_binary: custom_bin.clone(),
            repo_root: dir.path().to_path_buf(),
            mode: OlemMode::Full,
            dry_run: true,
        };
        let (cmd, _warns) = resolve_install_command(&opts);
        assert_eq!(cmd, custom_bin.to_string_lossy());
    }

    #[test]
    fn compact_task_routed_host_rules_fit_budget_and_codex_omits_l0_map() {
        for (name, rules, max_total, max_inner) in [
            ("claude", claude_managed_rules(OlemMode::Full), 1_050, 1_000),
            ("agy", agy_managed_rules(OlemMode::Full), 1_050, 1_000),
            ("codex", codex_managed_rules(OlemMode::Full), 1_300, 1_250),
            ("dsh", dsh_managed_rules(OlemMode::Full), 1_300, 1_250),
        ] {
            let inner = rules
                .trim_start_matches(CLAUDE_BLOCK_START)
                .trim_end_matches(CLAUDE_BLOCK_END)
                .trim();
            assert!(
                rules.len() <= max_total && inner.len() <= max_inner,
                "{name} rules exceeded budget: total={} B (cap {max_total}), inner={} B (cap {max_inner}):\n{rules}",
                rules.len(),
                inner.len()
            );
            assert_eq!(extract_managed_block_mode(&rules).as_deref(), Some("full"));
            assert_eq!(
                extract_managed_block_version(&rules).as_deref(),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert!(
                rules.contains("Signature / type / schema change"),
                "{name} rules must narrow olem_impact trigger to signature/type/schema changes:\n{rules}"
            );
        }
        let dsh = dsh_managed_rules(OlemMode::Full);
        assert!(
            dsh.contains("NEVER use `bash`"),
            "DSH rules must explicitly forbid native bash/read fallback:\n{dsh}"
        );
        let codex = codex_managed_rules(OlemMode::Full);
        assert!(
            codex.contains("{kind:\"lexical\""),
            "Codex rules must show explicit lexical/regex query object shape:\n{codex}"
        );
        assert!(
            !codex.contains("L0 map"),
            "Codex rules must not reference absent [olem L0 map]:\n{codex}"
        );
        assert!(
            !codex.contains("Stop on `verify PASSED`"),
            "Codex rules must not truncate post-verify explanations:\n{codex}"
        );
    }
}
