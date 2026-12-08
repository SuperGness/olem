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
    let tools = active_tool_names(mode)
        .iter()
        .map(|t| format!("mcp__olem__{t}"))
        .collect::<Vec<_>>()
        .join(",");
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- Use `olem_impact` for 2-hop callers, Git co-changes, slices & fix hints; trust `=== Git Co-Changes ===` directly without extra `git log`/`git show`. Use `olem_code_mode` for read-only multi-step TypeScript batches."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (mode={})

1. **Selective Turn-1 Load**: Trust `[olem L0 map]` (`other:` landmarks like `Cargo.toml`, `db/*.sql`, `tests/*`). If deferred, select tools once via `ToolSearch`: `select:{tools}`. Batch ONLY task-relevant `read_files` (`path#Sym`, `path:10-60`), `queries`, and outlines into Turn 1; skip unrelated modules, dir listings, and `legacy/`/`fixtures/`/`vendor/` unless referenced.{extra}
2. **Minimal Hunks + Inline Verify**: Edit via `olem_apply` with tight `{{path, target, replacement}}` spans (never rewrite unchanged functions/files), `best_effort: true` for >=3 files, and `verify: "full"` or `"affected"`. When `olem_apply` or `olem_verify` reports `verify PASSED: <cmd>`, reply immediately without re-running tests or post-verify diffs.
3. **Partial Commit**: Fix only `failed_files` on `partially_committed`; never re-apply committed edits.
{CLAUDE_BLOCK_END}"#,
        mode.as_str()
    )
}

fn agy_managed_rules(mode: OlemMode) -> String {
    let eager_tools: Vec<&str> = active_tool_names(mode)
        .iter()
        .copied()
        .filter(|t| *t != "olem_code_mode")
        .collect();
    let tool_list = eager_tools.join("`, `");
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- Use `olem_impact` for callers, slices, fix hints & `=== Git Co-Changes ===` (trust co-change history directly; skip `git log`/`git show`). Call lazy `olem_code_mode` via `call_mcp_tool` (`olem_olem` / `olem_code_mode`, `{code}`) without reading schemas."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (Antigravity, mode={})

1. **Selective Turn-1 Load**: Trust `[olem L0 map]` (`other:` landmarks like `Cargo.toml`, `db/*.sql`, `tests/*`). Guided by `[olem L0 map]` (or `olem_verify` failure output), batch ONLY task-relevant `<=800`-line files via parallel `read_file` alongside `olem_explore` / `olem_impact` in Turn 1 — skip unrelated modules, dir listings, and `legacy/`/`fixtures/`/`vendor/` unless referenced. Eager tools: `{tool_list}` (`mcp_olem_olem_<tool>`); pass concise `toolSummary` and never read `mcp/olem/*.json`. Prefer Olem over global text-batch plugins for repo search, impact, AST-gated edits, and verification (batch searches/outlines/`path#Symbol` slices in one `olem_explore`, 8.6 KB cap).{extra}
2. **Minimal Hunks + Immediate Finish**: Apply multi-file edits via `olem_apply` using tight `{{path, target, replacement}}` spans around changed lines (do not rewrite unchanged functions/files), `best_effort: true` for >=3 files, and `verify: "affected"` or `"full"`. When `olem_apply` or `olem_verify` reports `verify PASSED: <cmd>`, reply immediately — do not re-run via `run_command`, `git diff`, or `read_file`.
3. **Compaction**: `/compact` triggers Olem's `PreInvocation` hook to reset read dedup and inject a continuity digest.
{CLAUDE_BLOCK_END}"#,
        mode.as_str()
    )
}

fn codex_managed_rules(mode: OlemMode) -> String {
    let tool_list = active_tool_names(mode).join("`, `");
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Acceleration Workflow (Codex, mode={})

- Prefer Olem MCP tools (`{tool_list}`) configured in `.codex/config.toml` under `[mcp_servers.olem]`.
- `olem_apply` with `verify` runs the project test command in an isolated snapshot; when its result says `verify PASSED: <cmd>`, that command has passed — do not re-run it via shell unless files changed afterwards.
- For non-MCP shell workflows, inspect backward slices directly with `olem exec-slice --root . --path <file> --line <N> [--var <name>]` and run distilled checks with `olem exec --root . -- <cmd>`.
- See `.agents/skills/olem/SKILL.md` for full tool invocation examples.
{CLAUDE_BLOCK_END}"#,
        mode.as_str()
    )
}

fn dsh_managed_rules(mode: OlemMode) -> String {
    let tools = active_tool_names(mode)
        .iter()
        .map(|t| format!("`mcp__olem__{t}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- Use `mcp__olem__olem_impact` for 2-hop callers, `=== Git Co-Changes ===` (trust co-change history directly; skip extra `git log`/`git show`), backward slices, and fix hints. Use `mcp__olem__olem_code_mode` for read-only multi-step TypeScript exploration batches."
    };
    format!(
        r#"{CLAUDE_BLOCK_START}
## Olem Workflow (DeepSeek Harness, mode={})

1. **Selective Turn-1 Load**: Trust `[olem L0 map]` injected in the `mcp:olem` system section (including `other:` landmarks like `Cargo.toml`, `db/*.sql`, `tests/*`). Active Olem MCP tools: {tools} (skip calling `skill` for `olem` when `mcp__olem__*` tools are present — rules & `[olem L0 map]` are already preloaded). Batch task-relevant `read_files` (`path#Symbol`, `path:start-end`), `queries`, and `outline_paths` in ONE `mcp__olem__olem_explore` call on Turn 1; skip unrelated modules, dir listings, and `legacy/`/`fixtures/`/`vendor/` unless referenced.{extra}
2. **Minimal Hunks + Immediate Finish**: Edit via `mcp__olem__olem_apply` with tight `{{path, target, replacement}}` spans around changed lines (do not rewrite unchanged functions/files), `best_effort: true` for >=3 files, and `verify: "full"` or `"affected"`. When `mcp__olem__olem_apply` or `mcp__olem__olem_verify` reports `verify PASSED: <cmd>`, reply immediately — do not re-run tests via `bash`.
3. **Partial Commit & CLI Fallback**: Fix only `failed_files` on `partially_committed`; for shell-only workflows use `olem exec --root . -- <cmd>` and `olem exec-slice --root . --path <file> --line <N>`.
{CLAUDE_BLOCK_END}"#,
        mode.as_str()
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

fn upsert_yaml_managed_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end_marker)) = (
        existing.find(DSH_YAML_BLOCK_START),
        existing.find(DSH_YAML_BLOCK_END),
    ) && end_marker >= start
    {
        let end = end_marker + DSH_YAML_BLOCK_END.len();
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..start]);
        out.push_str(block);
        out.push_str(&existing[end..]);
        return out;
    }
    let trimmed = existing.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        format!("{block}\n")
    } else if existing.ends_with('\n') {
        format!("{existing}\n{block}\n")
    } else {
        format!("{existing}\n\n{block}\n")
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
    match (before.is_empty(), after.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{before}\n"),
        (true, false) => format!("{after}\n"),
        (false, false) => format!("{before}\n\n{after}"),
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
description: CLI-only fallback reference (olem exec / olem exec-slice) when mcp__olem__* MCP tools are NOT loaded. Do NOT call this skill when mcp__olem__* tools are already in your tool list.
---

# Olem CLI Fallback Reference (mode={})

When `mcp__olem__*` MCP tools are registered, follow `AGENTS.md` and `[olem L0 map]` in `mcp:olem` directly:
{tool_list}

## Non-MCP Shell Fallback (`exec-slice` & `exec`)
- Backward program slice:
  `olem exec-slice --root . --path src/lib.rs --line 42 --var total`
- Distilled command execution with failure teeing:
  `olem exec --root . -- cargo test`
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

fn resolve_install_command(opts: &InstallOptions) -> (String, Vec<String>) {
    if find_olem_in_path().is_some() {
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
            ]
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

    // Remove legacy no-op PostToolUse hook if present from older installations (#14)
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

/// Installs Olem for Codex:
/// - Upserts `[mcp_servers.olem]` into `<target_dir>/.codex/config.toml` preserving user tables
/// - Writes `<target_dir>/.agents/skills/olem/SKILL.md` (with `olem exec-slice` guidance)
/// - Upserts managed block into `<target_dir>/AGENTS.md` preserving user custom rules.
pub fn install_codex(opts: &InstallOptions) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let cfg_path = opts.target_dir.join(".codex").join("config.toml");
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
    let manifest_path = plugin_dir.join("plugin.json");
    let mcp_path = plugin_dir.join("mcp_config.json");
    let hooks_path = plugin_dir.join("hooks.json");
    let rules_path = rules_dir.join("AGENTS.md");

    let manifest_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({ "name": "olem" }))?
    );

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
        write_config_atomic_with_backup(&manifest_path, &manifest_json)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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
            "noop PostToolUse hook must be removed (#14)"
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
        assert_eq!(agents.matches(CLAUDE_BLOCK_START).count(), 1);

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
}
