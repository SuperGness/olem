use anyhow::{Context, Result};
use olem_proto::OlemMode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod hook_tests;
mod hooks;
mod policy;
pub use policy::{
    Installation, effective_installation, installation, workflow, workspace_config_dir,
};
use policy::{owns_legacy_rules, plan_skill, remove_installation, retire_rules, save_installation};
mod transaction;
#[cfg(test)]
mod transaction_tests;

use hooks::{codex_mcp_command, plan_codex_hooks, remove_codex_hooks_file, remove_olem_hooks};
pub use hooks::{has_claude_clear_hook, missing_codex_hooks};
use transaction::{ConfigFile, ConfigTransaction, retire_directory};

pub const CLAUDE_BLOCK_START: &str = "<!-- OLEM_MANAGED_START -->";
pub const CLAUDE_BLOCK_END: &str = "<!-- OLEM_MANAGED_END -->";
pub const DSH_YAML_BLOCK_START: &str = "# --- OLEM_MANAGED_START ---";
pub const DSH_YAML_BLOCK_END: &str = "# --- OLEM_MANAGED_END ---";
pub const PI_EXTENSION_FILENAME: &str = "olem.ts";
pub const PI_EXTENSION_MARKER: &str = "// OLEM_MANAGED_EXTENSION";

pub const OLEM_LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" fill="none">
  <rect x="14" y="14" width="100" height="100" rx="24" fill="#0F172A" stroke="#10B981" stroke-width="6"/>
  <circle cx="64" cy="64" r="24" stroke="#38BDF8" stroke-width="8"/>
  <circle cx="64" cy="64" r="8" fill="#10B981"/>
  <path d="M64 26V34M64 94V102M26 64H34M94 64H102" stroke="#10B981" stroke-width="6" stroke-linecap="round"/>
</svg>
"##;

const CLAUDE_ALL_OLEM_TOOLS: [&str; 5] = [
    "mcp__olem__olem_explore",
    "mcp__olem__olem_apply",
    "mcp__olem__olem_verify",
    "mcp__olem__olem_impact",
    "mcp__olem__olem_code_mode",
];
const CLAUDE_HOOK_MARKERS: [(&str, &str); 5] = [
    ("SessionStart", " hook session-start --host claude"),
    ("SessionEnd", " hook session-end --host claude"),
    ("PreCompact", " hook pre-compact --host claude"),
    ("PreToolUse", " hook pre-tool-use --host claude"),
    ("PostToolUse", " hook post-tool-use --host claude"),
];
const CODEX_HOOK_MARKERS: [(&str, &str); 2] = [
    ("SessionStart", " hook session-start --host codex"),
    ("PreCompact", " hook pre-compact --host codex"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePolicy {
    Strict,
    Prefer,
    Off,
}

impl RulePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Prefer => "prefer",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPolicy {
    pub rules: RulePolicy,
    pub rewrite: bool,
}

impl Default for InstallPolicy {
    fn default() -> Self {
        Self {
            rules: RulePolicy::Prefer,
            rewrite: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub target_dir: PathBuf,
    pub olem_binary: PathBuf,
    pub repo_root: PathBuf,
    pub mode: OlemMode,
    pub policy: InstallPolicy,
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

fn plan(path: PathBuf, action: impl Into<String>, dry_run: bool) -> FilePlanAction {
    FilePlanAction {
        path,
        action: action.into(),
        applied: !dry_run,
    }
}

fn report(
    host: &str,
    mode: OlemMode,
    dry_run: bool,
    actions: Vec<FilePlanAction>,
    warnings: Vec<String>,
) -> InstallReport {
    InstallReport {
        host: host.to_string(),
        mode,
        dry_run,
        actions,
        warnings,
    }
}

#[derive(Debug, Clone)]
pub struct GlobalHostPaths {
    pub home_dir: PathBuf,
    pub agy_config_dir: PathBuf,
    pub claude_json_path: PathBuf,
    pub claude_dir: PathBuf,
    pub codex_dir: PathBuf,
    pub dsh_dir: PathBuf,
    pub pi_agent_dir: PathBuf,
    pub bin_install_dir: PathBuf,
}

impl GlobalHostPaths {
    pub fn under_home(home: &Path) -> Self {
        #[cfg(windows)]
        let bin_install_dir = home.join("AppData").join("Local").join("olem").join("bin");
        #[cfg(not(windows))]
        let bin_install_dir = home.join(".local").join("bin");
        Self {
            home_dir: home.to_path_buf(),
            agy_config_dir: home.join(".gemini").join("config"),
            claude_json_path: home.join(".claude.json"),
            claude_dir: home.join(".claude"),
            codex_dir: home.join(".codex"),
            dsh_dir: home.join(".dsh"),
            pi_agent_dir: home.join(".pi").join("agent"),
            bin_install_dir,
        }
    }

    pub fn from_env() -> Result<Self> {
        let home = olem_proto::user_home_dir()
            .ok_or_else(|| anyhow::anyhow!("cannot determine user HOME directory"))?;
        let mut p = Self::under_home(&home);
        let env_path = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        if let Some(v) = env_path("GEMINI_HOME") {
            p.agy_config_dir = v.join("config");
        }
        if let Some(v) = env_path("CLAUDE_CONFIG_DIR") {
            p.claude_dir = v;
        }
        if let Some(v) = env_path("CODEX_HOME") {
            p.codex_dir = v;
        }
        if let Some(v) = env_path("DSH_HOME") {
            p.dsh_dir = v;
        }
        if let Some(v) = env_path("PI_CODING_AGENT_DIR") {
            p.pi_agent_dir = v;
        }
        if let Some(v) = env_path("OLEM_INSTALL_DIR") {
            p.bin_install_dir = v;
        } else {
            #[cfg(windows)]
            if let Some(v) = env_path("LOCALAPPDATA") {
                p.bin_install_dir = v.join("olem").join("bin");
            }
        }
        Ok(p)
    }
}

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

fn managed_heading(content: &str) -> Option<&str> {
    let start = content.find(CLAUDE_BLOCK_START)?;
    let end = content[start..].find(CLAUDE_BLOCK_END)? + start;
    content[start..end]
        .lines()
        .find(|l| l.starts_with("## Olem "))
}

pub fn managed_version_for_host(content: &str, host: &str) -> Option<String> {
    if !owns_legacy_rules(content, host) {
        return None;
    }
    extract_managed_block_version(content)
}

pub fn extract_managed_block_version(content: &str) -> Option<String> {
    let h = managed_heading(content)?;
    let ver = h[h.rfind(", v")? + 3..].split(')').next()?.trim();
    (!ver.is_empty()).then(|| ver.to_string())
}

pub fn extract_managed_block_mode(content: &str) -> Option<String> {
    let h = managed_heading(content)?;
    let mode = h[h.find("mode=")? + 5..].split([',', ')']).next()?.trim();
    matches!(mode, "lite" | "full" | "ultra").then(|| mode.to_string())
}

pub(crate) fn active_tool_names(mode: OlemMode) -> &'static [&'static str] {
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

fn agy_plugin_manifest_json() -> Result<String> {
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "name": "olem",
            "displayName": "Olem",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Cross-host AI coding acceleration & deterministic verification engine: AST/lexical batched exploration, 2-hop impact & Git co-change analysis, syntax-gated atomic edits, and isolated CoW snapshot verification.",
            "logo": "assets/logo.svg",
            "author": { "name": "SuperGness", "url": "https://github.com/SuperGness" },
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

const SHORT_EDIT_HINT: &str = "1-3L: single `{path,target,replacement}` OR multiple `{path,blocks:[{target,replacement},...]}` (optional `rev`)";

fn claude_managed_rules_scoped(mode: OlemMode, is_global: bool) -> String {
    let global_cwd_hint = if is_global {
        " Always pass `\"cwd\": \"<workspace_root>\"`."
    } else {
        ""
    };
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature/schema change**: `olem_impact` first (skip on body-only fixes); edit attached full slices (`1-N/N`) directly without re-reading; if fields/schema changed, co-edit attached `Git Co-Changes` slices (skip `git log`/`show`). `olem_code_mode` (sync TS, no `await`) for batches."
    };
    format!(
        "{CLAUDE_BLOCK_START}\n## Olem Workflow (mode={}, v{})\n\nCall preloaded `mcp__olem__*` directly (never `ToolSearch`, `Bash` `cargo`/`pytest`, or `Read`/`Grep`); trust `[olem L0 map]` (`.env` audits -> `olem_explore` returns safe keys + git status via `[Redacted sensitive paths]`):{global_cwd_hint}\n- **Bugfix/tests**: `olem_verify` first (auto-detects tests + `rev` suspect slices); never run test suites via `Bash`.\n- **Locate/trace**: `olem_explore` (`kind:\"files\"`|`\"git\"`; known symbol -> `queries` only; batch slices; cite `Ldef`).{extra}\n- **Edit**: `olem_apply` (`>=4`L / whole-fn -> `{{path,start_line,end_line,rev,replacement}}` to avoid echoing long `target`; {SHORT_EDIT_HINT}; `verify:\"affected\"`, or `\"full\"` for whole suite). Receipt already lists updated symbol `(Lstart-Lend)` spans — reply immediately on `verify PASSED` (no post-apply `outline_paths`/`git diff`); fix only `failed_files` on `partially_committed`.\n{CLAUDE_BLOCK_END}",
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn agy_managed_rules_scoped(mode: OlemMode, is_global: bool) -> String {
    let tool_list = active_tool_names(mode)
        .iter()
        .copied()
        .filter(|t| *t != "olem_code_mode")
        .map(|t| format!("mcp_olem_olem_{t}"))
        .collect::<Vec<_>>()
        .join("`, `");
    let global_cwd_hint = if is_global {
        " Always pass `\"cwd\": \"<workspace_root>\"`."
    } else {
        ""
    };
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature/schema change**: `mcp_olem_olem_olem_impact` first (attaches 1-hop & 2-hop callers + `rev` slices -> edit full slices (`1-N/N`) directly via `mcp_olem_olem_olem_apply` without re-reading; skip follow-up `olem_explore` only when the response header confirms exhaustive 0-reference coverage; co-edit `Git Co-Changes` if fields/schema changed). Lazy `olem_code_mode` via `call_mcp_tool`."
    };
    format!(
        "{CLAUDE_BLOCK_START}\n## Olem Workflow (Antigravity, mode={}, v{})\n\nEager: `{tool_list}` (pass `toolSummary`; pair or skip `update_steps` — never solo turns; skip `mcp/olem/*.json`; repo-relative paths; NEVER fall back to native `read_file`/`grep` for exploration — batch all slices in `mcp_olem_olem_olem_explore` `read_files`). Trust `[olem L0 map]` (`.env` audits -> `mcp_olem_olem_olem_explore` safe keys + git status):{global_cwd_hint}\n- **Bugfix/tests**: Unknown failures -> `mcp_olem_olem_olem_verify` (attaches suspect `rev` slices). Respect MCP denials without retrying (use native absolute paths only after denial).\n- **Locate/trace**: `mcp_olem_olem_olem_explore` (`<=9.5` KB; `kind:\"files\"`|`\"git\"`; known symbol -> `queries` 1st, then batch `read_files:[\"a.rs:1-80\",\"b.rs:10-60\"]` — skip attached ranges & native `read_file`; cite `Ldef`).{extra}\n- **Edit**: atomic `mcp_olem_olem_olem_apply` (`>=4`L -> `start_line`/`end_line`/`rev`; {SHORT_EDIT_HINT}; `verify:\"affected\"`, or `\"full\"` for whole suite; `best_effort:true` only for independent edits). Stop on `verify PASSED`; `/compact` resets dedup. Swarm without MCP: `olem` CLI.\n{CLAUDE_BLOCK_END}",
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn codex_managed_rules_scoped(mode: OlemMode, is_global: bool) -> String {
    let tools = active_tool_names(mode);
    let cwd_kv = if is_global {
        ",cwd:\"<workspace_root>\""
    } else {
        ""
    };
    let mut examples = Vec::new();
    if tools.contains(&"olem_verify") {
        examples.push(format!(
            "- Verify: `await tools.mcp__olem__olem_verify({{scope:\"affected\"{cwd_kv}}})` (or \"full\"; 1st on bugs/tests -> attaches suspect rev slices -> apply directly)."
        ));
    }
    if tools.contains(&"olem_explore") {
        examples.push(format!(
            "- Explore: `await tools.mcp__olem__olem_explore({{queries:[{{kind:\"regex\",pattern:\"foo\",path:\"pkg\"}},{{kind:\"lexical\",pattern:\"bar\",path:\"lib\"}}]{cwd_kv}}})` (batch symbols 1st; read_files:[\"a.rs:1-40\"] — skip attached ranges; {{kind:\"git\",args:\"status -s\"}}; cite full path:Ldef)."
        ));
    }
    if tools.contains(&"olem_impact") {
        examples.push(format!(
            "- Impact: `await tools.mcp__olem__olem_impact({{symbols:[\"sym\"],paths:[\"path\"]{cwd_kv}}})` (sig/schema changes ONLY — skip on body-only bugfixes; edit rev/co-change slices)."
        ));
    }
    if tools.contains(&"olem_code_mode") {
        examples.push(format!(
            "- Sync TS: `await tools.mcp__olem__olem_code_mode({{code:\"return olem.outline(['a.rs'])\"{cwd_kv}}})` (no await)"
        ));
    }
    if tools.contains(&"olem_apply") {
        examples.push(format!(
            "- Edit: `await tools.mcp__olem__olem_apply({{edits:[{{path:\"a.rs\",start_line:1,end_line:5,rev:\"a1b2c3\",replacement:\"x\\n\"}}],verify:\"affected\"{cwd_kv}}})` (\"full\" suite -> skip shell tests on PASSED; {SHORT_EDIT_HINT})."
        ));
    }
    format!(
        "{CLAUDE_BLOCK_START}\n## Olem (Codex, mode={}, v{})\n\nUse Olem (never shell rg/git/cargo/pytest; .env* -> [Redacted sensitive paths]; RefErr: `Object.keys(tools).filter(k=>k.startsWith(\"mcp__olem__\"))`; denial -> native).\n{}\n{CLAUDE_BLOCK_END}",
        mode.as_str(),
        env!("CARGO_PKG_VERSION"),
        examples.join("\n"),
    )
}

fn dsh_managed_rules_scoped(mode: OlemMode, is_global: bool) -> String {
    let global_cwd_hint = if is_global {
        " Always pass `\"cwd\": \"<workspace_root>\"`."
    } else {
        ""
    };
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature/schema change**: `mcp__olem__olem_impact` first (skip on body-only fixes); edit attached full slices (`1-N/N`) directly; if fields/schema changed, co-edit attached `Git Co-Changes` slices (skip `git log`/`show`); `mcp__olem__olem_code_mode` (sync TS, NO `await`) for batches."
    };
    format!(
        "{CLAUDE_BLOCK_START}\n## Olem Workflow (DeepSeek Harness, mode={}, v{})\n\nALWAYS call `mcp__olem__*` INSTEAD OF built-in `bash`/`read`/`grep`/`glob` (skip `skill` for `olem`) — NEVER use `bash` (`ls`/`grep`/`cat`/`git`/`cargo`) or `read` (`[olem L0 map]` lists files & `[Redacted sensitive paths]` lists safe `.env` keys + git status):{global_cwd_hint}\n- **Bugfix/tests**: `mcp__olem__olem_verify` first (auto-detects tests + suspect slices); never run tests via `bash`.\n- **Locate/trace**: `mcp__olem__olem_explore` (`<=7.7` KB/call: issue 2-3 parallel calls/turn for multi-part traces; `kind:\"lexical\"`, or `\"regex\"`/`\"files\"`/`\"git\"`; known symbols -> `queries` only; stop once asked items are verified; cite full repo-relative `path:Ldef`).{extra}\n- **Edit**: batch multi-file edits in one `mcp__olem__olem_apply` (`>=4`L -> `start_line`/`end_line`/`rev`; {SHORT_EDIT_HINT}; `verify:\"affected\"`, or `\"full\"` for whole suite). Reply immediately on `verify PASSED` (no re-reads/`git diff`); fix only `failed_files` on `partially_committed`.\n{CLAUDE_BLOCK_END}",
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

fn pi_managed_rules_scoped(mode: OlemMode, is_global: bool) -> String {
    let global_cwd_hint = if is_global {
        " Always pass `\"cwd\": \"<workspace_root>\"`."
    } else {
        ""
    };
    let extra = if mode == OlemMode::Lite {
        ""
    } else {
        "\n- **Signature/schema change**: `mcp__olem__olem_impact` first (skip on body-only fixes); edit attached full slices (`1-N/N`) directly without re-reading; if fields/schema changed, co-edit attached `Git Co-Changes` slices (skip `git log`/`show`). `mcp__olem__olem_code_mode` (sync TS, no `await`) for batches."
    };
    format!(
        "{CLAUDE_BLOCK_START}\n## Olem Workflow (Pi, mode={}, v{})\n\nCall direct `mcp__olem__*` tools instead of built-in `read`/`edit`/`write`/`bash` (`cargo`/`pytest`/`rg`/`git`); trust `[olem L0 map]` (`.env` audits -> `mcp__olem__olem_explore` returns safe keys + git status via `[Redacted sensitive paths]`):{global_cwd_hint}\n- **Bugfix/tests**: `mcp__olem__olem_verify` first (auto-detects tests + `rev` suspect slices); never run test suites via `bash`.\n- **Locate/trace**: `mcp__olem__olem_explore` (`kind:\"files\"`|`\"git\"`; known symbol -> `queries` only; batch slices; cite `Ldef`).{extra}\n- **Edit**: `mcp__olem__olem_apply` (`>=4`L / whole-fn -> `{{path,start_line,end_line,rev,replacement}}` to avoid echoing long `target`; {SHORT_EDIT_HINT}; `verify:\"affected\"`, or `\"full\"` for whole suite). Receipt already lists updated symbol `(Lstart-Lend)` spans — reply immediately on `verify PASSED` (no post-apply `outline_paths`/`git diff`); fix only `failed_files` on `partially_committed`.\n{CLAUDE_BLOCK_END}",
        mode.as_str(),
        env!("CARGO_PKG_VERSION")
    )
}

const PI_SERVER_DESCRIPTION: &str = "Olem AST/lexical code exploration, impact analysis, syntax-gated edits, and isolated verification";

fn managed_pi_server(server: &Value, extension: Option<&str>) -> bool {
    let Some(args) = server["args"].as_array() else {
        return false;
    };
    let Some(command) = server["command"].as_str() else {
        return false;
    };
    let Some(mode) = args.last().and_then(Value::as_str) else {
        return false;
    };
    // Older Pi releases also wrote the executable and workspace into the extension.
    // Preserve overrides even when only the command or --root was customized.
    if let Some(text) = extension.filter(|t| t.starts_with(PI_EXTENSION_MARKER)) {
        let literal = |prefix| {
            text.lines()
                .find_map(|line| line.strip_prefix(prefix)?.strip_suffix(';'))
                .and_then(|v| serde_json::from_str::<Value>(v).ok())
        };
        if let Some(original) = literal("const OLEM_BIN: string = ") {
            let root = if args.get(1) == Some(&json!("--root")) {
                args.get(2)
            } else {
                Some(&Value::Null)
            };
            if original != command || literal("const FIXED_ROOT: string | null = ").as_ref() != root
            {
                return false;
            }
        } else {
            // New managed extensions register at runtime. A second static entry is user-configured.
            return false;
        }
    }
    let valid_args = matches!(mode, "lite" | "full" | "ultra")
        && (server["args"] == json!(["mcp", "--global", "--host", "pi", "--mode", mode])
            || (args.get(2).is_some_and(Value::is_string)
                && server["args"]
                    == json!(["mcp", "--root", args[2], "--host", "pi", "--mode", mode])));
    valid_args
        && *server
            == json!({"command":command,"args":args,"exposure":"direct","enabled":true,"description":PI_SERVER_DESCRIPTION})
}

fn pi_hook_extension_ts(
    server: &Value,
    root: Option<&str>,
    mode: OlemMode,
    policy: InstallPolicy,
) -> String {
    let rules = workflow("pi", mode, policy.rules, root.is_none());
    let config = json!({"server":server,"root":root,"rules":rules});
    let hooks = include_str!("installer/pi-extension.ts").replace(
        "// REWRITE_HANDLER",
        if policy.rewrite {
            include_str!("installer/pi-rewrite.ts").trim_end()
        } else {
            ""
        },
    );
    format!(
        "{PI_EXTENSION_MARKER} (v{})\nconst CONFIG = {config};\n{hooks}",
        env!("CARGO_PKG_VERSION")
    )
}

fn skill_md(mode: OlemMode, is_dsh: bool) -> String {
    let prefix = if is_dsh { "mcp__olem__" } else { "" };
    let tool_list = active_tool_names(mode)
        .iter()
        .map(|t| format!("- `{prefix}{t}`"))
        .collect::<Vec<_>>()
        .join("\n");
    if is_dsh {
        format!(
            "---\nname: olem\ndescription: Shell fallback (olem exec / exec-slice) ONLY when mcp__olem__* tools are absent.\n---\n\n# Olem CLI Fallback (mode={})\n\nIf `mcp__olem__*` tools exist, follow `AGENTS.md` directly:\n{tool_list}\n\n## Shell Fallback\n- `olem exec-slice --root . --path src/lib.rs --line 42 --var total`\n- `olem exec --root . -- cargo test`\n",
            mode.as_str()
        )
    } else {
        format!(
            "---\nname: olem\ndescription: Cross-host code exploration, semantic impact analysis, bounded Code Mode sandbox, and deterministic verification via Olem.\n---\n\n# Olem Skill (mode={})\n\n## Active MCP Tools\n{tool_list}\n\n> `olem_apply` with `verify` runs the project test command in an isolated snapshot; when its result says `verify PASSED: <cmd>`, that command has passed — do not re-run it via shell unless files changed afterwards.\n\n## CLI Fallback (`exec-slice` & `exec`)\n- Backward program slice:\n  `olem exec-slice --root . --path src/lib.rs --line 42 --var total`\n- Distilled command execution with failure teeing:\n  `olem exec --root . -- cargo test`\n",
            mode.as_str()
        )
    }
}

fn yaml_quote_scalar(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn dsh_managed_yaml_block(olem_cmd: &str, root_arg: Option<&str>, mode: OlemMode) -> String {
    let scope_args = match root_arg {
        Some(r) => format!(
            "          - \"--root\"\n          - {}\n",
            yaml_quote_scalar(r)
        ),
        None => "          - \"--global\"\n".to_string(),
    };
    format!(
        "{DSH_YAML_BLOCK_START}\n- insert:\n    - id: mcp-olem\n      name: \"@deepseek-ai/dsh-mcp-client\"\n      config:\n        transport: stdio\n        serverName: olem\n        command: {}\n        args:\n          - \"mcp\"\n{scope_args}          - \"--host\"\n          - \"dsh\"\n          - \"--mode\"\n          - \"{}\"\n{DSH_YAML_BLOCK_END}",
        yaml_quote_scalar(olem_cmd),
        mode.as_str()
    )
}

fn is_yaml_blank_or_comment(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

fn is_yaml_empty_seq_line(line: &str) -> bool {
    line.split('#')
        .next()
        .unwrap_or(line)
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| inner.trim().is_empty())
}

fn strip_empty_seq_placeholder_if_only_yaml(text: &str) -> String {
    let mut saw = false;
    for line in text.lines() {
        if is_yaml_blank_or_comment(line) {
            continue;
        }
        if is_yaml_empty_seq_line(line) {
            saw = true;
        } else {
            return text.to_string();
        }
    }
    if !saw {
        return text.to_string();
    }
    let joined = text
        .lines()
        .filter(|l| !is_yaml_empty_seq_line(l))
        .collect::<Vec<_>>()
        .join("\n");
    let trimmed = joined.trim_end_matches('\n');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

fn detect_line_ending(raw: &str) -> &'static str {
    if raw.contains("\r\n") { "\r\n" } else { "\n" }
}

fn apply_line_ending(text: &str, eol: &str) -> String {
    if eol == "\r\n" {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        text.to_string()
    }
}

fn upsert_delimited_block(
    existing: &str,
    block: &str,
    start_marker: &str,
    end_marker: &str,
    strip_yaml_empty_seq: bool,
) -> String {
    let eol = detect_line_ending(existing);
    let existing_lf = if eol == "\r\n" {
        existing.replace("\r\n", "\n")
    } else {
        existing.to_string()
    };
    let block_lf = block.replace("\r\n", "\n");
    let clean = |s: &str| {
        if strip_yaml_empty_seq {
            strip_empty_seq_placeholder_if_only_yaml(s)
        } else {
            s.to_string()
        }
    };
    let out_lf = if let (Some(start), Some(end_pos)) =
        (existing_lf.find(start_marker), existing_lf.find(end_marker))
        && end_pos >= start
    {
        format!(
            "{}{block_lf}{}",
            clean(&existing_lf[..start]),
            clean(&existing_lf[end_pos + end_marker.len()..])
        )
    } else {
        let cleaned = clean(&existing_lf);
        if cleaned.trim().is_empty() {
            format!("{block_lf}\n")
        } else if cleaned.ends_with('\n') {
            format!("{cleaned}\n{block_lf}\n")
        } else {
            format!("{cleaned}\n\n{block_lf}\n")
        }
    };
    apply_line_ending(&out_lf, eol)
}

fn remove_delimited_block(
    existing: &str,
    start_marker: &str,
    end_marker: &str,
    keep_yaml_seq_if_comment_only: bool,
) -> String {
    let eol = detect_line_ending(existing);
    let existing_lf = if eol == "\r\n" {
        existing.replace("\r\n", "\n")
    } else {
        existing.to_string()
    };
    let (Some(start), Some(end_pos)) =
        (existing_lf.find(start_marker), existing_lf.find(end_marker))
    else {
        return existing.to_string();
    };
    if end_pos < start {
        return existing.to_string();
    }
    let before = existing_lf[..start].trim_end_matches('\n');
    let after = existing_lf[end_pos + end_marker.len()..].trim_start_matches('\n');
    let remaining = match (before.is_empty(), after.is_empty()) {
        (true, true) => return String::new(),
        (false, true) => format!("{before}\n"),
        (true, false) => format!("{after}\n"),
        (false, false) => format!("{before}\n\n{after}"),
    };
    let out_lf = if keep_yaml_seq_if_comment_only
        && !remaining.lines().any(|l| !is_yaml_blank_or_comment(l))
    {
        format!("{remaining}[]\n")
    } else {
        remaining
    };
    apply_line_ending(&out_lf, eol)
}

fn strip_invalid_frontmatter(raw: &str) -> String {
    let eol = detect_line_ending(raw);
    let normalized = if eol == "\r\n" {
        raw.replace("\r\n", "\n")
    } else {
        raw.to_string()
    };
    if let Some(rest) = normalized.strip_prefix("---\n")
        && let Some(end_idx) = rest.find("\n---\n")
    {
        return apply_line_ending(&rest[end_idx + 5..], eol);
    }
    raw.to_string()
}

fn write_config_atomic_with_backup(path: &Path, content: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("config path {} has no parent dir", path.display()))?;
    fs::create_dir_all(parent)?;
    if path.exists() {
        let bak = format!(
            "{}.olem.bak",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config")
        );
        let bak_path = parent.join(bak);
        fs::copy(path, &bak_path).with_context(|| {
            format!(
                "failed to back up {} to {}; config left unchanged",
                path.display(),
                bak_path.display()
            )
        })?;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(".olem-cfg-tmp-{}-{nanos}", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()
    })();
    if let Err(err) = written {
        let _ = olem_proto::remove_file_with_windows_retry(&tmp_path);
        return Err(err)
            .with_context(|| format!("failed to write temp config for {}", path.display()));
    }
    if let Err(err) = olem_proto::rename_with_windows_retry(&tmp_path, path) {
        let _ = olem_proto::remove_file_with_windows_retry(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to replace {}; existing file left unchanged",
                path.display()
            )
        });
    }
    Ok(())
}

fn read_json_object_or_empty(file: &ConfigFile) -> Result<Map<String, Value>> {
    let Some(raw) = file.text()? else {
        return Ok(Map::new());
    };
    serde_json::from_str::<Value>(raw)
        .with_context(|| format!("invalid JSON in {}", file.path.display()))?
        .as_object()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{} root must be a JSON object", file.path.display()))
}

fn format_json_pretty_with_eol<T: Serialize + ?Sized>(val: &T, eol: &str) -> Result<String> {
    Ok(apply_line_ending(
        &format!("{}\n", serde_json::to_string_pretty(val)?),
        eol,
    ))
}

fn write_json_pretty(path: &Path, val: &Value, eol: &str, dry_run: bool) -> Result<()> {
    if !dry_run {
        write_config_atomic_with_backup(path, &format_json_pretty_with_eol(val, eol)?)?;
    }
    Ok(())
}

fn write_text_action(
    path: PathBuf,
    content: &str,
    dry_run: bool,
    action: impl Into<String>,
) -> Result<FilePlanAction> {
    if !dry_run {
        write_config_atomic_with_backup(&path, content)?;
    }
    Ok(plan(path, action, dry_run))
}

fn plan_config_write(
    transaction: &mut ConfigTransaction,
    file: ConfigFile,
    content: impl Into<Vec<u8>>,
    dry_run: bool,
    action: impl Into<String>,
) -> Result<FilePlanAction> {
    let planned = plan(file.path.clone(), action, dry_run);
    transaction.write(file, content)?;
    Ok(planned)
}

fn plan_md_block(
    transaction: &mut ConfigTransaction,
    path: PathBuf,
    rules: &str,
    strip_frontmatter: bool,
    policy: InstallPolicy,
    dry_run: bool,
    action: &str,
) -> Result<FilePlanAction> {
    let file = ConfigFile::read(path)?;
    let existing = file.text()?.unwrap_or_default();
    let stripped;
    let existing = if strip_frontmatter
        && owns_legacy_rules(existing, "agy")
        && existing.starts_with("---")
        && existing.lines().nth(1) == Some("trigger: always_on")
    {
        stripped = strip_invalid_frontmatter(existing);
        &stripped
    } else {
        existing
    };
    if policy.rules == RulePolicy::Off {
        let path = file.path.clone();
        let original = file.text()?.unwrap_or_default();
        if owns_legacy_rules(original, "agy") {
            let updated =
                remove_delimited_block(original, CLAUDE_BLOCK_START, CLAUDE_BLOCK_END, false);
            if updated.is_empty() {
                transaction.delete(file)?;
            } else {
                transaction.write(file, updated)?;
            }
        }
        return Ok(plan(path, "disable Antigravity workflow rules", dry_run));
    }
    let updated =
        upsert_delimited_block(existing, rules, CLAUDE_BLOCK_START, CLAUDE_BLOCK_END, false);
    plan_config_write(transaction, file, updated, dry_run, action)
}

fn remove_md_block_file(
    path: &Path,
    host: &str,
    dry_run: bool,
    action: &str,
) -> Result<Option<FilePlanAction>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)?;
    if !owns_legacy_rules(&raw, host) {
        return Ok(None);
    }
    let stripped = remove_delimited_block(&raw, CLAUDE_BLOCK_START, CLAUDE_BLOCK_END, false);
    if stripped.is_empty() && (path.ends_with("APPEND_SYSTEM.md") || host == "agy") {
        if !dry_run {
            fs::remove_file(path)?;
        }
        return Ok(Some(plan(path.to_owned(), action, dry_run)));
    }
    if stripped == raw {
        return Ok(None);
    }
    Ok(Some(write_text_action(
        path.to_path_buf(),
        &stripped,
        dry_run,
        action,
    )?))
}

fn clean_olem_entries_from_claude_settings_obj(
    obj: &mut Map<String, Value>,
    previous_cmd: Option<&str>,
    target_cmd: Option<&str>,
) -> bool {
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
        changed |= allow_arr.len() != before;
    }
    if let Some(hooks_obj) = obj.get_mut("hooks").and_then(Value::as_object_mut) {
        changed |= remove_olem_hooks(hooks_obj, &CLAUDE_HOOK_MARKERS, previous_cmd, target_cmd);
    }
    changed
}

fn find_executable_in_path_in_var(
    path_var: &std::ffi::OsStr,
    name: &str,
    mut accept: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        #[cfg(windows)]
        let cands = [
            dir.join(format!("{name}.exe")),
            dir.join(format!("{name}.cmd")),
            dir.join(format!("{name}.bat")),
            dir.join(format!("{name}.com")),
        ];
        #[cfg(not(windows))]
        let cands = [dir.join(name)];
        if let Some(found) = cands.into_iter().find(|c| c.is_file() && accept(c)) {
            return Some(found);
        }
    }
    None
}

pub fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    find_executable_in_path_in_var(&path_var, name, |_| true)
}

pub fn find_olem_in_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    find_executable_in_path_in_var(&path_var, "olem", |p| !is_ephemeral_exec_path(p))
}

fn same_canonical_file(a: &Path, b: &Path) -> bool {
    match (
        olem_proto::try_normalize_canon_path(a),
        olem_proto::try_normalize_canon_path(b),
    ) {
        (Ok(ca), Ok(cb)) => olem_proto::paths_eq_platform(&ca, &cb),
        _ => olem_proto::paths_eq_platform(a, b),
    }
}

fn resolve_install_command(opts: &InstallOptions) -> (String, Vec<String>) {
    if let Some(path_bin) = find_olem_in_path() {
        if opts.olem_binary.is_file() && !same_canonical_file(&opts.olem_binary, &path_bin) {
            return (opts.olem_binary.to_string_lossy().into_owned(), Vec::new());
        }
        return ("olem".into(), Vec::new());
    }
    if opts.olem_binary.is_file() {
        return (
            opts.olem_binary.to_string_lossy().into_owned(),
            vec![format!(
                "`olem` was not found in PATH; configured fallback binary '{}' so MCP and hooks start immediately. Install `olem` into PATH (e.g. ~/.cargo/bin or ~/.local/bin) and re-run `olem install` before committing shared MCP configs.",
                opts.olem_binary.display()
            )],
        );
    }
    (
        "olem".into(),
        vec!["`olem` was not found in PATH; install `olem` into PATH (e.g. `cargo install --path crates/olem-cli`) so MCP and hooks can launch.".into()],
    )
}

fn resolve_mcp_root_arg(opts: &InstallOptions) -> String {
    if opts.repo_root == opts.target_dir {
        ".".into()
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
        if find_olem_in_path().is_some_and(|p| same_canonical_file(&p, Path::new(bin_cmd))) {
            return format!("olem {tail_args}");
        }
        let clean = olem_proto::strip_windows_verbatim_prefix_str(bin_cmd)
            .unwrap_or_else(|| bin_cmd.to_string());
        let safe_unquoted = !clean.is_empty()
            && clean.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '\\' | '/' | ':' | '.' | '_' | '-')
            });
        if tail_args.contains("--host codex") {
            // Codex executes hooks via PowerShell on Windows, where leading `"..."` is a syntax error.
            if safe_unquoted {
                return format!("{clean} {tail_args}");
            }
            return format!("& '{}' {tail_args}", clean.replace('\'', "''"));
        }
        // Claude Code / AGY hooks may run in Git Bash or cmd.exe; forward slashes inside quotes work in both.
        let slash = clean.replace('\\', "/");
        format!("\"{}\" {tail_args}", slash.replace('"', "\\\""))
    }
    #[cfg(not(windows))]
    if bin_cmd
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        format!("{bin_cmd} {tail_args}")
    } else {
        format!("'{}' {tail_args}", bin_cmd.replace('\'', "'\\''"))
    }
}

pub fn is_ephemeral_exec_path(exe: &Path) -> bool {
    let norm = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    [
        "_npx",
        "/npx-",
        "/npm-cache/",
        "/appdata/local/temp/",
        "/dlx/",
        "/bunx-",
    ]
    .iter()
    .any(|p| norm.contains(p))
        || norm.starts_with("/tmp/")
        || norm.starts_with("/private/tmp/")
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserPathRegistration {
    Added,
    AlreadyPresent,
    Skipped,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_windows_path_entry(entry: &str) -> String {
    let trimmed = entry.trim().trim_matches('"').trim();
    let trimmed = trimmed.replace('/', "\\");
    let no_trailing = trimmed.trim_end_matches('\\');
    if no_trailing.len() == 2 && no_trailing.ends_with(':') {
        format!("{no_trailing}\\")
    } else {
        no_trailing.to_string()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn expand_windows_percent_vars(raw: &str, lookup: &impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty()
                && let Some(val) = lookup(var_name)
            {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_path_contains_dir(
    existing: &str,
    target_dir: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> bool {
    let norm_target = normalize_windows_path_entry(target_dir);
    if norm_target.is_empty() {
        return true;
    }
    existing.split(';').any(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return false;
        }
        let norm_raw = normalize_windows_path_entry(trimmed);
        if norm_raw.eq_ignore_ascii_case(&norm_target) {
            return true;
        }
        if trimmed.contains('%') {
            let expanded = expand_windows_percent_vars(trimmed, lookup);
            normalize_windows_path_entry(&expanded).eq_ignore_ascii_case(&norm_target)
        } else {
            false
        }
    })
}

#[cfg_attr(not(windows), allow(dead_code))]
fn prepend_windows_path_entry(
    existing: Option<&str>,
    target_dir: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let clean_target = normalize_windows_path_entry(target_dir);
    if clean_target.is_empty() {
        return None;
    }
    match existing {
        Some(raw) if windows_path_contains_dir(raw, &clean_target, lookup) => None,
        Some(raw) => {
            let trimmed_tail = raw.trim().trim_start_matches(';');
            if trimmed_tail.is_empty() {
                Some(clean_target)
            } else {
                Some(format!("{clean_target};{trimmed_tail}"))
            }
        }
        None => Some(clean_target),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_env_truthy_str(raw: Option<&str>) -> bool {
    raw.map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    if path.starts_with(prefix) {
        return true;
    }
    let p = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let pref = prefix
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if pref.is_empty() {
        return false;
    }
    p == pref || p.starts_with(&format!("{pref}/"))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn should_auto_register_user_path_with(
    dir: &Path,
    temp_dir: &Path,
    no_path_update_env: Option<&str>,
) -> bool {
    if is_env_truthy_str(no_path_update_env) {
        return false;
    }
    if dir.as_os_str().is_empty() || is_ephemeral_exec_path(dir) {
        return false;
    }
    if !temp_dir.as_os_str().is_empty() && path_starts_with_ci(dir, temp_dir) {
        return false;
    }
    true
}

#[cfg(windows)]
mod win_user_path {
    use super::*;
    use std::collections::HashSet;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_CREATE_KEY_DISPOSITION,
        REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn env_lookup_ci(name: &str) -> Option<String> {
        std::env::var(name).ok().or_else(|| {
            std::env::vars()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    }

    fn read_reg_path(hkey: HKEY) -> Result<(Option<String>, REG_VALUE_TYPE)> {
        let val_name = to_wide_nul("Path");
        let mut val_type: REG_VALUE_TYPE = REG_EXPAND_SZ;
        let mut byte_len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok((None, REG_EXPAND_SZ));
        }
        if rc != ERROR_SUCCESS {
            anyhow::bail!(
                "RegQueryValueExW(HKCU\\Environment\\Path) failed with Win32 error {rc}"
            );
        }
        if byte_len == 0 {
            return Ok((Some(String::new()), val_type));
        }
        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let mut actual_len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_len,
            )
        };
        if rc != ERROR_SUCCESS {
            anyhow::bail!(
                "RegQueryValueExW(HKCU\\Environment\\Path) data read failed with Win32 error {rc}"
            );
        }
        let units = (actual_len as usize / 2).min(buf.len());
        let mut slice = &buf[..units];
        while let Some(&0) = slice.last() {
            slice = &slice[..slice.len() - 1];
        }
        Ok((Some(String::from_utf16_lossy(slice)), val_type))
    }

    pub fn is_dir_in_user_path(dir: &Path) -> bool {
        let clean = olem_proto::strip_windows_verbatim_prefix(dir.to_path_buf());
        let dir_str = clean.to_string_lossy();
        let subkey = to_wide_nul("Environment");
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if rc != ERROR_SUCCESS {
            return false;
        }
        let _guard = RegKeyGuard(hkey);
        match read_reg_path(hkey) {
            Ok((Some(existing), _)) => {
                windows_path_contains_dir(&existing, &dir_str, &env_lookup_ci)
            }
            _ => false,
        }
    }

    fn process_added_dirs() -> &'static Mutex<HashSet<String>> {
        static ADDED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        ADDED.get_or_init(|| Mutex::new(HashSet::new()))
    }

    pub fn ensure_dir_in_user_path(dir: &Path, dry_run: bool) -> Result<UserPathRegistration> {
        let clean = olem_proto::strip_windows_verbatim_prefix(dir.to_path_buf());
        let no_update = std::env::var("OLEM_NO_PATH_UPDATE").ok();
        let temp_dir = std::env::temp_dir();
        if !should_auto_register_user_path_with(&clean, &temp_dir, no_update.as_deref()) {
            return Ok(UserPathRegistration::Skipped);
        }
        if let Ok(canon_temp) = fs::canonicalize(&temp_dir) {
            let canon_temp = olem_proto::strip_windows_verbatim_prefix(canon_temp);
            if path_starts_with_ci(&clean, &canon_temp) {
                return Ok(UserPathRegistration::Skipped);
            }
        }

        let norm_key = normalize_windows_path_entry(&clean.to_string_lossy()).to_ascii_lowercase();
        if process_added_dirs()
            .lock()
            .is_ok_and(|set| set.contains(&norm_key))
        {
            return Ok(UserPathRegistration::Added);
        }

        // Never mutate the host user's HKCU registry during unit test runs.
        if cfg!(test) {
            return Ok(UserPathRegistration::Skipped);
        }

        let dir_str = clean.to_string_lossy();
        let subkey = to_wide_nul("Environment");
        let mut hkey: HKEY = ptr::null_mut();
        let mut disposition: REG_CREATE_KEY_DISPOSITION = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                ptr::null(),
                &mut hkey,
                &mut disposition,
            )
        };
        if rc != ERROR_SUCCESS {
            anyhow::bail!("RegCreateKeyExW(HKCU\\Environment) failed with Win32 error {rc}");
        }
        let _guard = RegKeyGuard(hkey);

        let (existing, existing_type) = read_reg_path(hkey)?;
        let Some(new_path) =
            prepend_windows_path_entry(existing.as_deref(), &dir_str, &env_lookup_ci)
        else {
            return Ok(UserPathRegistration::AlreadyPresent);
        };

        if dry_run {
            return Ok(UserPathRegistration::Added);
        }

        let write_type = if existing_type == REG_SZ && !new_path.contains('%') {
            REG_SZ
        } else {
            REG_EXPAND_SZ
        };
        let val_name = to_wide_nul("Path");
        let wide = to_wide_nul(&new_path);
        let byte_len = u32::try_from(wide.len() * 2)
            .context("Windows User PATH length exceeds u32 byte limit")?;
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                write_type,
                wide.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc != ERROR_SUCCESS {
            anyhow::bail!(
                "RegSetValueExW(HKCU\\Environment\\Path) failed with Win32 error {rc}"
            );
        }

        let env_wide = to_wide_nul("Environment");
        let mut _broadcast_res: usize = 0;
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env_wide.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                1000,
                &mut _broadcast_res,
            );
        }

        if let Ok(mut set) = process_added_dirs().lock() {
            set.insert(norm_key);
        }
        Ok(UserPathRegistration::Added)
    }
}

pub fn is_dir_in_windows_user_path(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        win_user_path::is_dir_in_user_path(dir)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        false
    }
}

fn stage_binary_file(current_exe: &Path, staged_dest: &Path) -> Result<()> {
    let dest_dir = staged_dest.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "staged binary '{}' has no parent directory",
            staged_dest.display()
        )
    })?;
    fs::create_dir_all(dest_dir)?;
    #[cfg(windows)]
    let tmp_name = format!(".olem-bin-tmp-{}.exe", std::process::id());
    #[cfg(not(windows))]
    let tmp_name = format!(".olem-bin-tmp-{}", std::process::id());
    let tmp_dest = dest_dir.join(tmp_name);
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
    #[cfg(windows)]
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let backup = PathBuf::from(format!(
            "{}.old.{}.{nanos}",
            staged_dest.display(),
            std::process::id()
        ));
        let had_existing = staged_dest.exists();
        if had_existing && let Err(err) = olem_proto::rename_with_windows_retry(staged_dest, &backup) {
            let _ = olem_proto::remove_file_with_windows_retry(&tmp_dest);
            return Err(err).with_context(|| {
                format!(
                    "failed to move existing binary '{}' aside to '{}' before staging",
                    staged_dest.display(),
                    backup.display()
                )
            });
        }
        if let Err(err) = olem_proto::rename_with_windows_retry(&tmp_dest, staged_dest) {
            if had_existing {
                let _ = olem_proto::rename_with_windows_retry(&backup, staged_dest);
            }
            let _ = olem_proto::remove_file_with_windows_retry(&tmp_dest);
            return Err(err).with_context(|| {
                format!(
                    "failed to stage permanent olem binary to {}",
                    staged_dest.display()
                )
            });
        }
        let _ = olem_proto::remove_file_with_windows_retry(&backup);
        // Best-effort sweep of older `.old*` backups left by previously running binaries.
        if let (Some(parent), Some(base_name)) = (
            staged_dest.parent(),
            staged_dest.file_name().and_then(|n| n.to_str()),
        ) {
            let old_prefix = format!("{base_name}.old");
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && name.starts_with(&old_prefix)
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if fs::rename(&tmp_dest, staged_dest).is_err() {
            let _ = fs::remove_file(staged_dest);
            if let Err(err) = fs::rename(&tmp_dest, staged_dest) {
                let _ = fs::remove_file(&tmp_dest);
                return Err(err.into());
            }
        }
    }
    Ok(())
}

fn record_user_path_guidance(
    staged_dest: &Path,
    bin_install_dir: &Path,
    staged_now: bool,
    dry_run: bool,
    warnings: &mut Vec<String>,
) {
    #[cfg(windows)]
    {
        let staged_prefix = if staged_now {
            format!("Staged permanent binary to '{}'. ", staged_dest.display())
        } else {
            String::new()
        };
        match win_user_path::ensure_dir_in_user_path(bin_install_dir, dry_run) {
            Ok(UserPathRegistration::Added) => {
                if dry_run {
                    warnings.push(format!(
                        "{staged_prefix}[dry-run] Would add '{}' to Windows User PATH.",
                        bin_install_dir.display()
                    ));
                } else {
                    warnings.push(format!(
                        "{staged_prefix}Added '{}' to Windows User PATH. Open a new terminal (CMD / PowerShell) to run `olem` directly.",
                        bin_install_dir.display()
                    ));
                }
            }
            Ok(UserPathRegistration::AlreadyPresent) => {
                warnings.push(format!(
                    "{staged_prefix}'{}' is in Windows User PATH, but not active in this terminal. Open a new terminal (CMD / PowerShell) to run `olem` directly.",
                    bin_install_dir.display()
                ));
            }
            Ok(UserPathRegistration::Skipped) => {
                warnings.push(format!(
                    "{staged_prefix}Add '{}' to your Windows User PATH for direct `olem` CLI usage (global MCP & hooks are already bound to the full path).",
                    bin_install_dir.display()
                ));
            }
            Err(err) => {
                warnings.push(format!(
                    "{staged_prefix}Could not automatically update Windows User PATH ({err}). Add '{}' to your User PATH manually, then open a new terminal for direct `olem` CLI usage.",
                    bin_install_dir.display()
                ));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = dry_run;
        let staged_prefix = if staged_now {
            format!("Staged permanent binary to '{}'. ", staged_dest.display())
        } else {
            String::new()
        };
        warnings.push(format!(
            "{staged_prefix}Add '{}' to your shell PATH (e.g. `export PATH=\"{}:$PATH\"` in ~/.zshrc or ~/.bashrc) for direct `olem` CLI usage (global MCP & hooks are already bound to the full path).",
            bin_install_dir.display(),
            bin_install_dir.display()
        ));
    }
}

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
    let already_at_staged =
        current_exe.is_file() && same_canonical_file(current_exe, &staged_dest);
    let needs_stage = current_exe.is_file()
        && !already_at_staged
        && (is_ephemeral_exec_path(current_exe) || in_path.is_none());
    let mut warnings = Vec::new();
    let mut staged_act = None;

    if needs_stage {
        if !dry_run {
            stage_binary_file(current_exe, &staged_dest)?;
        }
        staged_act = Some(plan(
            staged_dest.clone(),
            format!(
                "stage permanent self-contained olem binary (v{})",
                env!("CARGO_PKG_VERSION")
            ),
            dry_run,
        ));
    }

    if needs_stage || (already_at_staged && in_path.is_none()) {
        if in_path.is_none() {
            record_user_path_guidance(
                &staged_dest,
                &paths.bin_install_dir,
                needs_stage,
                dry_run,
                &mut warnings,
            );
        }
        return Ok((staged_dest, staged_act, warnings));
    }
    // Keep an upgrade-stable symlink (e.g. Homebrew's bin/olem), but never
    // substitute a different executable for the selected binary.
    if let Some(path_bin) = in_path
        && (!current_exe.is_file() || same_canonical_file(current_exe, &path_bin))
    {
        return Ok((std::path::absolute(path_bin)?, None, warnings));
    }
    if current_exe.is_file() {
        return Ok((std::path::absolute(current_exe)?, None, warnings));
    }
    warnings.push(
        "`olem` binary was not found on disk; wrote portable `olem` command into global config."
            .into(),
    );
    Ok((PathBuf::from("olem"), None, warnings))
}

fn prepare_global_bin(
    olem_binary: &Path,
    paths: &GlobalHostPaths,
    dry_run: bool,
    actions: &mut Vec<FilePlanAction>,
) -> Result<(String, Vec<String>)> {
    let (resolved, act, warnings) = ensure_permanent_global_binary(olem_binary, paths, dry_run)?;
    actions.extend(act);
    Ok((resolved.to_string_lossy().into_owned(), warnings))
}

#[allow(clippy::too_many_arguments)]
fn install_claude_core(
    mcp_path: PathBuf,
    claude_md_path: PathBuf,
    settings_path: PathBuf,
    legacy_shared_settings: Option<PathBuf>,
    olem_cmd: &str,
    mcp_args: Vec<&str>,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
    actions: &mut Vec<FilePlanAction>,
    warnings: Vec<String>,
) -> Result<InstallReport> {
    let mut transaction = ConfigTransaction::default();
    let mcp_file = ConfigFile::read(mcp_path)?;
    let mcp_eol = detect_line_ending(mcp_file.text()?.unwrap_or_default());
    let mut root_obj = read_json_object_or_empty(&mcp_file)?;
    let mut warnings = warnings;
    if !policy.rewrite {
        if legacy_shared_settings.is_some() {
            warnings.push("A separately installed global Claude Bash hook can still start. Current Olem hooks honor the workspace's no-rewrite setting. Run olem setup --host claude --no-rewrite to remove the global hook as well.".into());
        }
        warnings.push("Olem Bash rewriting is disabled. Native output, including .env reads, is not automatically redacted.".into());
    }
    let previous_mcp = root_obj
        .entry("mcpServers".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("mcpServers must be a JSON object"))?
        .insert(
            "olem".into(),
            json!({ "command": olem_cmd, "args": mcp_args, "alwaysLoad": true }),
        );
    let previous_cmd = previous_mcp
        .as_ref()
        .and_then(|mcp| mcp["command"].as_str());
    actions.push(plan_config_write(
        &mut transaction,
        mcp_file,
        format_json_pretty_with_eol(&root_obj, mcp_eol)?,
        dry_run,
        format!("upsert mcpServers.olem (mode={})", mode.as_str()),
    )?);
    actions.push(save_installation(
        &mut transaction,
        settings_path.parent().unwrap(),
        mode,
        policy,
        dry_run,
    )?);
    actions.extend(retire_rules(
        &mut transaction,
        claude_md_path,
        "claude",
        dry_run,
    )?);

    if let Some(shared) = legacy_shared_settings {
        let file = ConfigFile::read(shared)?;
        let shared_eol = detect_line_ending(file.text()?.unwrap_or_default());
        let mut obj = read_json_object_or_empty(&file)?;
        if clean_olem_entries_from_claude_settings_obj(&mut obj, previous_cmd, Some(olem_cmd)) {
            transaction.write(file, format_json_pretty_with_eol(&obj, shared_eol)?)?;
        }
    }

    let settings = ConfigFile::read(settings_path)?;
    let settings_eol = detect_line_ending(settings.text()?.unwrap_or_default());
    let settings_path = &settings.path;
    let mut settings_obj = read_json_object_or_empty(&settings)?;
    let allow_arr = settings_obj
        .entry("permissions".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "permissions in {} must be an object",
                settings_path.display()
            )
        })?
        .entry("allow".to_string())
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "permissions.allow in {} must be an array",
                settings_path.display()
            )
        })?;
    allow_arr.retain(|v| {
        v.as_str()
            .is_none_or(|s| !CLAUDE_ALL_OLEM_TOOLS.contains(&s))
    });
    allow_arr.extend(
        active_tool_names(mode)
            .iter()
            .map(|t| Value::String(format!("mcp__olem__{t}"))),
    );

    let hooks_obj = settings_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks in {} must be an object", settings_path.display()))?;
    remove_olem_hooks(
        hooks_obj,
        &CLAUDE_HOOK_MARKERS,
        previous_cmd,
        Some(olem_cmd),
    );
    for (event, marker) in CLAUDE_HOOK_MARKERS {
        if event == "PostToolUse" || (event == "PreToolUse" && !policy.rewrite) {
            continue;
        }
        let command = format_shell_hook_cmd(olem_cmd, marker.trim_start());
        let mut entry =
            json!({ "hooks": [{ "type": "command", "command": command, "timeout": 5 }] });
        if event == "PreToolUse" {
            entry["matcher"] = Value::String("Bash".into());
        } else if event == "SessionEnd" {
            entry["matcher"] = Value::String("clear".into());
        }
        hooks_obj
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("hooks.{event} must be an array"))?
            .push(entry);
    }
    actions.push(plan_config_write(
        &mut transaction,
        settings,
        format_json_pretty_with_eol(&settings_obj, settings_eol)?,
        dry_run,
        "update Claude session hooks, optional Bash rewriting and permissions",
    )?);
    transaction.commit(dry_run)?;
    Ok(report(
        "claude",
        mode,
        dry_run,
        std::mem::take(actions),
        warnings,
    ))
}

fn uninstall_claude_core(
    mcp_path: PathBuf,
    claude_md_path: PathBuf,
    settings_paths: &[PathBuf],
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let mut previous_mcp = None;
    if mcp_path.exists() {
        let raw = fs::read_to_string(&mcp_path)?;
        let eol = detect_line_ending(&raw);
        let mut parsed: Value = serde_json::from_str(&raw)?;
        previous_mcp = parsed
            .as_object_mut()
            .and_then(|o| o.get_mut("mcpServers"))
            .and_then(Value::as_object_mut)
            .and_then(|s| s.remove("olem"));
        if previous_mcp.is_some() {
            write_json_pretty(&mcp_path, &parsed, eol, dry_run)?;
            actions.push(plan(mcp_path, "remove mcpServers.olem", dry_run));
        }
    }
    actions.extend(remove_md_block_file(
        &claude_md_path,
        "claude",
        dry_run,
        "remove OLEM_MANAGED block from CLAUDE.md",
    )?);
    let previous_cmd = previous_mcp
        .as_ref()
        .and_then(|mcp| mcp["command"].as_str());
    for sp in settings_paths.iter().filter(|p| p.exists()) {
        let raw = fs::read_to_string(sp)?;
        let eol = detect_line_ending(&raw);
        let mut parsed: Value = serde_json::from_str(&raw)?;
        if parsed
            .as_object_mut()
            .is_some_and(|obj| clean_olem_entries_from_claude_settings_obj(obj, previous_cmd, None))
        {
            write_json_pretty(sp, &parsed, eol, dry_run)?;
            actions.push(plan(
                sp.clone(),
                "remove Olem hooks & permissions from Claude settings",
                dry_run,
            ));
        }
    }
    actions.extend(remove_installation(
        settings_paths[0].parent().unwrap(),
        dry_run,
    )?);
    Ok(report(
        "claude",
        OlemMode::Full,
        dry_run,
        actions,
        Vec::new(),
    ))
}

pub fn install_claude(opts: &InstallOptions) -> Result<InstallReport> {
    let ((cmd, warnings), root_arg, mut actions) = (
        resolve_install_command(opts),
        resolve_mcp_root_arg(opts),
        Vec::new(),
    );
    install_claude_core(
        opts.target_dir.join(".mcp.json"),
        opts.target_dir.join("CLAUDE.md"),
        opts.target_dir.join(".claude").join("settings.local.json"),
        Some(opts.target_dir.join(".claude").join("settings.json")),
        &cmd,
        vec![
            "mcp",
            "--root",
            &root_arg,
            "--host",
            "claude",
            "--mode",
            opts.mode.as_str(),
        ],
        opts.mode,
        opts.policy,
        opts.dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_claude(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    uninstall_claude_core(
        target_dir.join(".mcp.json"),
        target_dir.join("CLAUDE.md"),
        &[
            target_dir.join(".claude").join("settings.local.json"),
            target_dir.join(".claude").join("settings.json"),
        ],
        dry_run,
    )
}

pub fn install_claude_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (cmd, warnings) = prepare_global_bin(olem_binary, paths, dry_run, &mut actions)?;
    install_claude_core(
        paths.claude_json_path.clone(),
        paths.claude_dir.join("CLAUDE.md"),
        paths.claude_dir.join("settings.json"),
        None,
        &cmd,
        vec![
            "mcp",
            "--global",
            "--host",
            "claude",
            "--mode",
            mode.as_str(),
        ],
        mode,
        policy,
        dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_claude_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_claude_core(
        paths.claude_json_path.clone(),
        paths.claude_dir.join("CLAUDE.md"),
        &[paths.claude_dir.join("settings.json")],
        dry_run,
    )
}

fn parse_codex_toml(raw: &str, cfg_path: &Path) -> Result<toml_edit::DocumentMut> {
    raw.parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("invalid TOML in {}", cfg_path.display()))
}

fn validate_rendered_codex_toml(rendered: &str, cfg_path: &Path) -> Result<()> {
    rendered
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| {
            format!(
                "serialized TOML validation failed for {}",
                cfg_path.display()
            )
        })?;
    Ok(())
}

fn build_codex_args_array(args: &[&str]) -> toml_edit::Array {
    let mut arr = toml_edit::Array::new();
    for a in args {
        arr.push(*a);
    }
    arr
}

fn upsert_codex_olem_doc(
    doc: &mut toml_edit::DocumentMut,
    cfg_path: &Path,
    olem_cmd: &str,
    args: &[&str],
) -> Result<()> {
    if !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(tbl);
    }
    let args_arr = build_codex_args_array(args);
    match doc.get_mut("mcp_servers") {
        Some(toml_edit::Item::Table(servers)) => {
            let mut olem_tbl = toml_edit::Table::new();
            olem_tbl["command"] = toml_edit::value(olem_cmd);
            olem_tbl["args"] = toml_edit::value(args_arr);
            servers.insert("olem", toml_edit::Item::Table(olem_tbl));
            Ok(())
        }
        Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(inline))) => {
            let mut olem_inline = toml_edit::InlineTable::new();
            olem_inline.insert("command", toml_edit::Value::from(olem_cmd));
            olem_inline.insert("args", toml_edit::Value::Array(args_arr));
            inline.insert("olem", toml_edit::Value::InlineTable(olem_inline));
            Ok(())
        }
        _ => anyhow::bail!("mcp_servers in {} must be a TOML table", cfg_path.display()),
    }
}

fn remove_codex_olem_from_doc(doc: &mut toml_edit::DocumentMut, cfg_path: &Path) -> Result<bool> {
    let Some(servers_item) = doc.get_mut("mcp_servers") else {
        return Ok(false);
    };
    let (removed, drop_empty_parent) = match servers_item {
        toml_edit::Item::Table(servers) => {
            let removed = servers.remove("olem").is_some();
            let drop_parent =
                removed && servers.is_empty() && (servers.is_implicit() || servers.is_dotted());
            (removed, drop_parent)
        }
        toml_edit::Item::Value(toml_edit::Value::InlineTable(inline)) => {
            (inline.remove("olem").is_some(), false)
        }
        _ => anyhow::bail!("mcp_servers in {} must be a TOML table", cfg_path.display()),
    };
    if drop_empty_parent {
        doc.remove("mcp_servers");
    }
    Ok(removed)
}

pub fn codex_config_has_olem(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.parse::<toml_edit::DocumentMut>().ok())
        .and_then(|doc| {
            doc.get("mcp_servers")?
                .as_table_like()?
                .get("olem")
                .map(|_| ())
        })
        .is_some()
}

pub fn codex_toml_extract_olem_cmd_args(raw: &str) -> Option<(String, Vec<String>)> {
    let doc = raw.parse::<toml_edit::DocumentMut>().ok()?;
    let olem = doc
        .get("mcp_servers")?
        .as_table_like()?
        .get("olem")?
        .as_table_like()?;
    let cmd = olem.get("command")?.as_str()?.to_string();
    let args = olem
        .get("args")?
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    Some((cmd, args))
}

#[allow(clippy::too_many_arguments)]
fn install_codex_core(
    cfg_path: PathBuf,
    hooks_path: PathBuf,
    skill_path: Option<PathBuf>,
    agents_md_path: PathBuf,
    legacy_skill_dir: Option<&Path>,
    olem_cmd: &str,
    args: &[&str],
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
    actions: &mut Vec<FilePlanAction>,
    mut warnings: Vec<String>,
) -> Result<InstallReport> {
    let legacy_skill_dir = if let Some(path) = legacy_skill_dir {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.is_dir() || metadata.is_symlink(),
                    "legacy skills at {} must be a directory",
                    path.display()
                );
                let skill = path.join("SKILL.md");
                if metadata.is_symlink()
                    || !skill.try_exists()?
                    || !policy::managed_skill(&fs::read_to_string(&skill)?)
                {
                    warnings.push(format!(
                        "Preserved unrecognized skill at {}",
                        path.display()
                    ));
                    None
                } else {
                    actions.push(plan(skill, "remove legacy repo-level Olem skill", dry_run));
                    Some(path)
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => {
                return Err(err).with_context(|| format!("failed to inspect {}", path.display()));
            }
        }
    } else {
        None
    };
    let mut transaction = ConfigTransaction::default();
    actions.push(save_installation(
        &mut transaction,
        cfg_path.parent().unwrap(),
        mode,
        policy,
        dry_run,
    )?);
    let config = ConfigFile::read(cfg_path)?;
    let existing_raw = config.text()?.unwrap_or_default();
    let config_eol = detect_line_ending(existing_raw);
    let mut doc = parse_codex_toml(existing_raw, &config.path)?;
    let hooks = plan_codex_hooks(&mut transaction, hooks_path, &doc, olem_cmd, dry_run)?;
    upsert_codex_olem_doc(&mut doc, &config.path, olem_cmd, args)?;
    let rendered = apply_line_ending(&doc.to_string(), config_eol);
    validate_rendered_codex_toml(&rendered, &config.path)?;
    actions.push(plan_config_write(
        &mut transaction,
        config,
        rendered,
        dry_run,
        format!(
            "upsert [mcp_servers.olem] in config.toml (mode={})",
            mode.as_str()
        ),
    )?);
    actions.extend(hooks);
    if let Some(skill_path) = skill_path {
        actions.extend(plan_skill(
            &mut transaction,
            skill_path,
            mode,
            policy,
            false,
            dry_run,
        )?);
    }
    actions.extend(retire_rules(
        &mut transaction,
        agents_md_path,
        "codex",
        dry_run,
    )?);
    if let Some(path) = legacy_skill_dir.filter(|_| !dry_run) {
        if fs::read_dir(path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .len()
            == 1
        {
            warnings.extend(transaction.commit_then(|| retire_directory(path))?);
        } else {
            transaction.delete(ConfigFile::read(path.join("SKILL.md"))?)?;
            transaction.commit(false)?;
        }
    } else {
        transaction.commit(dry_run)?;
    }
    Ok(report(
        "codex",
        mode,
        dry_run,
        std::mem::take(actions),
        warnings,
    ))
}

fn uninstall_codex_core(
    cfg_path: PathBuf,
    hooks_path: PathBuf,
    skill_dir: PathBuf,
    agents_md_path: PathBuf,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let mut previous_cmd = None;
    let mut transaction = ConfigTransaction::default();
    let config = ConfigFile::read(cfg_path)?;
    if let Some(raw) = config.text()? {
        let config_eol = detect_line_ending(raw);
        let mut doc = parse_codex_toml(raw, &config.path)?;
        previous_cmd = codex_mcp_command(&doc).map(str::to_owned);
        if remove_codex_olem_from_doc(&mut doc, &config.path)? {
            let rendered = apply_line_ending(&doc.to_string(), config_eol);
            validate_rendered_codex_toml(&rendered, &config.path)?;
            actions.push(plan_config_write(
                &mut transaction,
                config,
                rendered,
                dry_run,
                "remove [mcp_servers.olem] from config.toml",
            )?);
        }
    }
    let remove_hooks = || remove_codex_hooks_file(&hooks_path, previous_cmd.as_deref(), dry_run);
    actions.extend(if dry_run {
        remove_hooks()?
    } else {
        transaction.commit_then(remove_hooks)?
    });
    actions.extend(policy::remove_skill(&skill_dir, dry_run)?);
    actions.extend(remove_md_block_file(
        &agents_md_path,
        "codex",
        dry_run,
        "remove OLEM_MANAGED block from AGENTS.md",
    )?);
    actions.extend(remove_installation(hooks_path.parent().unwrap(), dry_run)?);
    Ok(report(
        "codex",
        OlemMode::Full,
        dry_run,
        actions,
        Vec::new(),
    ))
}

fn prune_empty_agents_dirs(target_dir: &Path, dry_run: bool) {
    if dry_run {
        return;
    }
    let agents = target_dir.join(".agents");
    for dir in [agents.join("skills"), agents] {
        if dir
            .read_dir()
            .ok()
            .is_some_and(|mut it| it.next().is_none())
        {
            let _ = fs::remove_dir(&dir);
        }
    }
}

pub fn install_codex(opts: &InstallOptions) -> Result<InstallReport> {
    let ((cmd, warnings), root_arg, mut actions) = (
        resolve_install_command(opts),
        resolve_mcp_root_arg(opts),
        Vec::new(),
    );
    let legacy_skill_dir = opts.target_dir.join(".agents").join("skills").join("olem");
    let report = install_codex_core(
        opts.target_dir.join(".codex").join("config.toml"),
        opts.target_dir.join(".codex").join("hooks.json"),
        None,
        opts.target_dir.join("AGENTS.md"),
        Some(&legacy_skill_dir),
        &cmd,
        &[
            "mcp",
            "--root",
            &root_arg,
            "--host",
            "codex",
            "--mode",
            opts.mode.as_str(),
        ],
        opts.mode,
        opts.policy,
        opts.dry_run,
        &mut actions,
        warnings,
    )?;
    prune_empty_agents_dirs(&opts.target_dir, opts.dry_run);
    Ok(report)
}

pub fn uninstall_codex(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let rep = uninstall_codex_core(
        target_dir.join(".codex").join("config.toml"),
        target_dir.join(".codex").join("hooks.json"),
        target_dir.join(".agents").join("skills").join("olem"),
        target_dir.join("AGENTS.md"),
        dry_run,
    )?;
    prune_empty_agents_dirs(target_dir, dry_run);
    Ok(rep)
}

pub fn install_codex_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (cmd, warnings) = prepare_global_bin(olem_binary, paths, dry_run, &mut actions)?;
    install_codex_core(
        paths.codex_dir.join("config.toml"),
        paths.codex_dir.join("hooks.json"),
        Some(paths.codex_dir.join("skills").join("olem").join("SKILL.md")),
        paths.codex_dir.join("AGENTS.md"),
        None,
        &cmd,
        &[
            "mcp",
            "--global",
            "--host",
            "codex",
            "--mode",
            mode.as_str(),
        ],
        mode,
        policy,
        dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_codex_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_codex_core(
        paths.codex_dir.join("config.toml"),
        paths.codex_dir.join("hooks.json"),
        paths.codex_dir.join("skills").join("olem"),
        paths.codex_dir.join("AGENTS.md"),
        dry_run,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_agy_core(
    plugin_dir: PathBuf,
    olem_cmd: &str,
    mcp_args: Vec<&str>,
    mode: OlemMode,
    policy: InstallPolicy,
    is_global: bool,
    dry_run: bool,
    actions: &mut Vec<FilePlanAction>,
    warnings: Vec<String>,
) -> Result<InstallReport> {
    let (rules_dir, assets_dir) = (plugin_dir.join("rules"), plugin_dir.join("assets"));
    let (manifest_path, logo_path, mcp_path, hooks_path, rules_path) = (
        plugin_dir.join("plugin.json"),
        assets_dir.join("logo.svg"),
        plugin_dir.join("mcp_config.json"),
        plugin_dir.join("hooks.json"),
        rules_dir.join("AGENTS.md"),
    );
    let tools_map: Map<String, Value> = active_tool_names(mode)
        .iter()
        .map(|t| ((*t).to_string(), json!({ "eager": *t != "olem_code_mode" })))
        .collect();
    let mcp_val = json!({ "mcpServers": { "olem": { "command": olem_cmd, "args": mcp_args, "tools": Value::Object(tools_map) } } });
    let hooks_val = json!({
        "olem-l0-map": {
            "SessionStart": [{ "type": "command", "command": format_shell_hook_cmd(olem_cmd, "hook session-start --host agy"), "timeout": 5 }],
            "PreInvocation": [{ "type": "command", "command": format_shell_hook_cmd(olem_cmd, "hook pre-invocation --host agy"), "timeout": 5 }]
        }
    });
    let mut transaction = ConfigTransaction::default();
    for (path, content, action) in [
        (
            manifest_path,
            agy_plugin_manifest_json()?,
            "write Antigravity plugin.json".to_string(),
        ),
        (
            logo_path,
            OLEM_LOGO_SVG.to_string(),
            "write Antigravity assets/logo.svg".to_string(),
        ),
        (
            mcp_path,
            format!("{}\n", serde_json::to_string_pretty(&mcp_val)?),
            format!("write Antigravity mcp_config.json (mode={})", mode.as_str()),
        ),
        (
            hooks_path,
            format!("{}\n", serde_json::to_string_pretty(&hooks_val)?),
            "write Antigravity hooks.json (SessionStart + PreInvocation)".to_string(),
        ),
    ] {
        actions.push(plan_config_write(
            &mut transaction,
            ConfigFile::read(path)?,
            content,
            dry_run,
            action,
        )?);
    }
    actions.push(save_installation(
        &mut transaction,
        &plugin_dir,
        mode,
        policy,
        dry_run,
    )?);
    let agy_rules = if policy.rules == RulePolicy::Prefer {
        format!(
            "{CLAUDE_BLOCK_START}\n## Olem Workflow (Antigravity, mode={}, v{})\n\n{}\n{CLAUDE_BLOCK_END}",
            mode.as_str(),
            env!("CARGO_PKG_VERSION"),
            workflow("agy", mode, policy.rules, is_global)
        )
    } else {
        agy_managed_rules_scoped(mode, is_global)
    };
    actions.push(plan_md_block(
        &mut transaction,
        rules_path,
        &agy_rules,
        true,
        policy,
        dry_run,
        "upsert Antigravity rules/AGENTS.md",
    )?);
    transaction.commit(dry_run)?;
    Ok(report(
        "agy",
        mode,
        dry_run,
        std::mem::take(actions),
        warnings,
    ))
}

fn uninstall_agy_core(plugin_dir: PathBuf, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    actions.extend(remove_md_block_file(
        &plugin_dir.join("rules/AGENTS.md"),
        "agy",
        dry_run,
        "remove Antigravity workflow rules",
    )?);
    actions.extend(remove_installation(&plugin_dir, dry_run)?);
    for name in [
        "plugin.json",
        "mcp_config.json",
        "hooks.json",
        "assets/logo.svg",
    ] {
        let path = plugin_dir.join(name);
        if path.try_exists()? {
            if !dry_run {
                fs::remove_file(&path)?;
            }
            actions.push(plan(path, "remove Antigravity plugin file", dry_run));
        }
    }
    if !dry_run {
        for dir in [
            plugin_dir.join("rules"),
            plugin_dir.join("assets"),
            plugin_dir,
        ] {
            if dir.is_dir() && fs::read_dir(&dir)?.next().is_none() {
                fs::remove_dir(dir)?;
            }
        }
    }
    Ok(report("agy", OlemMode::Full, dry_run, actions, Vec::new()))
}

pub fn install_agy(opts: &InstallOptions) -> Result<InstallReport> {
    let ((cmd, warnings), root_arg, mut actions) = (
        resolve_install_command(opts),
        resolve_mcp_root_arg(opts),
        Vec::new(),
    );
    install_agy_core(
        opts.target_dir.join(".agents").join("plugins").join("olem"),
        &cmd,
        vec![
            "mcp",
            "--root",
            &root_arg,
            "--host",
            "agy",
            "--mode",
            opts.mode.as_str(),
        ],
        opts.mode,
        opts.policy,
        false,
        opts.dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_agy(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    uninstall_agy_core(
        target_dir.join(".agents").join("plugins").join("olem"),
        dry_run,
    )
}

pub fn install_agy_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (cmd, warnings) = prepare_global_bin(olem_binary, paths, dry_run, &mut actions)?;
    install_agy_core(
        paths.agy_config_dir.join("plugins").join("olem"),
        &cmd,
        vec!["mcp", "--global", "--host", "agy", "--mode", mode.as_str()],
        mode,
        policy,
        true,
        dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_agy_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_agy_core(paths.agy_config_dir.join("plugins").join("olem"), dry_run)
}

fn collect_dsh_profiles(profiles_root: &Path, explicit_profile: Option<&str>) -> Vec<String> {
    if let Some(p) = explicit_profile {
        return vec![p.to_string()];
    }
    let mut profiles: Vec<String> = fs::read_dir(profiles_root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| dsh_profile_name(&e.file_name()).map(str::to_string))
        .collect();
    profiles.sort();
    profiles
}

fn dsh_profile_name(name: &std::ffi::OsStr) -> Option<&str> {
    name.to_str()
        .filter(|name| !name.starts_with('.') && *name != "node_modules")
}

fn discover_install_dsh_profiles(profiles_root: &Path) -> Result<Vec<String>> {
    let read = || -> std::io::Result<Vec<String>> {
        let entries = match fs::read_dir(profiles_root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut profiles = Vec::new();
        for entry in entries {
            let entry = entry?;
            let filename = entry.file_name();
            let Some(name) = dsh_profile_name(&filename) else {
                continue;
            };
            match fs::metadata(entry.path()) {
                Ok(metadata) if metadata.is_dir() => profiles.push(name.to_string()),
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        profiles.sort();
        Ok(profiles)
    };
    read().with_context(|| format!("failed to discover profiles in {}", profiles_root.display()))
}

pub fn install_dsh(opts: &InstallOptions) -> Result<InstallReport> {
    install_dsh_workspace(opts, None)
}

pub fn install_dsh_with_profile(
    opts: &InstallOptions,
    dsh_home: &Path,
    profile: &str,
) -> Result<InstallReport> {
    install_dsh_workspace(opts, Some((dsh_home, profile)))
}

fn install_dsh_workspace(
    opts: &InstallOptions,
    profile: Option<(&Path, &str)>,
) -> Result<InstallReport> {
    let dsh_dir = opts.target_dir.join(".dsh");
    let ((cmd, warnings), root_arg) = (resolve_install_command(opts), resolve_mcp_root_arg(opts));
    let patch_content = format!(
        "# DeepSeek Harness (dsh) overlay managed by Olem (`dsh <profile> --patch .dsh/olem.patch.yml`).\n{}\n",
        dsh_managed_yaml_block(&cmd, Some(&root_arg), opts.mode)
    );
    let mut transaction = ConfigTransaction::default();
    let mut actions = vec![
        plan_config_write(
            &mut transaction,
            ConfigFile::read(dsh_dir.join("olem.patch.yml"))?,
            patch_content,
            opts.dry_run,
            format!(
                "write .dsh/olem.patch.yml (--host dsh --mode {})",
                opts.mode.as_str()
            ),
        )?,
        save_installation(
            &mut transaction,
            &dsh_dir,
            opts.mode,
            opts.policy,
            opts.dry_run,
        )?,
    ];
    actions.extend(plan_skill(
        &mut transaction,
        dsh_dir.join("skills/olem/SKILL.md"),
        opts.mode,
        opts.policy,
        true,
        opts.dry_run,
    )?);
    actions.extend(retire_rules(
        &mut transaction,
        opts.target_dir.join("AGENTS.md"),
        "dsh",
        opts.dry_run,
    )?);
    if let Some((home, name)) = profile {
        actions.push(plan_workspace_dsh_profile(
            &mut transaction,
            opts,
            home,
            name,
            &cmd,
        )?);
    }
    transaction.commit(opts.dry_run)?;
    Ok(report("dsh", opts.mode, opts.dry_run, actions, warnings))
}

pub fn install_dsh_profile(
    opts: &InstallOptions,
    dsh_home: &Path,
    profile: &str,
) -> Result<FilePlanAction> {
    let (cmd, _) = resolve_install_command(opts);
    let mut transaction = ConfigTransaction::default();
    let action = plan_workspace_dsh_profile(&mut transaction, opts, dsh_home, profile, &cmd)?;
    transaction.commit(opts.dry_run)?;
    Ok(action)
}

fn plan_workspace_dsh_profile(
    transaction: &mut ConfigTransaction,
    opts: &InstallOptions,
    dsh_home: &Path,
    profile: &str,
    cmd: &str,
) -> Result<FilePlanAction> {
    let patch = dsh_home
        .join("profiles")
        .join(profile)
        .join("cordis.patch.yml");
    let root_arg = opts.repo_root.to_string_lossy().into_owned();
    let block = dsh_managed_yaml_block(cmd, Some(&root_arg), opts.mode);
    let action = format!("upsert OLEM_MANAGED block in DSH profile '{profile}' cordis.patch.yml");
    plan_dsh_profile(transaction, patch, &block, opts.dry_run, action)
}

fn plan_dsh_profile(
    transaction: &mut ConfigTransaction,
    patch: PathBuf,
    block: &str,
    dry_run: bool,
    action: String,
) -> Result<FilePlanAction> {
    let file = ConfigFile::read(patch)?;
    let updated = upsert_delimited_block(
        file.text()?.unwrap_or_default(),
        block,
        DSH_YAML_BLOCK_START,
        DSH_YAML_BLOCK_END,
        true,
    );
    plan_config_write(transaction, file, updated, dry_run, action)
}

pub fn uninstall_dsh(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let dsh_dir = target_dir.join(".dsh");
    let patch_path = dsh_dir.join("olem.patch.yml");
    let skill_dir = dsh_dir.join("skills").join("olem");
    if patch_path.exists() {
        if !dry_run {
            fs::remove_file(&patch_path)?;
            let _ = fs::remove_file(dsh_dir.join("olem.patch.yml.olem.bak"));
        }
        actions.push(plan(patch_path, "remove .dsh/olem.patch.yml", dry_run));
    }
    actions.extend(policy::remove_skill(&skill_dir, dry_run)?);
    actions.extend(remove_md_block_file(
        &target_dir.join("AGENTS.md"),
        "dsh",
        dry_run,
        "remove OLEM_MANAGED block from AGENTS.md",
    )?);
    actions.extend(remove_installation(&target_dir.join(".dsh"), dry_run)?);
    Ok(report("dsh", OlemMode::Full, dry_run, actions, Vec::new()))
}

pub fn uninstall_dsh_profile(
    dsh_home: &Path,
    profile: &str,
    dry_run: bool,
) -> Result<Option<FilePlanAction>> {
    let patch = dsh_home
        .join("profiles")
        .join(profile)
        .join("cordis.patch.yml");
    if !patch.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&patch)?;
    let stripped = remove_delimited_block(&raw, DSH_YAML_BLOCK_START, DSH_YAML_BLOCK_END, true);
    if stripped == raw {
        return Ok(None);
    }
    Ok(Some(write_text_action(
        patch,
        &stripped,
        dry_run,
        format!("remove OLEM_MANAGED block from DSH profile '{profile}' cordis.patch.yml"),
    )?))
}

pub fn install_dsh_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    explicit_profile: Option<&str>,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (cmd, warnings) = prepare_global_bin(olem_binary, paths, dry_run, &mut actions)?;
    let profiles_root = paths.dsh_dir.join("profiles");
    let mut targets = match explicit_profile {
        Some(profile) => vec![profile.to_string()],
        None => discover_install_dsh_profiles(&profiles_root)?,
    };
    if targets.is_empty() {
        targets = vec!["desktop".into(), "web".into()];
    }
    let yaml_block = dsh_managed_yaml_block(&cmd, None, mode);
    let mut transaction = ConfigTransaction::default();
    for prof in &targets {
        let patch = profiles_root.join(prof).join("cordis.patch.yml");
        actions.push(plan_dsh_profile(
            &mut transaction,
            patch,
            &yaml_block,
            dry_run,
            format!("upsert OLEM_MANAGED block in global DSH profile '{prof}'"),
        )?);
    }
    actions.push(save_installation(
        &mut transaction,
        &paths.dsh_dir,
        mode,
        policy,
        dry_run,
    )?);
    actions.extend(plan_skill(
        &mut transaction,
        paths.dsh_dir.join("skills/olem/SKILL.md"),
        mode,
        policy,
        true,
        dry_run,
    )?);
    actions.extend(retire_rules(
        &mut transaction,
        paths.dsh_dir.join("AGENTS.md"),
        "dsh",
        dry_run,
    )?);
    transaction.commit(dry_run)?;
    Ok(report("dsh", mode, dry_run, actions, warnings))
}

pub fn uninstall_dsh_global(
    paths: &GlobalHostPaths,
    explicit_profile: Option<&str>,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let profiles_root = paths.dsh_dir.join("profiles");
    for prof in collect_dsh_profiles(&profiles_root, explicit_profile) {
        actions.extend(uninstall_dsh_profile(&paths.dsh_dir, &prof, dry_run)?);
    }
    if explicit_profile.is_none() {
        let bogus = profiles_root.join("node_modules").join("cordis.patch.yml");
        if bogus.is_file()
            && let Ok(raw) = fs::read_to_string(&bogus)
            && (raw.contains(DSH_YAML_BLOCK_START)
                || strip_empty_seq_placeholder_if_only_yaml(&raw)
                    .trim()
                    .is_empty())
        {
            if !dry_run {
                let _ = fs::remove_file(&bogus);
                let _ = fs::remove_file(
                    profiles_root
                        .join("node_modules")
                        .join("cordis.patch.yml.olem.bak"),
                );
            }
            actions.push(plan(
                bogus,
                "remove stray Olem-created node_modules/cordis.patch.yml",
                dry_run,
            ));
        }
    }
    actions.extend(policy::remove_skill(
        &paths.dsh_dir.join("skills/olem"),
        dry_run,
    )?);
    actions.extend(remove_md_block_file(
        &paths.dsh_dir.join("AGENTS.md"),
        "dsh",
        dry_run,
        "remove OLEM_MANAGED block from global ~/.dsh/AGENTS.md",
    )?);
    actions.extend(remove_installation(&paths.dsh_dir, dry_run)?);
    Ok(report("dsh", OlemMode::Full, dry_run, actions, Vec::new()))
}

pub fn is_managed_pi_extension(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .is_some_and(|s| s.starts_with(PI_EXTENSION_MARKER))
}

fn prune_empty_pi_dirs(target_dir: &Path, dry_run: bool) {
    if dry_run {
        return;
    }
    let pi_dir = target_dir.join(".pi");
    for dir in [pi_dir.join("extensions"), pi_dir] {
        if dir
            .read_dir()
            .ok()
            .is_some_and(|mut it| it.next().is_none())
        {
            let _ = fs::remove_dir(&dir);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn install_pi_core(
    mcp_path: PathBuf,
    rules_path: PathBuf,
    ext_path: PathBuf,
    olem_cmd: &str,
    mcp_args: Vec<&str>,
    fixed_root: Option<&str>,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
    actions: &mut Vec<FilePlanAction>,
    mut warnings: Vec<String>,
) -> Result<InstallReport> {
    let mut transaction = ConfigTransaction::default();
    actions.push(save_installation(
        &mut transaction,
        mcp_path.parent().unwrap(),
        mode,
        policy,
        dry_run,
    )?);
    actions.extend(retire_rules(&mut transaction, rules_path, "pi", dry_run)?);
    let ext_file = ConfigFile::read(ext_path)?;
    let extension = ext_file.text()?;
    let unmanaged = extension.is_some_and(|text| !text.starts_with(PI_EXTENSION_MARKER));
    let mcp_file = ConfigFile::read(mcp_path)?;
    let mcp_eol = detect_line_ending(mcp_file.text()?.unwrap_or_default());
    let mut root_obj = read_json_object_or_empty(&mcp_file)?;
    let servers = root_obj
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("mcpServers must be a JSON object"))?;
    let server = json!({"command":olem_cmd,"args":mcp_args,"exposure":"direct","enabled":true,"description":PI_SERVER_DESCRIPTION});
    let custom = servers
        .get("olem")
        .is_some_and(|s| !managed_pi_server(s, extension));
    if custom {
        warnings.push("Preserved custom mcpServers.olem. Pi prioritizes it over the extension, so session binding requires matching IDs.".into());
    }
    // A file registration takes priority over a session-scoped registration.
    let change_static = if custom {
        false
    } else if unmanaged {
        servers.insert("olem".into(), server.clone());
        true
    } else {
        servers.remove("olem").is_some()
    };
    if change_static {
        actions.push(plan_config_write(
            &mut transaction,
            mcp_file,
            format_json_pretty_with_eol(&root_obj, mcp_eol)?,
            dry_run,
            if unmanaged {
                "configure standalone Olem MCP"
            } else {
                "retire static Olem MCP registration"
            },
        )?);
    }
    if unmanaged {
        warnings.push(format!(
            "Preserved unmanaged Pi extension {}. Only static MCP configuration is available.",
            ext_file.path.display()
        ));
    } else {
        if !policy.rewrite {
            warnings.push("Olem Bash rewriting is disabled. Native output, including .env reads, is not automatically redacted.".into());
        }
        let content = pi_hook_extension_ts(&server, fixed_root, mode, policy);
        actions.push(plan_config_write(
            &mut transaction,
            ext_file,
            content,
            dry_run,
            "register Pi MCP per session and install lifecycle hooks",
        )?);
    }
    transaction.commit(dry_run)?;
    Ok(report(
        "pi",
        mode,
        dry_run,
        std::mem::take(actions),
        warnings,
    ))
}

fn uninstall_pi_core(
    mcp_path: PathBuf,
    rules_path: PathBuf,
    rules_action: &str,
    ext_path: PathBuf,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    if mcp_path.exists() {
        let raw = fs::read_to_string(&mcp_path)?;
        let eol = detect_line_ending(&raw);
        let mut parsed: Value = serde_json::from_str(&raw)?;
        let ext_file = ConfigFile::read(ext_path.clone())?;
        let extension = ext_file.text()?;
        if parsed
            .as_object_mut()
            .and_then(|o| o.get_mut("mcpServers"))
            .and_then(Value::as_object_mut)
            .is_some_and(|s| {
                s.get("olem")
                    .is_some_and(|entry| managed_pi_server(entry, extension))
                    && s.remove("olem").is_some()
            })
        {
            write_json_pretty(&mcp_path, &parsed, eol, dry_run)?;
            actions.push(plan(mcp_path.clone(), "remove mcpServers.olem", dry_run));
        }
    }
    actions.extend(remove_md_block_file(
        &rules_path,
        "pi",
        dry_run,
        rules_action,
    )?);
    if is_managed_pi_extension(&ext_path) {
        if !dry_run {
            fs::remove_file(&ext_path)?;
        }
        actions.push(plan(
            ext_path,
            "remove Pi Olem lifecycle hook extension (olem.ts)",
            dry_run,
        ));
    }
    actions.extend(remove_installation(mcp_path.parent().unwrap(), dry_run)?);
    Ok(report("pi", OlemMode::Full, dry_run, actions, Vec::new()))
}

pub fn install_pi(opts: &InstallOptions) -> Result<InstallReport> {
    let ((cmd, mut warnings), root_arg, mut actions) = (
        resolve_install_command(opts),
        resolve_mcp_root_arg(opts),
        Vec::new(),
    );
    warnings.push(
        "Pi gates project-local .pi/extensions/ behind Project Trust; approve this folder in Pi (or launch with `pi -a`) so workspace Olem integration loads."
            .to_string(),
    );
    install_pi_core(
        opts.target_dir.join(".pi").join("mcp.json"),
        opts.target_dir.join(".pi").join("APPEND_SYSTEM.md"),
        opts.target_dir
            .join(".pi")
            .join("extensions")
            .join(PI_EXTENSION_FILENAME),
        &cmd,
        vec![
            "mcp",
            "--root",
            &root_arg,
            "--host",
            "pi",
            "--mode",
            opts.mode.as_str(),
        ],
        Some(&root_arg),
        opts.mode,
        opts.policy,
        opts.dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_pi(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    let rep = uninstall_pi_core(
        target_dir.join(".pi").join("mcp.json"),
        target_dir.join(".pi").join("APPEND_SYSTEM.md"),
        "remove OLEM_MANAGED block from .pi/APPEND_SYSTEM.md",
        target_dir
            .join(".pi")
            .join("extensions")
            .join(PI_EXTENSION_FILENAME),
        dry_run,
    )?;
    prune_empty_pi_dirs(target_dir, dry_run);
    Ok(rep)
}

pub fn install_pi_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut actions = Vec::new();
    let (cmd, warnings) = prepare_global_bin(olem_binary, paths, dry_run, &mut actions)?;
    install_pi_core(
        paths.pi_agent_dir.join("mcp.json"),
        paths.pi_agent_dir.join("AGENTS.md"),
        paths
            .pi_agent_dir
            .join("extensions")
            .join(PI_EXTENSION_FILENAME),
        &cmd,
        vec!["mcp", "--global", "--host", "pi", "--mode", mode.as_str()],
        None,
        mode,
        policy,
        dry_run,
        &mut actions,
        warnings,
    )
}

pub fn uninstall_pi_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_pi_core(
        paths.pi_agent_dir.join("mcp.json"),
        paths.pi_agent_dir.join("AGENTS.md"),
        "remove OLEM_MANAGED block from global ~/.pi/agent/AGENTS.md",
        paths
            .pi_agent_dir
            .join("extensions")
            .join(PI_EXTENSION_FILENAME),
        dry_run,
    )
}

fn format_signal_path(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rel) if rel.as_os_str().is_empty() => "~".into(),
        Ok(rel) => format!("~/{}", rel.to_string_lossy().replace('\\', "/")),
        Err(_) => path.display().to_string(),
    }
}

fn json_file_has_olem_mcp(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("mcpServers")?.get("olem").cloned())
        .is_some()
}

fn dsh_profiles_have_olem_patch(dsh_dir: &Path) -> bool {
    collect_dsh_profiles(&dsh_dir.join("profiles"), None)
        .into_iter()
        .any(|p| {
            fs::read_to_string(dsh_dir.join("profiles").join(p).join("cordis.patch.yml"))
                .ok()
                .is_some_and(|s| s.contains("mcp-olem"))
        })
}

fn read_managed_meta(path: &Path) -> (Option<String>, Option<String>) {
    fs::read_to_string(path).map_or((None, None), |raw| {
        (
            extract_managed_block_version(&raw),
            extract_managed_block_mode(&raw),
        )
    })
}

fn build_host_info(
    id: &'static str,
    display_name: &'static str,
    detected: bool,
    configured: bool,
    rules_path: &Path,
    signals: Vec<String>,
) -> DetectedHostInfo {
    let (configured_version, configured_mode) = if configured {
        let own_rules = fs::read_to_string(rules_path)
            .ok()
            .filter(|text| owns_legacy_rules(text, id));
        if let Some(text) = own_rules {
            (
                extract_managed_block_version(&text),
                extract_managed_block_mode(&text),
            )
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };
    DetectedHostInfo {
        id,
        display_name,
        detected,
        configured,
        configured_version,
        configured_mode,
        signals,
    }
}

#[cfg(target_os = "macos")]
fn should_probe_system_apps(home_dir: &Path) -> bool {
    home_dir.parent() == Some(Path::new("/Users"))
        && home_dir.file_name().is_some()
        && std::env::var_os("HOME").map(PathBuf::from).as_deref() == Some(home_dir)
}

pub fn detect_host_statuses(paths: &GlobalHostPaths) -> Vec<DetectedHostInfo> {
    let collect_signals = |probe_paths: &[&Path], bin: &str| {
        let mut s: Vec<String> = probe_paths
            .iter()
            .filter(|p| p.exists())
            .map(|p| format_signal_path(p, &paths.home_dir))
            .collect();
        if find_executable_in_path(bin).is_some() {
            s.push(bin.to_string());
        }
        s
    };

    let agy_root = paths
        .agy_config_dir
        .parent()
        .unwrap_or(&paths.agy_config_dir);
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut agy_signals = collect_signals(&[agy_root], "agy");
    #[cfg(target_os = "macos")]
    if paths
        .home_dir
        .join("Applications")
        .join("Antigravity.app")
        .exists()
    {
        agy_signals.push("~/Applications/Antigravity.app".into());
    } else if should_probe_system_apps(&paths.home_dir)
        && Path::new("/Applications/Antigravity.app").exists()
    {
        agy_signals.push("/Applications/Antigravity.app".into());
    }
    let agy_plugin = paths.agy_config_dir.join("plugins").join("olem");
    let agy_cfg = agy_plugin.join("plugin.json").is_file()
        && json_file_has_olem_mcp(&agy_plugin.join("mcp_config.json"));

    let claude_signals = collect_signals(&[&paths.claude_dir, &paths.claude_json_path], "claude");
    let claude_cfg = json_file_has_olem_mcp(&paths.claude_json_path);
    let codex_signals = collect_signals(&[&paths.codex_dir], "codex");
    let codex_cfg = codex_config_has_olem(&paths.codex_dir.join("config.toml"));
    let dsh_signals = collect_signals(&[&paths.dsh_dir], "dsh");
    let dsh_cfg = dsh_profiles_have_olem_patch(&paths.dsh_dir);
    let pi_signals = collect_signals(&[&paths.pi_agent_dir], "pi");
    let pi_cfg = json_file_has_olem_mcp(&paths.pi_agent_dir.join("mcp.json"))
        || is_managed_pi_extension(&paths.pi_agent_dir.join("extensions/olem.ts"));

    let mut hosts = vec![
        build_host_info(
            "agy",
            "Google Antigravity",
            !agy_signals.is_empty() || agy_cfg,
            agy_cfg,
            &agy_plugin.join("rules").join("AGENTS.md"),
            agy_signals,
        ),
        build_host_info(
            "claude",
            "Claude Code",
            !claude_signals.is_empty() || claude_cfg,
            claude_cfg,
            &paths.claude_dir.join("CLAUDE.md"),
            claude_signals,
        ),
        build_host_info(
            "codex",
            "Codex CLI",
            !codex_signals.is_empty() || codex_cfg,
            codex_cfg,
            &paths.codex_dir.join("AGENTS.md"),
            codex_signals,
        ),
        build_host_info(
            "dsh",
            "DeepSeek Harness (dsh)",
            !dsh_signals.is_empty() || dsh_cfg,
            dsh_cfg,
            &paths.dsh_dir.join("AGENTS.md"),
            dsh_signals,
        ),
        build_host_info(
            "pi",
            "Pi Coding Agent",
            !pi_signals.is_empty() || pi_cfg,
            pi_cfg,
            &paths.pi_agent_dir.join("AGENTS.md"),
            pi_signals,
        ),
    ];
    for info in &mut hosts {
        policy::apply_installation_metadata(
            info,
            &paths.config_dir(info.id),
            &paths.claude_json_path,
            true,
        );
    }
    hosts
}

pub fn detect_installed_hosts(paths: &GlobalHostPaths) -> Vec<&'static str> {
    detect_host_statuses(paths)
        .into_iter()
        .filter(|h| h.detected)
        .map(|h| h.id)
        .collect()
}

pub fn detect_workspace_host_statuses(ws: &Path) -> Vec<DetectedHostInfo> {
    let agy_plugin = ws.join(".agents").join("plugins").join("olem");
    let agy_cfg = agy_plugin.join("plugin.json").is_file()
        && json_file_has_olem_mcp(&agy_plugin.join("mcp_config.json"));
    let agy_signals = agy_cfg
        .then(|| ".agents/plugins/olem".into())
        .into_iter()
        .collect();

    let has_claude_mcp = json_file_has_olem_mcp(&ws.join(".mcp.json"));
    let (claude_ver, claude_mode) = read_managed_meta(&ws.join("CLAUDE.md"));
    let claude_cfg = has_claude_mcp || claude_ver.is_some();
    let claude_signals: Vec<String> = [
        has_claude_mcp.then_some(".mcp.json"),
        claude_ver.is_some().then_some("CLAUDE.md"),
    ]
    .into_iter()
    .flatten()
    .map(str::to_string)
    .collect();

    let has_codex_cfg = codex_config_has_olem(&ws.join(".codex").join("config.toml"));
    let codex_cfg = has_codex_cfg || ws.join(".agents").join("skills").join("olem").exists();
    let codex_signals = has_codex_cfg
        .then(|| ".codex/config.toml".into())
        .into_iter()
        .collect();

    let dsh_patch = ws.join(".dsh").join("olem.patch.yml");
    let dsh_cfg = fs::read_to_string(&dsh_patch)
        .ok()
        .is_some_and(|s| s.contains("mcp-olem"))
        || ws.join(".dsh").join("skills").join("olem").exists();
    let dsh_signals = dsh_patch
        .is_file()
        .then(|| ".dsh/olem.patch.yml".into())
        .into_iter()
        .collect();

    let pi_mcp = ws.join(".pi").join("mcp.json");
    let pi_ext = ws.join(".pi").join("extensions").join(PI_EXTENSION_FILENAME);
    let has_pi_mcp = json_file_has_olem_mcp(&pi_mcp);
    let has_pi_ext = is_managed_pi_extension(&pi_ext);
    let pi_cfg = has_pi_mcp || has_pi_ext;
    let pi_signals: Vec<String> = [
        has_pi_mcp.then_some(".pi/mcp.json"),
        has_pi_ext.then_some(".pi/extensions/olem.ts"),
    ]
    .into_iter()
    .flatten()
    .map(str::to_string)
    .collect();

    let mut hosts = vec![
        build_host_info(
            "agy",
            "Google Antigravity",
            agy_cfg || ws.join(".agents").exists(),
            agy_cfg,
            &agy_plugin.join("rules").join("AGENTS.md"),
            agy_signals,
        ),
        DetectedHostInfo {
            id: "claude",
            display_name: "Claude Code",
            detected: claude_cfg || ws.join(".claude").exists(),
            configured: claude_cfg,
            configured_version: claude_ver,
            configured_mode: claude_mode,
            signals: claude_signals,
        },
        build_host_info(
            "codex",
            "Codex CLI",
            codex_cfg || ws.join(".codex").exists(),
            codex_cfg,
            &ws.join("AGENTS.md"),
            codex_signals,
        ),
        build_host_info(
            "dsh",
            "DeepSeek Harness (dsh)",
            dsh_cfg || ws.join(".dsh").exists(),
            dsh_cfg,
            &ws.join("AGENTS.md"),
            dsh_signals,
        ),
        build_host_info(
            "pi",
            "Pi Coding Agent",
            pi_cfg || ws.join(".pi").exists(),
            pi_cfg,
            &ws.join(".pi").join("APPEND_SYSTEM.md"),
            pi_signals,
        ),
    ];
    for info in &mut hosts {
        policy::apply_installation_metadata(
            info,
            &workspace_config_dir(ws, info.id),
            &ws.join(".mcp.json"),
            false,
        );
    }
    hosts
}

#[cfg(test)]
mod codex_toml_tests {
    use super::*;
    use tempfile::tempdir;

    fn assert_roundtrip_codex_idempotency(initial_toml: &str, expect_other_key: &str) {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join(".codex");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(&cfg_path, initial_toml).unwrap();

        let opts = InstallOptions {
            target_dir: dir.path().to_path_buf(),
            olem_binary: PathBuf::from("/usr/local/bin/olem"),
            repo_root: dir.path().to_path_buf(),
            mode: OlemMode::Full,
            policy: InstallPolicy::default(),
            dry_run: false,
        };

        // Install twice
        for _ in 0..2 {
            install_codex(&opts).unwrap();
            let raw = fs::read_to_string(&cfg_path).unwrap();
            let doc = raw
                .parse::<toml_edit::DocumentMut>()
                .expect("config.toml must stay valid TOML after install");
            assert_eq!(doc.get("model").and_then(|v| v.as_str()), Some("gpt-5"));
            let servers = doc
                .get("mcp_servers")
                .and_then(|i| i.as_table_like())
                .unwrap();
            assert!(
                servers.get(expect_other_key).is_some(),
                "other server '{expect_other_key}' must be preserved: {raw}"
            );
            assert!(
                servers.get("olem").is_some(),
                "olem server must be present: {raw}"
            );
            assert!(codex_config_has_olem(&cfg_path));
            let (cmd, args) =
                codex_toml_extract_olem_cmd_args(&raw).expect("cmd/args must extract cleanly");
            assert!(!cmd.is_empty());
            assert!(args.iter().any(|a| a == "codex"));
        }

        // Uninstall twice
        for _ in 0..2 {
            uninstall_codex(dir.path(), false).unwrap();
            let raw = fs::read_to_string(&cfg_path).unwrap();
            let doc = raw
                .parse::<toml_edit::DocumentMut>()
                .expect("config.toml must stay valid TOML after uninstall");
            assert_eq!(doc.get("model").and_then(|v| v.as_str()), Some("gpt-5"));
            let servers = doc
                .get("mcp_servers")
                .and_then(|i| i.as_table_like())
                .unwrap();
            assert!(
                servers.get(expect_other_key).is_some(),
                "other server '{expect_other_key}' must survive uninstall: {raw}"
            );
            assert!(
                servers.get("olem").is_none(),
                "olem server must be removed: {raw}"
            );
            assert!(!codex_config_has_olem(&cfg_path));
        }
    }

    #[test]
    fn codex_install_uninstall_handles_standard_inline_and_quoted_tables() {
        // 1. Standard table with comments and user settings
        assert_roundtrip_codex_idempotency(
            "# top comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other\"\nargs = [\"serve\"] # inline comment\n",
            "other",
        );
        // 2. Inline table (previously corrupted by appending [mcp_servers.olem])
        assert_roundtrip_codex_idempotency(
            "model = \"gpt-5\"\nmcp_servers = { other = { command = \"other\" } }\n",
            "other",
        );
        // 3. Quoted keys & existing quoted olem section
        assert_roundtrip_codex_idempotency(
            "model = \"gpt-5\"\n\n[mcp_servers.\"my.other\"]\ncommand = 'C:\\tools\\other.exe'\n\n[\"mcp_servers\".\"olem\"]\ncommand = 'C:\\old\\olem.exe'\nargs = [\n  \"mcp\",\n]\n",
            "my.other",
        );
        // 4. Dotted keys at root
        assert_roundtrip_codex_idempotency(
            "model = \"gpt-5\"\nmcp_servers.other.command = \"other\"\nmcp_servers.olem.command = \"old\"\nmcp_servers.olem.args = [\"mcp\"]\n",
            "other",
        );
    }

    fn repo_opts(root: &Path) -> InstallOptions {
        InstallOptions {
            target_dir: root.to_path_buf(),
            olem_binary: PathBuf::from("/usr/local/bin/olem"),
            repo_root: root.to_path_buf(),
            mode: OlemMode::Full,
            policy: InstallPolicy::default(),
            dry_run: false,
        }
    }

    #[test]
    fn codex_repo_install_writes_no_repo_level_skill() {
        let dir = tempdir().unwrap();
        let mut opts = repo_opts(dir.path());
        opts.policy.rules = RulePolicy::Strict;
        install_codex(&opts).unwrap();
        assert!(dir.path().join(".codex").join("config.toml").exists());
        assert!(!dir.path().join("AGENTS.md").exists());
        let (settings, global) = effective_installation(dir.path(), "codex")
            .unwrap()
            .unwrap();
        let agents_md = workflow("codex", settings.mode, settings.policy.rules, global);
        assert!(
            agents_md
                .contains("tools.mcp__olem__olem_impact({symbols:[\"sym\"],paths:[\"path\"]})")
        );
        assert!(!dir.path().join(".agents").exists());
    }

    #[test]
    fn codex_managed_rules_cover_all_modes_scopes_and_preserve_user_content() {
        let dir = tempdir().unwrap();
        let agents_path = dir.path().join("AGENTS.md");
        fs::write(
            &agents_path,
            "# Project Custom Rules\nKeep header.\n\n## Footer\nKeep footer.\n",
        )
        .unwrap();

        for mode in [OlemMode::Lite, OlemMode::Full, OlemMode::Ultra] {
            let mut opts = repo_opts(dir.path());
            opts.mode = mode;
            opts.policy.rules = RulePolicy::Strict;
            install_codex(&opts).unwrap();
            let original = fs::read_to_string(&agents_path).unwrap();
            assert_eq!(
                original,
                "# Project Custom Rules\nKeep header.\n\n## Footer\nKeep footer.\n"
            );
            let (settings, global) = effective_installation(dir.path(), "codex")
                .unwrap()
                .unwrap();
            let repo_md = workflow("codex", settings.mode, settings.policy.rules, global);
            assert!(repo_md.contains(r#"path:"pkg"},{kind:"lexical",pattern:"bar",path:"lib""#));
            assert!(original.contains("# Project Custom Rules\nKeep header."));
            assert!(original.contains("## Footer\nKeep footer."));
            assert!(!repo_md.contains("skip `ALL_TOOLS.filter`"));
            assert!(repo_md.contains("startsWith(\"mcp__olem__\")"));
            assert!(
                !repo_md.contains(",best_effort:true})"),
                "default apply example must stay atomic: {repo_md}"
            );

            for tool in active_tool_names(mode) {
                let expected_call = format!("tools.mcp__olem__{tool}({{");
                assert!(
                    repo_md.contains(&expected_call),
                    "missing {expected_call} in repo {mode:?}: {repo_md}"
                );
            }
            if mode == OlemMode::Lite {
                assert!(!repo_md.contains("tools.mcp__olem__olem_impact"));
                assert!(!repo_md.contains("tools.mcp__olem__olem_code_mode"));
            }

            let gdir = tempdir().unwrap();
            let gpaths = GlobalHostPaths::under_home(gdir.path());
            let fake_bin = dir.path().join("fake-olem");
            fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
            install_codex_global(&gpaths, &fake_bin, mode, opts.policy, false).unwrap();
            let settings = installation(&gpaths.codex_dir).unwrap().unwrap();
            let global_md = workflow("codex", settings.mode, settings.policy.rules, true);
            for tool in active_tool_names(mode) {
                let expected_call = format!("tools.mcp__olem__{tool}({{");
                assert!(
                    global_md.contains(&expected_call),
                    "missing {expected_call} in global {mode:?}"
                );
            }
            assert!(global_md.contains("cwd:\"<workspace_root>\""));
        }
    }

    #[test]
    fn codex_repo_install_removes_legacy_skill_and_empty_parents() {
        let dir = tempdir().unwrap();
        let skill = dir.path().join(".agents").join("skills").join("olem");
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), skill_md(OlemMode::Lite, false)).unwrap();
        install_codex(&repo_opts(dir.path())).unwrap();
        assert!(!dir.path().join(".agents").exists());
    }

    #[test]
    fn codex_repo_install_keeps_sibling_agents_content() {
        let dir = tempdir().unwrap();
        let skill = dir.path().join(".agents").join("skills").join("olem");
        let plugin = dir.path().join(".agents").join("plugins").join("olem");
        fs::create_dir_all(&skill).unwrap();
        fs::create_dir_all(&plugin).unwrap();
        fs::write(skill.join("SKILL.md"), skill_md(OlemMode::Lite, false)).unwrap();
        fs::write(plugin.join("x"), "keep").unwrap();
        install_codex(&repo_opts(dir.path())).unwrap();
        assert!(plugin.join("x").exists());
        assert!(!dir.path().join(".agents").join("skills").exists());
    }

    #[test]
    fn codex_install_and_uninstall_reject_invalid_toml_with_path() {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join(".codex");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(&cfg_path, "mcp_servers = { broken = \n").unwrap();

        let opts = InstallOptions {
            target_dir: dir.path().to_path_buf(),
            olem_binary: PathBuf::from("/usr/local/bin/olem"),
            repo_root: dir.path().to_path_buf(),
            mode: OlemMode::Full,
            policy: InstallPolicy::default(),
            dry_run: false,
        };
        let err_install = install_codex(&opts).unwrap_err().to_string();
        assert!(
            err_install.contains("config.toml"),
            "error must include file path: {err_install}"
        );
        let err_uninstall = uninstall_codex(dir.path(), false).unwrap_err().to_string();
        assert!(
            err_uninstall.contains("config.toml"),
            "error must include file path: {err_uninstall}"
        );
    }

    #[test]
    fn codex_extract_handles_literal_strings_and_multiline_arrays() {
        let raw = "[\"mcp_servers\".\"olem\"]\ncommand = 'C:\\Users\\dev\\olem.exe'\nargs = [\n  \"mcp\",\n  \"--global\",\n]\n";
        let (cmd, args) = codex_toml_extract_olem_cmd_args(raw).unwrap();
        assert_eq!(cmd, r"C:\Users\dev\olem.exe");
        assert_eq!(args, vec!["mcp", "--global"]);
    }

    #[test]
    fn all_host_managed_rules_avoid_backticked_enum_bitwise_or() {
        for mode in [OlemMode::Lite, OlemMode::Full, OlemMode::Ultra] {
            for is_global in [false, true] {
                for (host_label, md) in [
                    ("claude", claude_managed_rules_scoped(mode, is_global)),
                    ("agy", agy_managed_rules_scoped(mode, is_global)),
                    ("codex", codex_managed_rules_scoped(mode, is_global)),
                    ("dsh", dsh_managed_rules_scoped(mode, is_global)),
                    ("pi", pi_managed_rules_scoped(mode, is_global)),
                ] {
                    assert!(
                        md.contains(SHORT_EDIT_HINT),
                        "{host_label} {mode:?} global={is_global}"
                    );
                    let mut rest = md.as_str();
                    while let Some(s) = rest.find('`') {
                        let after_s = &rest[s + 1..];
                        let Some(e) = after_s.find('`') else { break };
                        let span = &after_s[..e];
                        assert!(
                            !span.contains("\"|\"") && !span.contains("\" | \""),
                            "{host_label} ({mode:?}, global={is_global}) has backticked enum-OR `{span}` which evaluates as JS bitwise OR (0):\n{md}"
                        );
                        rest = &after_s[e + 1..];
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod atomic_write_tests {
    use super::*;
    use tempfile::tempdir;

    fn temp_leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".olem-cfg-tmp-"))
            .collect()
    }

    #[test]
    fn replaces_existing_config_with_backup_and_no_temp_files() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, "old").unwrap();
        write_config_atomic_with_backup(&path, "new").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(
            fs::read_to_string(dir.path().join("config.json.olem.bak")).unwrap(),
            "old"
        );
        assert!(temp_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn failing_replace_leaves_existing_path_untouched_and_no_temp_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("keep.txt"), "keep").unwrap();
        assert!(write_config_atomic_with_backup(&path, "new").is_err());
        assert!(path.is_dir());
        assert_eq!(fs::read_to_string(path.join("keep.txt")).unwrap(), "keep");
        assert!(temp_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn install_uninstall_roundtrip_preserves_windows_crlf_configs() {
        let dir = tempdir().unwrap();
        let target = dir.path();
        fs::create_dir_all(target.join(".codex")).unwrap();
        let orig_toml = "# lab\r\n[mcp_servers.fixture]\r\ncommand = \"fixture\"\r\n";
        let orig_agents = "# Team Rules\r\n\r\nKeep CRLF.\r\n";
        let orig_mcp = "{\r\n  \"mcpServers\": {\r\n    \"keep\": {\r\n      \"command\": \"echo\"\r\n    }\r\n  }\r\n}\r\n";
        fs::write(target.join(".codex/config.toml"), orig_toml).unwrap();
        fs::write(target.join("AGENTS.md"), orig_agents).unwrap();
        fs::write(target.join(".mcp.json"), orig_mcp).unwrap();

        let opts = InstallOptions {
            target_dir: target.to_path_buf(),
            olem_binary: PathBuf::from("/usr/local/bin/olem"),
            repo_root: target.to_path_buf(),
            mode: OlemMode::Full,
            policy: InstallPolicy::default(),
            dry_run: false,
        };
        install_codex(&opts).unwrap();
        let installed_toml_1 = fs::read_to_string(target.join(".codex/config.toml")).unwrap();
        assert!(
            installed_toml_1.contains("\r\n")
                && !installed_toml_1.replace("\r\n", "").contains('\n'),
            "installed config.toml must keep uniform CRLF: {installed_toml_1:?}"
        );
        install_codex(&opts).unwrap();
        let installed_toml_2 = fs::read_to_string(target.join(".codex/config.toml")).unwrap();
        assert_eq!(
            installed_toml_1, installed_toml_2,
            "repeated install must remain byte-stable on CRLF"
        );
        uninstall_codex(target, false).unwrap();
        assert_eq!(
            fs::read_to_string(target.join(".codex/config.toml")).unwrap(),
            orig_toml
        );
        assert_eq!(
            fs::read_to_string(target.join("AGENTS.md")).unwrap(),
            orig_agents
        );

        install_claude(&opts).unwrap();
        let installed_mcp = fs::read_to_string(target.join(".mcp.json")).unwrap();
        assert!(
            installed_mcp.contains("\r\n") && !installed_mcp.replace("\r\n", "").contains('\n'),
            "installed .mcp.json must keep uniform CRLF: {installed_mcp:?}"
        );
        uninstall_claude(target, false).unwrap();
        assert_eq!(
            fs::read_to_string(target.join(".mcp.json")).unwrap(),
            orig_mcp
        );

        assert_eq!(
            strip_invalid_frontmatter("---\r\ntrigger: always_on\r\n---\r\n# Body\r\n"),
            "# Body\r\n"
        );
    }
}

#[cfg(test)]
mod path_and_staging_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ephemeral_exec_path_detection_handles_windows_and_unix_caches() {
        assert!(is_ephemeral_exec_path(Path::new(
            r"C:\Users\HappyBoy\AppData\Local\npm-cache\_npx\abc123\node_modules\.bin\olem.cmd"
        )));
        assert!(is_ephemeral_exec_path(Path::new(
            r"c:\users\happyboy\appdata\local\temp\olem-test\olem.exe"
        )));
        assert!(is_ephemeral_exec_path(Path::new(
            "/Users/dev/.npm/_npx/deadbeef/node_modules/@olemer/cli/bin/olem"
        )));
        assert!(is_ephemeral_exec_path(Path::new(
            "/Users/dev/Library/Caches/pnpm/dlx/1234/olem"
        )));
        assert!(is_ephemeral_exec_path(Path::new("/tmp/olem-stage/olem")));

        assert!(!is_ephemeral_exec_path(Path::new(
            r"C:\Users\HappyBoy\AppData\Local\olem\bin\olem.exe"
        )));
        assert!(!is_ephemeral_exec_path(Path::new(
            "/Users/dev/.local/bin/olem"
        )));
        assert!(!is_ephemeral_exec_path(Path::new(
            "/opt/homebrew/bin/olem"
        )));
    }

    #[test]
    fn path_lookup_skips_ephemeral_npx_shims_and_finds_permanent_olem() {
        let dir = tempdir().unwrap();
        let npx_bin = dir
            .path()
            .join("npm-cache")
            .join("_npx")
            .join("hash1")
            .join("node_modules")
            .join(".bin");
        let perm_bin = dir.path().join("permanent_bin");
        fs::create_dir_all(&npx_bin).unwrap();
        fs::create_dir_all(&perm_bin).unwrap();

        #[cfg(windows)]
        let (npx_shim, perm_exe) = (npx_bin.join("olem.cmd"), perm_bin.join("olem.exe"));
        #[cfg(not(windows))]
        let (npx_shim, perm_exe) = (npx_bin.join("olem"), perm_bin.join("olem"));

        fs::write(&npx_shim, "npx shim").unwrap();
        fs::write(&perm_exe, "permanent bin").unwrap();

        // Ephemeral-only PATH must yield None when filtering out ephemeral shims
        let only_npx = std::env::join_paths([&npx_bin]).unwrap();
        assert_eq!(
            find_executable_in_path_in_var(&only_npx, "olem", |p| !is_ephemeral_exec_path(p)),
            None
        );
        // Raw lookup still sees it
        assert_eq!(
            find_executable_in_path_in_var(&only_npx, "olem", |_| true),
            Some(npx_shim.clone())
        );

        // When ephemeral dir precedes permanent dir, non-ephemeral lookup skips ephemeral and returns permanent
        let combined = std::env::join_paths([&npx_bin, &perm_bin]).unwrap();
        // perm_bin itself is under tempdir, so test with an explicit custom predicate matching the npx filter
        let found = find_executable_in_path_in_var(&combined, "olem", |p| {
            !p.to_string_lossy().contains("_npx")
        });
        assert_eq!(found, Some(perm_exe));
    }

    #[test]
    fn windows_user_path_prepend_dedups_case_slashes_quotes_and_preserves_expand_vars() {
        let lookup = |name: &str| match name.to_ascii_uppercase().as_str() {
            "LOCALAPPDATA" => Some(r"C:\Users\HappyBoy\AppData\Local".to_string()),
            "USERPROFILE" => Some(r"C:\Users\HappyBoy".to_string()),
            _ => None,
        };
        let target = r"C:\Users\HappyBoy\AppData\Local\olem\bin";

        // Missing or empty PATH -> creates clean entry
        assert_eq!(
            prepend_windows_path_entry(None, target, &lookup),
            Some(target.to_string())
        );
        assert_eq!(
            prepend_windows_path_entry(Some("  ; "), target, &lookup),
            Some(target.to_string())
        );

        // Prepends while preserving unexpanded %USERPROFILE% entries and avoiding leading ;;
        assert_eq!(
            prepend_windows_path_entry(
                Some(r";%USERPROFILE%\.cargo\bin;C:\Program Files\nodejs"),
                r"C:\Users\HappyBoy\AppData\Local\olem\bin\",
                &lookup
            ),
            Some(format!(
                r"{target};%USERPROFILE%\.cargo\bin;C:\Program Files\nodejs"
            ))
        );

        // Case-insensitive + trailing slash dedup
        assert_eq!(
            prepend_windows_path_entry(
                Some(r"C:\Windows\System32;c:\users\happyboy\appdata\local\olem\bin\"),
                target,
                &lookup
            ),
            None
        );

        // Quoted entry + forward slashes dedup
        assert_eq!(
            prepend_windows_path_entry(
                Some(r#""C:/Users/HappyBoy/AppData/Local/olem/bin";C:\tools"#),
                target,
                &lookup
            ),
            None
        );

        // Unexpanded %LOCALAPPDATA% entry dedup
        assert_eq!(
            prepend_windows_path_entry(
                Some(r"%LOCALAPPDATA%\olem\bin;C:\tools"),
                target,
                &lookup
            ),
            None
        );
    }

    #[test]
    fn auto_register_user_path_guard_rejects_temp_ephemeral_and_opt_out() {
        let temp = Path::new(r"C:\Users\runneradmin\AppData\Local\Temp");
        let real = Path::new(r"C:\Users\HappyBoy\AppData\Local\olem\bin");

        assert!(should_auto_register_user_path_with(real, temp, None));
        assert!(should_auto_register_user_path_with(real, temp, Some("0")));
        assert!(!should_auto_register_user_path_with(real, temp, Some("1")));
        assert!(!should_auto_register_user_path_with(
            real,
            temp,
            Some("true")
        ));
        assert!(!should_auto_register_user_path_with(
            Path::new(r"C:\Users\runneradmin\AppData\Local\Temp\.tmpXYZ\olem\bin"),
            temp,
            None
        ));
        assert!(!should_auto_register_user_path_with(
            Path::new(r"c:\users\runneradmin\appdata\local\temp\sub\bin"),
            temp,
            None
        ));
        assert!(!should_auto_register_user_path_with(
            Path::new(r"C:\Users\HappyBoy\AppData\Local\npm-cache\_npx\123\bin"),
            temp,
            None
        ));
    }

    #[test]
    fn ensure_permanent_global_binary_stages_replaces_and_respects_dry_run() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let gpaths = GlobalHostPaths::under_home(&home);

        let src_dir = dir.path().join("npm-cache").join("_npx").join("pkg");
        fs::create_dir_all(&src_dir).unwrap();
        #[cfg(windows)]
        let bin_name = "olem.exe";
        #[cfg(not(windows))]
        let bin_name = "olem";
        let src_bin = src_dir.join(bin_name);
        fs::write(&src_bin, b"binary-v1").unwrap();

        // Dry run must not create destination file
        let (dry_dest, dry_act, _warnings) =
            ensure_permanent_global_binary(&src_bin, &gpaths, true).unwrap();
        assert_eq!(dry_dest, gpaths.bin_install_dir.join(bin_name));
        assert!(dry_act.is_some());
        assert!(!dry_dest.exists());

        // Real staging writes binary and leaves no temp files
        let (staged, act, _warnings) =
            ensure_permanent_global_binary(&src_bin, &gpaths, false).unwrap();
        assert_eq!(staged, gpaths.bin_install_dir.join(bin_name));
        assert!(act.is_some());
        assert_eq!(fs::read(&staged).unwrap(), b"binary-v1");

        // Re-staging overwrites existing binary cleanly without leftover tmp/backup files
        fs::write(&src_bin, b"binary-v2").unwrap();
        let (staged2, act2, _warnings2) =
            ensure_permanent_global_binary(&src_bin, &gpaths, false).unwrap();
        assert_eq!(staged2, staged);
        assert!(act2.is_some());
        assert_eq!(fs::read(&staged2).unwrap(), b"binary-v2");

        let leftovers: Vec<String> = fs::read_dir(&gpaths.bin_install_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".olem-bin-tmp-") || n.contains(".old"))
            .collect();
        assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
    }

    #[test]
    fn pi_global_and_workspace_install_uninstall_roundtrip() {
        assert!(olem_proto::is_agent_host_dir_name(".pi"));

        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let ws = dir.path().join("workspace");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let gpaths = GlobalHostPaths::under_home(&home);
        assert_eq!(gpaths.pi_agent_dir, home.join(".pi").join("agent"));
        fs::create_dir_all(&gpaths.pi_agent_dir).unwrap();

        let bin = gpaths.bin_install_dir.join(if cfg!(windows) {
            "olem.exe"
        } else {
            "olem"
        });
        fs::create_dir_all(&gpaths.bin_install_dir).unwrap();
        fs::write(&bin, b"fake-bin").unwrap();

        // Seed existing user mcp.json & AGENTS.md to verify preservation
        let global_mcp = gpaths.pi_agent_dir.join("mcp.json");
        fs::write(
            &global_mcp,
            r#"{
  "$schema": "https://pi.dev/schemas/mcp.schema.json",
  "mcpServers": {
    "github": { "command": "npx", "args": ["-y", "mcp-github"] }
  }
}
"#,
        )
        .unwrap();
        let global_agents = gpaths.pi_agent_dir.join("AGENTS.md");
        fs::write(&global_agents, "# User Global Pi Rules\nKeep this.\n").unwrap();

        // Global install (idempotent across two calls)
        for _ in 0..2 {
            let rep = install_pi_global(
                &gpaths,
                &bin,
                OlemMode::Full,
                InstallPolicy {
                    rules: RulePolicy::Strict,
                    rewrite: true,
                },
                false,
            )
            .unwrap();
            assert_eq!(rep.host, "pi");
            assert_eq!(rep.mode, OlemMode::Full);
        }

        let mcp_val: Value =
            serde_json::from_str(&fs::read_to_string(&global_mcp).unwrap()).unwrap();
        assert_eq!(
            mcp_val["$schema"].as_str(),
            Some("https://pi.dev/schemas/mcp.schema.json")
        );
        assert!(mcp_val["mcpServers"]["github"].is_object());
        assert!(mcp_val["mcpServers"].get("olem").is_none());
        let installed = fs::read_to_string(gpaths.pi_agent_dir.join("extensions/olem.ts")).unwrap();
        let config: Value = serde_json::from_str(
            installed
                .lines()
                .nth(1)
                .unwrap()
                .strip_prefix("const CONFIG = ")
                .unwrap()
                .trim_end_matches(';'),
        )
        .unwrap();
        let olem_srv = &config["server"];
        assert_eq!(olem_srv["exposure"].as_str(), Some("direct"));
        assert_eq!(olem_srv["enabled"].as_bool(), Some(true));
        let args: Vec<&str> = olem_srv["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(args.contains(&"--global"));
        assert!(args.contains(&"pi"));

        let agents_after = fs::read_to_string(&global_agents).unwrap();
        assert!(agents_after.contains("# User Global Pi Rules\nKeep this."));
        assert!(!agents_after.contains(CLAUDE_BLOCK_START));
        let agents_after = config["rules"].as_str().unwrap();
        assert!(agents_after.contains("mcp__olem__olem_explore"));
        assert!(agents_after.contains(r#"Always pass `"cwd": "<workspace_root>"`."#));

        let global_ext = gpaths
            .pi_agent_dir
            .join("extensions")
            .join(PI_EXTENSION_FILENAME);
        let ext_src = fs::read_to_string(&global_ext).unwrap();
        assert!(ext_src.contains(PI_EXTENSION_MARKER));
        assert!(ext_src.contains(r#"from "node:child_process""#));
        assert!(!ext_src.contains("@earendil-works"));
        assert!(!ext_src.contains("@mariozechner"));
        assert!(!ext_src.contains("@sinclair/typebox"));
        assert!(config["root"].is_null());
        assert!(ext_src.contains("pi.registerMcpServer"));
        assert!(ext_src.contains(r#"pi.on("session_tree""#));
        assert!(!ext_src.contains(r#"pi.on("session_before_compact""#));
        assert!(ext_src.contains(r#"pi.on("session_compact_failed""#));
        assert!(ext_src.contains(r#"pi.on("tool_call""#));

        let statuses = detect_host_statuses(&gpaths);
        let pi_info = statuses.iter().find(|h| h.id == "pi").unwrap();
        assert!(pi_info.detected);
        assert!(pi_info.configured);
        assert_eq!(
            pi_info.configured_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(pi_info.configured_mode.as_deref(), Some("full"));

        // Global uninstall preserves sibling servers & user rules, removes managed extension
        let unrep = uninstall_pi_global(&gpaths, false).unwrap();
        assert_eq!(unrep.host, "pi");
        let mcp_after: Value =
            serde_json::from_str(&fs::read_to_string(&global_mcp).unwrap()).unwrap();
        assert!(mcp_after["mcpServers"].get("olem").is_none());
        assert!(mcp_after["mcpServers"].get("github").is_some());
        let agents_un = fs::read_to_string(&global_agents).unwrap();
        assert!(agents_un.contains("# User Global Pi Rules\nKeep this."));
        assert!(!agents_un.contains(CLAUDE_BLOCK_START));
        assert!(!global_ext.exists());

        // Unmanaged custom olem.ts must NOT be deleted on uninstall
        fs::create_dir_all(global_ext.parent().unwrap()).unwrap();
        fs::write(&global_ext, "// custom user extension\nexport default () => {};\n").unwrap();
        uninstall_pi_global(&gpaths, false).unwrap();
        assert!(global_ext.exists());

        // Unmanaged custom olem.ts must NOT be overwritten on install either
        let rep = install_pi_global(
            &gpaths,
            &bin,
            OlemMode::Full,
            InstallPolicy {
                rules: RulePolicy::Strict,
                rewrite: true,
            },
            false,
        )
        .unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.contains("unmanaged Pi extension")),
            "expected unmanaged extension warning: {:?}",
            rep.warnings
        );
        assert_eq!(
            fs::read_to_string(&global_ext).unwrap(),
            "// custom user extension\nexport default () => {};\n"
        );
        uninstall_pi_global(&gpaths, false).unwrap();
        assert!(global_ext.exists());

        // Workspace install must preserve global append prompts.
        let ws_opts = InstallOptions {
            target_dir: ws.clone(),
            olem_binary: bin.clone(),
            repo_root: ws.clone(),
            mode: OlemMode::Lite,
            policy: InstallPolicy::default(),
            dry_run: false,
        };
        let ws_rep = install_pi(&ws_opts).unwrap();
        assert!(
            ws_rep
                .warnings
                .iter()
                .any(|w| w.contains("Project Trust")),
            "workspace install should warn about Pi Project Trust: {:?}",
            ws_rep.warnings
        );
        assert!(!ws.join("AGENTS.md").exists());
        assert!(!ws.join("CLAUDE.md").exists());
        assert!(!ws.join(".pi/mcp.json").exists());
        assert!(!ws.join(".pi/APPEND_SYSTEM.md").exists());
        assert!(ws.join(".pi/extensions/olem.ts").is_file());

        let ws_rules = fs::read_to_string(ws.join(".pi/extensions/olem.ts")).unwrap();
        assert!(ws_rules.contains(r#""--mode","lite""#));
        assert!(!ws_rules.contains(r#"pi.on("tool_call""#));
        assert!(!ws_rules.contains("mcp__olem__olem_impact"));

        let ws_statuses = detect_workspace_host_statuses(&ws);
        let ws_pi = ws_statuses.iter().find(|h| h.id == "pi").unwrap();
        assert!(ws_pi.detected);
        assert!(ws_pi.configured);
        assert_eq!(ws_pi.configured_mode.as_deref(), Some("lite"));

        uninstall_pi(&ws, false).unwrap();
        assert!(!ws.join(".pi/extensions/olem.ts").exists());
        assert!(!ws.join(".pi/mcp.json").exists());
        assert!(!ws.join(".pi/olem-install.json").exists());
    }
}
