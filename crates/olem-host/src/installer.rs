use anyhow::{Context, Result};
use olem_proto::{HostKind, OlemMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub mod clients;
#[cfg(test)]
mod hook_tests;
mod hooks;
pub mod managed;
pub mod mcp_config;
pub mod migration;
pub mod pi;
mod policy;
pub use policy::{
    Installation, effective_installation, installation, legacy_policy, workflow,
    workspace_config_dir,
};
mod transaction;
#[cfg(test)]
mod transaction_tests;
#[cfg(any(windows, test))]
pub mod windows;

use hooks::{codex_mcp_command, plan_codex_hooks, remove_codex_hooks_file, remove_olem_hooks};
pub use hooks::{has_claude_bash_hook, missing_claude_hooks, missing_codex_hooks};
pub(crate) use transaction::ConfigFile;
pub use transaction::ConfigTransaction;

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

const CLAUDE_ALL_OLEM_TOOLS: [&str; 6] = [
    "mcp__olem__olem_explore",
    "mcp__olem__olem_apply",
    "mcp__olem__olem_verify",
    "mcp__olem__olem_impact",
    "mcp__olem__olem_code_mode",
    "mcp__olem__olem_exec",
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePlanAction {
    pub path: PathBuf,
    pub action: String,
    pub applied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    fn staged_binary(&self) -> PathBuf {
        self.bin_install_dir
            .join(format!("olem{}", std::env::consts::EXE_SUFFIX))
    }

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
            p.claude_json_path = v.join(".claude.json");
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
    MarkedBlock::parse(content, RULE_MARKERS).ok()?.heading()
}

pub fn managed_version_for_host(content: &str, host: &str) -> Option<String> {
    let heading = managed_heading(content)?;
    heading_version(heading).filter(|_| policy::owns_heading(heading, host))
}

pub fn extract_managed_block_version(content: &str) -> Option<String> {
    heading_version(managed_heading(content)?)
}

fn heading_version(h: &str) -> Option<String> {
    let ver = h.rsplit_once(", v")?.1.split(')').next()?.trim();
    (!ver.is_empty()).then(|| ver.to_string())
}

pub fn extract_managed_block_mode(content: &str) -> Option<String> {
    heading_mode(managed_heading(content)?)
}

fn parse_mode(value: &str) -> Result<OlemMode> {
    use serde::de::value::{Error, StrDeserializer};
    OlemMode::deserialize(StrDeserializer::<Error>::new(value)).context("invalid Olem MCP mode")
}

fn installed_mode(value: &str) -> Option<&'static str> {
    parse_mode(value).ok().map(|mode| mode.as_str())
}

fn heading_mode(h: &str) -> Option<String> {
    let mode = h.split_once("mode=")?.1.split([',', ')']).next()?.trim();
    installed_mode(mode).map(str::to_owned)
}

pub(crate) fn active_tool_names(mode: OlemMode) -> &'static [&'static str] {
    if mode == OlemMode::Lite {
        &["olem_explore", "olem_apply", "olem_verify"]
    } else {
        &[
            "olem_explore",
            "olem_apply",
            "olem_verify",
            "olem_impact",
            "olem_code_mode",
            "olem_exec",
        ]
    }
}

fn agy_plugin_manifest_json() -> Result<String> {
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "name": "olem",
            "displayName": "Olem",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Cross-host AI coding acceleration & deterministic verification engine: AST/lexical batched exploration, 2-hop impact & Git/SVN co-change analysis, syntax-gated atomic edits, and isolated CoW snapshot verification.",
            "logo": "assets/logo.svg",
            "author": { "name": "SuperGness", "url": "https://github.com/SuperGness" },
            "homepage": "https://github.com/SuperGness/olem",
            "repository": "https://github.com/SuperGness/olem",
            "suggestedPrompts": [
                "Explore this repository's core modules and trace callers before refactoring",
                "Analyze cross-file impact and historical Git or SVN co-changes for a target symbol",
                "Apply multi-file AST-gated edits and verify affected tests in an isolated snapshot"
            ]
        }))?
    ))
}

const PREFER_REPO_GUIDANCE: &str =
    "Prefer Olem for repo work, even after shell steps like `npm install`.";
const STRICT_REPO_GUIDANCE: &str =
    "Use Olem for all supported repo work, even after shell steps like `npm install`.";
const PREFER_FALLBACK: &str = "Follow project instructions. Use native tools for independent checks or when Olem is unavailable or unsuitable.";
const SEARCH_HINT: &str = r#"Batch `queries` for `rg` (`kind:"lexical"` or `kind:"regex"`), `rg --files` (`kind:"files"`), `git diff` (`kind:"git"`) or `svn diff` (`kind:"svn"`)."#;
const READ_HINT: &str = "Batch `read_files` (`Get-Content`, `cat`, `sed`) for missing ranges like `a.ts:1-80` and `outline_paths` for file structure.";
const SHORT_EDIT_HINT: &str = "1-3L: `{path,target,replacement}` or `{path,blocks:[{target,replacement},...]}` (`rev` optional)";

const VERIFY_GUIDANCE: &str = "Do not repeat rule commands in `commands` or `--cmd`. Snapshot by default. Avoid PowerShell/Bash. Check requires_files/requires_env. No local retry. `olem verify --local` needs approval.";

const DSH_LOADING: &str = r#"Call available tools directly. If `mcp__olem__load_tools` is listed and a tool is on demand, load it by its raw name (e.g. `{"tools":["olem_explore"]}`), then call the registered tool."#;

// 三个宿主都用 mcp__olem__ 前缀，但原生工具名称和按需加载方式不同。
fn namespaced_workflow(host: &str, mode: OlemMode, rules: RulePolicy, global: bool) -> String {
    let (label, search, read, edit, shell, loading) = match host {
        "claude" => (
            "",
            "`Grep`, `Glob`",
            "`Read`",
            "`Edit`, `Write`",
            "Bash",
            "Call Olem tools directly when their schemas are available. If a tool is deferred, load its schema first with `ToolSearch` using the exact name, e.g. `select:mcp__olem__olem_explore`.",
        ),
        "pi" => (
            "Pi, ",
            "`grep`, `find`",
            "`read`",
            "`edit`, `write`",
            "bash",
            "Call available tools directly. If Pi lists a deferred Olem tool, load it with `tool_search` when available. For codemode exposure, use Pi's `codemode`.",
        ),
        "dsh" => (
            "DeepSeek Harness, ",
            "`grep`, `glob`",
            "`read`",
            "`edit`, `write`",
            "bash",
            DSH_LOADING,
        ),
        _ => unreachable!(),
    };
    let mode_name = mode.as_str();
    let version = env!("CARGO_PKG_VERSION");
    let cwd = if global {
        r#" For Olem repository tools, set `cwd` to the absolute workspace root. Always pass `"cwd": "<workspace_root>"`."#
    } else {
        ""
    };
    let (intro, notes, edits, checks) = if rules == RulePolicy::Strict {
        (
            STRICT_REPO_GUIDANCE,
            "Use the `[olem L0 map]` to locate files.",
            format!(
                r#"{SHORT_EDIT_HINT}. For longer edits or whole functions use `{{path,start_line,end_line,rev,replacement}}`. Add `verify:"affected"` or `verify:"full"`. After `partially_committed`, fix only `failed_files`. After `verify PASSED`, use the receipt without repeating reads or diffs."#
            ),
            "Start here for bugs. Reuse returned slices. Never retry tests directly in the shell.",
        )
    } else {
        (
            PREFER_REPO_GUIDANCE,
            PREFER_FALLBACK,
            "Use a unique `{path,target,replacement}` or include the latest file `rev` on each line-range edit.".to_owned(),
            "Use `commands` only for independent checks.",
        )
    };
    let extra = match mode {
        OlemMode::Lite => "",
        OlemMode::Full => {
            "\n- Use `mcp__olem__olem_impact` for callers, `mcp__olem__olem_code_mode` for scripted queries and `mcp__olem__olem_exec` for isolated snapshot checks."
        }
    };
    let budget = if host == "dsh" {
        " Split large requests to fit the 7.7 KB response limit."
    } else {
        ""
    };
    format!(
        r#"## Olem Workflow ({label}mode={mode_name}, v{version})

{intro} {notes}
{loading}{cwd}
- {search} and `{shell}` searches → `mcp__olem__olem_explore`. {SEARCH_HINT}{budget}
- {read} → `mcp__olem__olem_explore`. {READ_HINT} For `.env` use only safe keys and Git status from `[Redacted sensitive paths]`.
- {edit} and shell edits → `mcp__olem__olem_apply`. Batch related `edits`. New files use `{{path,create}}`. {edits}
- `{shell}` tests and lint (`cargo test`, `pytest`) → `mcp__olem__olem_verify`. {checks}{extra}"#
    )
}

fn agy_workflow(mode: OlemMode, rules: RulePolicy, global: bool) -> String {
    let mode_name = mode.as_str();
    let version = env!("CARGO_PKG_VERSION");
    let cwd = if global {
        " Set `cwd` to the absolute workspace root on every call."
    } else {
        ""
    };
    let (intro, edits, checks, notes) = if rules == RulePolicy::Strict {
        (
            STRICT_REPO_GUIDANCE,
            format!(
                r#"{SHORT_EDIT_HINT}. For long edits or repeated text use `{{path,start_line,end_line,rev,replacement}}` from the latest slice. Add top-level `verify:"affected"` for related tests or `verify:"full"` for the whole suite. Reserve `best_effort:true` for independent edits."#
            ),
            r#"Start here for unknown failures. Use `commands` only for independent checks, e.g. `commands:["npm run lint"]` if defined. After `verify PASSED`, run only outstanding checks."#,
            "For `.env` use only safe keys and Git status from `[olem L0 map]` or exploration. Respect denials without retrying or bypassing them. If MCP is unavailable, use `olem verify` for checks. Use native tools for unsupported work such as installing dependencies and briefly explain any fallback.",
        )
    } else {
        (
            PREFER_REPO_GUIDANCE,
            "Use a unique `{path,target,replacement}` or line ranges with `rev`.".to_owned(),
            "Use `commands` only for independent checks.",
            PREFER_FALLBACK,
        )
    };
    let (impact, batch) = if mode == OlemMode::Lite {
        ("", "")
    } else {
        (
            "\n- Before changing a shared signature, export or schema, trace callers with `mcp_olem_olem_olem_impact` (`symbols`, `paths`). Skip this step for body-only fixes. Check dynamic uses before removal and review Git or SVN co-changes for schema changes.",
            "\n- Optional scripted queries use `olem_code_mode` via `call_mcp_tool` (sync TypeScript). Isolated snapshot checks use `mcp_olem_olem_olem_exec`."
        )
    };
    format!(
        r#"## Olem Workflow (Antigravity, mode={mode_name}, v{version})

{intro} Pass `toolSummary` and repo-relative paths.{cwd}
- `grep` and `run_command` searches → `mcp_olem_olem_olem_explore`. {SEARCH_HINT}
- `read_file` → `mcp_olem_olem_olem_explore`. {READ_HINT}{impact}
- `write_file` / `edit_file` → `mcp_olem_olem_olem_apply`. Batch related code, config and test changes in `edits`. New files use `{{path,create}}`. {edits}
- `run_command` for tests, lint or project checks → `mcp_olem_olem_olem_verify`. {checks}{batch}

{notes}"#
    )
}

const CODEX_CWD_HINT: &str = " Set `cwd` to the absolute worktree root.";

fn codex_strict_workflow(mode: OlemMode, global: bool) -> String {
    let (cwd_kv, cwd_hint) = if global {
        (",cwd:\"<workspace_root>\"", CODEX_CWD_HINT)
    } else {
        ("", "")
    };
    let extra = if mode == OlemMode::Lite {
        String::new()
    } else {
        format!(
            r#"
- Trace callers and assess shared API or schema changes with `await tools.mcp__olem__olem_impact({{symbols:["sym"],paths:["path"]{cwd_kv}}})`. Reuse attached slices.
- Sync TS: `await tools.mcp__olem__olem_code_mode({{code:"return olem.outline(['a.rs'])"{cwd_kv}}})` (no await)
- Isolated snapshot command: `await tools.mcp__olem__olem_exec({{command:["cargo","test"]{cwd_kv}}})` (non-zero exits return structured text)"#
        )
    };
    format!(
        r#"Call Olem directly for repo work, even after shell use.{cwd_hint} JS only if tool keys match `k=>k.startsWith("mcp__olem__")`. .env*: [Redacted sensitive paths].
- `rg`/`rg --files`/`Get-Content` -> `await tools.mcp__olem__olem_explore({{queries:[{{kind:"regex",pattern:"foo",path:"pkg"}},{{kind:"lexical",pattern:"bar",path:"lib"}},{{kind:"files"}},{{kind:"git",args:"diff"}}],read_files:["a.rs:1-9"]{cwd_kv}}})`.{extra}
- Bugs/tests: `await tools.mcp__olem__olem_verify({{scope:"affected"{cwd_kv}}})`. Reuse slices, cite path:L.
- `await tools.mcp__olem__olem_apply({{edits:[{{path:"a.rs",start_line:1,end_line:5,rev:"a1b2c3",replacement:"x"}}],verify:"affected"{cwd_kv}}})`. No retest on PASSED. {SHORT_EDIT_HINT}."#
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
    let valid_args = installed_mode(mode).is_some()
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
            "---\nname: olem\ndescription: CLI fallback (olem verify / exec-slice) ONLY when mcp__olem__* tools are absent.\n---\n\n# Olem CLI Fallback (mode={})\n\nFollow the Olem MCP server instructions when connected. {DSH_LOADING}\n{tool_list}\n\n## CLI Fallback\n- `olem exec-slice --root . --path src/lib.rs --line 42 --var total`\n- `olem verify --root . --cmd \"cargo test\"`\n\nUse `--rules` only for trusted `olem.verify.json`. {VERIFY_GUIDANCE}\n",
            mode.as_str()
        )
    } else {
        format!(
            "---\nname: olem\ndescription: Cross-host code exploration, semantic impact analysis, bounded Code Mode sandbox, and deterministic verification via Olem.\n---\n\n# Olem Skill (mode={})\n\n## Active MCP Tools\n{tool_list}\n\n> `olem_apply` with `verify` runs the project test command in an isolated snapshot; when its result says `verify PASSED: <cmd>`, that command has passed — do not re-run it via shell unless files changed afterwards.\n\n## CLI Fallback\n- `olem exec-slice --root . --path src/lib.rs --line 42 --var total`\n- `olem verify --root . --cmd \"cargo test\"`\n\nUse `--rules` only for trusted `olem.verify.json`. {VERIFY_GUIDANCE}\n",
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

// DSH creates an empty sequence before the first profile entry. Keep comments
// when replacing the placeholder, including a comment on the same line.
fn strip_yaml_placeholder(text: &str) -> Cow<'_, str> {
    let mut cleaned = String::new();
    let mut found = false;
    for line in text.split_inclusive('\n') {
        let (value, comment) = line.split_at(line.find('#').unwrap_or(line.len()));
        if value.trim().is_empty() {
            cleaned.push_str(line);
        } else if value
            .trim()
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .is_some_and(|inner| inner.trim().is_empty())
        {
            cleaned.push_str(comment);
            found = true;
        } else {
            return Cow::Borrowed(text);
        }
    }
    if !found {
        return Cow::Borrowed(text);
    }
    cleaned.truncate(cleaned.trim_end_matches(['\r', '\n']).len());
    if !cleaned.is_empty() {
        cleaned.push('\n');
    }
    Cow::Owned(cleaned)
}

pub(crate) fn detect_line_ending(raw: &str) -> &'static str {
    if raw.contains("\r\n") { "\r\n" } else { "\n" }
}

pub(crate) fn apply_line_ending(text: String, eol: &str) -> String {
    if eol == "\r\n" {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        text
    }
}

const RULE_MARKERS: (&str, &str) = (CLAUDE_BLOCK_START, CLAUDE_BLOCK_END);
const PROFILE_MARKERS: (&str, &str) = (DSH_YAML_BLOCK_START, DSH_YAML_BLOCK_END);

pub(crate) struct MarkedBlock<'a> {
    before: &'a str,
    body: &'a str,
    after: &'a str,
    eol: &'static str,
    yaml: bool,
}

impl<'a> MarkedBlock<'a> {
    pub(crate) fn parse(text: &'a str, (start, end): (&str, &str)) -> Result<Self> {
        // Generated markers occupy entire lines. Never pair an example in user
        // text with the closing marker of a different block.
        let mut offset = 0;
        let mut marks = text.split_inclusive('\n').filter_map(|line| {
            let from = offset;
            offset += line.len();
            let marker = line.trim_end();
            (marker == start || marker == end).then_some((from, marker))
        });
        let (before, body, after) = match (marks.next(), marks.next(), marks.next()) {
            (None, _, _) => (text, "", ""),
            (Some((i, a)), Some((j, b)), None) if a == start && b == end => {
                let to = j + b.len();
                (&text[..i], &text[i..to], &text[to..])
            }
            _ => anyhow::bail!("expected exactly one pair of {start} and {end} on separate lines"),
        };
        Ok(Self {
            before,
            body,
            after,
            eol: detect_line_ending(text),
            yaml: start == DSH_YAML_BLOCK_START,
        })
    }

    fn heading(&self) -> Option<&'a str> {
        self.body.lines().find(|line| line.starts_with("## Olem "))
    }

    fn upsert(&self, replacement: &str) -> String {
        let clean = |text| {
            if self.yaml {
                strip_yaml_placeholder(text)
            } else {
                Cow::Borrowed(text)
            }
        };
        let before = clean(self.before);
        let updated = if !self.body.is_empty() {
            format!("{before}{replacement}{}", clean(self.after))
        } else if before.trim().is_empty() {
            format!("{replacement}\n")
        } else {
            let gap = if before.ends_with('\n') { "\n" } else { "\n\n" };
            format!("{before}{gap}{replacement}\n")
        };
        apply_line_ending(updated, self.eol)
    }

    pub(crate) fn remove(&self) -> String {
        if self.body.is_empty() {
            return self.before.to_owned();
        }
        let before = self.before.trim_end_matches(['\r', '\n']);
        let after = self.after.trim_start_matches(['\r', '\n']);
        let mut remaining = match (before.is_empty(), after.is_empty()) {
            (true, true) => return String::new(),
            (false, true) => format!("{before}\n"),
            (true, false) => format!("{after}\n"),
            (false, false) => format!("{before}\n\n{after}"),
        };
        if self.yaml
            && remaining
                .lines()
                .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
        {
            remaining.push_str("[]\n");
        }
        apply_line_ending(remaining, self.eol)
    }
}

impl ConfigFile {
    fn marked(&self, markers: (&str, &str)) -> Result<MarkedBlock<'_>> {
        MarkedBlock::parse(self.text()?.unwrap_or_default(), markers)
            .with_context(|| format!("stage=managed_block path={}", self.path.display()))
    }
}

fn strip_invalid_frontmatter(raw: &str) -> &str {
    raw.strip_prefix("---\ntrigger: always_on\n---\n")
        .or_else(|| raw.strip_prefix("---\r\ntrigger: always_on\r\n---\r\n"))
        .unwrap_or(raw)
}

// Keep reported actions and file changes together until the whole host is ready.
struct HostPlan {
    report: InstallReport,
    files: ConfigTransaction,
    prune: Vec<PathBuf>,
}

impl HostPlan {
    fn new(host: &str, mode: OlemMode, dry_run: bool) -> Self {
        Self {
            report: InstallReport {
                host: host.into(),
                mode,
                dry_run,
                actions: Vec::new(),
                warnings: Vec::new(),
            },
            files: ConfigTransaction::default(),
            prune: Vec::new(),
        }
    }

    fn record(&mut self, path: PathBuf, action: impl Into<String>) {
        self.report
            .actions
            .push(plan(path, action, self.report.dry_run));
    }

    fn write(
        &mut self,
        file: ConfigFile,
        content: impl Into<Vec<u8>>,
        action: impl Into<String>,
    ) -> Result<()> {
        self.record(file.path.clone(), action);
        self.files.write(file, content)
    }

    fn write_json(
        &mut self,
        file: ConfigFile,
        value: &Map<String, Value>,
        action: impl Into<String>,
    ) -> Result<()> {
        let text = format_json_pretty_with_eol(
            value,
            detect_line_ending(file.text()?.unwrap_or_default()),
        )?;
        self.write(file, text, action)
    }

    fn remove(&mut self, file: ConfigFile, action: &str) {
        if file.exists() {
            self.record(file.path.clone(), action);
            self.files.replace_managed(file, None);
        }
    }

    fn remove_with_backup(&mut self, file: ConfigFile, action: &str) -> Result<()> {
        if file.exists() {
            let backup = ConfigFile::read(file.backup_path())?;
            if backup.exists() {
                self.files.replace_managed(backup, None);
            }
            self.remove(file, action);
        }
        Ok(())
    }

    fn remove_server(
        &mut self,
        path: PathBuf,
        managed: impl FnOnce(&Value) -> bool,
    ) -> Result<Option<Value>> {
        let file = ConfigFile::read(path)?;
        let mut root = read_json_object_or_empty(&file)?;
        let Some(servers) = root.get_mut("mcpServers") else {
            return Ok(None);
        };
        let servers = servers
            .as_object_mut()
            .with_context(|| format!("mcpServers in {} must be an object", file.path.display()))?;
        if !servers.get("olem").is_some_and(managed) {
            return Ok(None);
        }
        let removed = servers.remove("olem");
        self.write_json(file, &root, "remove mcpServers.olem")?;
        Ok(removed)
    }

    fn finish(mut self) -> Result<InstallReport> {
        self.files.commit(self.report.dry_run)?;
        if !self.report.dry_run {
            for dir in self.prune {
                if let Err(err) = fs::remove_dir(&dir)
                    && !matches!(
                        err.kind(),
                        ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
                    )
                {
                    self.report.warnings.push(format!(
                        "cannot remove empty directory {}: {err}",
                        dir.display()
                    ));
                }
            }
        }
        Ok(self.report)
    }
}

#[cfg(test)]
fn write_config_atomic_with_backup(path: &Path, content: &str) -> Result<()> {
    let mut transaction = ConfigTransaction::default();
    transaction.write(ConfigFile::read(path.to_owned())?, content.as_bytes())?;
    transaction.commit(false)
}

fn json_child<'a>(
    object: &'a mut Map<String, Value>,
    key: &str,
    path: &Path,
) -> Result<&'a mut Map<String, Value>> {
    object
        .entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .with_context(|| format!("{key} in {} must be a JSON object", path.display()))
}

fn read_json_object_or_empty(file: &ConfigFile) -> Result<Map<String, Value>> {
    let Some(raw) = file.text()? else {
        return Ok(Map::new());
    };
    match serde_json::from_str(raw)
        .with_context(|| format!("invalid JSON in {}", file.path.display()))?
    {
        Value::Object(object) => Ok(object),
        _ => anyhow::bail!("{} root must be a JSON object", file.path.display()),
    }
}

pub(crate) fn format_json_pretty_with_eol<T: Serialize + ?Sized>(
    val: &T,
    eol: &str,
) -> Result<String> {
    Ok(apply_line_ending(
        format!("{}\n", serde_json::to_string_pretty(val)?),
        eol,
    ))
}

fn plan_agy_rules(
    plan: &mut HostPlan,
    path: PathBuf,
    rules: RulePolicy,
    global: bool,
) -> Result<()> {
    let mode = plan.report.mode;
    let file = ConfigFile::read(path)?;
    let mut current = file.marked(RULE_MARKERS)?;
    let managed = current
        .heading()
        .is_some_and(|h| policy::owns_heading(h, "agy"));
    if rules == RulePolicy::Off {
        let path = file.path.clone();
        if managed {
            let updated = current.remove();
            if updated.is_empty() {
                plan.files.delete(file)?;
            } else {
                plan.files.write(file, updated)?;
            }
        }
        plan.record(path, "disable Antigravity workflow rules");
        return Ok(());
    }

    if managed {
        current.before = strip_invalid_frontmatter(current.before);
    }
    let body = workflow("agy", mode, rules, global);
    let block = format!("{CLAUDE_BLOCK_START}\n{body}\n{CLAUDE_BLOCK_END}");
    let updated = current.upsert(&block);
    plan.write(file, updated, "upsert Antigravity rules/AGENTS.md")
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
    accept: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    find_executable_in_dirs(std::env::split_paths(path_var), name, accept)
}

fn find_executable_in_dirs(
    dirs: impl IntoIterator<Item = PathBuf>,
    name: &str,
    mut accept: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    for dir in dirs {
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

#[cfg(any(windows, test))]
fn prioritize_path_entry(
    existing: Option<&str>,
    target_dir: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let Some(raw) = existing else {
        return prepend_windows_path_entry(None, target_dir, lookup);
    };
    if windows_path_contains_dir(raw.split(';').next().unwrap(), target_dir, lookup) {
        return None;
    }
    let remaining = raw
        .split(';')
        .filter(|s| !windows_path_contains_dir(s, target_dir, lookup))
        .collect::<Vec<_>>()
        .join(";");
    prepend_windows_path_entry(Some(&remaining), target_dir, lookup)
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
            anyhow::bail!("RegQueryValueExW(HKCU\\Environment\\Path) failed with Win32 error {rc}");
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

    pub fn ensure_dir_in_user_path(
        dir: &Path,
        dry_run: bool,
        first: bool,
    ) -> Result<UserPathRegistration> {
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
        if !first
            && process_added_dirs()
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
        let next = if first {
            prioritize_path_entry(existing.as_deref(), &dir_str, &env_lookup_ci)
        } else {
            prepend_windows_path_entry(existing.as_deref(), &dir_str, &env_lookup_ci)
        };
        let Some(new_path) = next else {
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
            anyhow::bail!("RegSetValueExW(HKCU\\Environment\\Path) failed with Win32 error {rc}");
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

/// Give an explicitly selected desktop installation precedence over other user installs.
#[cfg(windows)]
pub fn prioritize_windows_user_path(dir: &Path) -> Result<bool> {
    Ok(win_user_path::ensure_dir_in_user_path(dir, false, true)? != UserPathRegistration::Skipped)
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

/// Validate a private copy on the destination filesystem before publishing it.
pub fn install_checked_binary<T>(
    source: &Path,
    destination: &Path,
    validate: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let dir = destination
        .parent()
        .context("missing installation directory")?;
    let staging = olem_proto::TempDirGuard::new_in(dir, ".olem-bin-tmp")
        .with_context(|| format!("cannot stage binary in {}", dir.display()))?;
    let copy = staging
        .path()
        .join(if cfg!(windows) { "olem.exe" } else { "olem" });
    let mut input = fs::File::open(source)
        .with_context(|| format!("failed to read binary {}", source.display()))?;
    let mut output = fs::File::create_new(&copy)?;
    std::io::copy(&mut input, &mut output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        output.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    output.sync_all()?;
    drop(output);
    drop(input);
    let value = validate(&copy)?;
    #[cfg(windows)]
    publish_windows_binary(&copy, destination)?;
    #[cfg(not(windows))]
    fs::rename(&copy, destination)
        .with_context(|| format!("failed to atomically replace '{}'", destination.display()))?;
    Ok(value)
}

#[cfg(windows)]
fn publish_windows_binary(staged: &Path, dest: &Path) -> Result<()> {
    use olem_proto::{remove_file_with_windows_retry, rename_with_windows_retry};
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let mut name = dest.as_os_str().to_owned();
    name.push(format!(".old.{pid}.{nanos}"));
    let backup = PathBuf::from(name);
    let replace = dest.try_exists()?;
    if replace {
        rename_with_windows_retry(dest, &backup).with_context(|| {
            format!(
                "cannot move '{}' aside to '{}'",
                dest.display(),
                backup.display()
            )
        })?;
    }
    if let Err(err) = rename_with_windows_retry(staged, dest) {
        if replace && let Err(restore) = rename_with_windows_retry(&backup, dest) {
            anyhow::bail!(
                "install '{}' failed: {err}. Restore failed: {restore}. Previous binary: '{}'",
                dest.display(),
                backup.display()
            );
        }
        return Err(err).with_context(|| format!("cannot install '{}'", dest.display()));
    }
    if replace {
        let _ = remove_file_with_windows_retry(&backup);
    }
    // A previous executable can remain locked until its last process exits.
    if let Some(base) = dest.file_name().and_then(|n| n.to_str())
        && let Some(parent) = dest.parent()
        && let Ok(entries) = fs::read_dir(parent)
    {
        let prefix = format!("{base}.old.");
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && let Some((pid, stamp)) =
                    name.strip_prefix(&prefix).and_then(|s| s.split_once('.'))
                && let Ok(owner) = pid.parse::<u32>()
                && stamp.parse::<u128>().is_ok()
                && !olem_proto::is_pid_alive(owner)
            {
                let _ = fs::remove_file(entry.path());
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
        match win_user_path::ensure_dir_in_user_path(bin_install_dir, dry_run, false) {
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
    let staged_dest = paths.staged_binary();
    let in_path = find_olem_in_path();
    let already_at_staged = current_exe.is_file() && same_canonical_file(current_exe, &staged_dest);
    let needs_stage = current_exe.is_file()
        && !already_at_staged
        && (is_ephemeral_exec_path(current_exe) || in_path.is_none());
    let mut warnings = Vec::new();
    let mut staged_act = None;

    if needs_stage {
        if !dry_run {
            install_checked_binary(current_exe, &staged_dest, |_| Ok(()))?;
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

/// The binary is staged once, even when several hosts share an installation.
pub struct GlobalSetup<'a> {
    paths: &'a GlobalHostPaths,
    command: String,
    staged: Option<FilePlanAction>,
    warnings: Vec<String>,
    dry_run: bool,
}

impl<'a> GlobalSetup<'a> {
    pub fn prepare(paths: &'a GlobalHostPaths, binary: &Path, dry_run: bool) -> Result<Self> {
        let (resolved, staged, warnings) = ensure_permanent_global_binary(binary, paths, dry_run)?;
        Ok(Self {
            paths,
            command: resolved.to_string_lossy().into_owned(),
            staged,
            warnings,
            dry_run,
        })
    }

    pub fn command(&self) -> &str {
        &self.command
    }

    pub fn include_staging(&self, report: &mut InstallReport) {
        report.actions.extend(self.staged.iter().cloned());
        report.warnings.extend(self.warnings.iter().cloned());
    }

    pub fn install(
        &self,
        host: HostKind,
        mode: OlemMode,
        policy: InstallPolicy,
        profile: Option<&str>,
    ) -> Result<InstallReport> {
        let paths = self.paths;
        let cmd = self.command();
        let mut result = HostPlan::new(host.as_str(), mode, self.dry_run);
        self.include_staging(&mut result.report);
        match host {
            HostKind::Claude => install_claude_core(
                &paths.claude_dir,
                paths.claude_json_path.clone(),
                paths.claude_dir.join("CLAUDE.md"),
                cmd,
                None,
                policy,
                result,
            ),
            HostKind::Codex => install_codex_core(
                &paths.codex_dir,
                paths.codex_dir.join("AGENTS.md"),
                None,
                cmd,
                None,
                policy,
                result,
            ),
            HostKind::Agy => install_agy_core(paths.config_dir("agy"), cmd, None, policy, result),
            HostKind::Pi => install_pi_core(&paths.pi_agent_dir, cmd, None, policy, result),
            HostKind::Dsh => install_dsh_profiles(paths, cmd, policy, profile, result),
            HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder | HostKind::Custom => {
                anyhow::bail!(
                    "{} requires a global client or a custom MCP target",
                    host.as_str()
                )
            }
            HostKind::Auto => anyhow::bail!("global installation requires an explicit host"),
        }
    }
}

fn workspace_install(opts: &InstallOptions, host: &str) -> (String, String, HostPlan) {
    let (cmd, warnings) = resolve_install_command(opts);
    let mut plan = HostPlan::new(host, opts.mode, opts.dry_run);
    plan.report.warnings = warnings;
    (cmd, resolve_mcp_root_arg(opts), plan)
}

fn mcp_args<'a>(host: &'a str, root: Option<&'a str>, mode: OlemMode) -> Vec<&'a str> {
    let mut args = match root {
        Some(dir) => vec!["mcp", "--root", dir],
        None => vec!["mcp", "--global"],
    };
    args.extend(["--host", host, "--mode", mode.as_str()]);
    args
}

fn install_claude_core(
    dir: &Path,
    mcp_path: PathBuf,
    claude_md_path: PathBuf,
    olem_cmd: &str,
    fixed_root: Option<&str>,
    policy: InstallPolicy,
    mut plan: HostPlan,
) -> Result<InstallReport> {
    let mode = plan.report.mode;
    let mcp_args = mcp_args(&plan.report.host, fixed_root, mode);
    let warnings = &mut plan.report.warnings;
    let settings_path = dir.join(if fixed_root.is_some() {
        "settings.local.json"
    } else {
        "settings.json"
    });
    let legacy_shared_settings = fixed_root.map(|_| dir.join("settings.json"));
    let mcp_file = ConfigFile::read(mcp_path)?;
    let mut root_obj = read_json_object_or_empty(&mcp_file)?;
    if !policy.rewrite {
        if legacy_shared_settings.is_some() {
            warnings.push("A separately installed global Claude Bash hook can still start. Current Olem hooks honor the workspace's no-rewrite setting. Run olem setup --host claude --no-rewrite to remove the global hook as well.".into());
        }
        warnings.push("Olem Bash rewriting is disabled. Native output, including .env reads, is not automatically redacted.".into());
    }
    let servers = json_child(&mut root_obj, "mcpServers", &mcp_file.path)?;
    let service = json_child(servers, "olem", &mcp_file.path)?;
    let previous_cmd = service.insert("command".into(), json!(olem_cmd));
    service.insert("args".into(), json!(mcp_args));
    service.insert("alwaysLoad".into(), json!(true));
    let previous_cmd = previous_cmd.as_ref().and_then(Value::as_str);
    plan.write_json(
        mcp_file,
        &root_obj,
        format!("upsert mcpServers.olem (mode={})", mode.as_str()),
    )?;
    plan.save_installation(dir, policy)?;
    plan.remove_rules(claude_md_path, None)?;

    if let Some(shared) = legacy_shared_settings {
        let file = ConfigFile::read(shared)?;
        let shared_eol = detect_line_ending(file.text()?.unwrap_or_default());
        let mut obj = read_json_object_or_empty(&file)?;
        if clean_olem_entries_from_claude_settings_obj(&mut obj, previous_cmd, Some(olem_cmd)) {
            plan.files
                .write(file, format_json_pretty_with_eol(&obj, shared_eol)?)?;
        }
    }

    let settings = ConfigFile::read(settings_path)?;
    let mut settings_obj = read_json_object_or_empty(&settings)?;
    let allow_arr = json_child(&mut settings_obj, "permissions", &settings.path)?
        .entry("allow")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .with_context(|| {
            format!(
                "permissions.allow in {} must be an array",
                settings.path.display()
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

    let hooks_obj = json_child(&mut settings_obj, "hooks", &settings.path)?;
    remove_olem_hooks(
        hooks_obj,
        &CLAUDE_HOOK_MARKERS,
        previous_cmd,
        Some(olem_cmd),
    );
    for (event, marker) in CLAUDE_HOOK_MARKERS {
        if !hooks::claude_hook_enabled(event, policy.rewrite) {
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
    plan.write_json(
        settings,
        &settings_obj,
        "update Claude session hooks, optional Bash rewriting and permissions",
    )?;
    plan.finish()
}

fn uninstall_claude_core(
    mcp_path: PathBuf,
    claude_md_path: PathBuf,
    settings_paths: &[PathBuf],
    dry_run: bool,
) -> Result<InstallReport> {
    let mut plan = HostPlan::new("claude", OlemMode::Full, dry_run);
    let previous = plan.remove_server(mcp_path, |_| true)?;
    let previous_cmd = previous.as_ref().and_then(|mcp| mcp["command"].as_str());
    plan.remove_rules(
        claude_md_path,
        Some("remove OLEM_MANAGED block from CLAUDE.md"),
    )?;
    for path in settings_paths {
        let file = ConfigFile::read(path.clone())?;
        let mut settings = read_json_object_or_empty(&file)?;
        if clean_olem_entries_from_claude_settings_obj(&mut settings, previous_cmd, None) {
            plan.write_json(
                file,
                &settings,
                "remove Olem hooks & permissions from Claude settings",
            )?;
        }
    }
    plan.remove_installation(settings_paths[0].parent().unwrap())?;
    plan.finish()
}

pub fn install_claude(opts: &InstallOptions) -> Result<InstallReport> {
    let (cmd, root, result) = workspace_install(opts, "claude");
    install_claude_core(
        &opts.target_dir.join(".claude"),
        opts.target_dir.join(".mcp.json"),
        opts.target_dir.join("CLAUDE.md"),
        &cmd,
        Some(&root),
        opts.policy,
        result,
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

pub fn codex_config_has_olem(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.parse::<toml_edit::DocumentMut>().ok())
        .is_some_and(|doc| doc.get("mcp_servers").and_then(|v| v.get("olem")).is_some())
}

pub fn codex_toml_extract_olem_cmd_args(raw: &str) -> Option<(String, Vec<String>)> {
    let doc = raw.parse::<toml_edit::DocumentMut>().ok()?;
    codex_cmd_args(&doc)
}

/// Validates Codex `config.toml` and returns `[mcp_servers.olem]` command/args if present.
pub fn codex_toml_olem_server(raw: &str) -> Result<Option<(String, Vec<String>)>> {
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .context("invalid Codex config.toml")?;
    if doc
        .get("mcp_servers")
        .and_then(|servers| servers.get("olem"))
        .is_none()
    {
        return Ok(None);
    }
    codex_cmd_args(&doc)
        .map(Some)
        .context("Codex [mcp_servers.olem] has an unrecognized launch command")
}

fn codex_cmd_args(doc: &toml_edit::DocumentMut) -> Option<(String, Vec<String>)> {
    let olem = doc.get("mcp_servers")?.get("olem")?;
    let cmd = olem.get("command")?.as_str()?.to_string();
    let args = olem
        .get("args")?
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    Some((cmd, args))
}

fn install_codex_core(
    dir: &Path,
    agents_md_path: PathBuf,
    workspace: Option<&Path>,
    olem_cmd: &str,
    fixed_root: Option<&str>,
    policy: InstallPolicy,
    mut plan: HostPlan,
) -> Result<InstallReport> {
    let mode = plan.report.mode;
    if let Some(root) = workspace {
        plan.remove_workspace_skill(root, true)?;
    }
    plan.save_installation(dir, policy)?;
    let mut server = toml_edit::Table::new();
    server["command"] = toml_edit::value(olem_cmd);
    let args = mcp_args(&plan.report.host, fixed_root, mode);
    server["args"] = toml_edit::value(args.into_iter().collect::<toml_edit::Array>());
    let (doc, previous) = plan.update_codex_server(dir, Some(server))?;
    plan_codex_hooks(
        &mut plan,
        dir.join("hooks.json"),
        &doc,
        previous.as_deref(),
        olem_cmd,
    )?;
    if fixed_root.is_none() {
        plan.save_skill(dir, policy.rules)?;
    }
    plan.remove_rules(agents_md_path, None)?;
    plan.finish()
}

impl HostPlan {
    fn remove_workspace_skill(&mut self, root: &Path, legacy: bool) -> Result<()> {
        let agents = root.join(".agents");
        let skills = agents.join("skills");
        self.remove_skill(skills.join("olem"), legacy)?;
        self.prune.extend([skills, agents]);
        Ok(())
    }

    fn update_codex_server(
        &mut self,
        dir: &Path,
        server: Option<toml_edit::Table>,
    ) -> Result<(toml_edit::DocumentMut, Option<String>)> {
        let config = ConfigFile::read(dir.join("config.toml"))?;
        let raw = config.text()?.unwrap_or_default();
        let mut doc = parse_codex_toml(raw, &config.path)?;
        let previous = codex_mcp_command(&doc).map(str::to_owned);
        if !doc.contains_key("mcp_servers") {
            if server.is_none() {
                return Ok((doc, previous));
            }
            let mut table = toml_edit::Table::new();
            table.set_implicit(true);
            doc["mcp_servers"] = toml_edit::Item::Table(table);
        }
        let parent = &mut doc["mcp_servers"];
        let servers = parent.as_table_like_mut().with_context(|| {
            format!(
                "mcp_servers in {} must be a TOML table",
                config.path.display()
            )
        })?;
        let action = if let Some(server) = server {
            if let Some(existing) = servers
                .get_mut("olem")
                .and_then(toml_edit::Item::as_table_like_mut)
            {
                for (key, value) in server {
                    existing.insert(&key, value);
                }
            } else {
                servers.insert("olem", toml_edit::Item::Table(server));
            }
            format!(
                "upsert [mcp_servers.olem] in config.toml (mode={})",
                self.report.mode.as_str()
            )
        } else {
            if servers.remove("olem").is_none() {
                return Ok((doc, previous));
            }
            if parent
                .as_table()
                .is_some_and(|t| t.is_empty() && (t.is_implicit() || t.is_dotted()))
            {
                doc.remove("mcp_servers");
            }
            "remove [mcp_servers.olem] from config.toml".into()
        };
        let rendered = apply_line_ending(doc.to_string(), detect_line_ending(raw));
        rendered
            .parse::<toml_edit::DocumentMut>()
            .with_context(|| {
                format!(
                    "serialized TOML validation failed for {}",
                    config.path.display()
                )
            })?;
        self.write(config, rendered, action)?;
        Ok((doc, previous))
    }
}

fn uninstall_codex_core(
    dir: &Path,
    workspace: Option<&Path>,
    dry_run: bool,
) -> Result<InstallReport> {
    let mut plan = HostPlan::new("codex", OlemMode::Full, dry_run);
    let (_, previous_cmd) = plan.update_codex_server(dir, None)?;
    remove_codex_hooks_file(&mut plan, dir.join("hooks.json"), previous_cmd.as_deref())?;
    if let Some(root) = workspace {
        plan.remove_workspace_skill(root, false)?;
    } else {
        plan.remove_skill(dir.join("skills/olem"), false)?;
    }
    plan.remove_rules(
        workspace.unwrap_or(dir).join("AGENTS.md"),
        Some("remove OLEM_MANAGED block from AGENTS.md"),
    )?;
    plan.remove_installation(dir)?;
    plan.finish()
}

pub fn install_codex(opts: &InstallOptions) -> Result<InstallReport> {
    let (cmd, root, result) = workspace_install(opts, "codex");
    install_codex_core(
        &opts.target_dir.join(".codex"),
        opts.target_dir.join("AGENTS.md"),
        Some(&opts.target_dir),
        &cmd,
        Some(&root),
        opts.policy,
        result,
    )
}

pub fn uninstall_codex(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    uninstall_codex_core(&target_dir.join(".codex"), Some(target_dir), dry_run)
}

pub fn install_codex_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
) -> Result<InstallReport> {
    GlobalSetup::prepare(paths, olem_binary, dry_run)?.install(HostKind::Codex, mode, policy, None)
}

pub fn uninstall_codex_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_codex_core(&paths.codex_dir, None, dry_run)
}

fn install_agy_core(
    plugin_dir: PathBuf,
    olem_cmd: &str,
    fixed_root: Option<&str>,
    policy: InstallPolicy,
    mut plan: HostPlan,
) -> Result<InstallReport> {
    let mode = plan.report.mode;
    let mcp_args = mcp_args(&plan.report.host, fixed_root, mode);
    let is_global = fixed_root.is_none();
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
    let mcp_file = ConfigFile::read(mcp_path)?;
    let mut mcp = read_json_object_or_empty(&mcp_file)?;
    let servers = json_child(&mut mcp, "mcpServers", &mcp_file.path)?;
    let service = json_child(servers, "olem", &mcp_file.path)?;
    service.insert("command".into(), json!(olem_cmd));
    service.insert("args".into(), json!(mcp_args));
    service.insert("tools".into(), Value::Object(tools_map));
    let hooks_file = ConfigFile::read(hooks_path)?;
    let mut hooks = read_json_object_or_empty(&hooks_file)?;
    let events = json_child(&mut hooks, "olem-l0-map", &hooks_file.path)?;
    for (event, name) in [
        ("SessionStart", "session-start"),
        ("PreInvocation", "pre-invocation"),
    ] {
        let command = format_shell_hook_cmd(olem_cmd, &format!("hook {name} --host agy"));
        events.insert(
            event.into(),
            json!([{ "type": "command", "command": command, "timeout": 5 }]),
        );
    }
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
    ] {
        plan.write(ConfigFile::read(path)?, content, action)?;
    }
    plan.write_json(
        mcp_file,
        &mcp,
        format!("write Antigravity mcp_config.json (mode={})", mode.as_str()),
    )?;
    plan.write_json(
        hooks_file,
        &hooks,
        "write Antigravity hooks.json (SessionStart + PreInvocation)",
    )?;
    plan.save_installation(&plugin_dir, policy)?;
    plan_agy_rules(&mut plan, rules_path, policy.rules, is_global)?;
    plan.finish()
}

fn uninstall_agy_core(plugin_dir: PathBuf, dry_run: bool) -> Result<InstallReport> {
    let mut plan = HostPlan::new("agy", OlemMode::Full, dry_run);
    plan.remove_rules(
        plugin_dir.join("rules/AGENTS.md"),
        Some("remove Antigravity workflow rules"),
    )?;
    plan.remove_installation(&plugin_dir)?;
    for name in [
        "plugin.json",
        "mcp_config.json",
        "hooks.json",
        "assets/logo.svg",
    ] {
        plan.remove(
            ConfigFile::read(plugin_dir.join(name))?,
            "remove Antigravity plugin file",
        );
    }
    plan.prune.extend([
        plugin_dir.join("rules"),
        plugin_dir.join("assets"),
        plugin_dir,
    ]);
    plan.finish()
}

pub fn install_agy(opts: &InstallOptions) -> Result<InstallReport> {
    let (cmd, root, result) = workspace_install(opts, "agy");
    install_agy_core(
        workspace_config_dir(&opts.target_dir, "agy"),
        &cmd,
        Some(&root),
        opts.policy,
        result,
    )
}

pub fn uninstall_agy(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    uninstall_agy_core(
        target_dir.join(".agents").join("plugins").join("olem"),
        dry_run,
    )
}

pub fn uninstall_agy_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_agy_core(paths.agy_config_dir.join("plugins").join("olem"), dry_run)
}

pub fn parse_dsh_profile(name: &str) -> std::result::Result<String, String> {
    if Path::new(name).file_name() == Some(std::ffi::OsStr::new(name)) {
        Ok(name.to_owned())
    } else {
        Err(format!(
            "invalid DSH profile '{name}': expected a single profile name such as desktop"
        ))
    }
}

fn dsh_profile_file(home: &Path, name: &str) -> Result<ConfigFile> {
    let name = parse_dsh_profile(name).map_err(anyhow::Error::msg)?;
    ConfigFile::read(home.join("profiles").join(name).join("cordis.patch.yml"))
}

fn detected_dsh_profiles(root: &Path) -> Vec<String> {
    discover_dsh_profiles(root, None).unwrap_or_else(|err| {
        eprintln!("[olem] stage=detect_dsh_profiles {err:#}");
        Vec::new()
    })
}

fn dsh_profile_name(name: &std::ffi::OsStr) -> Option<&str> {
    name.to_str()
        .filter(|name| !name.starts_with('.') && *name != "node_modules")
}

fn discover_dsh_profiles(profiles_root: &Path, explicit: Option<&str>) -> Result<Vec<String>> {
    if let Some(name) = explicit {
        return Ok(vec![name.to_owned()]);
    }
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
    let (cmd, root_arg, mut plan) = workspace_install(opts, "dsh");
    let patch_content = format!(
        "# DeepSeek Harness (dsh) overlay managed by Olem (`dsh <profile> --patch .dsh/olem.patch.yml`).\n{}\n",
        dsh_managed_yaml_block(&cmd, Some(&root_arg), opts.mode)
    );
    plan.write(
        ConfigFile::read(dsh_dir.join("olem.patch.yml"))?,
        patch_content,
        format!(
            "write .dsh/olem.patch.yml (--host dsh --mode {})",
            opts.mode.as_str()
        ),
    )?;
    plan.save_dsh_settings(&dsh_dir, &opts.target_dir, opts.policy)?;
    if let Some((home, name)) = profile {
        plan.write_dsh_profile(home, name, &cmd, Some(&opts.repo_root))?;
    }
    plan.finish()
}

impl HostPlan {
    fn save_dsh_settings(&mut self, dir: &Path, rules: &Path, policy: InstallPolicy) -> Result<()> {
        self.save_installation(dir, policy)?;
        self.save_skill(dir, policy.rules)?;
        self.remove_rules(rules.join("AGENTS.md"), None)
    }

    fn write_dsh_profile(
        &mut self,
        home: &Path,
        name: &str,
        cmd: &str,
        root: Option<&Path>,
    ) -> Result<()> {
        let file = dsh_profile_file(home, name)?;
        let root = root.map(Path::to_string_lossy);
        let block = dsh_managed_yaml_block(cmd, root.as_deref(), self.report.mode);
        let updated = file.marked(PROFILE_MARKERS)?.upsert(&block);
        let action = if root.is_some() {
            format!("upsert OLEM_MANAGED block in DSH profile '{name}' cordis.patch.yml")
        } else {
            format!("upsert OLEM_MANAGED block in global DSH profile '{name}'")
        };
        self.write(file, updated, action)
    }

    fn remove_dsh_profile(&mut self, home: &Path, name: &str, stray: bool) -> Result<()> {
        let file = dsh_profile_file(home, name)?;
        if !file.exists() {
            return Ok(());
        }
        let current = file.marked(PROFILE_MARKERS)?;
        let stripped = current.remove();
        if stray && strip_yaml_placeholder(&stripped).trim().is_empty() {
            self.remove_with_backup(
                file,
                "remove stray Olem-created node_modules/cordis.patch.yml",
            )?;
        } else if !current.body.is_empty() {
            let action = if stray {
                "remove Olem block from node_modules/cordis.patch.yml".to_owned()
            } else {
                format!("remove OLEM_MANAGED block from DSH profile '{name}' cordis.patch.yml")
            };
            self.write(file, stripped, action)?;
        }
        Ok(())
    }

    fn remove_dsh_settings(&mut self, dir: &Path, rules: &Path, action: &str) -> Result<()> {
        self.remove_skill(dir.join("skills/olem"), false)?;
        self.remove_rules(rules.join("AGENTS.md"), Some(action))?;
        self.remove_installation(dir)
    }
}

pub fn uninstall_dsh_workspace(
    target_dir: &Path,
    profile: Option<(&Path, &str)>,
    dry_run: bool,
) -> Result<InstallReport> {
    let dir = target_dir.join(".dsh");
    let mut plan = HostPlan::new("dsh", OlemMode::Full, dry_run);
    plan.remove_with_backup(
        ConfigFile::read(dir.join("olem.patch.yml"))?,
        "remove .dsh/olem.patch.yml",
    )?;
    plan.remove_dsh_settings(&dir, target_dir, "remove OLEM_MANAGED block from AGENTS.md")?;
    if let Some((home, name)) = profile {
        plan.remove_dsh_profile(home, name, false)?;
    }
    plan.finish()
}

pub fn install_dsh_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    explicit_profile: Option<&str>,
    dry_run: bool,
) -> Result<InstallReport> {
    GlobalSetup::prepare(paths, olem_binary, dry_run)?.install(
        HostKind::Dsh,
        mode,
        policy,
        explicit_profile,
    )
}

fn install_dsh_profiles(
    paths: &GlobalHostPaths,
    cmd: &str,
    policy: InstallPolicy,
    explicit_profile: Option<&str>,
    mut plan: HostPlan,
) -> Result<InstallReport> {
    let home = &paths.dsh_dir;
    let mut targets = discover_dsh_profiles(&home.join("profiles"), explicit_profile)?;
    if targets.is_empty() {
        targets = vec!["desktop".into(), "web".into()];
    }
    for name in targets {
        plan.write_dsh_profile(home, &name, cmd, None)?;
    }
    plan.save_dsh_settings(home, home, policy)?;
    plan.finish()
}

pub fn uninstall_dsh_global(
    paths: &GlobalHostPaths,
    explicit_profile: Option<&str>,
    dry_run: bool,
) -> Result<InstallReport> {
    let home = &paths.dsh_dir;
    let mut plan = HostPlan::new("dsh", OlemMode::Full, dry_run);
    let profiles = home.join("profiles");
    for name in discover_dsh_profiles(&profiles, explicit_profile)? {
        plan.remove_dsh_profile(home, &name, false)?;
    }
    if explicit_profile.is_none() {
        plan.remove_dsh_profile(home, "node_modules", true)?;
    }
    plan.remove_dsh_settings(
        home,
        home,
        "remove OLEM_MANAGED block from global ~/.dsh/AGENTS.md",
    )?;
    plan.finish()
}

pub fn is_managed_pi_extension(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .is_some_and(|s| s.starts_with(PI_EXTENSION_MARKER))
}

fn install_pi_core(
    dir: &Path,
    olem_cmd: &str,
    fixed_root: Option<&str>,
    policy: InstallPolicy,
    mut plan: HostPlan,
) -> Result<InstallReport> {
    let mode = plan.report.mode;
    let mcp_path = dir.join("mcp.json");
    let rules_path = dir.join(if fixed_root.is_some() {
        "APPEND_SYSTEM.md"
    } else {
        "AGENTS.md"
    });
    let ext_path = dir.join("extensions").join(PI_EXTENSION_FILENAME);
    plan.save_installation(dir, policy)?;
    plan.remove_rules(rules_path, None)?;
    let mcp_args = mcp_args(&plan.report.host, fixed_root, mode);
    let ext_file = ConfigFile::read(ext_path)?;
    let extension = ext_file.text()?;
    let unmanaged = extension.is_some_and(|text| !text.starts_with(PI_EXTENSION_MARKER));
    let mcp_file = ConfigFile::read(mcp_path)?;
    let mut root_obj = read_json_object_or_empty(&mcp_file)?;
    let servers = json_child(&mut root_obj, "mcpServers", &mcp_file.path)?;
    let server = json!({"command":olem_cmd,"args":mcp_args,"exposure":"direct","enabled":true,"description":PI_SERVER_DESCRIPTION});
    let custom = servers
        .get("olem")
        .is_some_and(|s| !managed_pi_server(s, extension));
    if custom {
        plan.report.warnings.push("Preserved custom mcpServers.olem. Pi prioritizes it over the extension, so session binding requires matching IDs.".into());
    }
    let session_server = !custom && !unmanaged;
    let entry = if fixed_root.is_some() {
        GlobalHostPaths::from_env().and_then(|paths| {
            // A static global registration also takes priority inside the project.
            let session_server =
                session_server && json_olem_server(&paths.pi_agent_dir.join("mcp.json")).is_none();
            pi::mcp_issue(&paths.pi_agent_dir, Some(dir), session_server)
        })
    } else {
        pi::mcp_issue(dir, None, session_server)
    };
    match entry {
        Ok(Some(issue)) => plan.report.warnings.push(issue.advice().into()),
        Ok(None) => {}
        Err(error) => plan
            .report
            .warnings
            .push(format!("Cannot inspect Pi MCP settings: {error:#}")),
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
        plan.write_json(
            mcp_file,
            &root_obj,
            if unmanaged {
                "configure standalone Olem MCP"
            } else {
                "retire static Olem MCP registration"
            },
        )?;
    }
    if unmanaged {
        plan.report.warnings.push(format!(
            "Preserved unmanaged Pi extension {}. Only static MCP configuration is available.",
            ext_file.path.display()
        ));
    } else {
        if !policy.rewrite {
            plan.report.warnings.push("Olem Bash rewriting is disabled. Native output, including .env reads, is not automatically redacted.".into());
        }
        let content = pi_hook_extension_ts(&server, fixed_root, mode, policy);
        plan.write(
            ext_file,
            content,
            "register Pi MCP per session and install lifecycle hooks",
        )?;
    }
    plan.finish()
}

fn uninstall_pi_core(dir: &Path, global: bool, dry_run: bool) -> Result<InstallReport> {
    let mut plan = HostPlan::new("pi", OlemMode::Full, dry_run);
    let file = ConfigFile::read(dir.join("extensions").join(PI_EXTENSION_FILENAME))?;
    let extension = file.text()?;
    plan.remove_server(dir.join("mcp.json"), |entry| {
        managed_pi_server(entry, extension)
    })?;
    let (rules, action) = if global {
        (
            "AGENTS.md",
            "remove OLEM_MANAGED block from global ~/.pi/agent/AGENTS.md",
        )
    } else {
        (
            "APPEND_SYSTEM.md",
            "remove OLEM_MANAGED block from .pi/APPEND_SYSTEM.md",
        )
    };
    plan.remove_rules(dir.join(rules), Some(action))?;
    if extension.is_some_and(|text| text.starts_with(PI_EXTENSION_MARKER)) {
        plan.remove(file, "remove Pi Olem lifecycle hook extension (olem.ts)");
    }
    plan.remove_installation(dir)?;
    if !global {
        plan.prune.extend([dir.join("extensions"), dir.to_owned()]);
    }
    plan.finish()
}

pub fn install_pi(opts: &InstallOptions) -> Result<InstallReport> {
    let (cmd, root, mut result) = workspace_install(opts, "pi");
    result.report.warnings.push(
        "Pi gates project-local .pi/extensions/ behind Project Trust; approve this folder in Pi (or launch with `pi -a`) so workspace Olem integration loads."
            .to_string(),
    );
    install_pi_core(
        &opts.target_dir.join(".pi"),
        &cmd,
        Some(&root),
        opts.policy,
        result,
    )
}

pub fn uninstall_pi(target_dir: &Path, dry_run: bool) -> Result<InstallReport> {
    uninstall_pi_core(&target_dir.join(".pi"), false, dry_run)
}

pub fn install_pi_global(
    paths: &GlobalHostPaths,
    olem_binary: &Path,
    mode: OlemMode,
    policy: InstallPolicy,
    dry_run: bool,
) -> Result<InstallReport> {
    GlobalSetup::prepare(paths, olem_binary, dry_run)?.install(HostKind::Pi, mode, policy, None)
}

pub fn uninstall_pi_global(paths: &GlobalHostPaths, dry_run: bool) -> Result<InstallReport> {
    uninstall_pi_core(&paths.pi_agent_dir, true, dry_run)
}

fn format_signal_path(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rel) if rel.as_os_str().is_empty() => "~".into(),
        Ok(rel) => format!("~/{}", rel.to_string_lossy().replace('\\', "/")),
        Err(_) => path.display().to_string(),
    }
}

pub fn json_olem_server(path: &Path) -> Option<Value> {
    let mut config: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    Some(config.pointer_mut("/mcpServers/olem")?.take())
}

pub fn has_agy_plugin(dir: &Path) -> bool {
    dir.join("plugin.json").is_file() && json_olem_server(&dir.join("mcp_config.json")).is_some()
}

pub fn has_dsh_patch(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.contains("mcp-olem"))
}

fn read_managed_meta(path: &Path, host: Option<&str>) -> (Option<String>, Option<String>) {
    let Ok(text) = fs::read_to_string(path) else {
        return (None, None);
    };
    match managed_heading(&text) {
        Some(h) if host.is_none_or(|id| policy::owns_heading(h, id)) => {
            (heading_version(h), heading_mode(h))
        }
        _ => (None, None),
    }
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
        read_managed_meta(rules_path, Some(id))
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
        #[cfg(windows)]
        if s.is_empty()
            && let Some(path) = windows::application(&paths.home_dir, bin).or_else(|| {
                let dirs = windows::command_dirs(&paths.home_dir, bin);
                find_executable_in_dirs(dirs, bin, |_| true)
            })
        {
            s.push(format_signal_path(&path, &paths.home_dir));
        }
        s
    };

    let agy_root = paths
        .agy_config_dir
        .parent()
        .unwrap_or(&paths.agy_config_dir);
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
    let mut hosts = Vec::new();
    for (id, display_name) in HOSTS {
        let dir = paths.config_dir(id);
        let signals = match id {
            "agy" => std::mem::take(&mut agy_signals),
            "claude" => collect_signals(&[&dir, &paths.claude_json_path], id),
            _ => collect_signals(&[&dir], id),
        };
        let configured = match id {
            "agy" => has_agy_plugin(&dir),
            "claude" => json_olem_server(&paths.claude_json_path).is_some(),
            "codex" => codex_config_has_olem(&dir.join("config.toml")),
            "dsh" => {
                let profiles = dir.join("profiles");
                detected_dsh_profiles(&profiles)
                    .into_iter()
                    .any(|name| has_dsh_patch(&profiles.join(name).join("cordis.patch.yml")))
            }
            "pi" => {
                json_olem_server(&dir.join("mcp.json")).is_some()
                    || is_managed_pi_extension(&dir.join("extensions/olem.ts"))
            }
            _ => unreachable!(),
        };
        let rules = dir.join(match id {
            "agy" => "rules/AGENTS.md",
            "claude" => "CLAUDE.md",
            _ => "AGENTS.md",
        });
        let mut info = build_host_info(
            id,
            display_name,
            !signals.is_empty() || configured,
            configured,
            &rules,
            signals,
        );
        policy::apply_installation_metadata(&mut info, &dir, &paths.claude_json_path, true);
        hosts.push(info);
    }
    hosts
}

const HOSTS: [(&str, &str); 5] = [
    ("agy", "Google Antigravity"),
    ("claude", "Claude Code"),
    ("codex", "Codex CLI"),
    ("dsh", "DeepSeek Harness (dsh)"),
    ("pi", "Pi Coding Agent"),
];

pub fn detect_workspace_host_statuses(ws: &Path) -> Vec<DetectedHostInfo> {
    let claude_json = ws.join(".mcp.json");
    let mut hosts = Vec::new();
    for (id, display_name) in HOSTS {
        let dir = workspace_config_dir(ws, id);
        let mut signals = Vec::new();
        let mut signal = |present: bool, path: &str| {
            if present {
                signals.push(path.to_owned());
            }
            present
        };
        let (configured, rules) = match id {
            "agy" => (
                signal(has_agy_plugin(&dir), ".agents/plugins/olem"),
                dir.join("rules/AGENTS.md"),
            ),
            "claude" => {
                let mcp = signal(json_olem_server(&claude_json).is_some(), ".mcp.json");
                let (version, mode) = read_managed_meta(&ws.join("CLAUDE.md"), None);
                let rules = signal(version.is_some(), "CLAUDE.md");
                let configured = mcp || rules;
                let mut info = DetectedHostInfo {
                    id,
                    display_name,
                    configured,
                    detected: configured || dir.exists(),
                    configured_version: version,
                    configured_mode: mode,
                    signals,
                };
                policy::apply_installation_metadata(&mut info, &dir, &claude_json, false);
                hosts.push(info);
                continue;
            }
            "codex" => {
                let mcp = signal(
                    codex_config_has_olem(&dir.join("config.toml")),
                    ".codex/config.toml",
                );
                (
                    mcp || ws.join(".agents/skills/olem").exists(),
                    ws.join("AGENTS.md"),
                )
            }
            "dsh" => {
                let patch = dir.join("olem.patch.yml");
                signal(patch.is_file(), ".dsh/olem.patch.yml");
                (
                    has_dsh_patch(&patch) || dir.join("skills/olem").exists(),
                    ws.join("AGENTS.md"),
                )
            }
            "pi" => {
                let mcp = signal(
                    json_olem_server(&dir.join("mcp.json")).is_some(),
                    ".pi/mcp.json",
                );
                let extension = signal(
                    is_managed_pi_extension(&dir.join("extensions/olem.ts")),
                    ".pi/extensions/olem.ts",
                );
                (mcp || extension, dir.join("APPEND_SYSTEM.md"))
            }
            _ => unreachable!(),
        };
        let detected = configured
            || if id == "agy" {
                ws.join(".agents").exists()
            } else {
                dir.exists()
            };
        let mut info = build_host_info(id, display_name, detected, configured, &rules, signals);
        policy::apply_installation_metadata(&mut info, &dir, &claude_json, false);
        hosts.push(info);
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

        for mode in [OlemMode::Lite, OlemMode::Full] {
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
            assert!(repo_md.contains("Call Olem directly"));
            assert!(repo_md.contains("JS only if"));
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
    fn managed_headings_report_canonical_modes() {
        for (saved, expected) in [
            ("lite", Some("lite")),
            ("full", Some("full")),
            ("ultra", Some("full")),
            ("other", None),
        ] {
            let block = format!(
                "{CLAUDE_BLOCK_START}\n## Olem (Codex, mode={saved}, v0.1.12)\n{CLAUDE_BLOCK_END}\n"
            );
            assert_eq!(extract_managed_block_mode(&block).as_deref(), expected);
        }
    }

    #[test]
    fn verification_guidance_keeps_local_execution_explicit_across_hosts() {
        for (host, _) in HOSTS {
            for policy in [RulePolicy::Prefer, RulePolicy::Strict] {
                let lite = workflow(host, OlemMode::Lite, policy, false);
                assert!(
                    !lite.contains("olem_exec"),
                    "{host} {policy:?} lite mode leaked olem_exec: {lite}"
                );
                let text = workflow(host, OlemMode::Full, policy, false);
                for hint in [
                    "rules:true",
                    "Do not repeat rule commands in `commands`",
                    "Snapshot by default",
                    "Avoid PowerShell/Bash",
                    "olem_exec",
                    "requires_files",
                    "requires_env",
                    "local retry",
                    "needs approval",
                ] {
                    assert!(text.contains(hint), "{host} {policy:?} lacks {hint}");
                }
                assert!(!text.contains("denial -> native"));
            }
            let codex_strict = workflow("codex", OlemMode::Full, RulePolicy::Strict, false);
            assert!(codex_strict.contains("Isolated snapshot command"));
            assert!(!codex_strict.contains("Live-worktree command"));
            assert!(workflow(host, OlemMode::Lite, RulePolicy::Off, true).is_empty());
        }
        for is_dsh in [true, false] {
            let skill = skill_md(OlemMode::Lite, is_dsh);
            assert!(skill.contains(VERIFY_GUIDANCE));
            assert!(skill.contains("olem verify --root . --cmd"));
            assert!(!skill.contains("olem exec --root . -- cargo test"));
        }
    }

    #[test]
    fn all_host_managed_rules_avoid_backticked_enum_bitwise_or() {
        for mode in [OlemMode::Lite, OlemMode::Full] {
            for is_global in [false, true] {
                for (host_label, _) in HOSTS {
                    let md = workflow(host_label, mode, RulePolicy::Strict, is_global);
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
        assert!(!is_ephemeral_exec_path(Path::new("/opt/homebrew/bin/olem")));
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

        let existing = r"C:\other;%LOCALAPPDATA%\olem\bin;%USERPROFILE%\.cargo\bin";
        let prioritized = prioritize_path_entry(Some(existing), target, &lookup).unwrap();
        assert_eq!(
            prioritized,
            format!(r"{target};C:\other;%USERPROFILE%\.cargo\bin")
        );
        assert_eq!(
            prioritize_path_entry(Some(&prioritized), target, &lookup),
            None
        );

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
            prepend_windows_path_entry(Some(r"%LOCALAPPDATA%\olem\bin;C:\tools"), target, &lookup),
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
    fn rejected_staged_update_keeps_the_installed_binary_and_removes_only_its_copy() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("olem");
        let archive = dir.path().join("download");
        fs::write(&target, b"installed").unwrap();
        fs::write(&archive, b"bad release").unwrap();
        let result = install_checked_binary(&archive, &target, |copy| -> Result<()> {
            assert_eq!(fs::read(copy)?, b"bad release");
            assert_eq!(fs::read(&target)?, b"installed");
            anyhow::bail!("unexpected release version")
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unexpected release version")
        );
        assert_eq!(fs::read(target).unwrap(), b"installed");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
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

        let bin = gpaths
            .bin_install_dir
            .join(if cfg!(windows) { "olem.exe" } else { "olem" });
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
        fs::write(
            &global_ext,
            "// custom user extension\nexport default () => {};\n",
        )
        .unwrap();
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
            ws_rep.warnings.iter().any(|w| w.contains("Project Trust")),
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
