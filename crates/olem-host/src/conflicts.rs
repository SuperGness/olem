use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::installer::GlobalHostPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictSeverity {
    HardConflict,
    SoftOverlap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedConflict {
    pub host: &'static str,
    pub scope: &'static str,
    pub plugin_id: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
    pub severity: ConflictSeverity,
    pub config_path: PathBuf,
    pub kind: &'static str,
    pub estimated_turn1_tokens: usize,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConflictDisableAction {
    pub host: &'static str,
    pub plugin_id: &'static str,
    pub config_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<PathBuf>,
    pub action: String,
    pub applied: bool,
}

struct Fingerprint {
    plugin_id: &'static str,
    severity: ConflictSeverity,
    estimated_tokens: usize,
    key_matches: &'static [&'static str],
    cmd_substrings: &'static [&'static str],
    reason: &'static str,
    language_conditional: bool,
}

const ALLOWLIST_KEYS: &[&str] = &[
    "olem",
    "context-search",
    "context_search",
    "memory",
    "claude-mem",
    "browse",
    "playwright",
    "chrome-devtools",
    "chrome_devtools",
    "cua-driver",
    "cua_driver",
    "create-image",
    "create_image",
    "figma",
    "canva",
    "context7",
    "github",
    "gitlab",
    "linear",
    "notion",
    "supabase",
    "postgres",
    "postgresql",
    "sqlite",
    "cloudflare",
    "vercel",
    "stripe",
    "zapier",
    "n8n",
    "gdrive",
    "gdocs",
    "gsheets",
    "android-cli",
    "gemini-api",
    "mumo",
];

const FINGERPRINTS: &[Fingerprint] = &[
    Fingerprint {
        plugin_id: "agy-fast",
        severity: ConflictSeverity::HardConflict,
        estimated_tokens: 4_100,
        key_matches: &["agy-fast", "agy_fast", "agy-fast_fast"],
        cmd_substrings: &["agy-fast", "agy_fast"],
        reason: "overlapping batch search/outline/edit/check tools and SessionStart snapshot",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "fastctx",
        severity: ConflictSeverity::HardConflict,
        estimated_tokens: 2_800,
        key_matches: &["fastctx"],
        cmd_substrings: &["fastctx"],
        reason: "overlapping local repo read/grep/glob/replace/run MCP layer",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "codegraph",
        severity: ConflictSeverity::HardConflict,
        estimated_tokens: 2_200,
        key_matches: &["codegraph"],
        cmd_substrings: &["codegraph"],
        reason: "overlapping AST call-graph explorer with competing always-first routing rules",
        language_conditional: true,
    },
    Fingerprint {
        plugin_id: "serena",
        severity: ConflictSeverity::HardConflict,
        estimated_tokens: 7_500,
        key_matches: &["serena"],
        cmd_substrings: &["serena"],
        reason: "heavy LSP symbol search/edit MCP (15-20+ tools) competing with olem_explore/apply",
        language_conditional: true,
    },
    Fingerprint {
        plugin_id: "ast-grep-mcp",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 1_400,
        key_matches: &["ast-grep", "ast_grep", "ast-grep-mcp"],
        cmd_substrings: &["ast-grep-mcp", "ast_grep_mcp"],
        reason: "ast-grep search is already built into olem_explore(kind:\"ast\")",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "probe",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 1_600,
        key_matches: &["probe", "probe-mcp"],
        cmd_substrings: &["@buger/probe", "probe-mcp", "probe_mcp"],
        reason: "local Tree-sitter code search overlaps with olem_explore",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "gitnexus",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 2_000,
        key_matches: &["gitnexus"],
        cmd_substrings: &["gitnexus"],
        reason: "local call-graph index overlaps with olem_impact",
        language_conditional: true,
    },
    Fingerprint {
        plugin_id: "code-index-mcp",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 1_800,
        key_matches: &["code-index", "code-index-mcp", "code_index"],
        cmd_substrings: &["code-index-mcp", "code_index_mcp"],
        reason: "local symbol index overlaps with olem_explore/olem_impact",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "mcp-language-server",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 2_400,
        key_matches: &["mcp-language-server", "language-server"],
        cmd_substrings: &["mcp-language-server"],
        reason: "LSP symbol navigation overlaps with olem_impact",
        language_conditional: true,
    },
    Fingerprint {
        plugin_id: "repomix",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 1_500,
        key_matches: &["repomix"],
        cmd_substrings: &["repomix"],
        reason: "whole-repo packing bypasses Olem bounded slicing and session read dedup",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "server-filesystem",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 3_200,
        key_matches: &["filesystem", "server-filesystem"],
        cmd_substrings: &["server-filesystem", "mcp-server-filesystem"],
        reason: "raw filesystem MCP tools duplicate olem_explore/olem_apply and bypass AST/secret firewall",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "desktop-commander",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 4_500,
        key_matches: &["desktop-commander", "desktop_commander"],
        cmd_substrings: &["desktop-commander", "desktop_commander"],
        reason: "raw local file/edit/shell MCP tools overlap with Olem and add heavy schema overhead",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "mcp-text-editor",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 1_800,
        key_matches: &["text-editor", "mcp-text-editor", "mcp-server-commands"],
        cmd_substrings: &["mcp-text-editor", "mcp-server-commands"],
        reason: "raw block editor/command wrapper overlaps with olem_apply and olem_verify",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "mcp-server-git",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 1_600,
        key_matches: &["mcp-server-git"],
        cmd_substrings: &[
            "@modelcontextprotocol/server-git",
            "mcp-server-git",
            "mcp_server_git",
        ],
        reason: "read-only git queries are covered by olem_explore(kind:\"git\") and olem_impact co-change",
        language_conditional: false,
    },
    Fingerprint {
        plugin_id: "claude-context",
        severity: ConflictSeverity::SoftOverlap,
        estimated_tokens: 2_000,
        key_matches: &["claude-context", "claude_context"],
        cmd_substrings: &["claude-context", "claude_context"],
        reason: "local repo vector RAG watcher returns unversioned chunks without Olem rev/dedup",
        language_conditional: false,
    },
];

fn is_allowlisted(server_key: &str, cmd_text: &str) -> bool {
    let key_low = server_key.trim().to_ascii_lowercase();
    if ALLOWLIST_KEYS.iter().any(|&a| {
        key_low == a
            || key_low.starts_with(&format!("{a}-"))
            || key_low.starts_with(&format!("{a}_"))
    }) {
        return true;
    }
    let cmd_low = cmd_text.to_ascii_lowercase();
    key_low == "git" && (cmd_low.contains("github") || cmd_low.contains("gitlab"))
}

fn match_fingerprint(server_key: &str, cmd_text: &str) -> Option<&'static Fingerprint> {
    if is_allowlisted(server_key, cmd_text) {
        return None;
    }
    let key_low = server_key.trim().to_ascii_lowercase();
    let cmd_low = cmd_text.to_ascii_lowercase();
    for fp in FINGERPRINTS {
        let key_hit = fp.key_matches.iter().any(|&k| {
            key_low == k
                || key_low.starts_with(&format!("{k}_"))
                || key_low.starts_with(&format!("{k}-"))
        });
        let cmd_hit = fp.cmd_substrings.iter().any(|&sub| cmd_low.contains(sub));
        if key_hit || cmd_hit {
            return Some(fp);
        }
    }
    None
}

fn repo_primarily_non_builtin_lang(ws: &Path) -> bool {
    let mut builtin = 0usize;
    let mut non_builtin = 0usize;
    let Ok(rd) = fs::read_dir(ws) else {
        return false;
    };
    let mut stack: Vec<(PathBuf, usize)> = rd.flatten().map(|e| (e.path(), 0usize)).collect();
    let mut visited = 0usize;
    while let Some((path, depth)) = stack.pop() {
        if visited >= 200 {
            break;
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.')
            || olem_proto::is_vcs_metadata_dir_name(name)
            || olem_proto::is_unambiguous_noise_dir_name(name)
            || matches!(
                name,
                "target" | "node_modules" | "dist" | "build" | "vendor"
            )
            || (path.is_dir() && olem_proto::has_cachedir_tag(&path))
        {
            continue;
        }
        if path.is_dir() {
            if depth < 2
                && let Ok(sub) = fs::read_dir(&path)
            {
                for e in sub.flatten().take(40) {
                    stack.push((e.path(), depth + 1));
                }
            }
            continue;
        }
        visited += 1;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        match ext.as_deref() {
            Some(
                "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "java" | "c" | "cc" | "cpp"
                | "h" | "hpp" | "gd" | "php" | "phtml",
            ) => {
                builtin += 1;
            }
            Some("cs" | "kt" | "kts" | "swift" | "rb" | "ex" | "exs" | "scala" | "dart") => {
                non_builtin += 1;
            }
            _ => {}
        }
    }
    non_builtin >= 3 && non_builtin > builtin * 2
}

fn format_summary(fp: &Fingerprint, non_builtin_repo: bool) -> String {
    let mut s = format!("{} (~{} Turn-1 tokens)", fp.reason, fp.estimated_tokens);
    if fp.language_conditional && non_builtin_repo {
        s.push_str(" [non-builtin language repo: keep per-project if needed, but remove global always-first rule]");
    }
    s
}

fn extract_json_cmd_text(entry: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(c) = entry.get("command").and_then(Value::as_str) {
        parts.push(c.to_string());
    }
    if let Some(arr) = entry.get("args").and_then(Value::as_array) {
        for a in arr {
            if let Some(s) = a.as_str() {
                parts.push(s.to_string());
            }
        }
    }
    if let Some(u) = entry.get("url").and_then(Value::as_str) {
        parts.push(u.to_string());
    }
    parts.join(" ")
}

fn scan_json_mcp_servers(
    path: &Path,
    host: &'static str,
    scope: &'static str,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let Some(servers) = val.get("mcpServers").and_then(Value::as_object) else {
        return;
    };
    for (key, entry) in servers {
        if entry.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        push_json_server_conflict(key, entry, path, host, scope, non_builtin_repo, out);
    }
}

fn push_json_server_conflict(
    key: &str,
    entry: &Value,
    path: &Path,
    host: &'static str,
    scope: &'static str,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let cmd_text = extract_json_cmd_text(entry);
    if let Some(fp) = match_fingerprint(key, &cmd_text) {
        out.push(DetectedConflict {
            host,
            scope,
            plugin_id: fp.plugin_id,
            server_key: Some(key.to_string()),
            severity: fp.severity,
            config_path: path.to_path_buf(),
            kind: "mcp_server",
            estimated_turn1_tokens: fp.estimated_tokens,
            summary: format_summary(fp, non_builtin_repo),
        });
    }
}

fn read_mcp_servers(path: &Path) -> Map<String, Value> {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("mcpServers")?.as_object().cloned())
        .unwrap_or_default()
}

/// Pi merges `~/.pi/agent/mcp.json` with the project `.pi/mcp.json`: a project entry with a
/// `command`/`url`/`type` replaces the same-named user entry, while an entry without them only
/// overrides `enabled`/`exposure` (e.g. `{"enabled": false}` masks a user server for this
/// project). Only servers that are effectively active are reported, each against the file that
/// actually defines them, so disabling a conflict can never re-enable a masked server.
fn scan_pi_mcp_servers(
    global_path: &Path,
    ws_path: &Path,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let is_definition = |e: &Value| {
        ["command", "url", "type"]
            .iter()
            .any(|k| e.get(*k).is_some())
    };
    let is_enabled = |e: &Value| e.get("enabled").and_then(Value::as_bool) != Some(false);
    let global = read_mcp_servers(global_path);
    let project = read_mcp_servers(ws_path);
    for (key, entry) in &global {
        let effective_enabled = match project.get(key) {
            Some(p) if is_definition(p) => continue,
            Some(p) if p.get("enabled").is_some() => is_enabled(p),
            _ => is_enabled(entry),
        };
        if effective_enabled {
            push_json_server_conflict(
                key,
                entry,
                global_path,
                "pi",
                "global",
                non_builtin_repo,
                out,
            );
        }
    }
    for (key, entry) in &project {
        if is_definition(entry) && is_enabled(entry) {
            push_json_server_conflict(
                key,
                entry,
                ws_path,
                "pi",
                "workspace",
                non_builtin_repo,
                out,
            );
        }
    }
}

fn scan_codex_toml_servers(
    path: &Path,
    scope: &'static str,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return;
    };
    let Some(table) = doc.get("mcp_servers").and_then(|v| v.as_table_like()) else {
        return;
    };
    for (key, item) in table.iter() {
        if item
            .as_table_like()
            .and_then(|t| t.get("enabled"))
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            continue;
        }
        let mut parts = Vec::new();
        if let Some(tbl) = item.as_table_like() {
            if let Some(c) = tbl.get("command").and_then(|v| v.as_str()) {
                parts.push(c.to_string());
            }
            if let Some(arr) = tbl.get("args").and_then(|v| v.as_array()) {
                for a in arr.iter() {
                    if let Some(s) = a.as_str() {
                        parts.push(s.to_string());
                    }
                }
            }
        }
        let cmd_text = parts.join(" ");
        if let Some(fp) = match_fingerprint(key, &cmd_text) {
            out.push(DetectedConflict {
                host: "codex",
                scope,
                plugin_id: fp.plugin_id,
                server_key: Some(key.to_string()),
                severity: fp.severity,
                config_path: path.to_path_buf(),
                kind: "mcp_server",
                estimated_turn1_tokens: fp.estimated_tokens,
                summary: format_summary(fp, non_builtin_repo),
            });
        }
    }
}

fn scan_agy_plugins_dir(
    plugins_dir: &Path,
    scope: &'static str,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let Ok(entries) = fs::read_dir(plugins_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if dir_name.starts_with('.')
            || dir_name.eq_ignore_ascii_case("olem")
            || dir_name.ends_with(".olem-disabled")
        {
            continue;
        }
        let manifest = dir.join("plugin.json");
        if !manifest.is_file() {
            continue;
        }
        let mut cmd_hint = dir_name.clone();
        if let Ok(mcp_raw) = fs::read_to_string(dir.join("mcp_config.json")) {
            cmd_hint.push(' ');
            cmd_hint.push_str(&mcp_raw);
        }
        if let Some(fp) = match_fingerprint(&dir_name, &cmd_hint) {
            out.push(DetectedConflict {
                host: "agy",
                scope,
                plugin_id: fp.plugin_id,
                server_key: Some(dir_name),
                severity: fp.severity,
                config_path: dir,
                kind: "agy_plugin",
                estimated_turn1_tokens: fp.estimated_tokens,
                summary: format_summary(fp, non_builtin_repo),
            });
        }
    }
}

fn command_mentions_rtk(cmd: &str) -> bool {
    let low = cmd.to_ascii_lowercase();
    low.split_whitespace().any(|tok| {
        let base = Path::new(tok.trim_matches(['"', '\'']))
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(tok);
        matches!(base, "rtk" | "rtk.exe")
    })
}

fn scan_claude_settings_hooks(path: &Path, scope: &'static str, out: &mut Vec<DetectedConflict>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let Some(pre_hooks) = val
        .get("hooks")
        .and_then(|h| h.get("PreToolUse"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let mut found_rtk = false;
    for group in pre_hooks {
        if let Some(inner) = group.get("hooks").and_then(Value::as_array) {
            for h in inner {
                if let Some(cmd) = h.get("command").and_then(Value::as_str)
                    && command_mentions_rtk(cmd)
                {
                    found_rtk = true;
                }
            }
        } else if let Some(cmd) = group.get("command").and_then(Value::as_str)
            && command_mentions_rtk(cmd)
        {
            found_rtk = true;
        }
    }
    if found_rtk {
        out.push(DetectedConflict {
            host: "claude",
            scope,
            plugin_id: "rtk",
            server_key: None,
            severity: ConflictSeverity::HardConflict,
            config_path: path.to_path_buf(),
            kind: "hook",
            estimated_turn1_tokens: 900,
            summary: "PreToolUse(Bash) hook competes with Olem's Bash->olem exec rewrite (~900 Turn-1 tokens)".to_string(),
        });
    }
}

fn scan_managed_rule_file(
    path: &Path,
    host: &'static str,
    scope: &'static str,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    if raw.contains("<!-- CODEGRAPH_START -->") && raw.contains("<!-- CODEGRAPH_END -->") {
        let mut summary =
            "managed rule forces codegraph_explore before Olem tools (~350 Turn-1 tokens)"
                .to_string();
        if non_builtin_repo {
            summary.push_str(" [non-builtin language repo: remove global always-first rule to avoid routing clash]");
        }
        out.push(DetectedConflict {
            host,
            scope,
            plugin_id: "codegraph",
            server_key: None,
            severity: ConflictSeverity::HardConflict,
            config_path: path.to_path_buf(),
            kind: "managed_rule",
            estimated_turn1_tokens: 350,
            summary,
        });
    }
    if raw.contains("@RTK.md") || raw.contains("<!-- RTK_START -->") {
        out.push(DetectedConflict {
            host,
            scope,
            plugin_id: "rtk",
            server_key: None,
            severity: ConflictSeverity::HardConflict,
            config_path: path.to_path_buf(),
            kind: "managed_rule",
            estimated_turn1_tokens: 450,
            summary: "rule instructs routing Bash commands through rtk instead of Olem (~450 Turn-1 tokens)".to_string(),
        });
    }
}

fn scan_dsh_yaml_patch(
    path: &Path,
    scope: &'static str,
    non_builtin_repo: bool,
    out: &mut Vec<DetectedConflict>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((raw_key, rest)) = trimmed.split_once(':') {
            let key = raw_key.trim().trim_matches(['"', '\'']);
            if let Some(fp) = match_fingerprint(key, rest) {
                out.push(DetectedConflict {
                    host: "dsh",
                    scope,
                    plugin_id: fp.plugin_id,
                    server_key: Some(key.to_string()),
                    severity: fp.severity,
                    config_path: path.to_path_buf(),
                    kind: "mcp_server",
                    estimated_turn1_tokens: fp.estimated_tokens,
                    summary: format_summary(fp, non_builtin_repo),
                });
            }
        }
    }
}

/// Scans all four hosts (global + workspace configs) for MCP servers, plugins, hooks, and rules
/// that overlap or conflict with Olem. Orthogonal allowlisted plugins are never flagged.
pub fn scan_host_conflicts(gp: &GlobalHostPaths, ws: &Path) -> Vec<DetectedConflict> {
    let non_builtin_repo = repo_primarily_non_builtin_lang(ws);
    let mut found = Vec::new();

    // 1. Antigravity
    scan_agy_plugins_dir(
        &gp.agy_config_dir.join("plugins"),
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_agy_plugins_dir(
        &ws.join(".agents").join("plugins"),
        "workspace",
        non_builtin_repo,
        &mut found,
    );
    scan_json_mcp_servers(
        &gp.agy_config_dir.join("mcp_config.json"),
        "agy",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_json_mcp_servers(
        &gp.home_dir
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json"),
        "agy",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &gp.home_dir.join(".gemini").join("GEMINI.md"),
        "agy",
        "global",
        non_builtin_repo,
        &mut found,
    );

    // 2. Claude Code
    scan_json_mcp_servers(
        &gp.claude_json_path,
        "claude",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_json_mcp_servers(
        &gp.claude_dir.join("mcp.json"),
        "claude",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_json_mcp_servers(
        &ws.join(".mcp.json"),
        "claude",
        "workspace",
        non_builtin_repo,
        &mut found,
    );
    scan_claude_settings_hooks(&gp.claude_dir.join("settings.json"), "global", &mut found);
    scan_claude_settings_hooks(
        &ws.join(".claude").join("settings.json"),
        "workspace",
        &mut found,
    );
    scan_claude_settings_hooks(
        &ws.join(".claude").join("settings.local.json"),
        "workspace",
        &mut found,
    );
    scan_managed_rule_file(
        &gp.claude_dir.join("CLAUDE.md"),
        "claude",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &ws.join("CLAUDE.md"),
        "claude",
        "workspace",
        non_builtin_repo,
        &mut found,
    );

    // 3. Codex CLI
    scan_codex_toml_servers(
        &gp.codex_dir.join("config.toml"),
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_codex_toml_servers(
        &ws.join(".codex").join("config.toml"),
        "workspace",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &gp.codex_dir.join("AGENTS.md"),
        "codex",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &ws.join("AGENTS.md"),
        "codex",
        "workspace",
        non_builtin_repo,
        &mut found,
    );

    // 4. DeepSeek Harness (DSH)
    if let Ok(entries) = fs::read_dir(gp.dsh_dir.join("profiles")) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                scan_dsh_yaml_patch(
                    &entry.path().join("cordis.patch.yml"),
                    "global",
                    non_builtin_repo,
                    &mut found,
                );
            }
        }
    }
    scan_dsh_yaml_patch(
        &ws.join(".dsh").join("olem.patch.yml"),
        "workspace",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &gp.dsh_dir.join("AGENTS.md"),
        "dsh",
        "global",
        non_builtin_repo,
        &mut found,
    );

    // 5. Pi Coding Agent
    scan_pi_mcp_servers(
        &gp.pi_agent_dir.join("mcp.json"),
        &ws.join(".pi").join("mcp.json"),
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &gp.pi_agent_dir.join("AGENTS.md"),
        "pi",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &gp.pi_agent_dir.join("APPEND_SYSTEM.md"),
        "pi",
        "global",
        non_builtin_repo,
        &mut found,
    );
    scan_managed_rule_file(
        &ws.join(".pi").join("APPEND_SYSTEM.md"),
        "pi",
        "workspace",
        non_builtin_repo,
        &mut found,
    );

    // Deduplicate identical findings
    let mut seen = HashSet::new();
    found.retain(|c| {
        seen.insert((
            c.host,
            c.plugin_id,
            c.kind,
            c.config_path.clone(),
            c.server_key.clone(),
        ))
    });
    found.sort_by(|a, b| {
        let sev_rank = |s: ConflictSeverity| match s {
            ConflictSeverity::HardConflict => 0,
            ConflictSeverity::SoftOverlap => 1,
        };
        sev_rank(a.severity)
            .cmp(&sev_rank(b.severity))
            .then_with(|| a.host.cmp(b.host))
            .then_with(|| b.estimated_turn1_tokens.cmp(&a.estimated_turn1_tokens))
            .then_with(|| a.plugin_id.cmp(b.plugin_id))
    });
    found
}

fn ensure_backup(path: &Path) -> Result<PathBuf> {
    let mut bak_os = path.as_os_str().to_os_string();
    bak_os.push(".olem.bak");
    let bak = PathBuf::from(bak_os);
    if !bak.exists() {
        fs::copy(path, &bak)
            .with_context(|| format!("failed to create backup '{}'", bak.display()))?;
    }
    Ok(bak)
}

fn strip_marked_block(content: &str, start_marker: &str, end_marker: &str) -> Option<String> {
    let s = content.find(start_marker)?;
    let e_rel = content[s..].find(end_marker)?;
    let e = s + e_rel + end_marker.len();
    let mut out = String::with_capacity(content.len());
    out.push_str(content[..s].trim_end_matches(['\r', '\n']));
    let tail = content[e..].trim_start_matches(['\r', '\n']);
    if !out.is_empty() && !tail.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(tail);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

/// Safely disables selected `HardConflict` entries after writing a `.olem.bak` backup.
/// Soft overlaps are ignored so users never lose optional tools unintentionally.
pub fn disable_hard_conflicts(
    conflicts: &[DetectedConflict],
    dry_run: bool,
) -> Result<Vec<ConflictDisableAction>> {
    let mut actions = Vec::new();
    for c in conflicts {
        if c.severity != ConflictSeverity::HardConflict {
            continue;
        }
        match c.kind {
            "agy_plugin" => {
                let Some(parent) = c.config_path.parent() else {
                    continue;
                };
                let Some(name) = c.config_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let disabled_path = parent.join(format!(".{name}.olem-disabled"));
                if !dry_run && c.config_path.exists() {
                    if disabled_path.exists() {
                        let _ = fs::remove_dir_all(&disabled_path);
                    }
                    fs::rename(&c.config_path, &disabled_path).with_context(|| {
                        format!("failed to disable plugin dir '{}'", c.config_path.display())
                    })?;
                }
                actions.push(ConflictDisableAction {
                    host: c.host,
                    plugin_id: c.plugin_id,
                    config_path: c.config_path.clone(),
                    backup_path: Some(disabled_path),
                    action: format!("disable Antigravity plugin '{}'", c.plugin_id),
                    applied: !dry_run,
                });
            }
            "mcp_server" => {
                let Some(key) = c.server_key.as_deref() else {
                    continue;
                };
                let ext = c
                    .config_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("");
                if ext.eq_ignore_ascii_case("json") {
                    let Ok(raw) = fs::read_to_string(&c.config_path) else {
                        continue;
                    };
                    let Ok(mut val) = serde_json::from_str::<Value>(&raw) else {
                        continue;
                    };
                    let removed = val
                        .get_mut("mcpServers")
                        .and_then(Value::as_object_mut)
                        .and_then(|m| m.remove(key))
                        .is_some();
                    if removed {
                        let bak = if dry_run {
                            None
                        } else {
                            let b = ensure_backup(&c.config_path)?;
                            fs::write(
                                &c.config_path,
                                format!("{}\n", serde_json::to_string_pretty(&val)?),
                            )?;
                            Some(b)
                        };
                        actions.push(ConflictDisableAction {
                            host: c.host,
                            plugin_id: c.plugin_id,
                            config_path: c.config_path.clone(),
                            backup_path: bak,
                            action: format!("remove mcpServers.{key}"),
                            applied: !dry_run,
                        });
                    }
                } else if ext.eq_ignore_ascii_case("toml") {
                    let Ok(raw) = fs::read_to_string(&c.config_path) else {
                        continue;
                    };
                    let Ok(mut doc) = raw.parse::<toml_edit::DocumentMut>() else {
                        continue;
                    };
                    let removed_item = doc
                        .get_mut("mcp_servers")
                        .and_then(|v| v.as_table_like_mut())
                        .and_then(|t| t.remove(key));
                    if let Some(item) = removed_item {
                        let saved_comments: String = item
                            .as_table()
                            .and_then(|t| t.decor().prefix())
                            .and_then(|p| p.as_str())
                            .map(|prefix| {
                                prefix
                                    .lines()
                                    .filter(|l| l.trim_start().starts_with('#'))
                                    .map(|l| format!("{l}\n"))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut rendered = doc.to_string();
                        if !saved_comments.is_empty() && !rendered.contains(&saved_comments) {
                            rendered = format!("{saved_comments}{rendered}");
                        }
                        let bak = if dry_run {
                            None
                        } else {
                            let b = ensure_backup(&c.config_path)?;
                            fs::write(&c.config_path, rendered)?;
                            Some(b)
                        };
                        actions.push(ConflictDisableAction {
                            host: c.host,
                            plugin_id: c.plugin_id,
                            config_path: c.config_path.clone(),
                            backup_path: bak,
                            action: format!("remove [mcp_servers.{key}]"),
                            applied: !dry_run,
                        });
                    }
                }
            }
            "managed_rule" => {
                let Ok(raw) = fs::read_to_string(&c.config_path) else {
                    continue;
                };
                let updated = if c.plugin_id == "codegraph" {
                    strip_marked_block(&raw, "<!-- CODEGRAPH_START -->", "<!-- CODEGRAPH_END -->")
                } else if c.plugin_id == "rtk" {
                    strip_marked_block(&raw, "<!-- RTK_START -->", "<!-- RTK_END -->").or_else(
                        || {
                            let filtered: Vec<&str> =
                                raw.lines().filter(|l| l.trim() != "@RTK.md").collect();
                            let joined = format!("{}\n", filtered.join("\n"));
                            (joined != raw).then_some(joined)
                        },
                    )
                } else {
                    None
                };
                if let Some(new_content) = updated {
                    let bak = if dry_run {
                        None
                    } else {
                        let b = ensure_backup(&c.config_path)?;
                        fs::write(&c.config_path, new_content)?;
                        Some(b)
                    };
                    actions.push(ConflictDisableAction {
                        host: c.host,
                        plugin_id: c.plugin_id,
                        config_path: c.config_path.clone(),
                        backup_path: bak,
                        action: format!("remove conflicting '{}' rule block", c.plugin_id),
                        applied: !dry_run,
                    });
                }
            }
            "hook" if c.plugin_id == "rtk" => {
                let Ok(raw) = fs::read_to_string(&c.config_path) else {
                    continue;
                };
                let Ok(mut val) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                let mut changed = false;
                if let Some(pre_hooks) = val
                    .get_mut("hooks")
                    .and_then(|h| h.get_mut("PreToolUse"))
                    .and_then(Value::as_array_mut)
                {
                    pre_hooks.retain_mut(|group| {
                        if let Some(inner) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                            let before = inner.len();
                            inner.retain(|h| {
                                !h.get("command")
                                    .and_then(Value::as_str)
                                    .is_some_and(command_mentions_rtk)
                            });
                            if inner.len() != before {
                                changed = true;
                            }
                            !inner.is_empty()
                        } else if group
                            .get("command")
                            .and_then(Value::as_str)
                            .is_some_and(command_mentions_rtk)
                        {
                            changed = true;
                            false
                        } else {
                            true
                        }
                    });
                }
                if changed {
                    let bak = if dry_run {
                        None
                    } else {
                        let b = ensure_backup(&c.config_path)?;
                        fs::write(
                            &c.config_path,
                            format!("{}\n", serde_json::to_string_pretty(&val)?),
                        )?;
                        Some(b)
                    };
                    actions.push(ConflictDisableAction {
                        host: c.host,
                        plugin_id: c.plugin_id,
                        config_path: c.config_path.clone(),
                        backup_path: bak,
                        action: "remove competing rtk PreToolUse(Bash) hook".to_string(),
                        applied: !dry_run,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn scans_hard_and_soft_conflicts_with_zero_allowlist_false_positives() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let ws = dir.path().join("repo");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let gp = GlobalHostPaths::under_home(&home);
        // Antigravity: agy-fast (hard) + browse (allowlisted) + codegraph rule (hard)
        let agy_fast = gp.agy_config_dir.join("plugins").join("agy-fast");
        fs::create_dir_all(&agy_fast).unwrap();
        fs::write(agy_fast.join("plugin.json"), r#"{"name":"agy-fast"}"#).unwrap();
        let browse = gp.agy_config_dir.join("plugins").join("browse");
        fs::create_dir_all(&browse).unwrap();
        fs::write(browse.join("plugin.json"), r#"{"name":"browse"}"#).unwrap();
        fs::create_dir_all(home.join(".gemini")).unwrap();
        fs::write(
            home.join(".gemini").join("GEMINI.md"),
            "User rule\n<!-- CODEGRAPH_START -->\nUse codegraph_explore\n<!-- CODEGRAPH_END -->\n",
        )
        .unwrap();

        // Claude: fastctx (hard), serena (hard), server-filesystem (soft), github/context7/olem (allowlist), rtk hook (hard)
        fs::create_dir_all(&gp.claude_dir).unwrap();
        fs::write(
            &gp.claude_json_path,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "olem": { "command": "olem", "args": ["mcp"] },
                    "fastctx": { "command": "fastctx", "args": ["mcp"] },
                    "serena": { "command": "uvx", "args": ["--from", "git+https://github.com/oraios/serena", "serena-mcp-server"] },
                    "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."] },
                    "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] },
                    "context7": { "command": "npx", "args": ["-y", "@upstash/context7-mcp"] },
                    "context-search": { "command": "croli-search", "args": [] }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            gp.claude_dir.join("settings.json"),
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [
                        { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rtk rewrite" }] },
                        { "matcher": "Bash", "hooks": [{ "type": "command", "command": "olem hook pre-tool-use --host claude" }] }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Codex: codegraph (hard) + supabase (allowlist)
        fs::create_dir_all(&gp.codex_dir).unwrap();
        fs::write(
            gp.codex_dir.join("config.toml"),
            "# keep user comment\n[mcp_servers.codegraph]\ncommand = \"codegraph\"\nargs = [\"serve\"]\n\n[mcp_servers.supabase]\ncommand = \"npx\"\nargs = [\"-y\", \"supabase-mcp\"]\n",
        )
        .unwrap();

        let conflicts = scan_host_conflicts(&gp, &ws);
        let ids: HashSet<(&str, &str, ConflictSeverity)> = conflicts
            .iter()
            .map(|c| (c.host, c.plugin_id, c.severity))
            .collect();

        assert!(ids.contains(&("agy", "agy-fast", ConflictSeverity::HardConflict)));
        assert!(ids.contains(&("agy", "codegraph", ConflictSeverity::HardConflict)));
        assert!(ids.contains(&("claude", "fastctx", ConflictSeverity::HardConflict)));
        assert!(ids.contains(&("claude", "serena", ConflictSeverity::HardConflict)));
        assert!(ids.contains(&("claude", "rtk", ConflictSeverity::HardConflict)));
        assert!(ids.contains(&("claude", "server-filesystem", ConflictSeverity::SoftOverlap)));
        assert!(ids.contains(&("codex", "codegraph", ConflictSeverity::HardConflict)));

        // Zero allowlist false positives
        for c in &conflicts {
            assert!(
                !matches!(
                    c.plugin_id,
                    "olem" | "browse" | "github" | "context7" | "context-search" | "supabase"
                ),
                "unexpected conflict for allowlisted plugin: {c:?}"
            );
        }

        // Disable hard conflicts safely (soft overlaps untouched, backups created)
        let actions = disable_hard_conflicts(&conflicts, false).unwrap();
        assert!(actions.len() >= 6);
        assert!(!agy_fast.exists());
        assert!(
            gp.agy_config_dir
                .join("plugins")
                .join(".agy-fast.olem-disabled")
                .is_dir()
        );

        let claude_after: Value =
            serde_json::from_str(&fs::read_to_string(&gp.claude_json_path).unwrap()).unwrap();
        let claude_servers = claude_after["mcpServers"].as_object().unwrap();
        assert!(!claude_servers.contains_key("fastctx"));
        assert!(!claude_servers.contains_key("serena"));
        assert!(claude_servers.contains_key("fs")); // soft overlap preserved
        assert!(claude_servers.contains_key("github"));
        assert!(claude_servers.contains_key("olem"));

        let settings_after = fs::read_to_string(gp.claude_dir.join("settings.json")).unwrap();
        assert!(!settings_after.contains("rtk rewrite"));
        assert!(settings_after.contains("olem hook pre-tool-use"));

        let codex_after = fs::read_to_string(gp.codex_dir.join("config.toml")).unwrap();
        assert!(codex_after.contains("# keep user comment"));
        assert!(!codex_after.contains("[mcp_servers.codegraph]"));
        assert!(codex_after.contains("[mcp_servers.supabase]"));

        let gemini_after = fs::read_to_string(home.join(".gemini").join("GEMINI.md")).unwrap();
        assert!(gemini_after.contains("User rule"));
        assert!(!gemini_after.contains("CODEGRAPH_START"));
    }

    #[test]
    fn scans_and_disables_pi_mcp_conflicts() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let gp = GlobalHostPaths::under_home(&home);
        fs::create_dir_all(&gp.pi_agent_dir).unwrap();
        let pi_mcp = gp.pi_agent_dir.join("mcp.json");
        fs::write(
            &pi_mcp,
            r#"{
  "mcpServers": {
    "olem": { "command": "olem", "args": ["mcp", "--global", "--host", "pi"], "exposure": "direct" },
    "serena": { "command": "uvx", "args": ["serena-mcp-server"] },
    "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] }
  }
}
"#,
        )
        .unwrap();

        let conflicts = scan_host_conflicts(&gp, &ws);
        assert!(
            conflicts.iter().any(|c| {
                c.host == "pi"
                    && c.plugin_id == "serena"
                    && c.severity == ConflictSeverity::HardConflict
            }),
            "expected serena hard conflict for pi: {conflicts:?}"
        );
        assert!(
            conflicts
                .iter()
                .all(|c| c.plugin_id != "olem" && c.plugin_id != "github")
        );

        let actions = disable_hard_conflicts(&conflicts, false).unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].host, "pi");
        assert_eq!(actions[0].plugin_id, "serena");

        let after: Value = serde_json::from_str(&fs::read_to_string(&pi_mcp).unwrap()).unwrap();
        let servers = after["mcpServers"].as_object().unwrap();
        assert!(servers.contains_key("olem"));
        assert!(servers.contains_key("github"));
        assert!(!servers.contains_key("serena"));
    }

    #[test]
    fn pi_scan_respects_project_overrides_and_disabled_entries() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join(".pi")).unwrap();
        let gp = GlobalHostPaths::under_home(&home);
        fs::create_dir_all(&gp.pi_agent_dir).unwrap();
        fs::write(
            gp.pi_agent_dir.join("mcp.json"),
            r#"{"mcpServers":{
                "serena": { "command": "uvx", "args": ["serena-mcp-server"] },
                "codegraph": { "command": "codegraph", "args": ["mcp"], "enabled": false }
            }}"#,
        )
        .unwrap();
        // Project masks the user-level serena; an override-only entry must never be reported.
        fs::write(
            ws.join(".pi/mcp.json"),
            r#"{"mcpServers":{ "serena": { "enabled": false } }}"#,
        )
        .unwrap();
        let conflicts = scan_host_conflicts(&gp, &ws);
        assert!(
            conflicts.iter().all(|c| c.host != "pi"),
            "masked/disabled Pi servers must not be reported: {conflicts:?}"
        );

        // A project override re-enabling a disabled user server reports the USER definition.
        fs::write(
            ws.join(".pi/mcp.json"),
            r#"{"mcpServers":{ "serena": { "enabled": false }, "codegraph": { "enabled": true } }}"#,
        )
        .unwrap();
        let conflicts = scan_host_conflicts(&gp, &ws);
        let pi: Vec<_> = conflicts.iter().filter(|c| c.host == "pi").collect();
        assert_eq!(pi.len(), 1, "{pi:?}");
        assert_eq!(pi[0].server_key.as_deref(), Some("codegraph"));
        assert_eq!(pi[0].scope, "global");
        assert_eq!(pi[0].config_path, gp.pi_agent_dir.join("mcp.json"));
    }
}
