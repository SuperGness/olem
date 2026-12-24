use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::installer::{
    ConfigFile, ConfigTransaction, GlobalHostPaths, MarkedBlock, apply_line_ending,
    detect_line_ending, format_json_pretty_with_eol,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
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

fn match_fingerprint(server_key: &str, cmd_text: &str) -> Option<&'static Fingerprint> {
    let key = server_key.trim().to_ascii_lowercase();
    let command = cmd_text.to_ascii_lowercase();
    let matches_key = |names: &[&str]| {
        names.iter().any(|name| {
            key.strip_prefix(name)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with(['-', '_']))
        })
    };
    if matches_key(ALLOWLIST_KEYS)
        || (key == "git" && (command.contains("github") || command.contains("gitlab")))
    {
        return None;
    }
    FINGERPRINTS.iter().find(|fp| {
        matches_key(fp.key_matches) || fp.cmd_substrings.iter().any(|sub| command.contains(sub))
    })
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

fn json_server(key: &str, entry: &Value) -> Option<&'static Fingerprint> {
    let parts = entry
        .get("command")
        .and_then(Value::as_str)
        .into_iter()
        .chain(
            entry
                .get("args")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .chain(entry.get("url").and_then(Value::as_str));
    match_fingerprint(key, &parts.collect::<Vec<_>>().join(" "))
}

fn toml_server(key: &str, item: &toml_edit::Item) -> Option<&'static Fingerprint> {
    if item.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let parts = item
        .get("command")
        .and_then(|v| v.as_str())
        .into_iter()
        .chain(
            item.get("args")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str()),
        );
    match_fingerprint(key, &parts.collect::<Vec<_>>().join(" "))
}

fn read_mcp_servers(path: &Path) -> Map<String, Value> {
    let Ok(bytes) = fs::read(path) else {
        return Map::new();
    };
    let Ok(Value::Object(mut doc)) = serde_json::from_slice(&bytes) else {
        return Map::new();
    };
    match doc.remove("mcpServers") {
        Some(Value::Object(servers)) => servers,
        _ => Map::new(),
    }
}

// Antigravity 仍会加载 plugins 下的隐藏目录，包括旧版留下的 .agy-fast.olem-disabled。
fn plugin_basename(name: &str) -> &str {
    let name = name.strip_prefix('.').unwrap_or(name);
    name.strip_suffix(".olem-disabled").unwrap_or(name)
}

fn plugin_fingerprint(dir: &Path, name: &str) -> Option<&'static Fingerprint> {
    let name = plugin_basename(name);
    if name.eq_ignore_ascii_case("olem") || !dir.join("plugin.json").is_file() {
        return None;
    }
    let mut hint = name.to_owned();
    if let Ok(config) = fs::read_to_string(dir.join("mcp_config.json")) {
        hint.push(' ');
        hint.push_str(&config);
    }
    match_fingerprint(name, &hint)
}

fn rtk_hook(hook: &Value) -> bool {
    hook.get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| {
            cmd.split_whitespace().any(|token| {
                let name = token
                    .trim_matches(['"', '\''])
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap();
                name.eq_ignore_ascii_case("rtk") || name.eq_ignore_ascii_case("rtk.exe")
            })
        })
}

// The same predicate drives the preview and the edit, including nested hook groups.
fn remove_rtk_hooks(doc: &mut Value) -> bool {
    let Some(groups) = doc
        .pointer_mut("/hooks/PreToolUse")
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let mut changed = false;
    groups.retain_mut(|group| {
        if let Some(inner) = group.get_mut("hooks").and_then(Value::as_array_mut) {
            let before = inner.len();
            inner.retain(|hook| !rtk_hook(hook));
            changed |= inner.len() != before;
            before == 0 || !inner.is_empty()
        } else {
            let remove = rtk_hook(group);
            changed |= remove;
            !remove
        }
    });
    changed
}

struct ConflictScan {
    non_builtin_repo: bool,
    found: Vec<DetectedConflict>,
}

impl ConflictScan {
    fn record(
        &mut self,
        kind: &'static str,
        host: &'static str,
        scope: &'static str,
        path: &Path,
        key: &str,
        fp: &Fingerprint,
    ) {
        self.found.push(DetectedConflict {
            host,
            scope,
            plugin_id: fp.plugin_id,
            server_key: Some(key.to_owned()),
            severity: fp.severity,
            config_path: path.to_owned(),
            kind,
            estimated_turn1_tokens: fp.estimated_tokens,
            summary: format_summary(fp, self.non_builtin_repo),
        });
    }

    // Pi project definitions replace global ones. A project containing only settings
    // can mask or re-enable a global definition without owning it.
    fn pi(&mut self, global: &Path, project: Option<&Path>) {
        let local = project.map(read_mcp_servers).unwrap_or_default();
        let definition = |entry: &Value| {
            ["command", "url", "type"]
                .iter()
                .any(|k| entry.get(*k).is_some())
        };
        let enabled = |entry: &Value| entry.get("enabled").and_then(Value::as_bool) != Some(false);
        for (key, entry) in read_mcp_servers(global) {
            let active = match local.get(&key) {
                Some(e) if definition(e) => continue,
                Some(e) if e.get("enabled").is_some() => enabled(e),
                _ => enabled(&entry),
            };
            if active && let Some(fp) = json_server(&key, &entry) {
                self.record("mcp_server", "pi", "global", global, &key, fp);
            }
        }
        let Some(project) = project else { return };
        for (key, entry) in local {
            if definition(&entry)
                && enabled(&entry)
                && let Some(fp) = json_server(&key, &entry)
            {
                self.record("mcp_server", "pi", "workspace", project, &key, fp);
            }
        }
    }

    fn dsh(&mut self, scope: &'static str, path: &Path) {
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        for line in raw.lines().map(str::trim).filter(|s| !s.starts_with('#')) {
            if let Some((key, rest)) = line.split_once(':') {
                let key = key.trim().trim_matches(['"', '\'']);
                if let Some(fp) = match_fingerprint(key, rest) {
                    self.record("mcp_server", "dsh", scope, path, key, fp);
                }
            }
        }
    }

    fn rule(&mut self, host: &'static str, scope: &'static str, path: &Path) {
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        let mut push = |plugin_id, estimated_turn1_tokens, summary: String| {
            self.found.push(DetectedConflict {
                host,
                scope,
                plugin_id,
                server_key: None,
                severity: ConflictSeverity::HardConflict,
                config_path: path.to_owned(),
                kind: "managed_rule",
                estimated_turn1_tokens,
                summary,
            });
        };
        if raw.contains("<!-- CODEGRAPH_START -->") && raw.contains("<!-- CODEGRAPH_END -->") {
            let mut summary =
                "managed rule forces codegraph_explore before Olem tools (~350 Turn-1 tokens)"
                    .to_string();
            if self.non_builtin_repo {
                summary.push_str(" [non-builtin language repo: remove global always-first rule to avoid routing clash]");
            }
            push("codegraph", 350, summary);
        }
        if raw.contains("@RTK.md") || raw.contains("<!-- RTK_START -->") {
            push("rtk", 450, "rule instructs routing Bash commands through rtk instead of Olem (~450 Turn-1 tokens)".into());
        }
    }
}

/// Scan host and workspace configurations. Preserve the discovery order of equal-priority findings.
pub fn scan_host_conflicts(gp: &GlobalHostPaths, ws: &Path) -> Vec<DetectedConflict> {
    scan_conflicts(gp, Some(ws))
}

/// The global diagnostic must not use the calling application's working directory.
pub fn scan_global_host_conflicts(gp: &GlobalHostPaths) -> Vec<DetectedConflict> {
    scan_conflicts(gp, None)
}

fn scan_conflicts(gp: &GlobalHostPaths, ws: Option<&Path>) -> Vec<DetectedConflict> {
    let mut scan = ConflictScan {
        non_builtin_repo: ws.is_some_and(repo_primarily_non_builtin_lang),
        found: Vec::new(),
    };
    for (scope, root) in std::iter::once(("global", gp.agy_config_dir.join("plugins")))
        .chain(ws.map(|p| ("workspace", p.join(".agents/plugins"))))
    {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let dir = entry.path();
            if let Some(fp) = plugin_fingerprint(&dir, &name) {
                scan.record("agy_plugin", "agy", scope, &dir, &name, fp);
            }
        }
    }

    for (host, scope, path) in [
        ("agy", "global", gp.agy_config_dir.join("mcp_config.json")),
        (
            "agy",
            "global",
            gp.home_dir
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        ),
        ("claude", "global", gp.claude_json_path.clone()),
        ("claude", "global", gp.claude_dir.join("mcp.json")),
    ]
    .into_iter()
    .chain(ws.map(|p| ("claude", "workspace", p.join(".mcp.json"))))
    {
        for (key, entry) in read_mcp_servers(&path) {
            if entry.get("disabled").and_then(Value::as_bool) != Some(true)
                && let Some(fp) = json_server(&key, &entry)
            {
                scan.record("mcp_server", host, scope, &path, &key, fp);
            }
        }
    }

    for (scope, path) in std::iter::once(("global", gp.claude_dir.join("settings.json"))).chain(
        ws.into_iter().flat_map(|p| {
            [
                ("workspace", p.join(".claude/settings.json")),
                ("workspace", p.join(".claude/settings.local.json")),
            ]
        }),
    ) {
        if let Ok(bytes) = fs::read(&path)
            && let Ok(mut doc) = serde_json::from_slice(&bytes)
            && remove_rtk_hooks(&mut doc)
        {
            scan.found.push(DetectedConflict {
                host: "claude", scope, plugin_id: "rtk", server_key: None,
                severity: ConflictSeverity::HardConflict, config_path: path, kind: "hook",
                estimated_turn1_tokens: 900,
                summary: "PreToolUse(Bash) hook competes with Olem's Bash->olem exec rewrite (~900 Turn-1 tokens)".to_string(),
            });
        }
    }

    for (scope, path) in std::iter::once(("global", gp.codex_dir.join("config.toml")))
        .chain(ws.map(|p| ("workspace", p.join(".codex/config.toml"))))
    {
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(doc) = raw.parse::<toml_edit::DocumentMut>()
            && let Some(table) = doc.get("mcp_servers").and_then(|v| v.as_table_like())
        {
            for (key, item) in table.iter() {
                if let Some(fp) = toml_server(key, item) {
                    scan.record("mcp_server", "codex", scope, &path, key, fp);
                }
            }
        }
    }

    if let Ok(entries) = fs::read_dir(gp.dsh_dir.join("profiles")) {
        for entry in entries.flatten() {
            scan.dsh("global", &entry.path().join("cordis.patch.yml"));
        }
    }
    if let Some(root) = ws {
        scan.dsh("workspace", &root.join(".dsh/olem.patch.yml"));
    }
    scan.pi(
        &gp.pi_agent_dir.join("mcp.json"),
        ws.map(|p| p.join(".pi/mcp.json")).as_deref(),
    );
    for (host, scope, path) in [
        (
            "agy",
            "global",
            gp.home_dir.join(".gemini").join("GEMINI.md"),
        ),
        ("claude", "global", gp.claude_dir.join("CLAUDE.md")),
        ("codex", "global", gp.codex_dir.join("AGENTS.md")),
        ("dsh", "global", gp.dsh_dir.join("AGENTS.md")),
        ("pi", "global", gp.pi_agent_dir.join("AGENTS.md")),
        ("pi", "global", gp.pi_agent_dir.join("APPEND_SYSTEM.md")),
    ]
    .into_iter()
    .chain(ws.into_iter().flat_map(|p| {
        [
            ("claude", "workspace", p.join("CLAUDE.md")),
            ("codex", "workspace", p.join("AGENTS.md")),
            ("pi", "workspace", p.join(".pi/APPEND_SYSTEM.md")),
        ]
    })) {
        scan.rule(host, scope, &path);
    }

    let mut seen = HashSet::new();
    scan.found.retain(|c| {
        seen.insert((
            c.host,
            c.plugin_id,
            c.kind,
            c.config_path.clone(),
            c.server_key.clone(),
        ))
    });
    scan.found.sort_by_key(|c| {
        (
            c.severity,
            c.host,
            std::cmp::Reverse(c.estimated_turn1_tokens),
            c.plugin_id,
        )
    });
    scan.found
}

fn remove_rule(text: &str, id: &str) -> Result<String> {
    let (begin, end) = match id {
        "codegraph" => ("<!-- CODEGRAPH_START -->", "<!-- CODEGRAPH_END -->"),
        "rtk" => ("<!-- RTK_START -->", "<!-- RTK_END -->"),
        _ => return Ok(text.to_owned()),
    };
    let mut updated = MarkedBlock::parse(text, (begin, end))?.remove();
    if id == "rtk" {
        updated = updated
            .split_inclusive('\n')
            .filter(|line| line.trim() != "@RTK.md")
            .collect();
    }
    Ok(updated)
}

// Recheck each selected entry in the current document. A command may have been
// reassigned under the same key while the user was choosing which tools to disable.
fn edit_conflicts(
    raw: &str,
    group: &[(usize, &DetectedConflict)],
    mut report: impl FnMut(usize, String),
) -> Result<String> {
    let first = group[0].1;
    let eol = detect_line_ending(raw);
    if first.kind == "managed_rule" {
        let mut text = raw.to_owned();
        for &(i, c) in group {
            let updated = remove_rule(&text, c.plugin_id)?;
            if updated != text {
                report(
                    i,
                    format!("remove conflicting '{}' rule block", c.plugin_id),
                );
                text = updated;
            }
        }
        return Ok(text);
    }
    let mut changed = false;
    if first
        .config_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    {
        let mut doc = raw.parse::<toml_edit::DocumentMut>()?;
        let mut comments = Vec::new();
        if let Some(table) = doc
            .get_mut("mcp_servers")
            .and_then(|item| item.as_table_like_mut())
        {
            for &(i, c) in group {
                let Some(key) = c.server_key.as_deref() else {
                    continue;
                };
                if table
                    .get(key)
                    .and_then(|item| toml_server(key, item))
                    .is_some_and(|fp| fp.plugin_id == c.plugin_id)
                    && let Some(item) = table.remove(key)
                {
                    if let Some(prefix) = item
                        .as_table()
                        .and_then(|t| t.decor().prefix())
                        .and_then(|p| p.as_str())
                    {
                        comments.push(
                            prefix
                                .lines()
                                .filter(|l| l.trim_start().starts_with('#'))
                                .map(|l| format!("{l}\n"))
                                .collect::<String>(),
                        );
                    }
                    report(i, format!("remove [mcp_servers.{key}]"));
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(raw.to_owned());
        }
        let mut text = doc.to_string();
        for comment in comments {
            if !text.contains(&comment) {
                text.insert_str(0, &comment);
            }
        }
        return Ok(apply_line_ending(text, eol));
    }

    let mut value: Value = serde_json::from_str(raw)?;
    for &(i, c) in group {
        if c.kind == "hook" {
            if remove_rtk_hooks(&mut value) {
                report(i, "remove competing rtk PreToolUse(Bash) hook".into());
                changed = true;
            }
        } else if let Some(key) = c.server_key.as_deref()
            && let Some(servers) = value.get_mut("mcpServers").and_then(Value::as_object_mut)
            && let Some(entry) = servers.get(key)
            && (c.host == "pi" || entry.get("disabled").and_then(Value::as_bool) != Some(true))
            && json_server(key, entry).is_some_and(|fp| fp.plugin_id == c.plugin_id)
        {
            servers.remove(key);
            report(i, format!("remove mcpServers.{key}"));
            changed = true;
        }
    }
    if changed {
        format_json_pretty_with_eol(&value, eol)
    } else {
        Ok(raw.to_owned())
    }
}

fn move_plugins(moves: &[(PathBuf, PathBuf)]) -> Result<()> {
    for (i, (source, dest)) in moves.iter().enumerate() {
        if let Err(err) = fs::rename(source, dest) {
            let mut reason = format!("failed to disable plugin {}: {err}", source.display());
            for (prev, backup) in moves[..i].iter().rev() {
                if let Err(err) = fs::rename(backup, prev) {
                    reason.push_str(&format!(
                        ", failed to restore {} from {}: {err}",
                        prev.display(),
                        backup.display()
                    ));
                }
            }
            anyhow::bail!(reason);
        }
    }
    Ok(())
}

/// Prepared edits keep the original file snapshots and the exact backup names shown for review.
pub struct ConflictPlan {
    actions: Vec<ConflictDisableAction>,
    transaction: ConfigTransaction,
    moves: Vec<(PathBuf, PathBuf)>,
}

impl ConflictPlan {
    pub fn actions(&self) -> &[ConflictDisableAction] {
        &self.actions
    }

    pub fn apply(mut self) -> Result<Vec<ConflictDisableAction>> {
        for (_, dest) in &self.moves {
            anyhow::ensure!(
                !dest.try_exists()? && !dest.is_symlink(),
                "plugin backup already exists at {}",
                dest.display()
            );
        }
        self.transaction.commit_then(|| move_plugins(&self.moves))?;
        for action in &mut self.actions {
            // Manual DSH reviews have no backup or write.
            action.applied = action.backup_path.is_some();
        }
        Ok(self.actions)
    }
}

/// Disable only the selected hard conflicts. Preserve earlier backups, including setup's.
pub fn disable_hard_conflicts(
    conflicts: &[DetectedConflict],
    dry_run: bool,
) -> Result<Vec<ConflictDisableAction>> {
    let plan = prepare_hard_conflicts(conflicts)?;
    if dry_run {
        Ok(plan.actions)
    } else {
        plan.apply()
    }
}

pub fn prepare_hard_conflicts(conflicts: &[DetectedConflict]) -> Result<ConflictPlan> {
    let mut files = std::collections::BTreeMap::<&Path, Vec<_>>::new();
    let mut moves = Vec::new();
    let mut actions = vec![None; conflicts.len()];
    let mut report = |i: usize, action: String, backup_path: Option<PathBuf>| {
        let c = &conflicts[i];
        actions[i] = Some(ConflictDisableAction {
            host: c.host,
            plugin_id: c.plugin_id,
            config_path: c.config_path.clone(),
            backup_path,
            action,
            applied: false,
        });
    };
    for (i, c) in conflicts.iter().enumerate() {
        if c.severity != ConflictSeverity::HardConflict {
            continue;
        }
        let path = &c.config_path;
        match c.kind {
            "agy_plugin" => {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if plugin_fingerprint(path, name).is_none_or(|fp| fp.plugin_id != c.plugin_id) {
                    continue;
                }
                // 备份放在 plugins 旁边。同一次预览可能还包含同名插件的旧备份。
                let plugins = path.parent().unwrap();
                let name = plugin_basename(name);
                let mut backup = plugins.with_file_name(format!(".{name}.olem-disabled"));
                if backup.try_exists()?
                    || backup.is_symlink()
                    || moves.iter().any(|(_, dest)| dest == &backup)
                {
                    backup = plugins.with_file_name(format!(
                        ".{}.olem-disabled",
                        olem_proto::next_unique_id(name)
                    ));
                }
                moves.push((path.clone(), backup.clone()));
                report(
                    i,
                    format!("disable Antigravity plugin '{}'", c.plugin_id),
                    Some(backup),
                );
            }
            "mcp_server" if c.host == "dsh" => {
                // YAML lines identify potential conflicts, not safe block boundaries.
                report(i, "review the matching DSH patch manually".into(), None);
            }
            "hook" if c.plugin_id != "rtk" => continue,
            "mcp_server" | "managed_rule" | "hook" => files.entry(path).or_default().push((i, c)),
            _ => {}
        }
    }

    let mut transaction = ConfigTransaction::default();
    for (path, group) in files {
        let file = ConfigFile::read(path.to_owned())?;
        let Some(raw) = file.text()? else { continue };
        let mut edits = Vec::new();
        let updated = edit_conflicts(raw, &group, |i, action| edits.push((i, action)))
            .with_context(|| format!("failed to edit conflicts in {}", path.display()))?;
        if updated != raw {
            let backup = transaction.write_preserving_backup(file, updated)?;
            for (i, action) in edits {
                report(i, action, Some(backup.clone()));
            }
        }
    }
    Ok(ConflictPlan {
        actions: actions.into_iter().flatten().collect(),
        transaction,
        moves,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn disabling_a_stale_scan_keeps_a_reassigned_server_and_the_first_backup() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(dir.path());
        let path = &gp.claude_json_path;
        fs::write(
            path,
            r#"{"mcpServers":{"custom":{"command":"fastctx"},"serena":{}}}"#,
        )
        .unwrap();
        let found = scan_host_conflicts(&gp, dir.path());
        assert_eq!(found.len(), 2);
        fs::write(
            path,
            r#"{"mcpServers":{"custom":{"command":"user-tool"},"serena":{}}}"#,
        )
        .unwrap();
        let backup = dir.path().join(".claude.json.olem.bak");
        fs::write(&backup, "first backup").unwrap();
        let before = fs::read(path).unwrap();
        let plan = prepare_hard_conflicts(&found).unwrap();
        assert_eq!(plan.actions().len(), 1);
        let fresh = plan.actions()[0].backup_path.clone().unwrap();
        assert!(!fresh.exists());
        assert_eq!(fs::read(path).unwrap(), before);
        let actions = plan.apply().unwrap();
        assert_eq!(actions.len(), 1);
        assert!(actions[0].applied);
        assert_eq!(fs::read(fresh).unwrap(), before);
        let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(value["mcpServers"]["custom"]["command"], "user-tool");
        assert!(value["mcpServers"].get("serena").is_none());
        assert_eq!(fs::read_to_string(&backup).unwrap(), "first backup");
    }

    #[test]
    fn failed_conflict_preflight_preserves_all_original_configs() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(dir.path());
        let original = r#"{"mcpServers":{"fastctx":{}}}"#;
        fs::write(&gp.claude_json_path, original).unwrap();
        let other = dir.path().join(".mcp.json");
        fs::write(&other, original).unwrap();
        let found = scan_host_conflicts(&gp, dir.path());
        assert_eq!(found.len(), 2);
        fs::write(&other, "{").unwrap();
        let err = disable_hard_conflicts(&found, false).unwrap_err();
        assert!(format!("{err:#}").contains(".mcp.json"));
        assert_eq!(fs::read_to_string(&gp.claude_json_path).unwrap(), original);
        assert!(!dir.path().join(".claude.json.olem.bak").exists());
    }

    #[test]
    fn disabling_reinstalled_plugin_preserves_the_previous_backup() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(dir.path());
        let plugins = gp.agy_config_dir.join("plugins");
        let plugin = plugins.join("agy-fast");
        let previous = gp.agy_config_dir.join(".agy-fast.olem-disabled");
        fs::create_dir_all(&plugin).unwrap();
        fs::write(plugin.join("plugin.json"), "{}").unwrap();
        fs::create_dir_all(&previous).unwrap();
        fs::write(previous.join("custom"), "preserve").unwrap();
        let found = scan_host_conflicts(&gp, dir.path());
        let actions = disable_hard_conflicts(&found, false).unwrap();
        assert_eq!(
            fs::read_to_string(previous.join("custom")).unwrap(),
            "preserve"
        );
        let backup = actions[0].backup_path.as_ref().unwrap();
        assert_eq!(backup.parent(), Some(gp.agy_config_dir.as_path()));
        assert!(backup.join("plugin.json").exists());
        assert!(!plugin.exists());
    }

    #[test]
    fn antigravity_moves_hidden_and_reinstalled_plugins_out_of_the_scan_directory() {
        let dir = tempdir().unwrap();
        let gp = GlobalHostPaths::under_home(dir.path());
        let workspace = dir.path().join("project");
        let plugins = gp.agy_config_dir.join("plugins");
        let previous = plugins.join(".agy-fast.olem-disabled");
        let installed = plugins.join("agy-fast");
        let local = workspace.join(".agents/plugins/.agy-fast-1234.olem-disabled");
        for path in [&previous, &installed, &local] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("plugin.json"), r#"{"name":"agy-fast"}"#).unwrap();
            let marker = path.file_name().unwrap().as_encoded_bytes();
            fs::write(path.join("custom"), marker).unwrap();
        }
        assert_eq!(scan_global_host_conflicts(&gp).len(), 2);
        let conflicts = scan_host_conflicts(&gp, &workspace);
        assert_eq!(conflicts.len(), 3);
        let plan = prepare_hard_conflicts(&conflicts).unwrap();
        assert_eq!(plan.actions().len(), 3);
        for action in plan.actions() {
            let dest = action.backup_path.as_ref().unwrap();
            assert_eq!(dest.parent(), action.config_path.ancestors().nth(2));
            assert!(action.config_path.is_dir() && !dest.exists());
        }
        for action in plan.apply().unwrap() {
            let backup = action.backup_path.unwrap();
            assert!(backup.join("plugin.json").is_file());
            let marker = action.config_path.file_name().unwrap().as_encoded_bytes();
            assert_eq!(fs::read(backup.join("custom")).unwrap(), marker);
        }
        assert!(scan_host_conflicts(&gp, &workspace).is_empty());
    }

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
        assert!(gp.agy_config_dir.join(".agy-fast.olem-disabled").is_dir());
        assert!(
            !gp.agy_config_dir
                .join("plugins/.agy-fast.olem-disabled")
                .exists()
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
