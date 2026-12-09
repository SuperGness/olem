use anyhow::Result;
use olem_firewall::{
    order_u_shaped, redact_json_strings, redact_secrets, redact_secrets_keep_lines,
};
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeRequest, DEFAULT_TOTAL_INLINE_CAP_BYTES, DaemonRequest,
    DaemonResponse, EditStatus, ExploreRequest, ExploreResponse, ExploreResultItem, HostKind,
    ImpactRequest, ImpactResponse, OlemMode, VerifyRequest, VerifyResponse, VerifyStatus,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::{ErrorData as McpError, ServerHandler};
use serde_json::{Value, json};
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use crate::daemon::{DaemonClient, DaemonSessionClient};
use crate::engine::OlemEngine;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinarySignature {
    pub modified: Option<SystemTime>,
    pub len: u64,
}

impl BinarySignature {
    pub fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            modified: meta.modified().ok(),
            len: meta.len(),
        })
    }
}

/// Returns true if the on-disk executable `(mtime, len)` changed since server startup.
pub fn has_binary_changed(path: &Path, initial: BinarySignature) -> bool {
    BinarySignature::from_path(path).is_some_and(|cur| cur != initial)
}

fn suggest_mcp_param(tool_name: &str, bad_key: &str) -> Option<&'static str> {
    match (tool_name, bad_key) {
        ("olem_impact", "files" | "file" | "path" | "target_paths") => Some("paths"),
        ("olem_impact", "symbol" | "sym") => Some("symbols"),
        ("olem_impact", "variable") => Some("var"),
        ("olem_explore", "files" | "file" | "paths") => Some("read_files"),
        ("olem_explore", "outlines" | "outline") => Some("outline_paths"),
        ("olem_explore", "slices") => Some("read_slices"),
        ("olem_explore", "query" | "pattern") => Some("queries"),
        ("olem_apply", "edit" | "changes" | "hunks") => Some("edits"),
        ("olem_verify", "files" | "paths") => Some("changed_files"),
        ("olem_verify", "cmd" | "command") => Some("commands"),
        ("olem_code_mode", "script" | "ts" | "js") => Some("code"),
        _ => None,
    }
}

fn suggest_nested_field(context: &str, bad_key: &str) -> Option<&'static str> {
    match (context, bad_key) {
        (
            "query:lexical" | "query:regex" | "query:ast" | "slice",
            "paths" | "file" | "files" | "dir",
        ) => Some("path"),
        (
            "query:lexical" | "query:regex" | "query:ast",
            "query" | "text" | "regex" | "q" | "term" | "search" | "keyword" | "needle" | "string",
        ) => Some("pattern"),
        ("query:lexical" | "query:regex" | "query:ast", "limit") => Some("max_results"),
        ("query:ast", "language" | "file_type" | "fileType") => Some("lang"),
        ("query:git", "query" | "q" | "cmd" | "command" | "pattern") => Some("args"),
        ("query:outline", "path" | "file" | "files") => Some("paths"),
        ("query:spill", "id") => Some("spill_id"),
        ("slice", "start") => Some("start_line"),
        ("slice", "end") => Some("end_line"),
        ("edit", "file" | "files" | "paths") => Some("path"),
        ("edit", "hunks" | "edits" | "changes") => Some("blocks"),
        ("edit" | "block", "content") => Some("replacement"),
        ("block", "old" | "from") => Some("target"),
        ("block", "new" | "to") => Some("replacement"),
        _ => None,
    }
}

fn nested_example_hint(context: &str) -> &'static str {
    match context {
        "query:git" => "; e.g. {\"kind\":\"git\",\"args\":\"status --short\"}",
        "query:lexical" => "; e.g. {\"kind\":\"lexical\",\"pattern\":\"foo\",\"path\":\"src\"}",
        "query:regex" => "; e.g. {\"kind\":\"regex\",\"pattern\":\"fn \\\\w+\"}",
        "query:ast" => "; e.g. {\"kind\":\"ast\",\"pattern\":\"fn $N()\",\"lang\":\"rust\"}",
        "query:outline" => "; e.g. {\"kind\":\"outline\",\"paths\":[\"src/lib.rs\"]}",
        "query:spill" => "; e.g. {\"kind\":\"spill\",\"spill_id\":\"spill-...\",\"query\":\"err\"}",
        "slice" => "; e.g. {\"path\":\"src/lib.rs\",\"start_line\":1,\"end_line\":40}",
        "edit" => "; e.g. {\"path\":\"src/lib.rs\",\"target\":\"old\",\"replacement\":\"new\"}",
        "block" => "; e.g. {\"target\":\"old\",\"replacement\":\"new\"}",
        _ => "",
    }
}

fn check_allowed_obj_keys(
    obj: &JsonObject,
    allowed: &[&str],
    item_label: &str,
    suggest_ctx: &str,
) -> Result<()> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            let hint = suggest_nested_field(suggest_ctx, key)
                .map(|s| format!("; did you mean '{s}'?"))
                .unwrap_or_default();
            let ex = nested_example_hint(suggest_ctx);
            anyhow::bail!(
                "unknown field '{key}' in {item_label}{hint} (allowed: {}){ex}",
                allowed.join(", ")
            );
        }
    }
    Ok(())
}

fn strip_host_wrapper_fields(args: &mut JsonObject) {
    args.remove("toolSummary");
    args.remove("waitForPreviousTools");
    // DeepSeek Harness (DSH) native tool escalation wrapper fields
    args.remove("sandbox_permissions");
    args.remove("justification");
}

fn try_rename_str_or_wrap_arr(
    obj: &mut JsonObject,
    alias: &str,
    target: &str,
    label: &str,
    notes: &mut Vec<String>,
) {
    if obj.contains_key(target) {
        return;
    }
    let Some(val) = obj.get(alias) else {
        return;
    };
    let converted = match val {
        Value::String(_) => Value::Array(vec![val.clone()]),
        Value::Array(arr) if arr.iter().all(Value::is_string) => val.clone(),
        _ => return,
    };
    obj.remove(alias);
    obj.insert(target.to_string(), converted);
    notes.push(format!("{label}{alias}→{target}"));
}

fn try_rename_obj_or_arr(
    obj: &mut JsonObject,
    alias: &str,
    target: &str,
    label: &str,
    notes: &mut Vec<String>,
) {
    if obj.contains_key(target) {
        return;
    }
    let Some(val) = obj.get(alias) else {
        return;
    };
    let converted = match val {
        Value::Object(_) => Value::Array(vec![val.clone()]),
        Value::Array(_) => val.clone(),
        _ => return,
    };
    obj.remove(alias);
    obj.insert(target.to_string(), converted);
    notes.push(format!("{label}{alias}→{target}"));
}

fn try_rename_single_str(
    obj: &mut JsonObject,
    alias: &str,
    target: &str,
    unwrap_single_arr: bool,
    label: &str,
    notes: &mut Vec<String>,
) {
    if obj.contains_key(target) {
        return;
    }
    let Some(val) = obj.get(alias) else {
        return;
    };
    let converted = match val {
        Value::String(_) => val.clone(),
        Value::Array(arr) if unwrap_single_arr && arr.len() == 1 && arr[0].is_string() => {
            arr[0].clone()
        }
        _ => return,
    };
    obj.remove(alias);
    obj.insert(target.to_string(), converted);
    notes.push(format!("{label}{alias}→{target}"));
}

fn try_rename_u64(
    obj: &mut JsonObject,
    alias: &str,
    target: &str,
    label: &str,
    notes: &mut Vec<String>,
) {
    if obj.contains_key(target) {
        return;
    }
    if obj.get(alias).and_then(Value::as_u64).is_none() {
        return;
    }
    if let Some(val) = obj.remove(alias) {
        obj.insert(target.to_string(), val);
        notes.push(format!("{label}{alias}→{target}"));
    }
}

fn quote_git_arg_for_split(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || c == '\'' || c == '"')
    {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    } else {
        arg.to_string()
    }
}

pub(crate) fn looks_like_regex(p: &str) -> bool {
    if p.contains('|')
        || p.contains(".*")
        || p.contains(".+")
        || p.contains("(?")
        || p.starts_with('^')
    {
        return true;
    }
    if p.ends_with('$') && !p.ends_with("\\$") {
        return true;
    }
    let chars: Vec<char> = p.chars().collect();
    chars
        .windows(2)
        .any(|w| w[0] == '\\' && "sSbBwWdD().[]{}|+*?^$".contains(w[1]))
}

fn normalize_mcp_aliases(tool_name: &str, args: &mut JsonObject) -> Vec<String> {
    let mut notes = Vec::new();
    if matches!(
        tool_name,
        "olem_explore" | "olem_apply" | "olem_verify" | "olem_impact" | "olem_code_mode"
    ) {
        for alias in ["cwd", "root", "workspace_root", "repo_root"] {
            try_rename_single_str(args, alias, "worktree_root", false, "", &mut notes);
        }
    }
    match tool_name {
        "olem_explore" => {
            // Note: top-level `query` / `pattern` are intentionally NOT normalized (ambiguous).
            for a in ["files", "file", "paths"] {
                try_rename_str_or_wrap_arr(args, a, "read_files", "", &mut notes);
            }
            for a in ["outlines", "outline"] {
                try_rename_str_or_wrap_arr(args, a, "outline_paths", "", &mut notes);
            }
            try_rename_obj_or_arr(args, "slices", "read_slices", "", &mut notes);

            if let Some(Value::Array(queries)) = args.get_mut("queries") {
                for (i, item) in queries.iter_mut().enumerate() {
                    let Some(qobj) = item.as_object_mut() else {
                        continue;
                    };
                    if !qobj.contains_key("kind") {
                        let inferred = if qobj.contains_key("args") {
                            Some("git")
                        } else if qobj.contains_key("spill_id") {
                            Some("spill")
                        } else if qobj.contains_key("paths") {
                            Some("outline")
                        } else if let Some(pat) = qobj.get("pattern").and_then(Value::as_str) {
                            Some(if looks_like_regex(pat) {
                                "regex"
                            } else {
                                "lexical"
                            })
                        } else if qobj.contains_key("pattern") {
                            Some("lexical")
                        } else {
                            None
                        };
                        if let Some(k) = inferred {
                            qobj.insert("kind".to_string(), Value::String(k.to_string()));
                            notes.push(format!("queries[{i}].kind inferred={k}"));
                        }
                    }
                    let kind = qobj
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let ctx = format!("query:{kind}");
                    let prefix = format!("queries[{i}].");
                    let keys: Vec<String> = qobj.keys().cloned().collect();
                    for k in keys {
                        let Some(target) = suggest_nested_field(&ctx, &k) else {
                            continue;
                        };
                        match target {
                            "paths" => {
                                try_rename_str_or_wrap_arr(qobj, &k, target, &prefix, &mut notes)
                            }
                            "path" => {
                                try_rename_single_str(qobj, &k, target, true, &prefix, &mut notes)
                            }
                            "args" | "pattern" | "lang" | "spill_id" => {
                                try_rename_single_str(qobj, &k, target, false, &prefix, &mut notes)
                            }
                            "max_results" => try_rename_u64(qobj, &k, target, &prefix, &mut notes),
                            _ => {}
                        }
                    }
                    if kind == "git"
                        && let Some(Value::Array(arr)) = qobj.get("args")
                        && arr.iter().all(Value::is_string)
                    {
                        let joined = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(quote_git_arg_for_split)
                            .collect::<Vec<_>>()
                            .join(" ");
                        qobj.insert("args".to_string(), Value::String(joined));
                        notes.push(format!("{prefix}args array→string"));
                    }
                }
            }

            if let Some(Value::Array(slices)) = args.get_mut("read_slices") {
                for (i, item) in slices.iter_mut().enumerate() {
                    let Some(sobj) = item.as_object_mut() else {
                        continue;
                    };
                    let prefix = format!("read_slices[{i}].");
                    let keys: Vec<String> = sobj.keys().cloned().collect();
                    for k in keys {
                        let Some(target) = suggest_nested_field("slice", &k) else {
                            continue;
                        };
                        match target {
                            "path" => {
                                try_rename_single_str(sobj, &k, target, true, &prefix, &mut notes)
                            }
                            "start_line" | "end_line" => {
                                try_rename_u64(sobj, &k, target, &prefix, &mut notes)
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        "olem_apply" => {
            for a in ["edit", "changes", "hunks"] {
                try_rename_obj_or_arr(args, a, "edits", "", &mut notes);
            }
            if let Some(Value::Array(edits)) = args.get_mut("edits") {
                for (i, item) in edits.iter_mut().enumerate() {
                    let Some(eobj) = item.as_object_mut() else {
                        continue;
                    };
                    let prefix = format!("edits[{i}].");
                    for a in ["file", "files", "paths"] {
                        try_rename_single_str(eobj, a, "path", true, &prefix, &mut notes);
                    }
                    for a in ["hunks", "edits", "changes"] {
                        try_rename_obj_or_arr(eobj, a, "blocks", &prefix, &mut notes);
                    }
                    for a in ["revision", "hash"] {
                        try_rename_single_str(eobj, a, "rev", false, &prefix, &mut notes);
                    }
                    if eobj.contains_key("content") {
                        let has_match_key = eobj.contains_key("target")
                            || eobj.contains_key("symbol")
                            || eobj.contains_key("old_string")
                            || eobj.contains_key("old_text");
                        let dest = if has_match_key {
                            "replacement"
                        } else {
                            "create"
                        };
                        try_rename_single_str(eobj, "content", dest, false, &prefix, &mut notes);
                    }
                    if let Some(Value::Array(blocks)) = eobj.get_mut("blocks") {
                        for (j, bitem) in blocks.iter_mut().enumerate() {
                            let Some(bobj) = bitem.as_object_mut() else {
                                continue;
                            };
                            let bprefix = format!("edits[{i}].blocks[{j}].");
                            for a in ["old", "from"] {
                                try_rename_single_str(
                                    bobj, a, "target", false, &bprefix, &mut notes,
                                );
                            }
                            for a in ["new", "to", "content"] {
                                try_rename_single_str(
                                    bobj,
                                    a,
                                    "replacement",
                                    false,
                                    &bprefix,
                                    &mut notes,
                                );
                            }
                        }
                    }
                }
            }
        }
        "olem_verify" => {
            for a in ["files", "paths"] {
                try_rename_str_or_wrap_arr(args, a, "changed_files", "", &mut notes);
            }
            for a in ["cmd", "command"] {
                try_rename_str_or_wrap_arr(args, a, "commands", "", &mut notes);
            }
        }
        "olem_impact" => {
            for a in ["files", "file", "path", "target_paths"] {
                try_rename_str_or_wrap_arr(args, a, "paths", "", &mut notes);
            }
            for a in ["symbol", "sym"] {
                try_rename_str_or_wrap_arr(args, a, "symbols", "", &mut notes);
            }
            try_rename_single_str(args, "variable", "var", false, "", &mut notes);
        }
        "olem_code_mode" => {
            for a in ["script", "ts", "js"] {
                try_rename_single_str(args, a, "code", false, "", &mut notes);
            }
        }
        _ => {}
    }
    notes
}

fn prepend_alias_notes(text: String, notes: &[String]) -> String {
    if notes.is_empty() {
        text
    } else {
        format!("[olem note] normalized: {}\n{text}", notes.join("; "))
    }
}

fn validate_mcp_tool_fields(tool_name: &str, args: &JsonObject) -> Result<()> {
    if tool_name == "olem_verify" && args.contains_key("allow_network") {
        anyhow::bail!(
            "parameter 'allow_network' is disallowed in MCP tool calls; configure '[verify] allow_network = true' in user config (~/.config/olem/config.toml) or set OLEM_VERIFY_ALLOW_NETWORK=1"
        );
    }

    let allowed: &[&str] = match tool_name {
        "olem_explore" => &[
            "worktree_root",
            "queries",
            "outline_paths",
            "read_slices",
            "read_files",
            "max_inline_bytes",
            "warp_grep",
        ],
        "olem_apply" => &["worktree_root", "op_id", "edits", "verify", "best_effort"],
        "olem_verify" => &[
            "worktree_root",
            "scope",
            "changed_files",
            "commands",
            "expected_post_apply_hashes",
            "mutate",
            "mode",
            "mutation_core_dirs",
            "op_id",
        ],
        "olem_impact" => &[
            "worktree_root",
            "symbols",
            "paths",
            "line",
            "var",
            "run_checks",
            "error_hint",
        ],
        "olem_code_mode" => &[
            "worktree_root",
            "code",
            "coop_timeout_ms",
            "kill_timeout_ms",
            "js_quota_bytes",
            "managed_quota_bytes",
            "max_output_bytes",
        ],
        _ => return Ok(()),
    };

    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            let visible: Vec<&str> = allowed
                .iter()
                .copied()
                .filter(|&k| k != "worktree_root" && k != "expected_post_apply_hashes")
                .collect();
            let hint = suggest_mcp_param(tool_name, key)
                .map(|s| format!("; did you mean '{s}'?"))
                .unwrap_or_default();
            anyhow::bail!(
                "unknown parameter '{key}' for {tool_name}{hint} (allowed: {})",
                visible.join(", ")
            );
        }
    }

    if tool_name == "olem_explore" {
        if let Some(Value::Array(queries)) = args.get("queries") {
            for (idx, item) in queries.iter().enumerate() {
                if let Value::Object(qobj) = item {
                    let kind = qobj.get("kind").and_then(Value::as_str).unwrap_or("");
                    match kind {
                        "lexical" | "regex" => check_allowed_obj_keys(
                            qobj,
                            &[
                                "kind",
                                "pattern",
                                "path",
                                "glob",
                                "case_sensitive",
                                "word",
                                "output_mode",
                                "max_results",
                            ],
                            &format!("queries[{idx}] (kind='{kind}')"),
                            &format!("query:{kind}"),
                        )?,
                        "ast" => check_allowed_obj_keys(
                            qobj,
                            &["kind", "pattern", "lang", "path", "glob", "max_results"],
                            &format!("queries[{idx}] (kind='ast')"),
                            "query:ast",
                        )?,
                        "git" => check_allowed_obj_keys(
                            qobj,
                            &["kind", "args"],
                            &format!("queries[{idx}] (kind='git')"),
                            "query:git",
                        )?,
                        "outline" => check_allowed_obj_keys(
                            qobj,
                            &["kind", "paths"],
                            &format!("queries[{idx}] (kind='outline')"),
                            "query:outline",
                        )?,
                        "spill" => check_allowed_obj_keys(
                            qobj,
                            &["kind", "spill_id", "query", "offset", "limit"],
                            &format!("queries[{idx}] (kind='spill')"),
                            "query:spill",
                        )?,
                        _ => {}
                    }
                }
            }
        }
        if let Some(Value::Array(slices)) = args.get("read_slices") {
            for (idx, item) in slices.iter().enumerate() {
                if let Value::Object(sobj) = item {
                    check_allowed_obj_keys(
                        sobj,
                        &["path", "start_line", "end_line", "symbol", "fresh"],
                        &format!("read_slices[{idx}]"),
                        "slice",
                    )?;
                }
            }
        }
    } else if tool_name == "olem_apply"
        && let Some(Value::Array(edits)) = args.get("edits")
    {
        for (idx, item) in edits.iter().enumerate() {
            if let Value::Object(eobj) = item {
                check_allowed_obj_keys(
                    eobj,
                    &[
                        "mode",
                        "path",
                        "symbol",
                        "replacement",
                        "target",
                        "old_string",
                        "old_text",
                        "new_string",
                        "new_text",
                        "start_line",
                        "end_line",
                        "replace_all",
                        "insert",
                        "insert_before",
                        "insert_after",
                        "blocks",
                        "create",
                        "overwrite",
                        "draft",
                        "rev",
                    ],
                    &format!("edits[{idx}]"),
                    "edit",
                )?;
                if let Some(Value::Array(blocks)) = eobj.get("blocks") {
                    for (bidx, bitem) in blocks.iter().enumerate() {
                        if let Value::Object(bobj) = bitem {
                            check_allowed_obj_keys(
                                bobj,
                                &[
                                    "target",
                                    "old_string",
                                    "old_text",
                                    "replacement",
                                    "new_string",
                                    "new_text",
                                    "start_line",
                                    "end_line",
                                    "replace_all",
                                ],
                                &format!("edits[{idx}].blocks[{bidx}]"),
                                "block",
                            )?;
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn next_mcp_session_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mcp-{}-{n}", std::process::id())
}

fn schema_obj(val: Value) -> Arc<JsonObject> {
    match val {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(JsonObject::new()),
    }
}

/// Returns the active tool set for `OlemMode`:
/// - `Lite`: 3 core tools (`olem_explore`, `olem_apply`, `olem_verify`)
/// - `Full` / `Ultra`: all 5 tools (`+ olem_impact`, `+ olem_code_mode`)
///
/// Total serialized JSON across ALL 5 tools stays strictly `<= 1,843` bytes with valid `items`
/// on every `"type": "array"` node for Gemini `FunctionDeclaration` compatibility.
pub fn tool_definitions_for_mode(mode: OlemMode) -> Vec<Tool> {
    tool_definitions_with_sidecar(mode, false)
}

/// Returns active MCP tool schemas with optional inference sidecar capabilities (`draft` fast-apply
/// and `warp_grep` pruning) dynamically hidden whenever no healthy sidecar is available.
pub fn tool_definitions_with_sidecar(mode: OlemMode, sidecar_active: bool) -> Vec<Tool> {
    let mut explore_props = serde_json::Map::new();
    explore_props.insert(
        "queries".into(),
        json!({
            "type": "array",
            "description": "kind=lexical|regex{pattern,path?,glob?}|ast{pattern,lang}|git{args}|spill{spill_id,query?}",
            "items": { "type": "object" }
        }),
    );
    explore_props.insert(
        "outline_paths".into(),
        json!({ "type": "array", "items": { "type": "string" } }),
    );
    explore_props.insert(
        "read_slices".into(),
        json!({ "type": "array", "items": { "type": "object" } }),
    );
    explore_props.insert(
        "read_files".into(),
        json!({
            "type": "array",
            "description": "path[:s-e|#Sym][?fresh]",
            "items": { "type": "string" }
        }),
    );
    if sidecar_active {
        explore_props.insert("warp_grep".into(), json!({ "type": "boolean" }));
    }

    let edit_desc = if sidecar_active {
        "{path,target|start_line+end_line+rev,replacement}|{path,symbol,replacement}|{path,create|draft}"
    } else {
        "{path,target|start_line+end_line+rev,replacement}|{path,symbol,replacement}|{path,create}"
    };

    let mut tools = vec![
        Tool::new(
            "olem_explore",
            "Batch search/ast/git/spill, outlines, path#Sym slices.",
            schema_obj(json!({
                "type": "object",
                "properties": explore_props
            })),
        ),
        Tool::new(
            "olem_apply",
            "Multi-file edit+AST gate+verify.",
            schema_obj(json!({
                "type": "object",
                "required": ["edits"],
                "properties": {
                    "edits": {
                        "type": "array",
                        "description": edit_desc,
                        "items": { "type": "object" }
                    },
                    "best_effort": { "type": "boolean" },
                    "op_id": { "type": "string" },
                    "verify": { "type": "string", "enum": ["affected", "full"] }
                }
            })),
        ),
        Tool::new(
            "olem_verify",
            "Isolated snapshot verify.",
            schema_obj(json!({
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["affected", "full"] },
                    "changed_files": { "type": "array", "items": { "type": "string" } },
                    "commands": { "type": "array", "items": { "type": "string" } },
                    "mutate": { "type": "boolean" }
                }
            })),
        ),
    ];

    if mode != OlemMode::Lite {
        tools.push(Tool::new(
            "olem_impact",
            "Callers, co-change, slice, checks & fix hints.",
            schema_obj(json!({
                "type": "object",
                "properties": {
                    "symbols": { "type": "array", "items": { "type": "string" } },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "line": { "type": "integer" },
                    "var": { "type": "string" },
                    "error_hint": { "type": "string" },
                    "run_checks": { "type": "boolean" }
                }
            })),
        ));
        tools.push(Tool::new(
            "olem_code_mode",
            "Read-only TS sandbox using olem SDK.",
            schema_obj(json!({
                "type": "object",
                "required": ["code"],
                "properties": {
                    "code": { "type": "string" },
                    "max_output_bytes": { "type": "integer" }
                }
            })),
        ));
    }

    tools
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let kept: String = trimmed.chars().take(max_chars).collect();
    format!("{kept}\n… [truncated to {max_chars} chars]")
}

fn format_cmds_backticked(targets: &[String]) -> String {
    if targets.is_empty() {
        "`<none>`".to_string()
    } else {
        targets
            .iter()
            .map(|c| format!("`{c}`"))
            .collect::<Vec<_>>()
            .join(" && ")
    }
}

/// Renders a `VerifyResponse` as compact, failure-biased plain text for MCP `ContentBlock::text`.
/// Passing runs stay a single concise line including the exact executed command(s) so the model
/// knows it does not need to re-run them; failing runs retain full diagnostic detail.
pub fn render_verify_mcp_text(v: &VerifyResponse) -> String {
    let mut lines: Vec<String> = Vec::new();
    let cmds = format_cmds_backticked(&v.executed_targets);
    let secs = v.duration_ms as f64 / 1000.0;

    if v.tainted_by_concurrent_edit {
        lines
            .push("verify: TAINTED — files changed during verification; re-run olem_verify".into());
    } else if v.zero_tests_executed {
        let uncov = if v.uncovered_scope.is_empty() {
            "none listed".to_string()
        } else {
            v.uncovered_scope.join(", ")
        };
        lines.push(format!(
            "verify: ZERO tests executed (uncovered: {uncov}) — add or select tests"
        ));
    } else if v.passed {
        let cnt = match v.executed_test_count {
            Some(n) => format!("{n} tests passed"),
            None => "passed".to_string(),
        };
        let mut flags = Vec::new();
        if v.snapshot_isolated {
            flags.push("isolated snapshot");
        }
        if v.write_fenced {
            flags.push("write-fenced");
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(", {}", flags.join(", "))
        };
        lines.push(format!(
            "verify PASSED: {cmds} → {cnt} ({secs:.1}s{flag_str})"
        ));
    } else {
        lines.push(format!(
            "verify FAILED: {cmds} exit={} ({secs:.1}s)",
            v.exit_code
        ));
        let cleaned_output = strip_verify_internal_banners(&v.output);
        if !cleaned_output.trim().is_empty() {
            lines.push(olem_firewall::focus_failure_windows(
                cleaned_output.trim(),
                3_000,
            ));
        }
        if let Some(ref diag) = v.diagnostic_snapshot {
            let mut d = format!("diagnostic ({:?}): {}", diag.diagnostic_source, diag.reason);
            if let Some(ref ft) = diag.failed_test {
                d.push_str(&format!(" | test={ft}"));
            }
            lines.push(d);
            for fr in diag.frames.iter().take(3) {
                let loc = match (&fr.file, fr.line) {
                    (Some(f), Some(l)) => format!(" {f}:{l}"),
                    (Some(f), None) => format!(" {f}"),
                    _ => String::new(),
                };
                lines.push(format!("  frame: {}{loc}", fr.function));
            }
            let slice_already_shown = diag
                .source_slice
                .iter()
                .map(|s| s.trim())
                .find(|s| !s.is_empty())
                .is_some_and(|first| cleaned_output.contains(first));
            if !diag.source_slice.is_empty() && !slice_already_shown {
                lines.push(format!(
                    "  slice:\n    {}",
                    diag.source_slice.join("\n    ")
                ));
            }
        }
        if let Some(ref sid) = v.spill_id {
            lines.push(format!("spill_id={sid}"));
        }
    }

    for sc in &v.shell_checks {
        if !sc.valid {
            let err = sc.error.as_deref().unwrap_or("invalid shell syntax");
            lines.push(format!("shell_check invalid `{}`: {err}", sc.command));
        }
    }

    if let Some(ref mr) = v.mutation_report {
        lines.push(
            olem_verify::mutation::format_mutation_summary_line(mr)
                .trim_end()
                .to_string(),
        );
    }

    if let Some(ref warn) = v.persistence_warning {
        lines.push(format!("warning: {warn}"));
    }

    lines.join("\n")
}

/// Renders an `ApplyResponse` as compact, failure-biased plain text for MCP `ContentBlock::text`.
pub fn render_apply_mcp_text(resp: &ApplyResponse) -> String {
    let mut lines: Vec<String> = Vec::new();
    let status_word = match resp.edit_status {
        EditStatus::Committed => "committed",
        EditStatus::PartiallyCommitted => "partially_committed",
        EditStatus::AbortedAst => "aborted_ast",
        EditStatus::AbortedConflict => "aborted_conflict",
    };
    let op_suffix = resp
        .op_id
        .as_deref()
        .map(|id| format!(" op={id}"))
        .unwrap_or_default();
    lines.push(format!(
        "{status_word} {} file(s){op_suffix}",
        resp.files.len()
    ));

    for f in &resp.files {
        let summary = if !f.modified_symbols.is_empty() {
            f.modified_symbols.join(", ")
        } else if !f.changed_ranges.is_empty() {
            f.changed_ranges.join(",")
        } else {
            String::new()
        };
        if summary.is_empty() {
            lines.push(format!("  {}", f.path));
        } else {
            lines.push(format!("  {}: {summary}", f.path));
        }
    }

    for ff in &resp.failed_files {
        lines.push(format!("FAILED {}: {}", ff.path, ff.error));
        if let Some(ref ad) = ff.ast_diagnostic {
            lines.push(format!(
                "  ast {}:{}:{} {} (+{} err)\n{}",
                ad.path, ad.line, ad.column, ad.kind, ad.new_errors, ad.context_snippet
            ));
        }
    }
    for ad in &resp.ast_diagnostics {
        let already_shown = resp.failed_files.iter().any(|ff| {
            ff.ast_diagnostic
                .as_ref()
                .is_some_and(|d| d.path == ad.path && d.line == ad.line && d.column == ad.column)
        });
        if !already_shown {
            lines.push(format!(
                "ast {}:{}:{} {} (+{} err)\n{}",
                ad.path, ad.line, ad.column, ad.kind, ad.new_errors, ad.context_snippet
            ));
        }
    }
    if let Some(ref err) = resp.error
        && !resp.failed_files.iter().any(|ff| &ff.error == err)
    {
        lines.push(format!("error: {err}"));
    }

    let mut had_failure = resp.edit_status != EditStatus::Committed
        || !resp.failed_files.is_empty()
        || !resp.ast_diagnostics.is_empty()
        || resp.error.is_some();

    match resp.verify_status {
        VerifyStatus::NotRequested => {
            lines.push("verify: not requested".into());
        }
        VerifyStatus::SkippedEditAborted => {
            lines.push("verify: skipped_edit_aborted".into());
        }
        VerifyStatus::SkippedPartialCommit => {
            lines.push("verify: skipped_partial_commit".into());
        }
        VerifyStatus::Passed => {
            if let Some(ref vr) = resp.verify_report {
                lines.push(render_verify_mcp_text(vr));
            } else {
                lines.push("verify PASSED".into());
            }
        }
        VerifyStatus::Failed => {
            had_failure = true;
            if let Some(ref vr) = resp.verify_report {
                lines.push(render_verify_mcp_text(vr));
            } else {
                lines.push("verify FAILED".into());
            }
        }
        VerifyStatus::UncoveredZeroTests => {
            had_failure = true;
            if let Some(ref vr) = resp.verify_report {
                lines.push(render_verify_mcp_text(vr));
            } else {
                lines.push("verify: ZERO tests executed — add or select tests".into());
            }
        }
        VerifyStatus::TaintedByConcurrentEdit => {
            had_failure = true;
            lines.push(
                "verify: TAINTED — files changed during verification; re-run olem_verify".into(),
            );
        }
        VerifyStatus::InfraError => {
            had_failure = true;
            if let Some(ref vr) = resp.verify_report {
                let snippet = truncate_utf8_chars(&vr.output, 800);
                if snippet.is_empty() {
                    lines.push("verify: infra_error".into());
                } else {
                    lines.push(format!("verify: infra_error\n{snippet}"));
                }
                if let Some(ref warn) = vr.persistence_warning {
                    lines.push(format!("warning: {warn}"));
                }
            } else {
                lines.push("verify: infra_error".into());
            }
        }
    }

    if had_failure && let Some(ref id) = resp.op_id {
        lines.push(format!("details: olem status --op {id}"));
    }

    lines.join("\n")
}

fn strip_verify_internal_banners(output: &str) -> &str {
    let mut rest = output;
    loop {
        let trimmed = rest.trim_start_matches('\n');
        if trimmed.starts_with("[Verified FAIL |") || trimmed.starts_with("[Diagnostic |") {
            match trimmed.find('\n') {
                Some(nl) => rest = &trimmed[nl + 1..],
                None => return "",
            }
        } else {
            return trimmed;
        }
    }
}

fn append_archive_capped_lines<'a, T, W, FPath, FRender>(
    out: &mut W,
    items: &'a [T],
    path_fn: FPath,
    mut render_fn: FRender,
) -> fmt::Result
where
    W: fmt::Write + ?Sized,
    FPath: Fn(&T) -> &str,
    FRender: FnMut(&mut W, &'a T) -> fmt::Result,
{
    let is_aux = |item: &&T| olem_graph::map::is_aux_or_archive_rel(path_fn(item));
    let aux_count = items.iter().filter(is_aux).count();
    if aux_count < items.len() && aux_count > 2 {
        for item in items.iter().filter(|item| !is_aux(item)) {
            render_fn(out, item)?;
        }
        for item in items.iter().filter(is_aux).take(2) {
            render_fn(out, item)?;
        }
        let mut dirs = Vec::with_capacity(3);
        for item in items.iter().filter(is_aux).skip(2) {
            let p = path_fn(item);
            let top = p.split('/').next().unwrap_or(p);
            if !dirs.contains(&top) {
                dirs.push(top);
                if dirs.len() == 3 {
                    break;
                }
            }
        }
        write!(
            out,
            "\n  ... [+{} more in archive/fixture dirs (",
            aux_count - 2
        )?;
        for (i, dir) in dirs.iter().enumerate() {
            if i > 0 {
                out.write_str(", ")?;
            }
            out.write_str(dir)?;
        }
        write!(
            out,
            "); pass path=\"{}/\" to inspect]",
            dirs.first().copied().unwrap_or("legacy")
        )?;
    } else {
        for item in items {
            render_fn(out, item)?;
        }
    }
    Ok(())
}

const MAX_NOT_SHOWN_PATHS: usize = 6;

pub(crate) fn format_not_shown_list<S: AsRef<str>>(omitted: &[(S, usize)]) -> String {
    let mut out = String::new();
    write_not_shown_list(&mut out, omitted).expect("String writer cannot fail");
    out
}

fn write_not_shown_list<W: fmt::Write + ?Sized, S: AsRef<str>>(
    out: &mut W,
    omitted: &[(S, usize)],
) -> fmt::Result {
    for (i, (path, n)) in omitted.iter().take(MAX_NOT_SHOWN_PATHS).enumerate() {
        if i > 0 {
            out.write_str(", ")?;
        }
        write!(out, "{} (+{n})", path.as_ref())?;
    }
    if omitted.len() > MAX_NOT_SHOWN_PATHS {
        write!(
            out,
            ", (+{} more files)",
            omitted.len() - MAX_NOT_SHOWN_PATHS
        )?;
    }
    Ok(())
}

#[derive(Default)]
struct TextByteCount(usize);

impl fmt::Write for TextByteCount {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

pub(crate) fn explore_item_text_len(item: &ExploreResultItem) -> usize {
    let mut count = TextByteCount::default();
    write_explore_item_text(&mut count, item).expect("counting writer cannot fail");
    count.0
}

pub(crate) fn slice_section_len(s: &olem_proto::FileSliceResult) -> usize {
    let mut count = TextByteCount::default();
    write_slice_section(&mut count, s).expect("counting writer cannot fail");
    count.0
}

pub(crate) fn outline_text_len(o: &olem_proto::FileOutline) -> usize {
    let mut count = TextByteCount::default();
    write_outline_section(&mut count, o, &mut false).expect("counting writer cannot fail");
    count.0
}

/// Renders a single `ExploreResultItem` as compact, unescaped plain text for MCP or per-item
/// spill sizing. Returns `None` only when an `Outlines` or `Slices` item contains zero entries.
pub(crate) fn render_explore_item_text(item: &ExploreResultItem) -> Option<String> {
    let mut out = String::new();
    write_explore_item_text(&mut out, item)
        .expect("String writer cannot fail")
        .then_some(out)
}

fn write_explore_item_text<W: fmt::Write + ?Sized>(
    out: &mut W,
    item: &ExploreResultItem,
) -> Result<bool, fmt::Error> {
    match item {
        ExploreResultItem::Matches {
            query_index,
            pattern,
            total_matches,
            count_truncated,
            matches,
            files,
            not_shown,
        } => {
            let plus = if *count_truncated { "+" } else { "" };
            write!(
                out,
                "=== Matches [q#{query_index} pattern=\"{pattern}\" total={total_matches}{plus}] ==="
            )?;
            if !files.is_empty() {
                append_archive_capped_lines(
                    out,
                    files,
                    |f| f.as_str(),
                    |out, f| write!(out, "\n{f}"),
                )?;
            } else {
                let mut last_path = "";
                let mut last_scope: Option<&olem_proto::MatchScope> = None;
                append_archive_capped_lines(
                    out,
                    matches,
                    |m| m.path.as_str(),
                    |out, m| {
                        if last_path != m.path {
                            write!(out, "\n{}", m.path)?;
                            last_path = &m.path;
                            last_scope = None;
                        }
                        let mut suffix_end = None;
                        match &m.scope {
                            Some(sc) if m.line == sc.start_line => {
                                if sc.end_line > sc.start_line {
                                    suffix_end = Some(sc.end_line);
                                }
                                last_scope = Some(sc);
                            }
                            Some(sc) => {
                                if last_scope != Some(sc) {
                                    write!(
                                        out,
                                        "\n  @ {} L{}-{}",
                                        sc.name, sc.start_line, sc.end_line
                                    )?;
                                    last_scope = Some(sc);
                                }
                            }
                            None => last_scope = None,
                        }
                        write!(out, "\n  {}: {}", m.line, m.text.trim_start())?;
                        if let Some(end) = suffix_end {
                            write!(out, " [→L{end}]")?;
                        }
                        Ok(())
                    },
                )?;
            }
            if !not_shown.is_empty() && files.is_empty() {
                write!(
                    out,
                    "\n[q#{query_index}: showing {}/{total_matches} matches (max_results, definitions first). Not shown: ",
                    matches.len()
                )?;
                write_not_shown_list(out, not_shown)?;
                out.write_str(". Narrow with path/glob or a more specific pattern.]")?;
            }
        }
        ExploreResultItem::Git {
            query_index,
            args,
            output,
        } => {
            write!(out, "=== Git [q#{query_index} git {args}] ===\n{output}")?;
        }
        ExploreResultItem::Outlines { outlines } => {
            if outlines.is_empty() {
                return Ok(false);
            }
            let mut tip_emitted = false;
            for (i, outline) in outlines.iter().enumerate() {
                if i > 0 {
                    out.write_str("\n\n")?;
                }
                write_outline_section(out, outline, &mut tip_emitted)?;
            }
        }
        ExploreResultItem::Slices { slices } => {
            if slices.is_empty() {
                return Ok(false);
            }
            for (i, slice) in slices.iter().enumerate() {
                if i > 0 {
                    out.write_str("\n\n")?;
                }
                write_slice_section(out, slice)?;
            }
        }
        ExploreResultItem::Spill(page) => {
            write!(
                out,
                "=== SpillPage [spill_id={} offset={}/{}] ===",
                page.spill_id, page.offset, page.total_chunks
            )?;
            for ch in &page.chunks {
                write!(
                    out,
                    "\n--- chunk #{} (score={:.2}) ---\n{}",
                    ch.chunk_index, ch.score, ch.content
                )?;
            }
        }
        ExploreResultItem::Spilled {
            label,
            spill_id,
            summary,
            ..
        } => {
            write!(
                out,
                "=== {label} [Spill spill_id={spill_id}] ===\n{summary}"
            )?;
        }
        ExploreResultItem::Error {
            query_index,
            message,
        } => {
            write!(out, "=== Error [q#{query_index}] ===\n{message}")?;
        }
        ExploreResultItem::Note { text } => out.write_str(text)?,
    }
    Ok(true)
}

pub(crate) fn render_slice_section(s: &olem_proto::FileSliceResult) -> String {
    let mut out = String::new();
    write_slice_section(&mut out, s).expect("String writer cannot fail");
    out
}

fn write_slice_section<W: fmt::Write + ?Sized>(
    out: &mut W,
    s: &olem_proto::FileSliceResult,
) -> fmt::Result {
    write!(
        out,
        "=== Slice {}:L{}-L{} ({}L",
        s.path, s.start_line, s.end_line, s.total_lines
    )?;
    if s.cache_hit {
        write!(out, ", cache_hit=true, saved={}B", s.saved_bytes)?;
    } else {
        if let Some(rev) = &s.rev {
            write!(out, ", rev={rev}")?;
        }
        if let Some(sc) = &s.scope {
            write!(out, ", in {} L{}-{}", sc.name, sc.start_line, sc.end_line)?;
        }
    }
    out.write_str(") ===")?;
    if !s.content.is_empty() {
        write!(out, "\n{}", s.content)?;
    }
    Ok(())
}

fn write_outline_section<W: fmt::Write + ?Sized>(
    out: &mut W,
    o: &olem_proto::FileOutline,
    tip_emitted: &mut bool,
) -> fmt::Result {
    write!(
        out,
        "=== Outline {} ({}, {}L) ===",
        o.path,
        o.grammar.as_str(),
        o.total_lines
    )?;
    for s in &o.symbols {
        out.write_char('\n')?;
        write_outline_symbol_line(out, s)?;
    }
    if o.total_lines >= 200 && !*tip_emitted {
        *tip_emitted = true;
        write!(
            out,
            "\n  [Tip: read spans via read_files \"{}#Symbol\" or \"{}:s-e\"]",
            o.path, o.path
        )?;
    }
    Ok(())
}

fn write_outline_symbol_line<W: fmt::Write + ?Sized>(
    out: &mut W,
    s: &olem_proto::SymbolEntry,
) -> fmt::Result {
    write!(out, "  L{}", s.start_line)?;
    if s.start_line != s.end_line {
        write!(out, "-{}", s.end_line)?;
    }
    let sig = s.signature.trim_end();
    let sig = sig.strip_suffix('{').unwrap_or(sig).trim_end();
    let last_segment = s.name.rsplit("::").next().unwrap_or(&s.name);
    if sig.is_empty() || !sig.contains(last_segment) {
        write!(out, " [{}] {}", s.kind, s.name)?;
        if !sig.is_empty() {
            write!(out, ": {sig}")?;
        }
    } else {
        out.write_char(' ')?;
        for _ in s.name.matches("::") {
            out.write_str("  ")?;
        }
        out.write_str(sig)?;
    }
    Ok(())
}

/// Combines the caller-supplied budget with the host cap: the smaller of the two when both exist.
pub(crate) fn effective_explore_budget(user: Option<usize>, host: HostKind) -> Option<usize> {
    match (user, host.total_inline_cap_bytes()) {
        (Some(u), Some(h)) => Some(u.min(h)),
        (u, h) => u.or(h),
    }
}

fn extract_safe_dotenv_keys(root: &Path, rel_path: &str) -> Option<Vec<String>> {
    let p = Path::new(rel_path);
    let fname = p.file_name()?.to_str()?;
    let is_dotenv = fname == ".env" || fname.starts_with(".env.");
    if !is_dotenv {
        return None;
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        canon_root.join(p)
    };
    let canon = std::fs::canonicalize(candidate).ok()?;
    if !canon.starts_with(&canon_root) {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&canon)
        .ok()?
        .take(16 * 1024)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut keys = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((k_raw, _)) = body.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let valid_upper_env = !key.is_empty()
            && key.len() <= 64
            && key.as_bytes()[0].is_ascii_uppercase()
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && redact_secrets(key).1 == 0;
        if valid_upper_env && !keys.iter().any(|existing| existing == key) {
            keys.push(key.to_string());
            if keys.len() >= 32 {
                break;
            }
        }
    }
    if keys.is_empty() { None } else { Some(keys) }
}

/// Renders an `ExploreResponse` as compact, unescaped plain text for MCP `ContentBlock::text`,
/// preserving U-shaped attention ordering (signatures/errors top, excerpts middle, tests bottom).
pub fn render_explore_mcp_text(resp: &ExploreResponse) -> String {
    render_explore_mcp_text_for_root(resp, None)
}

pub fn render_explore_mcp_text_for_root(resp: &ExploreResponse, root: Option<&Path>) -> String {
    let mut parts: Vec<String> = Vec::new();

    if let Some(ref sid) = resp.spill_id {
        let body = resp.summary.as_deref().unwrap_or("");
        parts.push(format!("[Spill spill_id={sid}]\n{body}"));
    } else if let Some(ref body) = resp.summary {
        parts.push(body.clone());
    }

    for item in &resp.results {
        if let Some(sec) = render_explore_item_text(item) {
            parts.push(sec);
        }
    }

    if !resp.redacted_paths.is_empty() {
        let formatted: Vec<String> = resp
            .redacted_paths
            .iter()
            .map(|rp| {
                if let Some(r) = root
                    && let Some(keys) = extract_safe_dotenv_keys(r, rp)
                {
                    format!("{rp} (values withheld; keys: {})", keys.join(", "))
                } else {
                    rp.clone()
                }
            })
            .collect();
        parts.push(format!(
            "[Redacted sensitive paths: {}]",
            formatted.join(", ")
        ));
    }

    if parts.is_empty() {
        "[No explore results]".to_string()
    } else {
        parts.join("\n\n")
    }
}

#[derive(PartialEq, Eq, Hash)]
struct ModuleEdgeGroupKey<'a> {
    source: olem_proto::EdgeSource,
    from_file: &'a str,
    to_file: &'a str,
}

#[derive(PartialEq, Eq, Hash)]
struct CallEdgeGroupKey<'a> {
    source: olem_proto::EdgeSource,
    from_file: &'a str,
    from_symbol: &'a str,
    to_file: &'a str,
    to_line: usize,
    to_symbol: &'a str,
}

enum GroupedImpactEdge<'a> {
    Module {
        source: olem_proto::EdgeSource,
        from_file: &'a str,
        first_from_line: usize,
        to_file: &'a str,
        first_to_line: usize,
        symbols: Vec<&'a str>,
    },
    Call {
        source: olem_proto::EdgeSource,
        from_file: &'a str,
        from_lines: Vec<usize>,
        from_symbol: &'a str,
        to_file: &'a str,
        to_line: usize,
        to_symbol: &'a str,
    },
}

fn edge_tag(prefix: &str, source: olem_proto::EdgeSource) -> String {
    if prefix == "inferred" && source == olem_proto::EdgeSource::SyntaxInferred {
        String::new()
    } else {
        format!("[{prefix}:{source:?}] ")
    }
}

fn format_grouped_semantic_edges<'a>(
    prefix: &str,
    edges: impl Iterator<Item = &'a olem_proto::SemanticEdge>,
) -> Vec<String> {
    let mut groups: Vec<GroupedImpactEdge<'a>> = Vec::new();
    let mut mod_idx: std::collections::HashMap<ModuleEdgeGroupKey<'a>, usize> =
        std::collections::HashMap::new();
    let mut call_idx: std::collections::HashMap<CallEdgeGroupKey<'a>, usize> =
        std::collections::HashMap::new();

    for e in edges {
        if e.from_symbol == "<module>" {
            let key = ModuleEdgeGroupKey {
                source: e.source,
                from_file: e.from_file.as_str(),
                to_file: e.to_file.as_str(),
            };
            if let Some(&idx) = mod_idx.get(&key) {
                if let GroupedImpactEdge::Module { symbols, .. } = &mut groups[idx]
                    && !symbols.contains(&e.to_symbol.as_str())
                {
                    symbols.push(e.to_symbol.as_str());
                }
            } else {
                mod_idx.insert(key, groups.len());
                groups.push(GroupedImpactEdge::Module {
                    source: e.source,
                    from_file: e.from_file.as_str(),
                    first_from_line: e.from_line,
                    to_file: e.to_file.as_str(),
                    first_to_line: e.to_line,
                    symbols: vec![e.to_symbol.as_str()],
                });
            }
        } else {
            let key = CallEdgeGroupKey {
                source: e.source,
                from_file: e.from_file.as_str(),
                from_symbol: e.from_symbol.as_str(),
                to_file: e.to_file.as_str(),
                to_line: e.to_line,
                to_symbol: e.to_symbol.as_str(),
            };
            if let Some(&idx) = call_idx.get(&key) {
                if let GroupedImpactEdge::Call { from_lines, .. } = &mut groups[idx]
                    && !from_lines.contains(&e.from_line)
                {
                    from_lines.push(e.from_line);
                }
            } else {
                call_idx.insert(key, groups.len());
                groups.push(GroupedImpactEdge::Call {
                    source: e.source,
                    from_file: e.from_file.as_str(),
                    from_lines: vec![e.from_line],
                    from_symbol: e.from_symbol.as_str(),
                    to_file: e.to_file.as_str(),
                    to_line: e.to_line,
                    to_symbol: e.to_symbol.as_str(),
                });
            }
        }
    }

    let mut covered_by_call: Vec<(&str, &str, &str)> = Vec::new();
    for g in &groups {
        if let GroupedImpactEdge::Call {
            from_file,
            to_file,
            to_symbol,
            ..
        } = g
        {
            covered_by_call.push((from_file, to_file, to_symbol));
        }
    }

    groups
        .into_iter()
        .filter_map(|g| match g {
            GroupedImpactEdge::Module {
                source,
                from_file,
                first_from_line,
                to_file,
                first_to_line,
                symbols,
            } => {
                let uncovered: Vec<&str> = symbols
                    .into_iter()
                    .filter(|sym| {
                        !covered_by_call.iter().any(|(cf, tf, csym)| {
                            *cf == from_file
                                && *tf == to_file
                                && (*csym == *sym
                                    || csym
                                        .strip_prefix(*sym)
                                        .is_some_and(|rest| rest.starts_with("::")))
                        })
                    })
                    .collect();
                if uncovered.is_empty() {
                    return None;
                }
                if uncovered.len() == 1 {
                    let target = if to_file == from_file {
                        format!("L{first_to_line}")
                    } else {
                        format!("{to_file}:{first_to_line}")
                    };
                    Some(format!(
                        "  {}{from_file}:{first_from_line} (<module>) -> {target} ({})",
                        edge_tag(prefix, source),
                        uncovered[0]
                    ))
                } else {
                    let sym_str = if uncovered.len() <= 6 {
                        uncovered.join(", ")
                    } else {
                        format!(
                            "{}, +{} more",
                            uncovered[..6].join(", "),
                            uncovered.len() - 6
                        )
                    };
                    Some(format!(
                        "  {}{from_file}:{first_from_line} (<module>) -> {to_file} ({sym_str})",
                        edge_tag(prefix, source)
                    ))
                }
            }
            GroupedImpactEdge::Call {
                source,
                from_file,
                mut from_lines,
                from_symbol,
                to_file,
                to_line,
                to_symbol,
            } => {
                from_lines.sort_unstable();
                let line_str = if from_lines.len() <= 4 {
                    from_lines
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                } else {
                    let head = from_lines[..4]
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    format!("{head},+{}", from_lines.len() - 4)
                };
                let target = if to_file == from_file {
                    format!("L{to_line}")
                } else {
                    format!("{to_file}:{to_line}")
                };
                Some(format!(
                    "  {}{from_file}:{line_str} ({from_symbol}) -> {target} ({to_symbol})",
                    edge_tag(prefix, source)
                ))
            }
        })
        .collect()
}

/// Renders an `ImpactResponse` in U-shaped attention order:
/// - TOP: signature changes, Git co-changes, exact edges, backward slice (primary signal)
/// - MIDDLE: inferred edges, dynamic candidates, historical fix hints
/// - BOTTOM: affected tests, suggested checks, verification outcome
pub fn render_impact_u_shaped(resp: &ImpactResponse) -> String {
    let mut top = Vec::new();
    let mut middle = Vec::new();
    let mut bottom = Vec::new();

    if !resp.signature_changes.is_empty() {
        top.push(format!(
            "=== Signature Changes ({}) ===\n{}",
            resp.signature_changes.len(),
            resp.signature_changes.join("\n")
        ));
    }
    if !resp.co_changes.is_empty() {
        let mut dedup: Vec<&olem_proto::CoChangeMatch> = Vec::new();
        let mut index_by_pair: std::collections::HashMap<(&str, &str), usize> =
            std::collections::HashMap::new();
        for c in &resp.co_changes {
            let key = if c.target_file <= c.co_file {
                (c.target_file.as_str(), c.co_file.as_str())
            } else {
                (c.co_file.as_str(), c.target_file.as_str())
            };
            if let Some(&idx) = index_by_pair.get(&key) {
                let cur = dedup[idx];
                if (c.confidence.to_bits(), c.support) > (cur.confidence.to_bits(), cur.support) {
                    dedup[idx] = c;
                }
            } else {
                index_by_pair.insert(key, dedup.len());
                dedup.push(c);
            }
        }
        let lines: Vec<String> = dedup
            .iter()
            .map(|c| {
                let mut entry = format!(
                    "  ! {} <-> {} (support={}/{}, conf={:.2})",
                    c.target_file, c.co_file, c.support, c.total_target_commits, c.confidence
                );
                for ex in &c.examples {
                    entry.push_str(&format!("\n      e.g. {} {}", ex.commit, ex.subject));
                    for l in &ex.lines {
                        entry.push_str(&format!("\n        {}", redact_secrets(l).0));
                    }
                }
                entry
            })
            .collect();
        top.push(format!(
            "=== Git Co-Changes ({}) — coupled in Git history; edit together (e.g. = how the coupled file changed in recent co-change commits; no git log/show needed) ===\n{}",
            lines.len(),
            lines.join("\n")
        ));
    }
    if !resp.exact_edges.is_empty() {
        let lines = format_grouped_semantic_edges("exact", resp.exact_edges.iter());
        top.push(format!(
            "=== Exact Callers ({}) ===\n{}",
            lines.len(),
            lines.join("\n")
        ));
    }
    if let Some(ref sl) = resp.slice {
        let sl_lines: Vec<String> = sl
            .lines
            .iter()
            .map(|l| format!("  L{} [{:?}]: {}", l.line, l.reason, l.text))
            .collect();
        top.push(format!(
            "=== Backward Slice {}:L{} ({}) ===\n{}",
            sl.path,
            sl.target_line,
            sl.enclosing_symbol.as_deref().unwrap_or("<top>"),
            sl_lines.join("\n")
        ));
    }

    if !resp.inferred_edges.is_empty() {
        let lines = format_grouped_semantic_edges(
            "inferred",
            resp.inferred_edges.iter().filter(|e| {
                resp.co_changes.is_empty() || e.source != olem_proto::EdgeSource::GitCoChange
            }),
        );
        if !lines.is_empty() {
            middle.push(format!(
                "=== Inferred Edges ({}) ===\n{}",
                lines.len(),
                lines.join("\n")
            ));
        }
    }
    if !resp.dynamic_candidates.is_empty() {
        let lines: Vec<String> = resp
            .dynamic_candidates
            .iter()
            .map(|e| {
                format!(
                    "  [dynamic] {} -> {} ({})",
                    e.from_symbol, e.to_symbol, e.from_file
                )
            })
            .collect();
        middle.push(format!(
            "=== Dynamic Candidates ({}) ===\n{}",
            resp.dynamic_candidates.len(),
            lines.join("\n")
        ));
    }
    if !resp.historical_hints.is_empty() {
        let lines: Vec<String> = resp
            .historical_hints
            .iter()
            .map(|h| format!("  [{}] {} (basis: {})", h.symbol, h.hint, h.match_basis))
            .collect();
        middle.push(format!(
            "=== Historical Fix Hints ({}) ===\n{}",
            resp.historical_hints.len(),
            lines.join("\n")
        ));
    }

    if !resp.affected_tests.is_empty() {
        bottom.push(format!(
            "=== Associated Tests ({}) ===\n  {}",
            resp.affected_tests.len(),
            resp.affected_tests.join("\n  ")
        ));
    }
    if !resp.suggested_checks.is_empty() {
        let lines: Vec<String> = resp
            .suggested_checks
            .iter()
            .map(|c| match c.command.as_deref() {
                Some(cmd) if !cmd.is_empty() => {
                    format!("  [{}] {}: `{}` ({})", c.kind, c.target, cmd, c.reason)
                }
                _ => format!("  [{}] {} ({})", c.kind, c.target, c.reason),
            })
            .collect();
        bottom.push(format!(
            "=== Suggested Checks ({}) ===\n{}",
            resp.suggested_checks.len(),
            lines.join("\n")
        ));
    }
    if let Some(ref vr) = resp.verify_report {
        bottom.push(render_verify_mcp_text(vr));
    }

    let rendered = order_u_shaped(top, middle, bottom);
    if rendered.trim().is_empty() {
        "[No callers, co-changes, or affected tests found]".to_string()
    } else {
        rendered
    }
}

const IMPACT_SACRIFICE_ORDER: [&str; 6] = [
    "=== Inferred Edges",
    "=== Dynamic Candidates",
    "=== Exact Callers",
    "=== Git Co-Changes",
    "=== Associated Tests",
    "=== Suggested Checks",
];

struct ImpactSection {
    header: String,
    body: Vec<String>,
    trailing_blanks: usize,
}

fn impact_more_lines_note(n: usize) -> String {
    format!("  … +{n} more lines (budget) — narrow with symbols=[…] or a single path")
}

/// Renders `render_impact_u_shaped` output within `cap` bytes by dropping trailing lines of the
/// least valuable sections first, then hard-truncating as a last resort.
pub fn render_impact_u_shaped_capped(resp: &ImpactResponse, cap: usize) -> String {
    let rendered = render_impact_u_shaped(resp);
    if rendered.len() <= cap {
        return rendered;
    }
    let mut prelude: Vec<&str> = Vec::new();
    let mut sections: Vec<ImpactSection> = Vec::new();
    for line in rendered.split('\n') {
        if line.starts_with("=== ") {
            sections.push(ImpactSection {
                header: line.to_string(),
                body: Vec::new(),
                trailing_blanks: 0,
            });
        } else if let Some(sec) = sections.last_mut() {
            if line.is_empty() {
                sec.trailing_blanks += 1;
            } else {
                for _ in 0..sec.trailing_blanks {
                    sec.body.push(String::new());
                }
                sec.trailing_blanks = 0;
                sec.body.push(line.to_string());
            }
        } else {
            prelude.push(line);
        }
    }
    let render = |sections: &[ImpactSection], notes: &[Option<usize>]| -> String {
        let mut lines: Vec<String> = prelude.iter().map(|l| l.to_string()).collect();
        for (sec, note) in sections.iter().zip(notes) {
            lines.push(sec.header.clone());
            lines.extend(sec.body.iter().cloned());
            if let Some(n) = note {
                lines.push(impact_more_lines_note(*n));
            }
            lines.extend(std::iter::repeat_n(String::new(), sec.trailing_blanks));
        }
        lines.join("\n")
    };
    let mut notes: Vec<Option<usize>> = vec![None; sections.len()];
    let known = |h: &str| IMPACT_SACRIFICE_ORDER.iter().any(|p| h.starts_with(p));
    let mut order: Vec<usize> = Vec::new();
    for prefix in IMPACT_SACRIFICE_ORDER {
        order.extend((0..sections.len()).filter(|&i| sections[i].header.starts_with(prefix)));
    }
    order.extend((0..sections.len()).filter(|&i| !known(&sections[i].header)));
    let mut total = rendered.len();
    for i in order {
        if total <= cap {
            break;
        }
        let original = sections[i].body.len();
        if original == 0 {
            continue;
        }
        let note_cost = impact_more_lines_note(original).len() + 1;
        let mut dropped = 0usize;
        while total + note_cost * usize::from(dropped == 0) > cap && !sections[i].body.is_empty() {
            let line = sections[i].body.pop().unwrap_or_default();
            total -= line.len() + 1;
            dropped += 1;
            if dropped == 1 {
                total += note_cost;
            }
        }
        if dropped > 0 {
            notes[i] = Some(dropped);
        }
    }
    let mut out = render(&sections, &notes);
    if out.len() > cap {
        const SUFFIX: &str = "\n… [truncated (budget)]";
        let mut cut = cap.saturating_sub(SUFFIX.len()).min(out.len());
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str(SUFFIX);
    }
    out
}

#[derive(Default)]
struct RouterState {
    runtimes: std::collections::HashMap<PathBuf, Arc<WorkspaceRuntime>>,
    workspace_locks: std::collections::HashMap<PathBuf, std::sync::Weak<tokio::sync::Mutex<()>>>,
    pending_inits: usize,
}

struct PendingInitGuard {
    state: Arc<parking_lot::Mutex<RouterState>>,
    armed: bool,
}

impl PendingInitGuard {
    fn disarm_locked(&mut self, state: &mut RouterState) {
        if self.armed {
            self.armed = false;
            state.pending_inits = state.pending_inits.saturating_sub(1);
        }
    }
}

impl Drop for PendingInitGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self.state.lock();
            state.pending_inits = state.pending_inits.saturating_sub(1);
        }
    }
}

/// Multi-repository router for globally installed MCP servers (`olem mcp --global`).
/// Lazily discovers and connects to each target repository's UDS/Named-Pipe daemon on demand,
/// allowing a single global plugin installation to serve Desktop Hub and multi-workspace sessions.
#[derive(Clone)]
pub struct DynamicDaemonRouter {
    default_root: PathBuf,
    olem_bin: Option<PathBuf>,
    session_id: String,
    client_pid: Option<u32>,
    parent_pid: Option<u32>,
    host_session_id: Option<String>,
    state: Arc<parking_lot::Mutex<RouterState>>,
    canonical_roots:
        Arc<parking_lot::Mutex<std::collections::HashMap<PathBuf, (PathBuf, std::time::Instant)>>>,
    requests: Arc<parking_lot::Mutex<RouterRequests>>,
    drained: Arc<tokio::sync::Notify>,
    shutdown_lock: Arc<tokio::sync::Mutex<()>>,
    in_flight: Arc<AtomicUsize>,
    capacity: usize,
    idle_timeout: Duration,
    identity_check_ttl: Duration,
}

const MAX_WORKSPACE_RUNTIMES: usize = 8;
const WORKSPACE_RUNTIME_IDLE: Duration = Duration::from_secs(300);
const WORKSPACE_CHECK_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_CANONICAL_ROOT_CACHE_ENTRIES: usize = 64;

#[derive(Default)]
struct RouterRequests {
    closed: bool,
    active: usize,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

struct RouterRequestGuard {
    requests: Arc<parking_lot::Mutex<RouterRequests>>,
    drained: Arc<tokio::sync::Notify>,
}

impl Drop for RouterRequestGuard {
    fn drop(&mut self) {
        self.requests.lock().active -= 1;
        self.drained.notify_waiters();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutePathStamp {
    canonical: PathBuf,
    created: Option<SystemTime>,
    file_signature: Option<BinarySignature>,
    #[cfg(unix)]
    device_inode: (u64, u64),
}

fn route_path_stamp(path: &Path) -> Option<RoutePathStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(RoutePathStamp {
        canonical: std::fs::canonicalize(path).ok()?,
        created: meta.created().ok(),
        file_signature: meta.is_file().then(|| BinarySignature {
            modified: meta.modified().ok(),
            len: meta.len(),
        }),
        #[cfg(unix)]
        device_inode: {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        },
    })
}

struct WorkspaceIdentity(Vec<(PathBuf, Option<RoutePathStamp>)>);

impl WorkspaceIdentity {
    fn capture(repo: &olem_proto::RepoIdentity) -> Self {
        let mut paths = vec![
            repo.worktree_root.clone(),
            repo.git_dir.clone(),
            repo.common_dir.clone(),
            repo.git_dir.join("commondir"),
        ];
        paths.extend(repo.worktree_root.ancestors().map(|p| p.join(".git")));
        Self(
            paths
                .into_iter()
                .map(|p| {
                    let stamp = route_path_stamp(&p);
                    (p, stamp)
                })
                .collect(),
        )
    }

    fn is_current(&self) -> bool {
        self.0
            .iter()
            .all(|(p, stamp)| route_path_stamp(p) == *stamp)
    }
}

enum WorkspaceBackend {
    Direct(OlemEngine),
    Managed(DaemonSessionClient),
}

struct WorkspaceRuntime {
    identity: WorkspaceIdentity,
    backend: WorkspaceBackend,
    last_used: parking_lot::Mutex<std::time::Instant>,
    identity_verified_at: parking_lot::Mutex<std::time::Instant>,
    active_leases: AtomicUsize,
}

impl WorkspaceRuntime {
    fn acquire_lease(self: &Arc<Self>) -> WorkspaceLease {
        self.active_leases.fetch_add(1, Ordering::AcqRel);
        WorkspaceLease(Arc::clone(self))
    }

    fn is_identity_fresh(&self, ttl: Duration) -> bool {
        !ttl.is_zero() && self.identity_verified_at.lock().elapsed() < ttl
    }

    fn refresh_identity_if_current(&self, ttl: Duration) -> bool {
        if self.is_identity_fresh(ttl) {
            return true;
        }
        if self.identity.is_current() {
            *self.identity_verified_at.lock() = std::time::Instant::now();
            true
        } else {
            false
        }
    }

    async fn close(&self) {
        match &self.backend {
            WorkspaceBackend::Direct(engine) => engine.shutdown().await,
            WorkspaceBackend::Managed(client) => {
                client.clear_pooled_stream();
                let live_ep = olem_proto::discover_repo(&client.root).socket_path();
                let detach_req = DaemonRequest::DetachSession {
                    session_id: client.session_id.clone(),
                };
                let sent = DaemonClient::send(&live_ep, &detach_req).await.is_ok();
                if !sent && live_ep != client.socket_path {
                    let _ = DaemonClient::send(&client.socket_path, &detach_req).await;
                }
            }
        }
    }

    async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        let WorkspaceBackend::Managed(client) = &self.backend else {
            anyhow::bail!("workspace is running in direct mode");
        };
        client.send(request).await
    }
}

struct WorkspaceLease(Arc<WorkspaceRuntime>);

impl Drop for WorkspaceLease {
    fn drop(&mut self) {
        *self.0.last_used.lock() = std::time::Instant::now();
        self.0.active_leases.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone)]
pub struct DynamicDaemonClient {
    router: DynamicDaemonRouter,
    root: PathBuf,
}

impl DynamicDaemonClient {
    pub async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        let mut request = request.clone();
        self.router
            .execute(self.root.clone(), move |runtime| async move {
                if let (
                    WorkspaceBackend::Managed(client),
                    DaemonRequest::ExploreSession { session_id, .. },
                ) = (&runtime.backend, &mut request)
                {
                    session_id.clone_from(&client.session_id);
                }
                runtime.send(&request).await
            })
            .await
    }

    pub async fn apply_two_phase(&self, request: ApplyRequest) -> Result<ApplyResponse> {
        self.router
            .execute(self.root.clone(), move |runtime| async move {
                let WorkspaceBackend::Managed(client) = &runtime.backend else {
                    anyhow::bail!("workspace is running in direct mode");
                };
                client.apply_two_phase(request).await
            })
            .await
    }
}

impl DynamicDaemonRouter {
    pub fn new(
        default_root: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        parent_pid: Option<u32>,
        host_session_id: Option<String>,
    ) -> Self {
        Self {
            default_root,
            olem_bin,
            session_id,
            client_pid,
            parent_pid,
            host_session_id,
            state: Arc::new(parking_lot::Mutex::new(RouterState::default())),
            canonical_roots: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            requests: Arc::new(parking_lot::Mutex::new(RouterRequests::default())),
            drained: Arc::new(tokio::sync::Notify::new()),
            shutdown_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight: Arc::new(AtomicUsize::new(0)),
            capacity: MAX_WORKSPACE_RUNTIMES,
            idle_timeout: WORKSPACE_RUNTIME_IDLE,
            identity_check_ttl: WORKSPACE_CHECK_CACHE_TTL,
        }
    }

    fn with_in_flight(mut self, in_flight: Arc<AtomicUsize>) -> Self {
        self.in_flight = in_flight;
        self
    }

    #[cfg(test)]
    fn with_identity_check_ttl(mut self, ttl: Duration) -> Self {
        self.identity_check_ttl = ttl;
        self
    }

    #[cfg(test)]
    fn in_flight_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.in_flight)
    }

    pub fn resolve_worktree(
        &self,
        explicit_wt: Option<&Path>,
        hint_path: Option<&Path>,
    ) -> PathBuf {
        if let Some(wt) = explicit_wt {
            let base = if wt.is_file() {
                wt.parent().unwrap_or(wt)
            } else {
                wt
            };
            return olem_proto::discover_repo_fast(base).worktree_root;
        }
        if let Some(hp) = hint_path
            && hp.is_absolute()
        {
            let base = if hp.is_dir() {
                hp
            } else {
                hp.parent().unwrap_or(hp)
            };
            if base.exists() {
                return olem_proto::discover_repo_fast(base).worktree_root;
            }
        }
        for env_key in [
            "ANTIGRAVITY_WORKSPACE_ROOT",
            "CLAUDE_PROJECT_DIR",
            "CODEX_WORKSPACE_ROOT",
        ] {
            if let Ok(val) = std::env::var(env_key) {
                let p = Path::new(val.trim());
                if !val.trim().is_empty() && p.exists() {
                    return olem_proto::discover_repo_fast(p).worktree_root;
                }
            }
        }
        olem_proto::discover_repo_fast(&self.default_root).worktree_root
    }

    pub async fn client_for(&self, worktree_root: &Path) -> Result<DynamicDaemonClient> {
        if self.requests.lock().closed {
            anyhow::bail!("workspace router is shutting down");
        }
        Ok(DynamicDaemonClient {
            router: self.clone(),
            root: worktree_root.to_path_buf(),
        })
    }

    async fn execute<T, F, Fut>(&self, root: PathBuf, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(Arc<WorkspaceRuntime>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut requests = self.requests.lock();
            if requests.closed {
                anyhow::bail!("workspace router is shutting down");
            }
            requests.tasks.retain(|task| !task.is_finished());
            requests.active += 1;
            let in_flight_guard = InFlightGuard::acquire(Arc::clone(&self.in_flight));
            let guard = RouterRequestGuard {
                requests: self.requests.clone(),
                drained: self.drained.clone(),
            };
            let router = self.clone();
            requests.tasks.push(tokio::spawn(async move {
                let _in_flight = in_flight_guard;
                let _guard = guard;
                let result = match router.runtime_for(&root).await {
                    Ok(lease) => operation(lease.0.clone()).await,
                    Err(err) => Err(err),
                };
                let _ = tx.send(result);
            }));
        }
        rx.await
            .map_err(|_| anyhow::anyhow!("workspace request task failed"))?
    }

    fn canonicalize_cached(&self, root: &Path) -> Result<PathBuf> {
        if !self.identity_check_ttl.is_zero() {
            let cache = self.canonical_roots.lock();
            if let Some((canon, checked_at)) = cache.get(root)
                && checked_at.elapsed() < self.identity_check_ttl
            {
                return Ok(canon.clone());
            }
        }
        let canon = std::fs::canonicalize(root)?;
        if !self.identity_check_ttl.is_zero() {
            let now = std::time::Instant::now();
            let mut cache = self.canonical_roots.lock();
            if cache.len() >= MAX_CANONICAL_ROOT_CACHE_ENTRIES {
                let ttl = self.identity_check_ttl;
                cache.retain(|_, (_, ts)| ts.elapsed() < ttl);
                if cache.len() >= MAX_CANONICAL_ROOT_CACHE_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(root.to_path_buf(), (canon.clone(), now));
        }
        Ok(canon)
    }

    fn invalidate_canonical_root(&self, canon: &Path) {
        self.canonical_roots
            .lock()
            .retain(|k, (v, _)| k != canon && v != canon);
    }

    fn workspace_lock_for(&self, root: &Path) -> Arc<tokio::sync::Mutex<()>> {
        let mut state = self.state.lock();
        if let Some(existing) = state.workspace_locks.get(root).and_then(|w| w.upgrade()) {
            return existing;
        }
        if state.workspace_locks.len() > self.capacity.saturating_mul(4).max(16) {
            state.workspace_locks.retain(|_, w| w.strong_count() > 0);
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        state
            .workspace_locks
            .insert(root.to_path_buf(), Arc::downgrade(&lock));
        lock
    }

    fn pop_evictable_locked(
        state: &mut RouterState,
        idle_timeout: Duration,
        capacity: usize,
        reserve_slot: bool,
    ) -> Vec<(PathBuf, Arc<WorkspaceRuntime>)> {
        let mut evicted = Vec::new();
        loop {
            let candidate = state
                .runtimes
                .iter()
                .filter(|(_, runtime)| runtime.active_leases.load(Ordering::Acquire) == 0)
                .map(|(root, runtime)| (root.clone(), *runtime.last_used.lock()))
                .min_by_key(|(_, used)| *used);
            let Some((root, used)) = candidate else {
                break;
            };
            let over_capacity =
                reserve_slot && (state.runtimes.len() + state.pending_inits >= capacity);
            if used.elapsed() < idle_timeout && !over_capacity {
                break;
            }
            if let Some(runtime) = state.runtimes.remove(&root) {
                evicted.push((root, runtime));
            }
        }
        evicted
    }

    async fn reserve_init_slot(&self) -> Result<PendingInitGuard> {
        let (evicted, guard) = {
            let mut state = self.state.lock();
            let evicted =
                Self::pop_evictable_locked(&mut state, self.idle_timeout, self.capacity, true);
            let guard = if state.runtimes.len() + state.pending_inits < self.capacity {
                state.pending_inits += 1;
                Some(PendingInitGuard {
                    state: Arc::clone(&self.state),
                    armed: true,
                })
            } else {
                None
            };
            (evicted, guard)
        };
        for (root, runtime) in evicted {
            self.invalidate_canonical_root(&root);
            runtime.close().await;
        }
        if let Some(guard) = guard {
            return Ok(guard);
        }
        anyhow::bail!("workspace runtime capacity reached; all workspaces have active requests")
    }

    async fn runtime_for(&self, root: &Path) -> Result<WorkspaceLease> {
        let canon = self.canonicalize_cached(root)?;
        {
            let state = self.state.lock();
            if let Some(runtime) = state.runtimes.get(&canon)
                && runtime.is_identity_fresh(self.identity_check_ttl)
            {
                return Ok(runtime.acquire_lease());
            }
        }

        // Per-workspace async lock coalesces concurrent cold inits for the same workspace
        // without ever blocking lookups or requests on already-warm workspaces.
        let ws_lock = self.workspace_lock_for(&canon);
        let _ws_guard = ws_lock.lock().await;

        let existing = { self.state.lock().runtimes.get(&canon).cloned() };
        if let Some(runtime) = existing {
            if runtime.refresh_identity_if_current(self.identity_check_ttl) {
                let state = self.state.lock();
                if let Some(cur) = state.runtimes.get(&canon)
                    && Arc::ptr_eq(cur, &runtime)
                {
                    return Ok(cur.acquire_lease());
                }
            } else {
                let to_close = {
                    let mut state = self.state.lock();
                    match state.runtimes.get(&canon) {
                        Some(cur) if Arc::ptr_eq(cur, &runtime) => {
                            if cur.active_leases.load(Ordering::Acquire) > 0 {
                                anyhow::bail!(
                                    "workspace identity changed while requests are active; retry after they finish"
                                );
                            }
                            state.runtimes.remove(&canon)
                        }
                        _ => None,
                    }
                };
                self.invalidate_canonical_root(&canon);
                if let Some(old) = to_close {
                    old.close().await;
                }
            }
        }

        let mut pending_slot = self.reserve_init_slot().await?;

        let root_for_discover = canon.clone();
        let repo = tokio::task::spawn_blocking(move || olem_proto::discover_repo(&root_for_discover))
            .await
            .map_err(|err| anyhow::anyhow!("workspace discovery task failed: {err}"))?;
        if repo.worktree_root != canon {
            self.invalidate_canonical_root(&canon);
            anyhow::bail!("workspace root changed; retry with the current repository root");
        }
        let backend = if let Some(bin) = &self.olem_bin {
            DaemonClient::ensure_running(bin, &canon, &repo.socket_path()).await?;
            let endpoint = repo.socket_path();
            match DaemonClient::send(&endpoint, &DaemonRequest::Ping).await? {
                DaemonResponse::Pong { repo_id, .. } if repo_id == repo.repo_id => {}
                _ => anyhow::bail!("daemon endpoint does not match workspace repository identity"),
            }
            let session_id = format!("{}:{}", self.session_id, next_mcp_session_id());
            match DaemonClient::send(
                &endpoint,
                &DaemonRequest::AttachSession {
                    session_id: session_id.clone(),
                    worktree_root: canon.clone(),
                    client_pid: self.client_pid,
                    parent_pid: self.parent_pid,
                    host_session_id: self.host_session_id.clone(),
                },
            )
            .await
            {
                Ok(DaemonResponse::SessionAck { .. }) => {}
                result => {
                    let _ =
                        DaemonClient::send(&endpoint, &DaemonRequest::DetachSession { session_id })
                            .await;
                    anyhow::bail!("failed to attach workspace session: {result:?}");
                }
            }
            let client = DaemonSessionClient::new(
                canon.clone(),
                endpoint.clone(),
                self.olem_bin.clone(),
                session_id,
                self.client_pid,
                self.parent_pid,
                self.host_session_id.clone(),
            );
            client.seed_verified_endpoint(repo.clone(), endpoint);
            WorkspaceBackend::Managed(client)
        } else {
            let root_for_open = canon.clone();
            let engine = tokio::task::spawn_blocking(move || OlemEngine::open(&root_for_open))
                .await
                .map_err(|err| anyhow::anyhow!("workspace open task failed: {err}"))??;
            WorkspaceBackend::Direct(engine)
        };
        let now = std::time::Instant::now();
        let runtime = Arc::new(WorkspaceRuntime {
            identity: WorkspaceIdentity::capture(&repo),
            backend,
            last_used: parking_lot::Mutex::new(now),
            identity_verified_at: parking_lot::Mutex::new(now),
            active_leases: AtomicUsize::new(0),
        });
        let lease = {
            let mut state = self.state.lock();
            pending_slot.disarm_locked(&mut state);
            let lease = runtime.acquire_lease();
            state.runtimes.insert(canon, runtime);
            lease
        };
        Ok(lease)
    }

    async fn reap_idle(&self) {
        let evicted = {
            let mut state = self.state.lock();
            Self::pop_evictable_locked(&mut state, self.idle_timeout, self.capacity, false)
        };
        for (root, runtime) in evicted {
            self.invalidate_canonical_root(&root);
            runtime.close().await;
        }
    }

    pub async fn shutdown(&self) {
        let _shutdown = self.shutdown_lock.lock().await;
        self.requests.lock().closed = true;
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.requests.lock().active == 0 {
                break;
            }
            notified.await;
        }
        let tasks = std::mem::take(&mut self.requests.lock().tasks);
        for task in tasks {
            let _ = task.await;
        }
        let drained: Vec<Arc<WorkspaceRuntime>> = {
            let mut state = self.state.lock();
            state.workspace_locks.clear();
            state.runtimes.drain().map(|(_, rt)| rt).collect()
        };
        self.canonical_roots.lock().clear();
        for runtime in drained {
            runtime.close().await;
        }
    }
}

const FAILING_TEST_READ_MAX_SPAN: usize = 45;
const FAILING_TEST_READ_TAIL_LINES: usize = 5;

/// Builds a `path:start-end` read spec covering the failing test body from verify diagnostics.
pub(crate) fn failing_test_read_spec(
    diag: &olem_proto::FailureDiagnosticSnapshot,
) -> Option<String> {
    let (file, line) = diag.frames.iter().find_map(|f| {
        let file = f.file.as_deref()?;
        Some((file, f.line?))
    })?;
    let path = Path::new(file);
    if path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let from_frames = diag
        .frames
        .iter()
        .filter(|f| f.file.as_deref() == Some(file))
        .filter_map(|f| f.line);
    let from_slice = diag.source_slice.iter().filter_map(|l| {
        l.trim_start()
            .strip_prefix('L')?
            .split_once(':')?
            .0
            .parse::<usize>()
            .ok()
    });
    let start = from_frames.chain(from_slice).chain([line]).min()?;
    let end = line + FAILING_TEST_READ_TAIL_LINES;
    (start < line && end - start <= FAILING_TEST_READ_MAX_SPAN)
        .then(|| format!("{file}:{start}-{end}"))
}

fn single_fresh_slice(resp: &ExploreResponse) -> Option<&olem_proto::FileSliceResult> {
    let slices = resp.results.iter().find_map(|i| match i {
        ExploreResultItem::Slices { slices } => Some(slices),
        _ => None,
    })?;
    let [slice] = slices.as_slice() else {
        return None;
    };
    (!slice.cache_hit
        && !slice.content.is_empty()
        && !["[Error]", "[Redirect]", "[Cache Hit]"]
            .iter()
            .any(|p| slice.content.starts_with(p)))
    .then_some(slice)
}

fn is_line_range_tail(tail: &str) -> bool {
    if tail
        .chars()
        .all(|c| c.is_ascii_digit() || c == '-' || c == 'L')
    {
        return true;
    }
    let Some((s, e)) = tail.split_once('-') else {
        return false;
    };
    let side_ok = |side: &str, placeholders: &[&str]| {
        let lower = side.to_ascii_lowercase();
        lower.is_empty()
            || placeholders.contains(&lower.as_str())
            || side
                .strip_prefix('L')
                .unwrap_or(side)
                .chars()
                .all(|c| c.is_ascii_digit())
    };
    side_ok(s, &["s", "start"]) && side_ok(e, &["e", "end", "$"])
}

fn strip_read_file_spec_decorations(raw: &str) -> &str {
    let no_query = raw.split('?').next().unwrap_or(raw);
    let no_frag = no_query.split('#').next().unwrap_or(no_query);
    if let Some((prefix, tail)) = no_frag.rsplit_once(':')
        && !prefix.is_empty()
        && is_line_range_tail(tail)
    {
        // Guard Windows drive prefix like `C:\foo` where `prefix` is 1 char
        if prefix.len() > 1 {
            return prefix;
        }
    }
    no_frag
}

fn first_absolute_path_hint(args: &JsonObject) -> Option<PathBuf> {
    let check_str = |s: &str| -> Option<PathBuf> {
        let clean = strip_read_file_spec_decorations(s.trim());
        let p = Path::new(clean);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else {
            None
        }
    };

    for arr_key in ["read_files", "outline_paths", "changed_files", "paths"] {
        if let Some(Value::Array(items)) = args.get(arr_key) {
            for item in items {
                if let Some(s) = item.as_str()
                    && let Some(p) = check_str(s)
                {
                    return Some(p);
                }
            }
        }
    }
    for obj_arr_key in ["read_slices", "edits", "queries"] {
        if let Some(Value::Array(items)) = args.get(obj_arr_key) {
            for item in items {
                if let Some(p_str) = item
                    .as_object()
                    .and_then(|o| o.get("path"))
                    .and_then(Value::as_str)
                    && let Some(p) = check_str(p_str)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn relativize_path_string_to_root(
    raw: &str,
    root: &Path,
    root_canon: Option<&Path>,
) -> Option<String> {
    let trimmed = raw.trim();
    let clean_path_part = strip_read_file_spec_decorations(trimmed);
    let suffix = &trimmed[clean_path_part.len()..];
    let p = Path::new(clean_path_part);
    if !p.is_absolute() {
        return None;
    }
    if let Ok(rel) = p.strip_prefix(root) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let norm = if rel_str.is_empty() {
            ".".to_string()
        } else {
            rel_str
        };
        return Some(format!("{norm}{suffix}"));
    }
    if let Some(rc) = root_canon {
        if let Ok(rel) = p.strip_prefix(rc) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let norm = if rel_str.is_empty() {
                ".".to_string()
            } else {
                rel_str
            };
            return Some(format!("{norm}{suffix}"));
        }
        if let Ok(pc) = std::fs::canonicalize(p)
            && let Ok(rel) = pc.strip_prefix(rc)
        {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let norm = if rel_str.is_empty() {
                ".".to_string()
            } else {
                rel_str
            };
            return Some(format!("{norm}{suffix}"));
        }
    }
    None
}

fn relativize_arg_paths_to_root(args: &mut JsonObject, root: &Path) {
    let root_canon = std::fs::canonicalize(root).ok();
    let rc = root_canon.as_deref();

    for arr_key in ["read_files", "outline_paths", "changed_files", "paths"] {
        if let Some(Value::Array(items)) = args.get_mut(arr_key) {
            for item in items {
                if let Some(s) = item.as_str()
                    && let Some(rel) = relativize_path_string_to_root(s, root, rc)
                {
                    *item = Value::String(rel);
                }
            }
        }
    }
    for obj_arr_key in ["read_slices", "edits", "queries"] {
        if let Some(Value::Array(items)) = args.get_mut(obj_arr_key) {
            for item in items {
                if let Some(obj) = item.as_object_mut() {
                    if let Some(s) = obj.get("path").and_then(Value::as_str)
                        && let Some(rel) = relativize_path_string_to_root(s, root, rc)
                    {
                        obj.insert("path".to_string(), Value::String(rel));
                    }
                    if let Some(Value::Array(sub_paths)) = obj.get_mut("paths") {
                        for sp in sub_paths {
                            if let Some(s) = sp.as_str()
                                && let Some(rel) = relativize_path_string_to_root(s, root, rc)
                            {
                                *sp = Value::String(rel);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
enum ExecutionBackend {
    Daemon(DaemonSessionClient),
    DynamicDaemon(DynamicDaemonRouter),
    Direct(OlemEngine),
}

struct InFlightGuard(Arc<AtomicUsize>);
impl InFlightGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Stdio MCP server supporting `lite` (3 tools) and `full`/`ultra` (5 tools), host-aware
/// slice inline budgets (`--host dsh|agy|claude` total caps), and idle binary-update tracking.
#[derive(Clone)]
pub struct OlemMcpServer {
    backend: ExecutionBackend,
    session_id: String,
    mode: OlemMode,
    host: HostKind,
    tools: Vec<Tool>,
    in_flight: Arc<AtomicUsize>,
}

impl OlemMcpServer {
    pub fn direct(engine: OlemEngine) -> Self {
        Self::direct_with_options(engine, OlemMode::Full, HostKind::Auto)
    }

    pub fn direct_with_options(engine: OlemEngine, mode: OlemMode, host: HostKind) -> Self {
        let sidecar_active = olem_edit::sidecar::is_sidecar_active(engine.worktree_root());
        Self {
            backend: ExecutionBackend::Direct(engine),
            session_id: next_mcp_session_id(),
            mode,
            host,
            tools: tool_definitions_with_sidecar(mode, sidecar_active),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn via_daemon(root: PathBuf, socket_path: PathBuf) -> Self {
        Self::via_daemon_with_options(
            root,
            socket_path,
            next_mcp_session_id(),
            OlemMode::Full,
            HostKind::Auto,
        )
    }

    pub fn via_daemon_with_session(
        root: PathBuf,
        socket_path: PathBuf,
        session_id: String,
    ) -> Self {
        Self::via_daemon_with_options(
            root,
            socket_path,
            session_id,
            OlemMode::Full,
            HostKind::Auto,
        )
    }

    pub fn via_daemon_with_options(
        root: PathBuf,
        socket_path: PathBuf,
        session_id: String,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        Self::via_daemon_managed(
            root,
            socket_path,
            None,
            session_id,
            None,
            None,
            None,
            mode,
            host,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn via_daemon_managed(
        root: PathBuf,
        socket_path: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        parent_pid: Option<u32>,
        host_session_id: Option<String>,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        let sidecar_active = olem_edit::sidecar::is_sidecar_active(&root);
        let client = DaemonSessionClient::new(
            root,
            socket_path,
            olem_bin,
            session_id.clone(),
            client_pid,
            parent_pid,
            host_session_id,
        );
        Self {
            backend: ExecutionBackend::Daemon(client),
            session_id,
            mode,
            host,
            tools: tool_definitions_with_sidecar(mode, sidecar_active),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn via_dynamic_daemon(
        default_root: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        parent_pid: Option<u32>,
        host_session_id: Option<String>,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        let sidecar_active = olem_edit::sidecar::is_sidecar_active(&default_root);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let router = DynamicDaemonRouter::new(
            default_root,
            olem_bin,
            session_id.clone(),
            client_pid,
            parent_pid,
            host_session_id,
        )
        .with_in_flight(Arc::clone(&in_flight));
        Self {
            backend: ExecutionBackend::DynamicDaemon(router),
            session_id,
            mode,
            host,
            tools: tool_definitions_with_sidecar(mode, sidecar_active),
            in_flight,
        }
    }

    pub fn bound_root(&self) -> &Path {
        match &self.backend {
            ExecutionBackend::Daemon(client) => &client.root,
            ExecutionBackend::DynamicDaemon(router) => &router.default_root,
            ExecutionBackend::Direct(engine) => engine.worktree_root(),
        }
    }

    pub fn is_dynamic(&self) -> bool {
        matches!(self.backend, ExecutionBackend::DynamicDaemon(_))
    }

    fn sanitize_mcp_arguments(&self, mut args: JsonObject) -> Result<(PathBuf, Value)> {
        match &self.backend {
            ExecutionBackend::DynamicDaemon(router) => {
                let explicit_wt = if let Some(raw_wt) = args.remove("worktree_root")
                    && !raw_wt.is_null()
                {
                    let s = raw_wt.as_str().ok_or_else(|| {
                        anyhow::anyhow!("worktree_root must be a string when provided")
                    })?;
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        let p = Path::new(trimmed);
                        if !p.exists() {
                            anyhow::bail!("worktree_root '{trimmed}' does not exist");
                        }
                        Some(p.to_path_buf())
                    }
                } else {
                    None
                };
                let hint = if explicit_wt.is_none() {
                    first_absolute_path_hint(&args)
                } else {
                    None
                };
                let resolved_root =
                    router.resolve_worktree(explicit_wt.as_deref(), hint.as_deref());
                relativize_arg_paths_to_root(&mut args, &resolved_root);
                Ok((resolved_root, Value::Object(args)))
            }
            ExecutionBackend::Daemon(_) | ExecutionBackend::Direct(_) => {
                if let Some(raw_wt) = args.remove("worktree_root")
                    && !raw_wt.is_null()
                {
                    let s = raw_wt.as_str().ok_or_else(|| {
                        anyhow::anyhow!("worktree_root must be a string when provided")
                    })?;
                    if !s.trim().is_empty() {
                        let bound_canon = std::fs::canonicalize(self.bound_root())
                            .unwrap_or_else(|_| self.bound_root().to_path_buf());
                        let arg_canon = std::fs::canonicalize(Path::new(s)).map_err(|_| {
                            anyhow::anyhow!(
                                "worktree_root '{s}' is outside bound workspace '{}'",
                                self.bound_root().display()
                            )
                        })?;
                        if arg_canon != bound_canon {
                            anyhow::bail!(
                                "worktree_root '{s}' is outside bound workspace '{}'",
                                self.bound_root().display()
                            );
                        }
                    }
                }
                let bound = self.bound_root().to_path_buf();
                relativize_arg_paths_to_root(&mut args, &bound);
                Ok((bound, Value::Object(args)))
            }
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn mode(&self) -> OlemMode {
        self.mode
    }

    pub fn in_flight_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.in_flight)
    }

    async fn dispatch_explore(
        &self,
        effective_root: PathBuf,
        mut req: ExploreRequest,
    ) -> Result<ExploreResponse> {
        req.worktree_root = Some(effective_root.clone());
        req.max_inline_bytes = effective_explore_budget(req.max_inline_bytes, self.host);
        match &self.backend {
            ExecutionBackend::Direct(engine) => {
                engine
                    .explore_with_session(req, Some(&self.session_id))
                    .await
            }
            ExecutionBackend::Daemon(client) => {
                match client
                    .send(&DaemonRequest::ExploreSession {
                        session_id: self.session_id.clone(),
                        request: req,
                    })
                    .await?
                {
                    DaemonResponse::Explore(resp) => Ok(resp),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
            ExecutionBackend::DynamicDaemon(router) => {
                if router.olem_bin.is_none() {
                    let session_id = self.session_id.clone();
                    return router
                        .execute(effective_root, move |runtime| async move {
                            let WorkspaceBackend::Direct(engine) = &runtime.backend else {
                                anyhow::bail!("expected direct workspace runtime");
                            };
                            engine.explore_with_session(req, Some(&session_id)).await
                        })
                        .await;
                }
                let client = router.client_for(&effective_root).await?;
                match client
                    .send(&DaemonRequest::ExploreSession {
                        session_id: self.session_id.clone(),
                        request: req,
                    })
                    .await?
                {
                    DaemonResponse::Explore(resp) => Ok(resp),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
        }
    }

    async fn dispatch_apply(
        &self,
        effective_root: PathBuf,
        mut req: ApplyRequest,
    ) -> Result<ApplyResponse> {
        req.worktree_root = Some(effective_root.clone());
        match &self.backend {
            ExecutionBackend::Direct(engine) => engine.apply(req).await,
            ExecutionBackend::Daemon(client) => client.apply_two_phase(req).await,
            ExecutionBackend::DynamicDaemon(router) => {
                if router.olem_bin.is_none() {
                    return router
                        .execute(effective_root, move |runtime| async move {
                            let WorkspaceBackend::Direct(engine) = &runtime.backend else {
                                anyhow::bail!("expected direct workspace runtime");
                            };
                            engine.apply(req).await
                        })
                        .await;
                }
                let client = router.client_for(&effective_root).await?;
                client.apply_two_phase(req).await
            }
        }
    }

    async fn dispatch_verify(
        &self,
        effective_root: PathBuf,
        mut req: VerifyRequest,
    ) -> Result<VerifyResponse> {
        // Never allow untrusted MCP model arguments to self-disable network isolation!
        req.allow_network = false;
        req.worktree_root = Some(effective_root.clone());
        if req.mode.is_none() {
            req.mode = Some(self.mode);
        }
        if req.client_env.is_empty() {
            req.client_env = olem_proto::capture_client_toolchain_env();
        }
        match &self.backend {
            ExecutionBackend::Direct(engine) => engine.verify(req).await,
            ExecutionBackend::Daemon(client) => {
                match client.send(&DaemonRequest::Verify(req)).await? {
                    DaemonResponse::Verify(resp) => Ok(resp),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
            ExecutionBackend::DynamicDaemon(router) => {
                if router.olem_bin.is_none() {
                    return router
                        .execute(effective_root, move |runtime| async move {
                            let WorkspaceBackend::Direct(engine) = &runtime.backend else {
                                anyhow::bail!("expected direct workspace runtime");
                            };
                            engine.verify(req).await
                        })
                        .await;
                }
                let client = router.client_for(&effective_root).await?;
                match client.send(&DaemonRequest::Verify(req)).await? {
                    DaemonResponse::Verify(resp) => Ok(resp),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
        }
    }

    async fn dispatch_impact(
        &self,
        effective_root: PathBuf,
        mut req: ImpactRequest,
    ) -> Result<ImpactResponse> {
        req.worktree_root = Some(effective_root.clone());
        match &self.backend {
            ExecutionBackend::Direct(engine) => engine.impact(req).await,
            ExecutionBackend::Daemon(client) => {
                match client.send(&DaemonRequest::Impact(req)).await? {
                    DaemonResponse::Impact(resp) => Ok(resp),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
            ExecutionBackend::DynamicDaemon(router) => {
                if router.olem_bin.is_none() {
                    return router
                        .execute(effective_root, move |runtime| async move {
                            let WorkspaceBackend::Direct(engine) = &runtime.backend else {
                                anyhow::bail!("expected direct workspace runtime");
                            };
                            engine.impact(req).await
                        })
                        .await;
                }
                let client = router.client_for(&effective_root).await?;
                match client.send(&DaemonRequest::Impact(req)).await? {
                    DaemonResponse::Impact(resp) => Ok(resp),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
        }
    }

    async fn dispatch_code_mode(
        &self,
        effective_root: PathBuf,
        mut req: CodeModeRequest,
    ) -> Result<Value> {
        req.worktree_root = Some(effective_root.clone());
        match &self.backend {
            ExecutionBackend::Direct(engine) => {
                let resp = engine.code_mode(req, None).await?;
                Ok(serde_json::to_value(resp)?)
            }
            ExecutionBackend::Daemon(client) => {
                match client.send(&DaemonRequest::CodeMode(req)).await? {
                    DaemonResponse::CodeMode { result } => Ok(serde_json::to_value(result)?),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
            ExecutionBackend::DynamicDaemon(router) => {
                if router.olem_bin.is_none() {
                    return router
                        .execute(effective_root, move |runtime| async move {
                            let WorkspaceBackend::Direct(engine) = &runtime.backend else {
                                anyhow::bail!("expected direct workspace runtime");
                            };
                            Ok(serde_json::to_value(engine.code_mode(req, None).await?)?)
                        })
                        .await;
                }
                let client = router.client_for(&effective_root).await?;
                match client.send(&DaemonRequest::CodeMode(req)).await? {
                    DaemonResponse::CodeMode { result } => Ok(serde_json::to_value(result)?),
                    DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                }
            }
        }
    }

    pub async fn invoke_tool_json(&self, name: &str, raw_args: Value) -> Result<String> {
        if self.mode == OlemMode::Lite && matches!(name, "olem_impact" | "olem_code_mode") {
            anyhow::bail!("tool '{name}' is disabled in lite mode; enable full or ultra mode");
        }
        let mut args_obj = match raw_args {
            Value::Null => JsonObject::new(),
            Value::Object(m) => m,
            _ => anyhow::bail!("MCP tool arguments must be a JSON object"),
        };
        strip_host_wrapper_fields(&mut args_obj);
        let alias_notes = normalize_mcp_aliases(name, &mut args_obj);
        let redact_err = |e: anyhow::Error| anyhow::anyhow!(redact_secrets(&e.to_string()).0);
        validate_mcp_tool_fields(name, &args_obj).map_err(redact_err)?;
        let (effective_root, args_val) =
            self.sanitize_mcp_arguments(args_obj).map_err(redact_err)?;
        self.dispatch_tool_text(name, effective_root, args_val)
            .await
            .map(|text| prepend_alias_notes(text, &alias_notes))
            .map_err(|e| anyhow::anyhow!(redact_secrets(&e.to_string()).0))
    }

    async fn dispatch_tool_text(
        &self,
        name: &str,
        effective_root: PathBuf,
        args_val: Value,
    ) -> Result<String> {
        fn render_redacted_json(mut val: Value) -> String {
            redact_json_strings(&mut val);
            serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string())
        }
        match name {
            "olem_explore" => {
                let req: ExploreRequest = serde_json::from_value(args_val)
                    .map_err(|e| anyhow::anyhow!("invalid olem_explore arguments: {e}"))?;
                let resp = self.dispatch_explore(effective_root.clone(), req).await?;
                Ok(redact_secrets_keep_lines(&render_explore_mcp_text_for_root(
                    &resp,
                    Some(&effective_root),
                ))
                .0)
            }
            "olem_apply" => {
                let req: ApplyRequest = serde_json::from_value(args_val)
                    .map_err(|e| anyhow::anyhow!("invalid olem_apply arguments: {e}"))?;
                let resp = self.dispatch_apply(effective_root, req).await?;
                Ok(redact_secrets_keep_lines(&render_apply_mcp_text(&resp)).0)
            }
            "olem_verify" => {
                let req: VerifyRequest = serde_json::from_value(args_val)
                    .map_err(|e| anyhow::anyhow!("invalid olem_verify arguments: {e}"))?;
                let resp = self.dispatch_verify(effective_root.clone(), req).await?;
                let mut text = redact_secrets_keep_lines(&render_verify_mcp_text(&resp)).0;
                if !resp.passed
                    && let Some(spec) = resp
                        .diagnostic_snapshot
                        .as_ref()
                        .and_then(failing_test_read_spec)
                    && let Ok(explored) = self
                        .dispatch_explore(
                            effective_root,
                            ExploreRequest {
                                read_files: vec![spec],
                                internal_peek: true,
                                ..Default::default()
                            },
                        )
                        .await
                    && let Some(slice) = single_fresh_slice(&explored)
                {
                    let extra = redact_secrets_keep_lines(&render_slice_section(slice)).0;
                    let cap = self
                        .host
                        .total_inline_cap_bytes()
                        .unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                    if text.len() + 2 + extra.len() <= cap {
                        text.push_str("\n\n");
                        text.push_str(&extra);
                    }
                }
                Ok(text)
            }
            "olem_impact" => {
                let req: ImpactRequest = serde_json::from_value(args_val)
                    .map_err(|e| anyhow::anyhow!("invalid olem_impact arguments: {e}"))?;
                let resp = self.dispatch_impact(effective_root, req).await?;
                Ok(redact_secrets_keep_lines(&render_impact_u_shaped_capped(
                    &resp,
                    self.host
                        .total_inline_cap_bytes()
                        .unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES),
                ))
                .0)
            }
            "olem_code_mode" => {
                let req: CodeModeRequest = serde_json::from_value(args_val)
                    .map_err(|e| anyhow::anyhow!("invalid olem_code_mode arguments: {e}"))?;
                Ok(render_redacted_json(
                    self.dispatch_code_mode(effective_root, req).await?,
                ))
            }
            other => anyhow::bail!("unknown tool '{other}'"),
        }
    }
}

impl ServerHandler for OlemMcpServer {
    fn get_info(&self) -> ServerConfig {
        let base_instr = match self.mode {
            OlemMode::Lite => {
                "Olem (lite): batch searches/outlines/slices with olem_explore, edit+AST gate+verify via olem_apply, verify with olem_verify."
            }
            OlemMode::Full | OlemMode::Ultra => {
                "Olem: olem_explore (search/outline/slice), olem_apply (edit+AST gate+verify), olem_verify, olem_impact (callers/co-change/slice/hints), olem_code_mode (read-only TS sandbox)."
            }
        };
        let instr = if matches!(self.host, HostKind::Dsh | HostKind::Codex) {
            // Avoid scanning user `$HOME` when running in `--global` unbound mode outside a Git repo!
            let dsh_repo = olem_proto::discover_repo_fast(self.bound_root());
            if !self.is_dynamic() || dsh_repo.is_git_repo {
                let l0 = olem_graph::build_l0_map_fast(
                    &dsh_repo.worktree_root,
                    olem_graph::map::DEFAULT_L0_MAX_BYTES,
                    6,
                );
                if l0.total_files > 0 && !l0.rendered.trim().is_empty() {
                    format!("{base_instr}\n\n{}", l0.rendered)
                } else {
                    base_instr.to_string()
                }
            } else {
                base_instr.to_string()
            }
        } else {
            base_instr.to_string()
        };
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("olem", env!("CARGO_PKG_VERSION")))
            .with_instructions(instr)
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        let tools = self.tools.clone();
        async move { Ok(ListToolsResult::with_all_items(tools)) }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tools.iter().find(|t| t.name == name).cloned()
    }

    #[allow(clippy::manual_async_fn)]
    fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<CallToolResponse, McpError>> + Send + '_ {
        async move {
            let _guard = InFlightGuard::acquire(Arc::clone(&self.in_flight));

            let name = request.name.as_ref();
            if self.mode == OlemMode::Lite && matches!(name, "olem_impact" | "olem_code_mode") {
                return Err(McpError::invalid_params(
                    format!("tool '{name}' is disabled in lite mode; enable full or ultra mode"),
                    None,
                ));
            }

            let mut raw_args_obj = request.arguments.unwrap_or_default();
            strip_host_wrapper_fields(&mut raw_args_obj);
            let alias_notes = normalize_mcp_aliases(name, &mut raw_args_obj);
            if let Err(err) = validate_mcp_tool_fields(name, &raw_args_obj) {
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redact_secrets(&err.to_string()).0),
                ])));
            }
            let (effective_root, args_val) = match self.sanitize_mcp_arguments(raw_args_obj) {
                Ok(v) => v,
                Err(err) => {
                    return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                        ContentBlock::text(redact_secrets(&err.to_string()).0),
                    ])));
                }
            };
            if !matches!(
                name,
                "olem_explore" | "olem_apply" | "olem_verify" | "olem_impact" | "olem_code_mode"
            ) {
                return Err(McpError::invalid_params(
                    format!("unknown tool '{name}'"),
                    None,
                ));
            }
            let result_text = self
                .dispatch_tool_text(name, effective_root, args_val)
                .await;

            match result_text {
                Ok(text) => Ok(CallToolResponse::Complete(CallToolResult::success(vec![
                    ContentBlock::text(prepend_alias_notes(text, &alias_notes)),
                ]))),
                Err(err) => Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redact_secrets(&err.to_string()).0),
                ]))),
            }
        }
    }
}

/// Runs the stdio MCP server with default full mode & auto host detection.
pub async fn run_stdio_mcp(root: &Path, direct: bool, olem_bin: Option<&Path>) -> Result<()> {
    run_stdio_mcp_with_options(root, direct, olem_bin, OlemMode::Full, HostKind::Auto).await
}

/// Runs the stdio MCP server until the host closes stdin OR the on-disk binary updates while idle.
pub async fn run_stdio_mcp_with_options(
    root: &Path,
    direct: bool,
    olem_bin: Option<&Path>,
    mode: OlemMode,
    host: HostKind,
) -> Result<()> {
    let repo = olem_proto::discover_repo(root);
    let exe_watch = olem_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok());
    let initial_sig = exe_watch.as_deref().and_then(BinarySignature::from_path);

    let spawn_binary_watcher =
        |in_flight: Arc<AtomicUsize>| -> Option<tokio::task::JoinHandle<()>> {
            let (path, sig) = (exe_watch.clone()?, initial_sig?);
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(2));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if in_flight.load(Ordering::Acquire) == 0 && has_binary_changed(&path, sig) {
                        // Clean idle exit so host automatically spawns the updated `olem` binary
                        std::process::exit(0);
                    }
                }
            }))
        };

    if !direct
        && let Some(ref bin) = exe_watch
        && DaemonClient::ensure_running(bin, &repo.worktree_root, &repo.socket_path())
            .await
            .is_ok()
    {
        let session_id = next_mcp_session_id();
        let client_pid = Some(std::process::id());
        let parent_pid = olem_proto::current_parent_pid();
        let host_session_id = std::env::var("CLAUDE_SESSION_ID")
            .ok()
            .or_else(|| std::env::var("ANTIGRAVITY_CONVERSATION_ID").ok())
            .or_else(|| std::env::var("OLEM_SESSION_ID").ok())
            .filter(|s| !s.trim().is_empty());
        let _ = DaemonClient::send(
            &repo.socket_path(),
            &DaemonRequest::AttachSession {
                session_id: session_id.clone(),
                worktree_root: repo.worktree_root.clone(),
                client_pid,
                parent_pid,
                host_session_id: host_session_id.clone(),
            },
        )
        .await;
        let srv = OlemMcpServer::via_daemon_managed(
            repo.worktree_root.clone(),
            repo.socket_path(),
            Some(bin.clone()),
            session_id.clone(),
            client_pid,
            parent_pid,
            host_session_id,
            mode,
            host,
        );
        let watcher = spawn_binary_watcher(srv.in_flight_handle());
        let run_res = async {
            let running = srv.serve(rmcp::transport::io::stdio()).await?;
            let _ = running.waiting().await?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Some(h) = watcher {
            h.abort();
        }
        let _ = DaemonClient::send(
            &repo.socket_path(),
            &DaemonRequest::DetachSession { session_id },
        )
        .await;
        return run_res;
    }

    let server =
        OlemMcpServer::direct_with_options(OlemEngine::open(&repo.worktree_root)?, mode, host);
    let watcher = spawn_binary_watcher(server.in_flight_handle());
    let running = server.serve(rmcp::transport::io::stdio()).await?;
    let _ = running.waiting().await?;
    if let Some(h) = watcher {
        h.abort();
    }
    Ok(())
}

/// Runs a globally mounted stdio MCP server (`olem mcp --global`) that lazily routes tool calls
/// across multiple repositories via `worktree_root` / `cwd` or absolute file paths without
/// eagerly indexing `$HOME` on startup.
pub async fn run_stdio_mcp_global(
    default_root: &Path,
    direct: bool,
    olem_bin: Option<&Path>,
    mode: OlemMode,
    host: HostKind,
) -> Result<()> {
    let exe_watch = olem_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok());
    let initial_sig = exe_watch.as_deref().and_then(BinarySignature::from_path);

    let spawn_binary_watcher =
        |in_flight: Arc<AtomicUsize>| -> Option<tokio::task::JoinHandle<()>> {
            let (path, sig) = (exe_watch.clone()?, initial_sig?);
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(2));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if in_flight.load(Ordering::Acquire) == 0 && has_binary_changed(&path, sig) {
                        std::process::exit(0);
                    }
                }
            }))
        };

    let session_id = next_mcp_session_id();
    let client_pid = Some(std::process::id());
    let parent_pid = olem_proto::current_parent_pid();
    let host_session_id = std::env::var("CLAUDE_SESSION_ID")
        .ok()
        .or_else(|| std::env::var("ANTIGRAVITY_CONVERSATION_ID").ok())
        .or_else(|| std::env::var("OLEM_SESSION_ID").ok())
        .filter(|s| !s.trim().is_empty());

    let daemon_bin = if direct { None } else { exe_watch.clone() };
    let srv = OlemMcpServer::via_dynamic_daemon(
        default_root.to_path_buf(),
        daemon_bin,
        session_id.clone(),
        client_pid,
        parent_pid,
        host_session_id,
        mode,
        host,
    );
    let router_ref = match &srv.backend {
        ExecutionBackend::DynamicDaemon(r) => Some(r.clone()),
        _ => None,
    };
    let watcher = spawn_binary_watcher(srv.in_flight_handle());
    let reaper = router_ref.clone().map(|router| {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                router.reap_idle().await;
            }
        })
    });
    let run_res = async {
        let running = srv.serve(rmcp::transport::io::stdio()).await?;
        let _ = running.waiting().await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Some(h) = watcher {
        h.abort();
    }
    if let Some(h) = reaper {
        h.abort();
        let _ = h.await;
    }
    if let Some(router) = router_ref {
        router.shutdown().await;
    }
    run_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn assert_arrays_have_items(v: &Value, path: &str) {
        if let Some(obj) = v.as_object() {
            if obj.get("type").and_then(Value::as_str) == Some("array") {
                assert!(
                    obj.get("items").is_some_and(Value::is_object),
                    "schema array at {path} is missing `items` object (breaks Gemini FunctionDeclaration)"
                );
            }
            for (k, child) in obj {
                assert_arrays_have_items(child, &format!("{path}.{k}"));
            }
        } else if let Some(arr) = v.as_array() {
            for (i, child) in arr.iter().enumerate() {
                assert_arrays_have_items(child, &format!("{path}[{i}]"));
            }
        }
    }

    #[test]
    fn lite_and_full_tool_schemas_have_valid_array_items_and_fit_1843_bytes() {
        let lite = tool_definitions_for_mode(OlemMode::Lite);
        let lite_names: Vec<&str> = lite.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            lite_names,
            vec!["olem_explore", "olem_apply", "olem_verify"]
        );

        let full = tool_definitions_for_mode(OlemMode::Full);
        let full_names: Vec<&str> = full.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            full_names,
            vec![
                "olem_explore",
                "olem_apply",
                "olem_verify",
                "olem_impact",
                "olem_code_mode"
            ]
        );
        for t in &full {
            assert_arrays_have_items(&t.schema_as_json_value(), &t.name);
        }
        let serialized = serde_json::to_string(&full).unwrap();
        assert!(
            serialized.len() <= 1843,
            "5-tool serialized schema is {} bytes (MUST be <= 1843 bytes!): {}",
            serialized.len(),
            serialized
        );
        // Sidecar inactive: draft & warp_grep capabilities MUST be hidden
        assert!(!serialized.contains("warp_grep"));
        assert!(!serialized.contains("|draft"));

        // Sidecar active: exposes draft & warp_grep while staying strictly <= 1,843 bytes with valid array items!
        let full_sidecar = tool_definitions_with_sidecar(OlemMode::Full, true);
        for t in &full_sidecar {
            assert_arrays_have_items(&t.schema_as_json_value(), &t.name);
        }
        let serialized_sidecar = serde_json::to_string(&full_sidecar).unwrap();
        assert!(serialized_sidecar.contains("warp_grep"));
        assert!(serialized_sidecar.contains("|draft"));
        assert!(
            serialized_sidecar.len() <= 1843,
            "5-tool sidecar-active schema is {} bytes (MUST be <= 1843 bytes!): {}",
            serialized_sidecar.len(),
            serialized_sidecar
        );
    }

    #[test]
    fn idle_binary_change_detector_catches_mtime_or_size_updates() {
        let dir = tempdir().unwrap();
        let fake_bin = dir.path().join("olem");
        std::fs::write(&fake_bin, b"v1").unwrap();
        let sig = BinarySignature::from_path(&fake_bin).unwrap();
        assert!(!has_binary_changed(&fake_bin, sig));
        std::fs::write(&fake_bin, b"v2-updated-binary").unwrap();
        assert!(has_binary_changed(&fake_bin, sig));
    }

    #[tokio::test]
    async fn dynamic_global_mcp_server_routes_across_multiple_repos_via_cwd_and_abs_paths() {
        let dir = tempdir().unwrap();
        let repo_a = dir.path().join("repo-alpha");
        let repo_b = dir.path().join("repo-beta");
        std::fs::create_dir_all(repo_a.join("src")).unwrap();
        std::fs::create_dir_all(repo_b.join("src")).unwrap();

        for r in [&repo_a, &repo_b] {
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(r)
                .status()
                .unwrap();
        }
        std::fs::write(
            repo_a.join("src/lib.rs"),
            "pub fn alpha_unique_fn() -> i32 { 11 }\n",
        )
        .unwrap();
        std::fs::write(
            repo_b.join("src/lib.rs"),
            "pub fn beta_unique_fn() -> i32 { 22 }\n",
        )
        .unwrap();

        let srv = OlemMcpServer::via_dynamic_daemon(
            dir.path().to_path_buf(),
            None,
            "mcp-test-dyn".to_string(),
            None,
            None,
            None,
            OlemMode::Full,
            HostKind::Agy,
        );

        // 1. Route to repo_a via `cwd` alias -> `worktree_root`
        let out_a = srv
            .invoke_tool_json(
                "olem_explore",
                json!({
                    "cwd": repo_a.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "alpha_unique_fn" }]
                }),
            )
            .await
            .unwrap();
        assert!(out_a.contains("alpha_unique_fn"), "got: {out_a}");
        assert!(!out_a.contains("beta_unique_fn"));

        // 2. Route to repo_b automatically via absolute file path in `read_files` (with `#Symbol` suffix!)
        let abs_b = format!(
            "{}#beta_unique_fn",
            repo_b.join("src/lib.rs").to_string_lossy()
        );
        let out_b = srv
            .invoke_tool_json(
                "olem_explore",
                json!({
                    "read_files": [abs_b]
                }),
            )
            .await
            .unwrap();
        assert!(out_b.contains("beta_unique_fn"), "got: {out_b}");
        assert!(!out_b.contains("alpha_unique_fn"));
    }

    #[test]
    fn explore_mcp_renderer_emits_compact_unescaped_sections() {
        let resp = ExploreResponse {
            results: vec![ExploreResultItem::Slices {
                slices: vec![olem_proto::FileSliceResult {
                    rev: None,
                    scope: None,
                    path: "src/lib.rs".into(),
                    start_line: 1,
                    end_line: 2,
                    total_lines: 2,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: "1|let msg = \"hello\";\n2|println!(\"{msg}\");".into(),
                }],
            }],
            spill_id: None,
            summary: None,
            redacted_paths: vec![],
        };
        let text = render_explore_mcp_text(&resp);
        assert!(text.contains("=== Slice src/lib.rs:L1-L2 (2L) ==="));
        assert!(text.contains("let msg = \"hello\";"));
        assert!(!text.contains("\\\"hello\\\""));
    }

    #[test]
    fn impact_u_shaped_renderer_places_signature_top_and_tests_bottom() {
        let resp = ImpactResponse {
            exact_edges: vec![],
            inferred_edges: vec![
                olem_proto::SemanticEdge {
                    from_symbol: "src/dto.rs".into(),
                    from_file: "src/dto.rs".into(),
                    from_line: 1,
                    to_symbol: "db/schema.sql".into(),
                    to_file: "db/schema.sql".into(),
                    to_line: 1,
                    kind: olem_proto::EdgeKind::References,
                    source: olem_proto::EdgeSource::GitCoChange,
                    detail: String::new(),
                },
                olem_proto::SemanticEdge {
                    from_symbol: "render_order".into(),
                    from_file: "src/repo.rs".into(),
                    from_line: 22,
                    to_symbol: "OrderDto".into(),
                    to_file: "src/dto.rs".into(),
                    to_line: 5,
                    kind: olem_proto::EdgeKind::References,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                },
            ],
            dynamic_candidates: vec![],
            co_changes: vec![
                olem_proto::CoChangeMatch {
                    target_file: "src/dto.rs".into(),
                    co_file: "db/schema.sql".into(),
                    support: 3,
                    total_target_commits: 3,
                    confidence: 1.0,
                    examples: vec![],
                },
                olem_proto::CoChangeMatch {
                    target_file: "db/schema.sql".into(),
                    co_file: "src/dto.rs".into(),
                    support: 3,
                    total_target_commits: 3,
                    confidence: 1.0,
                    examples: vec![],
                },
            ],
            signature_changes: vec!["src/dto.rs: order_total changed".into()],
            slice: None,
            affected_tests: vec!["tests/order_test.rs".into()],
            suggested_checks: vec![],
            historical_hints: vec![olem_proto::HistoricalFixHint {
                symbol: "order_total".into(),
                error_sig: "err".into(),
                hint: "check tax rounding".into(),
                match_basis: "symbol=order_total".into(),
            }],
            verify_report: None,
            duration_ms: 5,
        };
        let rendered = render_impact_u_shaped(&resp);
        let sig_pos = rendered.find("Signature Changes").unwrap();
        let cochange_pos = rendered.find("Git Co-Changes (1)").unwrap();
        let inferred_pos = rendered.find("Inferred Edges (1)").unwrap();
        let hint_pos = rendered.find("Historical Fix Hints").unwrap();
        let test_pos = rendered.find("Associated Tests").unwrap();
        assert!(
            sig_pos < cochange_pos
                && cochange_pos < inferred_pos
                && inferred_pos < hint_pos
                && hint_pos < test_pos
        );
        assert!(rendered.contains("src/dto.rs <-> db/schema.sql"));
        assert!(!rendered.contains("db/schema.sql <-> src/dto.rs"));
        assert!(!rendered.contains("inferred:GitCoChange"));
        assert!(!rendered.contains("inferred:SyntaxInferred"));
        assert!(rendered.contains("src/repo.rs:22 (render_order) -> src/dto.rs:5 (OrderDto)"));
    }

    #[test]
    fn impact_u_shaped_folds_module_imports_and_merges_multi_line_calls() {
        let mk_edge = |from_file: &str,
                       from_line: usize,
                       from_sym: &str,
                       to_file: &str,
                       to_line: usize,
                       to_sym: &str| {
            olem_proto::SemanticEdge {
                from_file: from_file.into(),
                from_symbol: from_sym.into(),
                from_line,
                to_file: to_file.into(),
                to_symbol: to_sym.into(),
                to_line,
                kind: olem_proto::EdgeKind::References,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
            }
        };
        let resp = ImpactResponse {
            exact_edges: vec![],
            inferred_edges: vec![
                mk_edge(
                    "tests/billing.rs",
                    1,
                    "<module>",
                    "src/shipping.rs",
                    7,
                    "compute_shipping",
                ),
                mk_edge(
                    "tests/billing.rs",
                    3,
                    "<module>",
                    "src/invoice.rs",
                    16,
                    "InvoiceDraft",
                ),
                mk_edge(
                    "tests/billing.rs",
                    3,
                    "<module>",
                    "src/invoice.rs",
                    39,
                    "InvoiceEngine",
                ),
                mk_edge(
                    "tests/billing.rs",
                    3,
                    "<module>",
                    "src/invoice.rs",
                    9,
                    "LineItem",
                ),
                mk_edge(
                    "tests/billing.rs",
                    47,
                    "test_cap",
                    "src/invoice.rs",
                    42,
                    "InvoiceEngine::calculate",
                ),
                mk_edge(
                    "tests/billing.rs",
                    40,
                    "test_cap",
                    "src/invoice.rs",
                    42,
                    "InvoiceEngine::calculate",
                ),
                mk_edge(
                    "tests/billing.rs",
                    55,
                    "test_cap",
                    "src/shipping.rs",
                    7,
                    "compute_shipping",
                ),
            ],
            dynamic_candidates: vec![],
            co_changes: vec![],
            signature_changes: vec![],
            slice: None,
            affected_tests: vec![],
            suggested_checks: vec![],
            historical_hints: vec![],
            verify_report: None,
            duration_ms: 1,
        };
        let rendered = render_impact_u_shaped(&resp);
        assert!(
            rendered.contains("=== Inferred Edges (3) ==="),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "tests/billing.rs:3 (<module>) -> src/invoice.rs (InvoiceDraft, LineItem)"
            ),
            "{rendered}"
        );
        assert!(
            !rendered.contains("(<module>) -> src/shipping.rs"),
            "module import already covered by concrete call edge should be pruned: {rendered}"
        );
        assert!(
            rendered.contains(
                "tests/billing.rs:40,47 (test_cap) -> src/invoice.rs:42 (InvoiceEngine::calculate)"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn render_explore_caps_archive_decoy_matches_only_when_primary_matches_exist() {
        let mut mixed_matches = vec![olem_proto::SearchMatch {
            scope: None,
            path: "src/dto.rs".into(),
            line: 4,
            column: 1,
            text: "pub struct OrderDto".into(),
        }];
        for i in 0..20 {
            mixed_matches.push(olem_proto::SearchMatch {
                scope: None,
                path: format!("legacy/v1/order_{i:03}.rs"),
                line: 2,
                column: 1,
                text: format!("struct LegacyOrder{i}"),
            });
        }
        let mixed = render_explore_item_text(&ExploreResultItem::Matches {
            query_index: 0,
            pattern: "Order".into(),
            total_matches: 21,
            count_truncated: false,
            matches: mixed_matches,
            files: vec![],
            not_shown: vec![],
        })
        .unwrap();
        assert!(
            mixed.contains("src/dto.rs\n  4: pub struct OrderDto"),
            "{mixed}"
        );
        assert!(mixed.contains("legacy/v1/order_000.rs"));
        assert!(mixed.contains("legacy/v1/order_001.rs"));
        assert!(!mixed.contains("legacy/v1/order_002.rs"));
        assert!(
            mixed.contains(
                "[+18 more in archive/fixture dirs (legacy); pass path=\"legacy/\" to inspect]"
            ),
            "{mixed}"
        );

        let pure_archive_matches: Vec<olem_proto::SearchMatch> = (0..10)
            .map(|i| olem_proto::SearchMatch {
                scope: None,
                path: format!("legacy/v1/order_{i:03}.rs"),
                line: 2,
                column: 1,
                text: format!("struct LegacyOrder{i}"),
            })
            .collect();
        let pure = render_explore_item_text(&ExploreResultItem::Matches {
            query_index: 0,
            pattern: "Order".into(),
            total_matches: 10,
            count_truncated: false,
            matches: pure_archive_matches,
            files: vec![],
            not_shown: vec![],
        })
        .unwrap();
        assert!(pure.contains("legacy/v1/order_009.rs"));
        assert!(!pure.contains("more in archive/fixture dirs"));
    }

    #[tokio::test]
    async fn invoke_tool_json_and_shared_dispatcher_render_identical_redacted_text() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("a.txt"),
            "alpha\npassword = \"LEAKMCP_SHARED_01\"\nbeta\n",
        )
        .unwrap();
        std::fs::write(
            root.join("lib.rs"),
            "pub fn f() -> &'static str {\n    let password = \"LEAKMCP_SHARED_01\";\n    password\n}\n",
        )
        .unwrap();
        let engine = OlemEngine::open(root).unwrap();
        let srv = OlemMcpServer::direct(engine.clone());

        let cases = [
            ("olem_explore", json!({ "read_files": ["a.txt?fresh"] })),
            (
                "olem_impact",
                json!({ "paths": ["lib.rs"], "line": 3, "var": "password" }),
            ),
            (
                "olem_apply",
                json!({ "edits": [{
                    "path": "a.txt",
                    "target": "missing target text",
                    "replacement": "x"
                }] }),
            ),
        ];
        for (tool, raw) in cases {
            let via_invoke = srv.invoke_tool_json(tool, raw.clone()).await;
            let args_obj = raw.as_object().cloned().unwrap();
            let (eff_root, args_val) = srv.sanitize_mcp_arguments(args_obj).unwrap();
            let via_dispatch = srv.dispatch_tool_text(tool, eff_root, args_val).await;
            let norm = |r: Result<String>| {
                let text = match r {
                    Ok(t) => t,
                    Err(e) => e.to_string(),
                };
                match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(mut m)) => {
                        m.remove("op_id");
                        Value::Object(m).to_string()
                    }
                    _ => text
                        .lines()
                        .filter(|l| !l.starts_with("details: olem status --op "))
                        .map(|l| {
                            l.split_whitespace()
                                .filter(|tok| !tok.starts_with("op="))
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .collect::<Vec<_>>()
                        .join("\n"),
                }
            };
            let (a, b) = (norm(via_invoke), norm(via_dispatch));
            assert_eq!(a, b, "{tool} text differs between entry points");
            assert!(!a.contains("LEAKMCP_SHARED_01"), "{tool} leaked: {a}");
        }
        engine.shutdown().await;
    }

    #[test]
    fn explore_renderer_prints_summary_body_even_without_spill_id() {
        let resp = ExploreResponse {
            results: vec![],
            spill_id: None,
            summary: Some("summary body text".into()),
            redacted_paths: vec![],
        };
        let text = render_explore_mcp_text(&resp);
        assert!(text.contains("summary body text"), "{text}");
        assert!(!text.contains("[Spill"), "{text}");
    }

    #[tokio::test]
    async fn strips_antigravity_host_wrapper_fields_while_rejecting_unknown_params() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("lib.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();
        let engine = OlemEngine::open(root).unwrap();
        let srv = OlemMcpServer::direct(engine.clone());

        let ok = srv
            .invoke_tool_json(
                "olem_explore",
                json!({
                    "outline_paths": ["lib.rs"],
                    "toolSummary": "Outline lib.rs",
                    "waitForPreviousTools": true
                }),
            )
            .await;
        assert!(
            ok.is_ok(),
            "host wrapper fields should be tolerated: {ok:?}"
        );

        let err = srv
            .invoke_tool_json(
                "olem_explore",
                json!({
                    "query": "ping",
                    "toolSummary": "Ambiguous query"
                }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("did you mean 'queries'"),
            "unexpected error: {err}"
        );
        let unknown_err = srv
            .invoke_tool_json("olem_explore", json!({ "foo": 123 }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            unknown_err.contains("unknown parameter 'foo'"),
            "unexpected error: {unknown_err}"
        );
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn alias_normalization_handles_unambiguous_aliases_and_rejects_ambiguous_or_unknown() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        std::fs::write(root.join("lib.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();
        let engine = OlemEngine::open(root).unwrap();
        let srv = OlemMcpServer::direct(engine.clone());

        // (a) git `query` alias normalized with `[olem note]`
        let git_out = srv
            .invoke_tool_json(
                "olem_explore",
                json!({ "queries": [{ "kind": "git", "query": "status --short" }] }),
            )
            .await
            .expect("git query alias should normalize to args");
        assert!(
            git_out.starts_with("[olem note] normalized: queries[0].query→args"),
            "{git_out}"
        );

        // (b) kind inference for `{args: "status --short"}`
        let infer_out = srv
            .invoke_tool_json(
                "olem_explore",
                json!({ "queries": [{ "args": "status --short" }] }),
            )
            .await
            .expect("missing kind with args should infer git");
        assert!(
            infer_out.starts_with("[olem note] normalized: queries[0].kind inferred=git"),
            "{infer_out}"
        );

        // (b2) git `args` given as a JSON string array is normalized with shell-safe quoting
        let arr_out = srv
            .invoke_tool_json(
                "olem_explore",
                json!({ "queries": [{ "kind": "git", "args": ["status", "--short"] }] }),
            )
            .await
            .expect("git args string array should normalize to string");
        assert!(
            arr_out.starts_with("[olem note] normalized: queries[0].args array→string"),
            "{arr_out}"
        );

        let mut quoted_args = json!({
            "queries": [{ "args": ["log", "--grep=it's a test", "dir with space/a.rs"] }]
        })
        .as_object()
        .cloned()
        .unwrap();
        let q_notes = normalize_mcp_aliases("olem_explore", &mut quoted_args);
        assert_eq!(
            quoted_args["queries"][0]["args"],
            json!("log '--grep=it'\"'\"'s a test' 'dir with space/a.rs'")
        );
        assert_eq!(
            q_notes,
            vec![
                "queries[0].kind inferred=git",
                "queries[0].args array→string"
            ]
        );

        let non_str_arr_err = srv
            .invoke_tool_json(
                "olem_explore",
                json!({ "queries": [{ "kind": "git", "args": ["status", 42] }] }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            non_str_arr_err.contains("expected a string"),
            "{non_str_arr_err}"
        );

        // (c) olem_verify `cmd` -> `commands`
        let mut verify_args = json!({ "cmd": "cargo test" }).as_object().cloned().unwrap();
        let v_notes = normalize_mcp_aliases("olem_verify", &mut verify_args);
        assert_eq!(verify_args["commands"], json!(["cargo test"]));
        assert_eq!(v_notes, vec!["cmd→commands"]);

        // (d) olem_apply edit with `content` and no target -> treated as `create`
        let create_out = srv
            .invoke_tool_json(
                "olem_apply",
                json!({ "edits": [{ "file": "created.rs", "content": "pub fn c() -> i32 { 2 }\n" }] }),
            )
            .await
            .expect("content without target should create file");
        assert!(
            create_out.starts_with("[olem note] normalized:"),
            "{create_out}"
        );
        assert!(create_out.contains("committed 1 file(s)"), "{create_out}");
        assert!(root.join("created.rs").is_file());

        // (e) unknown key `foo` rejected
        let foo_err = srv
            .invoke_tool_json("olem_explore", json!({ "foo": "bar" }))
            .await
            .unwrap_err()
            .to_string();
        assert!(foo_err.contains("unknown parameter 'foo'"), "{foo_err}");
        let peek_err = srv
            .invoke_tool_json("olem_explore", json!({ "internal_peek": true }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            peek_err.contains("unknown parameter 'internal_peek'"),
            "{peek_err}"
        );

        // (f) ambiguous top-level `query` still rejected with did-you-mean `queries`
        let q_err = srv
            .invoke_tool_json("olem_explore", json!({ "query": "ping" }))
            .await
            .unwrap_err()
            .to_string();
        assert!(q_err.contains("did you mean 'queries'"), "{q_err}");

        engine.shutdown().await;
    }

    #[test]
    fn render_apply_and_verify_mcp_text_is_compact_on_success_and_detailed_on_failure() {
        use olem_proto::{
            AstDiagnostic, DiagnosticSource, EditedFileSummary, FailedFileEdit,
            FailureDiagnosticSnapshot, GrammarId, VerifyScope,
        };
        let files: Vec<EditedFileSummary> = [
            ("src/coupon.rs", "Coupon::evaluate (L30-L70)"),
            ("src/tax.rs", "TaxRule::compute_tax (L25-L30)"),
            ("src/shipping.rs", "compute_shipping (L7-L15)"),
            ("src/invoice.rs", "InvoiceEngine::calculate (L42-L85)"),
            ("src/audit.rs", "AuditRecord::from_summary (L13-L21)"),
            ("src/report.rs", "RevenueReport::summarize (L15-L43)"),
        ]
        .into_iter()
        .map(|(p, sym)| EditedFileSummary {
            path: p.into(),
            encoding: "utf-8".into(),
            line_ending: "lf".into(),
            old_hash: "aaaaaaaaaaaaaaaa".into(),
            new_hash: "bbbbbbbbbbbbbbbb".into(),
            bytes_before: 1000,
            bytes_after: 1100,
            changed_ranges: vec!["L10-L20".into()],
            modified_symbols: vec![sym.into()],
        })
        .collect();
        let ok_resp = ApplyResponse {
            op_id: Some("mcp-op-1-1".into()),
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::Passed,
            files,
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: Some(VerifyResponse {
                passed: true,
                exit_code: 0,
                scope: VerifyScope::Full,
                toolchain: "cargo".into(),
                executed_targets: vec!["cargo test --workspace --all-targets".into()],
                executed_test_count: Some(7),
                zero_tests_executed: false,
                selection_rationale: "full".into(),
                uncovered_scope: vec![],
                shell_checks: vec![],
                raw_bytes: 1700,
                folded_bytes: 1300,
                output: "very long passing stdout...".repeat(50),
                spill_id: None,
                input_snapshot_id: "snap-123".into(),
                plan_id: "plan-123".into(),
                sandbox_backend: "macos-apfs-clonefile+seatbelt".into(),
                tainted_by_concurrent_edit: false,
                workspace_cloned: true,
                write_fenced: true,
                network_isolated: true,
                snapshot_isolated: true,
                queue_wait_ms: 0,
                duration_ms: 2100,
                diagnostic_snapshot: None,
                mutation_report: None,
                persistence_warning: None,
            }),
        };
        let rendered_ok = render_apply_mcp_text(&ok_resp);
        assert!(
            rendered_ok.len() <= 600,
            "6-file apply success text must stay <= 600 B, got {} B:\n{rendered_ok}",
            rendered_ok.len()
        );
        assert!(rendered_ok.contains("committed 6 file(s)"));
        assert!(rendered_ok.contains("verify PASSED: `cargo test --workspace --all-targets`"));
        assert!(!rendered_ok.contains("aaaaaaaaaaaaaaaa"));
        assert!(!rendered_ok.contains("snap-123"));

        let fail_resp = ApplyResponse {
            op_id: Some("mcp-op-1-2".into()),
            edit_status: EditStatus::AbortedAst,
            verify_status: VerifyStatus::Failed,
            files: vec![],
            failed_files: vec![FailedFileEdit {
                path: "src/lib.rs".into(),
                error: "syntax error introduced".into(),
                ast_diagnostic: Some(AstDiagnostic {
                    path: "src/lib.rs".into(),
                    grammar: GrammarId::Rust,
                    baseline_errors: 0,
                    new_errors: 1,
                    line: 12,
                    column: 5,
                    kind: "ERROR".into(),
                    context_snippet: "fn broken( {".into(),
                }),
            }],
            ast_diagnostics: vec![],
            error: Some("aborted".into()),
            verify_report: Some(VerifyResponse {
                passed: false,
                exit_code: 101,
                scope: VerifyScope::Full,
                toolchain: "cargo".into(),
                executed_targets: vec!["cargo test --all-targets".into()],
                executed_test_count: Some(1),
                zero_tests_executed: false,
                selection_rationale: "full".into(),
                uncovered_scope: vec![],
                shell_checks: vec![],
                raw_bytes: 120,
                folded_bytes: 120,
                output: "[Verified FAIL | scope=Full | snapshot=snap-fail | exit=101]\n[Diagnostic | diagnostic_source=fallback_backtrace_slice | frames=1 | redacted=0 | bytes=100/1536] top=panic_site\ntest coupon::fails ... FAILED\nassertion left == right".into(),
                spill_id: Some("spill-abc".into()),
                input_snapshot_id: String::new(),
                plan_id: String::new(),
                sandbox_backend: String::new(),
                tainted_by_concurrent_edit: false,
                workspace_cloned: true,
                write_fenced: false,
                network_isolated: false,
                snapshot_isolated: true,
                queue_wait_ms: 0,
                duration_ms: 500,
                diagnostic_snapshot: Some(FailureDiagnosticSnapshot {
                    diagnostic_source: DiagnosticSource::FallbackBacktraceSlice,
                    adapter: None,
                    fallback_reason: None,
                    failed_test: Some("coupon::fails".into()),
                    reason: "assertion failed".into(),
                    frames: vec![],
                    source_slice: vec!["L12: assert_eq!(a, b);".into()],
                    redacted_fields: 0,
                    serialized_bytes: 100,
                    truncated: false,
                }),
                mutation_report: None,
                persistence_warning: None,
            }),
        };
        let rendered_fail = render_apply_mcp_text(&fail_resp);
        assert!(rendered_fail.contains("fn broken( {"));
        assert!(rendered_fail.contains("coupon::fails"));
        assert!(rendered_fail.contains("verify FAILED:"));
        assert!(rendered_fail.contains("L12: assert_eq!(a, b);"));
        assert!(!rendered_fail.contains("[Verified FAIL |"));
        assert!(!rendered_fail.contains("[Diagnostic |"));
        assert!(rendered_fail.contains("details: olem status --op mcp-op-1-2"));
    }

    #[tokio::test]
    async fn concurrent_session_reads_coalesce_and_dotenv_redaction_exposes_only_safe_keys() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let mut src_body = String::new();
        for i in 1..=80 {
            src_body.push_str(&format!("pub fn helper_{i:02}() -> usize {{ {i} }}\n"));
        }
        std::fs::write(root.join("src/big.rs"), &src_body).unwrap();
        std::fs::write(
            root.join(".env"),
            "# comment\nAPP_TIMEOUT=30s\nexport STRIPE_SECRET_KEY=SuperSecretValue\nlowercase_ignored=secret123\n",
        )
        .unwrap();

        let engine = OlemEngine::open(root).unwrap();
        let req_a = ExploreRequest {
            read_files: vec!["src/big.rs".into(), "src/big.rs:1-10".into(), ".env".into()],
            ..Default::default()
        };
        let req_b = ExploreRequest {
            read_files: vec!["src/big.rs".into()],
            ..Default::default()
        };
        let eng1 = engine.clone();
        let eng2 = engine.clone();
        let (r1, r2) = tokio::join!(
            eng1.explore_with_session(req_a, Some("sess-concurrent")),
            eng2.explore_with_session(req_b, Some("sess-concurrent"))
        );
        let resp1 = r1.unwrap();
        let resp2 = r2.unwrap();

        // Intra-batch second slice (`src/big.rs:1-10`) in resp1 MUST be a cache hit
        let ExploreResultItem::Slices { slices: s1 } = &resp1.results[0] else {
            panic!("expected slices in resp1");
        };
        assert_eq!(s1.len(), 2);
        assert!(
            s1[1].cache_hit,
            "intra-batch sub-range must hit cache: {:?}",
            s1[1]
        );

        // Across the two concurrent calls on `sess-concurrent`, exactly one `src/big.rs` full read
        // loads raw text and the other MUST hit SessionReadMap!
        let ExploreResultItem::Slices { slices: s2 } = &resp2.results[0] else {
            panic!("expected slices in resp2");
        };
        assert_ne!(
            s1[0].cache_hit, s2[0].cache_hit,
            "concurrent identical session reads must serialize and deduplicate one call"
        );

        // Safe dotenv key skeleton: lists APP_TIMEOUT & STRIPE_SECRET_KEY, zero values or lowercase keys
        let rendered = render_explore_mcp_text_for_root(&resp1, Some(root));
        assert!(rendered.contains("APP_TIMEOUT"));
        assert!(rendered.contains("STRIPE_SECRET_KEY"));
        assert!(!rendered.contains("SuperSecretValue"));
        assert!(!rendered.contains("lowercase_ignored"));
        assert!(!rendered.contains("secret123"));

        // Multi-slice inline isolation: 2 small files + 1 large file (>3KB cap) keeps small files inline
        // without whole-response spill, and leaves truncated tail lines unread in SessionReadMap
        std::fs::write(root.join("src/small.rs"), "pub const SMALL: u32 = 7;\n").unwrap();
        let mut huge = String::new();
        for i in 1..=220 {
            huge.push_str(&format!(
                "pub fn long_fn_{i:03}() -> usize {{ {i} * 1000 }}\n"
            ));
        }
        std::fs::write(root.join("src/huge.rs"), &huge).unwrap();
        let iso_resp = engine
            .explore_with_session(
                ExploreRequest {
                    read_files: vec!["src/small.rs".into(), "src/huge.rs:1-200".into()],
                    max_inline_bytes: Some(3000),
                    ..Default::default()
                },
                Some("sess-iso"),
            )
            .await
            .unwrap();
        assert!(
            iso_resp.spill_id.is_none(),
            "must not spill whole response when multi-slice isolation trims huge.rs"
        );
        let ExploreResultItem::Slices { slices: iso_slices } = &iso_resp.results[0] else {
            panic!("expected inline slices");
        };
        assert!(iso_slices[0].content.contains("SMALL"));
        assert!(iso_slices[1].content.contains("... [truncated: L"));
        let tail_start = iso_slices[1].end_line + 1;
        let tail_end = (tail_start + 40).min(200);
        let tail_resp = engine
            .explore_with_session(
                ExploreRequest {
                    read_files: vec![format!("src/huge.rs:{tail_start}-{tail_end}")],
                    max_inline_bytes: Some(8000),
                    ..Default::default()
                },
                Some("sess-iso"),
            )
            .await
            .unwrap();
        let ExploreResultItem::Slices {
            slices: tail_slices,
        } = &tail_resp.results[0]
        else {
            panic!("expected tail slices");
        };
        assert!(
            !tail_slices[0].cache_hit,
            "truncated unread tail must NOT false-hit SessionReadMap"
        );
        assert!(
            tail_slices[0]
                .content
                .contains(&format!("long_fn_{tail_end:03}"))
        );
        engine.shutdown().await;
    }

    fn sym(
        name: &str,
        kind: &str,
        start: usize,
        end: usize,
        signature: &str,
    ) -> olem_proto::SymbolEntry {
        olem_proto::SymbolEntry {
            name: name.into(),
            kind: kind.into(),
            start_line: start,
            end_line: end,
            signature: signature.into(),
        }
    }

    #[test]
    fn render_matches_groups_by_path_without_column_and_indentation() {
        let m = |path: &str, line: usize, text: &str| olem_proto::SearchMatch {
            scope: None,
            path: path.into(),
            line,
            column: 9,
            text: text.into(),
        };
        let rendered = render_explore_item_text(&ExploreResultItem::Matches {
            query_index: 0,
            pattern: "foo".into(),
            total_matches: 3,
            count_truncated: false,
            matches: vec![
                m("src/a.rs", 47, "    /// leading spaces"),
                m("src/a.rs", 173, "pub fn managed() -> usize {"),
                m("src/b.rs", 9, "\t\tuse foo;"),
            ],
            files: vec![],
            not_shown: vec![],
        })
        .unwrap();
        assert_eq!(
            rendered,
            "=== Matches [q#0 pattern=\"foo\" total=3] ===\nsrc/a.rs\n  47: /// leading spaces\n  173: pub fn managed() -> usize {\nsrc/b.rs\n  9: use foo;"
        );
    }

    #[test]
    fn render_outline_is_compact_with_nested_indent_and_fallback() {
        let outline = olem_proto::FileOutline {
            path: "src/x.rs".into(),
            grammar: olem_proto::GrammarId::Rust,
            total_lines: 300,
            symbols: vec![
                sym("Widget", "struct", 5, 5, "pub struct Widget {"),
                sym("Widget::new", "fn", 7, 12, "    pub fn new() -> Self {  "),
                sym("Widget::inner::deep", "fn", 8, 9, "fn deep()"),
                sym("odd", "const", 20, 21, "const OTHER: u8 = 1;"),
                sym("empty", "mod", 30, 40, ""),
            ],
        };
        let two = olem_proto::FileOutline {
            path: "src/y.rs".into(),
            total_lines: 400,
            symbols: vec![],
            ..outline.clone()
        };
        let rendered = render_explore_item_text(&ExploreResultItem::Outlines {
            outlines: vec![outline, two],
        })
        .unwrap();
        assert!(rendered.contains("\n  L5 pub struct Widget"), "{rendered}");
        assert!(
            rendered.contains("\n  L7-12       pub fn new() -> Self"),
            "{rendered}"
        );
        assert!(rendered.contains("\n  L8-9     fn deep()"), "{rendered}");
        assert!(
            rendered.contains("\n  L20-21 [const] odd: const OTHER: u8 = 1;"),
            "{rendered}"
        );
        assert!(rendered.contains("\n  L30-40 [mod] empty"), "{rendered}");
        assert_eq!(rendered.matches("[Tip:").count(), 1, "{rendered}");
        assert!(
            rendered.contains(
                "[Tip: read spans via read_files \"src/x.rs#Symbol\" or \"src/x.rs:s-e\"]"
            )
        );
    }

    #[test]
    fn render_note_is_verbatim() {
        let text = "[deferred (budget): call olem_explore again with read_files=[\"a.rs:1-2\"]]";
        assert_eq!(
            render_explore_item_text(&ExploreResultItem::Note { text: text.into() }).unwrap(),
            text
        );
    }

    #[test]
    fn lexical_q_alias_normalizes_to_pattern_with_note() {
        let mut args = json!({ "queries": [{ "kind": "lexical", "q": "foo" }] })
            .as_object()
            .cloned()
            .unwrap();
        let notes = normalize_mcp_aliases("olem_explore", &mut args);
        assert_eq!(args["queries"][0]["pattern"], json!("foo"));
        assert!(args["queries"][0].get("q").is_none());
        assert_eq!(notes, vec!["queries[0].q→pattern"]);
        for alias in ["term", "search", "keyword", "needle", "string"] {
            let mut a = json!({ "queries": [{ "kind": "regex", alias: "x" }] })
                .as_object()
                .cloned()
                .unwrap();
            normalize_mcp_aliases("olem_explore", &mut a);
            assert_eq!(a["queries"][0]["pattern"], json!("x"), "{alias}");
        }
    }

    #[test]
    fn effective_explore_budget_combines_user_and_host_caps() {
        use olem_proto::{
            AGY_TOTAL_INLINE_CAP_BYTES, CLAUDE_TOTAL_INLINE_CAP_BYTES, DSH_TOTAL_INLINE_CAP_BYTES,
        };
        assert_eq!(
            effective_explore_budget(None, HostKind::Dsh),
            Some(DSH_TOTAL_INLINE_CAP_BYTES)
        );
        assert_eq!(
            effective_explore_budget(None, HostKind::Agy),
            Some(AGY_TOTAL_INLINE_CAP_BYTES)
        );
        assert_eq!(
            effective_explore_budget(None, HostKind::Claude),
            Some(CLAUDE_TOTAL_INLINE_CAP_BYTES)
        );
        assert_eq!(effective_explore_budget(None, HostKind::Codex), None);
        assert_eq!(effective_explore_budget(None, HostKind::Auto), None);
        assert_eq!(
            effective_explore_budget(Some(3000), HostKind::Dsh),
            Some(3000)
        );
        assert_eq!(
            effective_explore_budget(Some(100_000), HostKind::Dsh),
            Some(DSH_TOTAL_INLINE_CAP_BYTES)
        );
        assert_eq!(
            effective_explore_budget(Some(100_000), HostKind::Codex),
            Some(100_000)
        );
        assert_eq!(effective_explore_budget(Some(1), HostKind::Claude), Some(1));
    }

    #[test]
    fn verify_render_keeps_panic_block_from_tail_of_long_output() {
        let mut output = String::new();
        for i in 0..80 {
            output.push_str(&format!("noise line {i} with some padding text to fill\n"));
        }
        output.push_str("thread 't' panicked at tests/x.rs:4:5:\nassertion `left == right` failed\n  left: -10\n right: -20\n");
        assert!(output.len() > 3_500);
        let resp = VerifyResponse {
            passed: false,
            exit_code: 101,
            scope: olem_proto::VerifyScope::Full,
            toolchain: "cargo".into(),
            executed_targets: vec!["cargo test".into()],
            executed_test_count: Some(1),
            zero_tests_executed: false,
            selection_rationale: "full".into(),
            uncovered_scope: vec![],
            shell_checks: vec![],
            raw_bytes: output.len(),
            folded_bytes: output.len(),
            output,
            spill_id: None,
            input_snapshot_id: String::new(),
            plan_id: String::new(),
            sandbox_backend: String::new(),
            tainted_by_concurrent_edit: false,
            workspace_cloned: true,
            write_fenced: false,
            network_isolated: false,
            snapshot_isolated: true,
            queue_wait_ms: 0,
            duration_ms: 10,
            diagnostic_snapshot: None,
            mutation_report: None,
            persistence_warning: None,
        };
        let rendered = render_verify_mcp_text(&resp);
        assert!(
            rendered.contains("left: -10") && rendered.contains("right: -20"),
            "{rendered}"
        );
        assert!(rendered.contains("panicked at"), "{rendered}");
    }

    fn synthetic_impact(inferred: usize) -> ImpactResponse {
        ImpactResponse {
            exact_edges: vec![],
            inferred_edges: (0..inferred)
                .map(|i| olem_proto::SemanticEdge {
                    from_symbol: format!("caller_{i}"),
                    from_file: format!("src/caller_{i}.rs"),
                    from_line: i + 1,
                    to_symbol: format!("target_{i}"),
                    to_file: "src/mcp.rs".into(),
                    to_line: 10,
                    kind: olem_proto::EdgeKind::Calls,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                })
                .collect(),
            dynamic_candidates: vec![],
            co_changes: vec![],
            signature_changes: vec![],
            slice: None,
            affected_tests: vec!["tests/a.rs::t1".into(), "tests/b.rs::t2".into()],
            suggested_checks: vec![olem_proto::SuggestedCheck {
                kind: "test".into(),
                target: "olem-host".into(),
                command: Some("cargo test -p olem-host".into()),
                reason: "callers".into(),
            }],
            historical_hints: vec![],
            verify_report: None,
            duration_ms: 1,
        }
    }

    #[test]
    fn impact_edge_lines_drop_inferred_tag_and_repeated_file() {
        let mut resp = synthetic_impact(0);
        let edge =
            |from_file: &str, to_file: &str, from_line, to_line, source| olem_proto::SemanticEdge {
                from_symbol: "S::caller".into(),
                from_file: from_file.into(),
                from_line,
                to_symbol: "S::callee".into(),
                to_file: to_file.into(),
                to_line,
                kind: olem_proto::EdgeKind::Calls,
                source,
                detail: String::new(),
            };
        resp.inferred_edges = vec![
            edge(
                "crates/a.rs",
                "crates/a.rs",
                2283,
                2113,
                olem_proto::EdgeSource::SyntaxInferred,
            ),
            edge(
                "crates/b.rs",
                "crates/a.rs",
                9,
                2113,
                olem_proto::EdgeSource::SyntaxInferred,
            ),
        ];
        let rendered = render_impact_u_shaped(&resp);
        assert!(
            rendered.contains("  crates/a.rs:2283 (S::caller) -> L2113 (S::callee)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("  crates/b.rs:9 (S::caller) -> crates/a.rs:2113 (S::callee)"),
            "{rendered}"
        );
        assert!(!rendered.contains("SyntaxInferred"), "{rendered}");

        let mut exact = synthetic_impact(0);
        exact.exact_edges = vec![edge(
            "crates/a.rs",
            "crates/a.rs",
            5,
            1,
            olem_proto::EdgeSource::SyntaxInferred,
        )];
        let rendered = render_impact_u_shaped(&exact);
        assert!(
            rendered.contains("[exact:SyntaxInferred] crates/a.rs:5 (S::caller) -> L1 (S::callee)"),
            "{rendered}"
        );
    }

    #[test]
    fn failing_test_read_spec_derives_enclosing_range() {
        let frame = |file: Option<&str>, line: Option<usize>| olem_proto::DapFrameView {
            function: "f".into(),
            file: file.map(String::from),
            line,
            locals: vec![],
        };
        let diag = |frames: Vec<olem_proto::DapFrameView>, slice: &[&str]| {
            olem_proto::FailureDiagnosticSnapshot {
                diagnostic_source: olem_proto::DiagnosticSource::FallbackBacktraceSlice,
                adapter: None,
                fallback_reason: None,
                failed_test: None,
                reason: String::new(),
                frames,
                source_slice: slice.iter().map(|s| s.to_string()).collect(),
                redacted_fields: 0,
                serialized_bytes: 0,
                truncated: false,
            }
        };
        let both = diag(
            vec![
                frame(Some("tests/t.rs"), Some(204)),
                frame(Some("tests/t.rs"), Some(184)),
            ],
            &[],
        );
        assert_eq!(
            failing_test_read_spec(&both).as_deref(),
            Some("tests/t.rs:184-209")
        );
        let sliced = diag(
            vec![frame(Some("tests/t.rs"), Some(204))],
            &["L184: fn t() {", "L204: assert_eq!("],
        );
        assert_eq!(
            failing_test_read_spec(&sliced).as_deref(),
            Some("tests/t.rs:184-209")
        );
        let abs = diag(vec![frame(Some("/x/t.rs"), Some(10))], &["L2: fn t() {"]);
        assert_eq!(failing_test_read_spec(&abs), None);
        let wide = diag(vec![frame(Some("t.rs"), Some(204))], &["L100: fn t() {"]);
        assert_eq!(failing_test_read_spec(&wide), None);
        let lone = diag(vec![frame(Some("t.rs"), Some(204))], &[]);
        assert_eq!(failing_test_read_spec(&lone), None);
    }

    #[test]
    fn regex_detection_and_kind_inference() {
        for p in [
            "a|b",
            "fn .*x",
            "foo\\s*\\(",
            "^use ",
            "x$",
            "(?i)abc",
            "cost $",
            "cost\\$",
        ] {
            assert!(looks_like_regex(p), "{p}");
        }
        for p in ["dispatch_apply", "a.b", "Vec<u8>", "price(usd)"] {
            assert!(!looks_like_regex(p), "{p}");
        }
        let kind_of = |pattern: &str| {
            let mut args = serde_json::json!({"queries": [{"pattern": pattern}]})
                .as_object()
                .cloned()
                .unwrap();
            normalize_mcp_aliases("olem_explore", &mut args);
            args["queries"][0]["kind"].as_str().unwrap().to_string()
        };
        assert_eq!(kind_of("foo\\s*\\("), "regex");
        assert_eq!(kind_of("foo"), "lexical");
    }

    #[test]
    fn capped_impact_render_fits_budget_and_keeps_tests_and_leading_edges() {
        let resp = synthetic_impact(200);
        let full = render_impact_u_shaped(&resp);
        assert!(full.len() > 7_700);
        let capped = render_impact_u_shaped_capped(&resp, 7_700);
        assert!(capped.len() <= 7_700, "{}", capped.len());
        assert!(capped.contains("more lines (budget)"), "{capped}");
        assert!(capped.contains("=== Associated Tests"), "{capped}");
        assert!(capped.contains("caller_0"), "{capped}");

        let tiny = render_impact_u_shaped_capped(&resp, 300);
        assert!(tiny.len() <= 300, "{}", tiny.len());

        let small = synthetic_impact(2);
        assert_eq!(
            render_impact_u_shaped_capped(&small, 7_700),
            render_impact_u_shaped(&small)
        );
    }

    #[test]
    fn slice_header_names_enclosing_symbol_only_when_scoped() {
        let mut s = olem_proto::FileSliceResult {
            path: "src/lib.rs".into(),
            start_line: 20,
            end_line: 30,
            total_lines: 90,
            cache_hit: false,
            saved_bytes: 0,
            content: "20|x".into(),
            rev: Some("abc123".into()),
            scope: None,
        };
        assert!(
            render_slice_section(&s)
                .starts_with("=== Slice src/lib.rs:L20-L30 (90L, rev=abc123) ===\n")
        );
        s.scope = Some(olem_proto::MatchScope {
            name: "handler".into(),
            start_line: 10,
            end_line: 40,
        });
        assert!(render_slice_section(&s).starts_with(
            "=== Slice src/lib.rs:L20-L30 (90L, rev=abc123, in handler L10-40) ===\n"
        ));
    }

    #[test]
    fn impact_render_indents_cochange_examples() {
        let resp = ImpactResponse {
            exact_edges: vec![],
            inferred_edges: vec![],
            dynamic_candidates: vec![],
            co_changes: vec![olem_proto::CoChangeMatch {
                target_file: "a.rs".into(),
                co_file: "migrations/002.sql".into(),
                support: 6,
                total_target_commits: 6,
                confidence: 1.0,
                examples: vec![olem_proto::CoChangeExample {
                    commit: "7979113".into(),
                    subject: "chore(settlement): align schema rev 6 marker".into(),
                    lines: vec!["- -- Schema rev 5".into(), "+ -- Schema rev 6".into()],
                }],
            }],
            signature_changes: vec![],
            slice: None,
            affected_tests: vec![],
            suggested_checks: vec![],
            historical_hints: vec![],
            verify_report: None,
            duration_ms: 1,
        };
        let rendered = render_impact_u_shaped(&resp);
        assert!(
            rendered.contains("=== Git Co-Changes (1) — coupled in Git history; edit together"),
            "{rendered}"
        );
        assert!(
            rendered.contains("  ! a.rs <-> migrations/002.sql (support=6/6, conf=1.00)\n      e.g. 7979113 chore(settlement): align schema rev 6 marker\n        - -- Schema rev 5\n        + -- Schema rev 6"),
            "{rendered}"
        );
    }

    #[test]
    fn render_matches_shows_scope_markers() {
        let sc = |name: &str, s: usize, e: usize| {
            Some(olem_proto::MatchScope {
                name: name.into(),
                start_line: s,
                end_line: e,
            })
        };
        let m = |line: usize, text: &str, scope| olem_proto::SearchMatch {
            path: "crates/x/lib.rs".into(),
            line,
            column: 1,
            text: text.into(),
            scope,
        };
        let rendered = render_explore_item_text(&ExploreResultItem::Matches {
            query_index: 0,
            pattern: "p".into(),
            total_matches: 5,
            count_truncated: false,
            matches: vec![
                m(825, "pub fn recover() {", sc("recover", 825, 897)),
                m(533, "// one", sc("apply", 208, 812)),
                m(652, "let prep = 1;", sc("apply", 208, 812)),
                m(900, "const ONE: u8 = 1;", sc("one_liner", 900, 900)),
                m(950, "plain", None),
            ],
            files: vec![],
            not_shown: vec![],
        })
        .unwrap();
        assert_eq!(
            rendered,
            "=== Matches [q#0 pattern=\"p\" total=5] ===\ncrates/x/lib.rs\n  825: pub fn recover() { [→L897]\n  @ apply L208-812\n  533: // one\n  652: let prep = 1;\n  900: const ONE: u8 = 1;\n  950: plain"
        );
    }

    fn init_router_test_git_repo(dir: &Path, body: &str) {
        std::fs::create_dir_all(dir.join("src")).unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", "T"],
            vec!["config", "user.email", "t@t"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(dir.join("src/lib.rs"), body).unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["add", "."])
                .current_dir(dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("git")
                .args(["commit", "-q", "-m", "init"])
                .current_dir(dir)
                .status()
                .unwrap()
                .success()
        );
    }

    #[tokio::test]
    async fn dynamic_router_survives_daemon_restart_keeping_session_id_and_active_sibling_calls() {
        let dir = tempdir().unwrap();
        let repo_dir = dir.path().join("repo-restart");
        init_router_test_git_repo(&repo_dir, "pub fn restart_fn() -> i32 { 7 }\n");

        let sock1 = dir.path().join("d1.sock");
        let engine1 = OlemEngine::open(&repo_dir).unwrap();
        let srv1 = crate::daemon::DaemonServer::new(engine1, sock1.clone());
        let handle1 = tokio::spawn(async move { srv1.serve().await });
        for _ in 0..50 {
            if DaemonClient::send(&sock1, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Disable TTL cache so every lookup exercises WorkspaceIdentity::is_current() on disk.
        let router = DynamicDaemonRouter::new(
            repo_dir.clone(),
            Some(PathBuf::from("unused-test-binary")),
            "global-restart".into(),
            Some(std::process::id()),
            None,
            None,
        )
        .with_identity_check_ttl(Duration::ZERO);

        let client = router.client_for(&repo_dir).await.unwrap();
        let init_resp = client
            .send(&DaemonRequest::KvPut {
                key: "before".into(),
                value: "v1".into(),
            })
            .await
            .unwrap();
        assert!(matches!(init_resp, DaemonResponse::KvOk));

        let session_id_before = router
            .execute(repo_dir.clone(), |rt| async move {
                let WorkspaceBackend::Managed(ref c) = rt.backend else {
                    anyhow::bail!("expected managed backend");
                };
                Ok(c.session_id.clone())
            })
            .await
            .unwrap();

        // Hold an active sibling request in flight on the same workspace.
        let sibling_started = Arc::new(tokio::sync::Notify::new());
        let sibling_release = Arc::new(tokio::sync::Notify::new());
        let started_c = Arc::clone(&sibling_started);
        let release_c = Arc::clone(&sibling_release);
        let router_sib = router.clone();
        let repo_sib = repo_dir.clone();
        let sibling = tokio::spawn(async move {
            router_sib
                .execute(repo_sib, move |rt| async move {
                    started_c.notify_one();
                    release_c.notified().await;
                    let WorkspaceBackend::Managed(ref c) = rt.backend else {
                        anyhow::bail!("expected managed backend");
                    };
                    Ok(c.session_id.clone())
                })
                .await
        });
        sibling_started.notified().await;

        // Restart daemon on a brand-new socket (rewrites daemon.json + new socket inode)
        // while the sibling call is STILL active!
        let _ = DaemonClient::send(&sock1, &DaemonRequest::Shutdown).await;
        handle1.await.unwrap().unwrap();

        let sock2 = dir.path().join("d2.sock");
        let engine2 = OlemEngine::open(&repo_dir).unwrap();
        let srv2 = crate::daemon::DaemonServer::new(engine2, sock2.clone());
        let handle2 = tokio::spawn(async move { srv2.serve().await });
        for _ in 0..50 {
            if DaemonClient::send(&sock2, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Concurrent request during active sibling must NOT fail with
        // "workspace identity or endpoint changed" and must auto-recover onto sock2!
        let after_resp = client
            .send(&DaemonRequest::KvPut {
                key: "after".into(),
                value: "v2".into(),
            })
            .await
            .unwrap();
        assert!(matches!(after_resp, DaemonResponse::KvOk));

        let session_id_after = router
            .execute(repo_dir.clone(), |rt| async move {
                let WorkspaceBackend::Managed(ref c) = rt.backend else {
                    anyhow::bail!("expected managed backend");
                };
                Ok(c.session_id.clone())
            })
            .await
            .unwrap();
        assert_eq!(
            session_id_after, session_id_before,
            "daemon restart must preserve workspace session_id"
        );

        sibling_release.notify_one();
        assert_eq!(sibling.await.unwrap().unwrap(), session_id_before);

        // Shutdown must detach against the LIVE restarted daemon endpoint (sock2), not stale sock1.
        router.shutdown().await;
        match DaemonClient::send(&sock2, &DaemonRequest::Status)
            .await
            .unwrap()
        {
            DaemonResponse::Status {
                active_sessions, ..
            } => {
                assert_eq!(
                    active_sessions, 0,
                    "WorkspaceRuntime::close must detach against live restarted endpoint"
                );
            }
            other => panic!("unexpected status: {other:?}"),
        }

        let _ = DaemonClient::send(&sock2, &DaemonRequest::Shutdown).await;
        handle2.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dynamic_router_cold_workspace_init_does_not_block_warm_workspace_and_coalesces_concurrent_callers()
     {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempdir().unwrap();
        let repo_a = dir.path().join("repo-warm");
        let repo_b = dir.path().join("repo-cold");
        init_router_test_git_repo(&repo_a, "pub fn warm() -> i32 { 1 }\n");
        init_router_test_git_repo(&repo_b, "pub fn cold() -> i32 { 2 }\n");

        // Start a real daemon for warm workspace A.
        let sock_a = dir.path().join("warm-a.sock");
        let engine_a = OlemEngine::open(&repo_a).unwrap();
        let srv_a = crate::daemon::DaemonServer::new(engine_a, sock_a.clone());
        let handle_a = tokio::spawn(async move { srv_a.serve().await });
        for _ in 0..50 {
            if DaemonClient::send(&sock_a, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Bind a controllable mock IPC daemon for cold workspace B that pauses on its first Ping.
        let repo_b_id = olem_proto::discover_repo(&repo_b);
        let sock_b = dir.path().join("cold-b.sock");
        let mut listener_b = olem_proto::IpcListener::bind(&sock_b).unwrap();
        repo_b_id
            .write_daemon_discovery(&olem_proto::DaemonDiscoveryRecord {
                endpoint: sock_b.to_string_lossy().into_owned(),
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: olem_proto::DAEMON_PROTOCOL_VERSION,
                repo_id: repo_b_id.repo_id.clone(),
                started_at_epoch_secs: 1,
            })
            .unwrap();

        let b_ping_started = Arc::new(tokio::sync::Notify::new());
        let b_ping_release = Arc::new(tokio::sync::Notify::new());
        let b_pings = Arc::new(AtomicUsize::new(0));
        let b_attaches = Arc::new(AtomicUsize::new(0));

        let started_c = Arc::clone(&b_ping_started);
        let release_c = Arc::clone(&b_ping_release);
        let pings_c = Arc::clone(&b_pings);
        let attaches_c = Arc::clone(&b_attaches);
        let repo_b_id_str = repo_b_id.repo_id.clone();
        let repo_b_root = repo_b_id.worktree_root.clone();
        let mock_b = tokio::spawn(async move {
            loop {
                let Ok(stream) = listener_b.accept().await else {
                    break;
                };
                let started_c = Arc::clone(&started_c);
                let release_c = Arc::clone(&release_c);
                let pings_c = Arc::clone(&pings_c);
                let attaches_c = Arc::clone(&attaches_c);
                let repo_b_id_str = repo_b_id_str.clone();
                let repo_b_root = repo_b_root.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = tokio::io::split(stream);
                    let mut reader = BufReader::new(read_half);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let req: DaemonRequest = serde_json::from_str(line.trim()).unwrap();
                        let resp = match req {
                            DaemonRequest::Ping => {
                                if pings_c.fetch_add(1, Ordering::AcqRel) == 0 {
                                    started_c.notify_one();
                                    release_c.notified().await;
                                }
                                DaemonResponse::Pong {
                                    pid: std::process::id(),
                                    repo_id: repo_b_id_str.clone(),
                                    worktree_root: repo_b_root.clone(),
                                    version: env!("CARGO_PKG_VERSION").to_string(),
                                    protocol_version: olem_proto::DAEMON_PROTOCOL_VERSION,
                                }
                            }
                            DaemonRequest::AttachSession { .. } => {
                                attaches_c.fetch_add(1, Ordering::AcqRel);
                                DaemonResponse::SessionAck { active_sessions: 1 }
                            }
                            DaemonRequest::DetachSession { .. } => {
                                DaemonResponse::SessionAck { active_sessions: 0 }
                            }
                            DaemonRequest::KvGet { key } => {
                                DaemonResponse::KvValue { value: Some(key) }
                            }
                            other => panic!("unexpected mock B request: {other:?}"),
                        };
                        let mut encoded = serde_json::to_vec(&resp).unwrap();
                        encoded.push(b'\n');
                        write_half.write_all(&encoded).await.unwrap();
                        write_half.flush().await.unwrap();
                    }
                });
            }
        });

        let router = DynamicDaemonRouter::new(
            repo_a.clone(),
            Some(PathBuf::from("unused-test-binary")),
            "global-nonblock".into(),
            Some(std::process::id()),
            None,
            None,
        );

        // Warm up workspace A first.
        let client_a = router.client_for(&repo_a).await.unwrap();
        assert!(matches!(
            client_a.send(&DaemonRequest::Ping).await.unwrap(),
            DaemonResponse::Pong { .. }
        ));

        // Launch two concurrent cold callers against workspace B.
        let client_b1 = router.client_for(&repo_b).await.unwrap();
        let client_b2 = router.client_for(&repo_b).await.unwrap();
        let task_b1 = tokio::spawn(async move {
            client_b1
                .send(&DaemonRequest::KvGet { key: "b1".into() })
                .await
        });
        let task_b2 = tokio::spawn(async move {
            client_b2
                .send(&DaemonRequest::KvGet { key: "b2".into() })
                .await
        });

        // Wait until workspace B is actively paused inside slow initialization.
        b_ping_started.notified().await;

        // Warm workspace A must complete promptly while cold workspace B is still initializing!
        let warm_res = tokio::time::timeout(
            Duration::from_millis(500),
            client_a.send(&DaemonRequest::Ping),
        )
        .await
        .expect("warm workspace A lookup must not block on cold workspace B init")
        .unwrap();
        assert!(matches!(warm_res, DaemonResponse::Pong { .. }));

        // Release cold workspace B and confirm both concurrent callers succeed and coalesced.
        b_ping_release.notify_one();
        let res_b1 = task_b1.await.unwrap().unwrap();
        let res_b2 = task_b2.await.unwrap().unwrap();
        assert!(matches!(
            res_b1,
            DaemonResponse::KvValue { value: Some(ref v) } if v == "b1"
        ));
        assert!(matches!(
            res_b2,
            DaemonResponse::KvValue { value: Some(ref v) } if v == "b2"
        ));
        assert_eq!(
            b_attaches.load(Ordering::Acquire),
            1,
            "concurrent cold callers for workspace B must coalesce to a single AttachSession"
        );

        router.shutdown().await;
        mock_b.abort();
        let _ = mock_b.await;
        olem_proto::cleanup_endpoint_file(&sock_b);
        let _ = DaemonClient::send(&sock_a, &DaemonRequest::Shutdown).await;
        handle_a.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dynamic_router_execute_keeps_in_flight_nonzero_after_caller_cancellation() {
        let dir = tempdir().unwrap();
        let repo_dir = dir.path().join("repo-direct");
        init_router_test_git_repo(&repo_dir, "pub fn direct_fn() -> i32 { 3 }\n");

        let srv = OlemMcpServer::via_dynamic_daemon(
            repo_dir.clone(),
            None,
            "direct-cancel".into(),
            None,
            None,
            None,
            OlemMode::Full,
            HostKind::Agy,
        );
        let in_flight = srv.in_flight_handle();
        let router = match &srv.backend {
            ExecutionBackend::DynamicDaemon(r) => r.clone(),
            _ => panic!("expected DynamicDaemon backend"),
        };
        assert_eq!(in_flight.load(Ordering::Acquire), 0);
        assert!(Arc::ptr_eq(&in_flight, &router.in_flight_handle()));

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let started_c = Arc::clone(&started);
        let release_c = Arc::clone(&release);
        let router_c = router.clone();
        let repo_c = repo_dir.clone();

        let caller = tokio::spawn(async move {
            router_c
                .execute(repo_c, move |_rt| async move {
                    started_c.notify_one();
                    release_c.notified().await;
                    Ok(())
                })
                .await
        });
        started.notified().await;
        assert_eq!(in_flight.load(Ordering::Acquire), 1);

        // Cancel the caller waiting on `router.execute` while the spawned task is still running.
        caller.abort();
        let _ = caller.await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            in_flight.load(Ordering::Acquire),
            1,
            "in_flight must remain > 0 while detached router.execute task is still running"
        );

        release.notify_one();
        router.shutdown().await;
        assert_eq!(in_flight.load(Ordering::Acquire), 0);
    }
}
