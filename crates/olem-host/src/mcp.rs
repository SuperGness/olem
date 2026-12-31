use anyhow::Result;
use olem_firewall::{redact_secrets, redact_secrets_keep_lines};
use olem_proto::query_args::{
    QuerySource, ROOT_ALIASES, SLICE_FIELDS, TEXT_SEARCH_FIELDS, append_git_args, apply_outer_path,
    check_keys, fail_fast_err, normalize_impact_args, normalize_query, normalize_slice_aliases,
    normalize_verify_lists, prepare_queries, take_alias,
};
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeRequest, CodeModeStatus, DaemonRequest, DaemonResponse,
    DEFAULT_TOTAL_INLINE_CAP_BYTES, EditStatus, ExecRequest, ExploreRequest, ExploreResponse,
    ExploreResultItem, FileSliceResult, HostKind, ImpactRequest, ImpactResponse, Lock,
    MAX_EXPLORE_OUTLINES, MAX_EXPLORE_QUERIES, MAX_EXPLORE_SLICES, OlemMode, ReadContext,
    SliceRequest, VerifyRequest, VerifyResponse, VerifyScope, VerifyStatus,
};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::daemon::{DaemonClient, DaemonSessionClient, PendingExploreAck};
use crate::engine::{KeyedAsyncLocks, OlemEngine, PendingExploreCommit, weak_async_lock};
use crate::followup::{
    AUTO_ATTACH_SLICE_BUDGET_CAP_BYTES, apply_failure_slice_requests, attachable_slices,
    edit_locations, impact_followup_slice_requests, is_hop2_detail, verify_failure_slice_requests,
};
use crate::jsonrpc::{McpCallOutcome, McpToolDef, serve_stdio_jsonrpc};
use crate::session::{ReadTracker, Session, ToolContext, host_session_id};

type JsonObject = Map<String, Value>;

const MIN_FOLLOWUP_BYTES: usize = 600;
const MAX_NOT_SHOWN_PATHS: usize = 6;
const MAX_WORKSPACE_RUNTIMES: usize = 8;
const WORKSPACE_RUNTIME_IDLE: Duration = Duration::from_secs(300);
const WORKSPACE_CHECK_CACHE_TTL: Duration = Duration::from_secs(2);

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

pub fn has_binary_changed(path: &Path, initial: BinarySignature) -> bool {
    BinarySignature::from_path(path).is_some_and(|cur| cur != initial)
}

fn is_commentary_key(k: &str) -> bool {
    matches!(
        k,
        "note" | "notes" | "comment" | "reason" | "summary" | "explanation" | "description"
    ) || k.ends_with("_note")
        || k.ends_with("_comment")
}

fn strip_host_wrapper_fields(args: &mut JsonObject) {
    for key in [
        "toolSummary",
        "waitForPreviousTools",
        "sandbox_permissions",
        "justification",
        "with_escalated_permissions",
        "prefix_rule",
    ] {
        args.remove(key);
    }
    args.retain(|k, v| !(is_commentary_key(k) && (v.is_string() || v.is_null())));
}

const BYTES_PER_TOKEN_ESTIMATE: u64 = 4;

/// Ignore host-injected limits for tools without a user-settable output budget.
fn discard_output_limits(args: &mut JsonObject) {
    for key in [
        "max_output_bytes",
        "max_inline_bytes",
        "max_output_tokens",
        "max_tokens",
    ] {
        if args
            .get(key)
            .is_some_and(|v| v.is_null() || v.as_u64().is_some())
        {
            args.remove(key);
        }
    }
}

/// Token aliases can only narrow the built-in budget, never increase it.
fn normalize_output_budget_aliases(
    args: &mut JsonObject,
    tool: &str,
    example: &str,
) -> Result<bool> {
    let explore = tool == "olem_explore";
    let (canonical, byte_aliases, tokens, ceiling): (_, _, &[_], _) = if explore {
        (
            "max_inline_bytes",
            [
                "max_output_bytes",
                "max_bytes",
                "max_chars",
                "max_output_chars",
            ],
            &["max_output_tokens", "max_tokens", "max_inline_tokens"],
            olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
        )
    } else {
        (
            "max_output_bytes",
            [
                "max_bytes",
                "max_chars",
                "max_output_chars",
                "max_inline_bytes",
            ],
            &["max_output_tokens", "max_tokens"],
            olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES,
        )
    };
    if args.get(canonical).is_some_and(Value::is_null) {
        args.remove(canonical);
    }
    let explicit = args.contains_key(canonical);
    for alias in byte_aliases {
        if args.get(alias).is_some_and(|v| {
            v.is_null()
                || (explore
                    && !args.contains_key(canonical)
                    && v.as_u64()
                        .is_some_and(|b| b == 0 || b >= DEFAULT_TOTAL_INLINE_CAP_BYTES as u64))
        }) {
            args.remove(alias);
        } else {
            take_alias(args, canonical, alias);
        }
    }
    for &alias in tokens {
        let Some(value) = args.remove(alias).filter(|v| !v.is_null()) else {
            continue;
        };
        let tokens = value.as_u64().ok_or_else(|| {
            fail_fast_err(
                "E_INVALID_ARGS",
                &format!("'{alias}' in {tool} must be a non-negative integer"),
                example,
            )
        })?;
        let bytes = tokens.saturating_mul(BYTES_PER_TOKEN_ESTIMATE);
        if bytes > 0 && bytes < ceiling as u64 {
            args.entry(canonical)
                .or_insert_with(|| Value::Number(bytes.into()));
        }
    }
    Ok(!explicit && args.contains_key(canonical))
}

// Keep only the schema code and the invalid field name. Examples and
// argument values can include entire source blocks.
fn validation_detail(tool: &str, id: &Value, root: &Path, message: &str) -> String {
    let id = match id {
        Value::Number(n) => n.to_string(),
        _ => crate::diagnostic_id(id.as_str())
            .unwrap_or("unavailable")
            .to_owned(),
    };
    let (code, problem) = message
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
        .filter(|(code, _)| {
            code.starts_with("E_")
                && code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
        .unwrap_or(("invalid_request", ""));
    let mut detail = format!(
        "stage=validate req_id={id} tool={tool} code={code} worktree={}",
        root.display()
    );
    if let Some(tail) = problem
        .strip_prefix("unknown field '")
        .or_else(|| problem.strip_prefix("conflicting fields '"))
        && let Some((field, _)) = tail.split_once('\'')
        && let Some(field) = crate::diagnostic_id(Some(field))
    {
        detail.push_str(" field=");
        detail.push_str(field);
    }
    detail
}

fn normalize_worktree_root_aliases(args: &mut JsonObject) -> Result<()> {
    let is_blank = |v: &Value| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty());
    let mut supplied_by = "worktree_root";
    if args.get(supplied_by).is_some_and(is_blank) {
        args.remove(supplied_by);
    }
    for alias in ROOT_ALIASES {
        let Some(value) = args.remove(alias).filter(|v| !is_blank(v)) else {
            continue;
        };
        match args.get("worktree_root") {
            Some(root) if root != &value => anyhow::bail!(
                "[E_UNKNOWN_FIELD] conflicting fields '{supplied_by}' and '{alias}'. Pass one 'worktree_root' for the request"
            ),
            Some(_) => {}
            None => {
                supplied_by = alias;
                args.insert("worktree_root".into(), value);
            }
        }
    }
    Ok(())
}

const EDIT_ALIASES: [[&str; 3]; 3] = [
    ["target", "old_string", "old_text"],
    ["replacement", "new_string", "new_text"],
    ["rev", "revision", "hash"],
];

fn normalize_edit_fields(obj: &mut JsonObject) {
    for [key, a, b] in EDIT_ALIASES {
        take_alias(obj, key, a);
        take_alias(obj, key, b);
    }
}

const APPLY_EXAMPLE: &str = r#"{"edits":[{"path":"src/lib.rs","start_line":10,"end_line":20,"rev":"a1b2c3","replacement":"new"}],"verify":"affected"}"#;

fn normalize_scope(value: &mut Value) {
    if value.as_str().is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "all" | "workspace" | "suite" | "whole"
        )
    }) {
        *value = Value::String("full".into());
    }
}

fn lift_edit_verify(args: &mut JsonObject) -> Result<()> {
    let mut lifted = None;
    if let Some(Value::Array(edits)) = args.get_mut("edits") {
        for edit in edits.iter_mut().filter_map(Value::as_object_mut) {
            let Some(scope) = edit.remove("verify").filter(|v| !v.is_null()) else {
                continue;
            };
            if lifted.as_ref().is_some_and(|v| *v != scope) {
                return Err(fail_fast_err(
                    "E_INVALID_VERIFY_SCOPE",
                    "conflicting 'verify' values across edits[]; pass 'verify' once at top level of olem_apply",
                    APPLY_EXAMPLE,
                ));
            }
            lifted = Some(scope);
        }
    }
    let top = args.remove("verify").filter(|v| !v.is_null());
    if matches!((&top, &lifted), (Some(a), Some(b)) if a != b) {
        return Err(fail_fast_err(
            "E_INVALID_VERIFY_SCOPE",
            "conflicting 'verify' values between top level and edits[]; pass 'verify' once at top level of olem_apply",
            APPLY_EXAMPLE,
        ));
    }
    if let Some(mut scope) = top.or(lifted) {
        normalize_scope(&mut scope);
        if !matches!(scope.as_str(), Some("affected" | "full")) {
            let reason = match &scope {
                Value::String(s) => format!("unsupported verify={s:?}"),
                _ => "invalid 'verify' value".into(),
            };
            return Err(fail_fast_err(
                "E_INVALID_VERIFY_SCOPE",
                &format!(
                    "{reason}; omit the 'verify' field when inline verification is not needed, or pass \"affected\" | \"full\""
                ),
                r#"{"edits":[{"path":"src/lib.rs","target":"old","replacement":"new"}]}"#,
            ));
        }
        args.insert("verify".into(), scope);
    }
    Ok(())
}

fn is_line_block(has_outer_rev: bool, block: &JsonObject) -> bool {
    let versioned = match block.get("rev") {
        None | Some(Value::Null) => has_outer_rev,
        Some(v) => v.as_str().is_some_and(|s| !s.trim().is_empty()),
    };
    versioned
        && block.keys().all(|k| {
            matches!(
                k.as_str(),
                "start_line" | "end_line" | "replacement" | "rev"
            )
        })
        && block.get("start_line").is_some_and(Value::is_u64)
        && block.get("end_line").is_some_and(Value::is_u64)
        && block.get("replacement").is_some_and(Value::is_string)
}

fn prepare_edit(edit: &mut Value, i: usize) -> Result<bool> {
    let obj = edit.as_object_mut().ok_or_else(|| {
        fail_fast_err(
            "E_INVALID_EDIT",
            &format!("edits[{i}] must be a JSON object"),
            APPLY_EXAMPLE,
        )
    })?;
    take_alias(obj, "path", "file");
    normalize_edit_fields(obj);
    let has = |keys: &[&str]| keys.iter().any(|key| obj.contains_key(*key));
    let has_anchor = has(&["start_line", "end_line", "target", "symbol", "blocks"]);
    let inserts = has(&["insert", "insert_before", "insert_after"]);
    let has_content = inserts || has(&["replacement", "target", "blocks", "create", "draft"]);
    if obj.get("overwrite").and_then(Value::as_bool) == Some(true)
        && !has_anchor
        && !inserts
        && !has(&["create", "draft"])
        && obj.get("replacement").is_some_and(Value::is_string)
        && let Some(rep) = obj.remove("replacement")
    {
        obj.insert("create".into(), rep);
    }
    if obj.contains_key("content") {
        return Err(fail_fast_err(
            "E_AMBIGUOUS_APPLY_EDIT",
            &format!(
                "edits[{i}] uses unsupported field 'content'; Olem refuses to guess between line-range edit and full-file overwrite"
            ),
            r#"{"path":"a.rs","target":"old","replacement":"new"} OR {"path":"a.rs","create":"full text","overwrite":true}"#,
        ));
    }
    if !has_content {
        let path = obj.get("path").and_then(Value::as_str).unwrap_or("?");
        let keys = obj
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let example = if obj.contains_key("overwrite") {
            r#"{"path":"a.rs","create":"<full file text>","overwrite":true}"#
        } else {
            APPLY_EXAMPLE
        };
        return Err(fail_fast_err(
            "E_EDIT_WITHOUT_CONTENT",
            &format!("edits[{i}] ('{path}') has no content field (got: {keys})"),
            example,
        ));
    }
    check_keys(
        obj,
        &[
            "mode",
            "path",
            "symbol",
            "replacement",
            "target",
            "start_line",
            "end_line",
            "replace_all",
            "insert",
            "insert_before",
            "insert_after",
            "blocks",
            "rev",
            "create",
            "overwrite",
            "draft",
        ],
        &format!("edits[{i}]"),
        APPLY_EXAMPLE,
    )?;
    if obj.get("rev").is_some_and(Value::is_null) {
        obj.remove("rev");
    } else if let Some(rev_val) = obj.get("rev")
        && rev_val.as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err(fail_fast_err(
            "E_INVALID_REV",
            &format!(
                "edits[{i}].rev cannot be blank or non-string; omit 'rev' for unversioned target/blocks edits, or pass the 6-char hex revision from === Slice … rev=xxxxxx ==="
            ),
            APPLY_EXAMPLE,
        ));
    }
    if obj.contains_key("create") && has_anchor {
        return Err(fail_fast_err(
            "E_CONFLICTING_EDIT_MODE",
            &format!(
                "edits[{i}] combines 'create' with line/target/symbol fields; separate file creation from in-place replacement"
            ),
            r#"{"path":"new.rs","create":"...","overwrite":true}"#,
        ));
    }
    if obj.contains_key("blocks") && obj.get("target").is_some_and(|v| !v.is_null()) {
        return Err(fail_fast_err(
            "E_CONFLICTING_EDIT_MODE",
            &format!(
                "edits[{i}] combines 'target' and 'blocks'; keep target and replacement only inside blocks, or omit blocks for a single replacement"
            ),
            r#"{"path":"a.rs","target":"old","replacement":"new"} OR {"path":"a.rs","blocks":[{"target":"old","replacement":"new"}]}"#,
        ));
    }
    if obj.contains_key("blocks")
        && (obj.contains_key("start_line") || obj.contains_key("end_line"))
    {
        return Err(fail_fast_err(
            "E_BLOCKS_OUTER_LINE_BOUNDS",
            &format!(
                "edits[{i}] combines 'blocks' with outer 'start_line'/'end_line'; move 'start_line'/'end_line' into the corresponding blocks[j] entry"
            ),
            r#"{"path":"src/lib.rs","blocks":[{"target":"old","replacement":"new","start_line":10,"end_line":20}]}"#,
        ));
    }

    let allow_lines = obj
        .get("path")
        .and_then(Value::as_str)
        .is_some_and(|p| !p.is_empty())
        && obj
            .keys()
            .all(|k| matches!(k.as_str(), "mode" | "path" | "rev" | "blocks"));
    let has_outer_rev = obj.contains_key("rev");
    let Some(blocks) = obj.get_mut("blocks") else {
        return Ok(false);
    };
    let entries = blocks
        .as_array_mut()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            fail_fast_err(
                "E_EMPTY_BLOCKS",
                &format!(
                    "edits[{i}].blocks must be a non-empty array of {{target, replacement}} objects"
                ),
                r#"{"path":"src/lib.rs","blocks":[{"target":"old","replacement":"new"}]}"#,
            )
        })?;
    let mut has_lines = false;
    for (j, bval) in entries.iter_mut().enumerate() {
        let bobj = bval.as_object_mut().ok_or_else(|| {
            fail_fast_err(
                "E_INVALID_BLOCK",
                &format!("edits[{i}].blocks[{j}] must be a JSON object"),
                r#"{"target":"old","replacement":"new"}"#,
            )
        })?;
        const BLOCK_EXAMPLE: &str =
            r#"{"path":"src/lib.rs","blocks":[{"target":"old text","replacement":"new text"}]}"#;
        normalize_edit_fields(bobj);
        for [key, a, b] in EDIT_ALIASES {
            anyhow::ensure!(
                !bobj.contains_key(a) && !bobj.contains_key(b),
                "[E_CONFLICTING_EDIT_MODE] edits[{i}].blocks[{j}] has conflicting values for '{key}', '{a}' or '{b}': pass '{key}' once"
            );
        }
        if bobj
            .get("target")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            if allow_lines && is_line_block(has_outer_rev, bobj) {
                has_lines = true;
                continue;
            }
            let hint = if bobj.contains_key("start_line") || bobj.contains_key("end_line") {
                "; for line-range edits without 'target', include 'rev' from === Slice … rev=xxxxxx === (or pass top-level {\"path\":\"...\",\"start_line\":1,\"end_line\":5,\"rev\":\"...\",\"replacement\":\"...\"})"
            } else {
                ""
            };
            return Err(fail_fast_err(
                "E_MISSING_BLOCK_TARGET",
                &format!(
                    "edits[{i}].blocks[{j}] is missing required non-empty field 'target'{hint}"
                ),
                BLOCK_EXAMPLE,
            ));
        }
        if !bobj.get("replacement").is_some_and(Value::is_string) {
            return Err(fail_fast_err(
                "E_MISSING_BLOCK_REPLACEMENT",
                &format!("edits[{i}].blocks[{j}] is missing required string field 'replacement'"),
                BLOCK_EXAMPLE,
            ));
        }
        check_keys(
            bobj,
            &[
                "target",
                "replacement",
                "replace_all",
                "start_line",
                "end_line",
            ],
            &format!("edits[{i}].blocks[{j}]"),
            BLOCK_EXAMPLE,
        )?;
    }
    Ok(has_lines)
}

// Expand after validating the whole batch. Diagnostics use the caller's indices,
// and grouped target replacements still follow the line edits for each file.
fn expand_line_blocks(edits: &mut Vec<Value>) {
    let mut out = Vec::with_capacity(edits.len());
    for mut edit in edits.drain(..) {
        let first = out.len();
        if let Some(Value::Array(blocks)) = edit.get_mut("blocks") {
            out.extend(blocks.extract_if(.., |block| block.get("target").is_none()));
        }
        if first != out.len() {
            if let Some(Value::String(rev)) = edit.get_mut("rev") {
                *rev = rev.trim().to_owned();
            }
            for line in &mut out[first..] {
                line["path"] = edit["path"].clone();
                if let Some(mode) = edit.get("mode") {
                    // Line-range blocks expanded from a `mode: "replace_blocks"` edit
                    // have no `target`/`blocks`; map their mode to `replace_lines`.
                    line["mode"] = if mode.as_str() == Some("replace_blocks") {
                        Value::String("replace_lines".into())
                    } else {
                        mode.clone()
                    };
                }
                if let Some(rev) = line["rev"].as_str() {
                    line["rev"] = Value::String(rev.trim().to_owned());
                } else {
                    line["rev"] = edit["rev"].clone();
                }
            }
            if edit["blocks"].as_array().unwrap().is_empty() {
                continue;
            }
        }
        out.push(edit);
    }
    *edits = out;
}

fn array_len(args: &JsonObject, key: &str) -> usize {
    args.get(key).and_then(Value::as_array).map_or(0, Vec::len)
}

fn check_outline_paths(paths: &[Value], field: &str) -> Result<()> {
    for (i, path) in paths.iter().enumerate() {
        anyhow::ensure!(
            path.as_str().is_some_and(|s| !s.trim().is_empty()),
            "[E_BLANK_OUTLINE_PATH] {field}[{i}] must be a non-empty relative path"
        );
    }
    Ok(())
}

fn prepare_search(i: usize, q: &mut Value, outline_count: &mut usize) -> Result<()> {
    let obj = q.as_object_mut().ok_or_else(|| {
        fail_fast_err(
            "E_INVALID_QUERY",
            &format!("queries[{i}] must be a JSON object"),
            r#"{"kind":"lexical","pattern":"target"}"#,
        )
    })?;
    normalize_query(obj, QuerySource::Mcp);
    if !obj.contains_key("kind") {
        return Err(fail_fast_err(
            "E_MISSING_QUERY_KIND",
            &format!(
                "queries[{i}] requires explicit \"kind\" (lexical|regex|ast|files|git|svn|outline|spill)"
            ),
            r#"{"kind":"lexical","pattern":"foo"} or {"kind":"git","args":"status --short"}"#,
        ));
    }
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    let (allowed, ex): (&[&str], &str) = match kind {
        "lexical" | "regex" => (
            TEXT_SEARCH_FIELDS,
            r#"{"kind":"lexical","pattern":"foo","path":"src"}"#,
        ),
        "ast" => (
            &["kind", "pattern", "lang", "path", "glob", "max_results"],
            r#"{"kind":"ast","pattern":"fn $N()","lang":"rust"}"#,
        ),
        "svn" => (&["kind", "args"], r#"{"kind":"svn","args":"log -l 5"}"#),
        "git" => (
            &["kind", "args"],
            r#"{"kind":"git","args":"status --short"}"#,
        ),
        "outline" => (
            &["kind", "paths"],
            r#"{"kind":"outline","paths":["src/lib.rs"]}"#,
        ),
        "spill" => (
            &["kind", "spill_id", "query", "offset", "limit"],
            r#"{"kind":"spill","spill_id":"spill-...","query":"error","offset":0,"limit":5}"#,
        ),
        "files" => (
            &["kind", "pattern", "path", "glob", "max_results"],
            r#"{"kind":"files","pattern":"mcp.rs"}"#,
        ),
        other => {
            return Err(fail_fast_err(
                "E_INVALID_QUERY_KIND",
                &format!("unsupported query kind '{other}' in queries[{i}]"),
                r#"{"kind":"lexical","pattern":"foo"}"#,
            ));
        }
    };
    if matches!(kind, "git" | "svn")
        && let Some(field) = ["path", "paths"].into_iter().find(|k| obj.contains_key(*k))
    {
        anyhow::bail!(
            "[E_UNKNOWN_FIELD] unknown field '{field}' in queries[{i}] ({kind}) (allowed: {})\n\
             Fix: Remove '{field}' and put relative paths in 'args' after '--'.\n\
             Example: {}",
            allowed.join(", "),
            format_args!(r#"{{"kind":"{kind}","args":"diff -- src/lib.rs"}}"#)
        );
    }
    let example = match kind {
        _ if obj.contains_key("svn_rev") => {
            r#"Set svn_rev at the top level: {"svn_rev":"42","read_files":["src/lib.rs"]}"#
        }
        _ if obj.contains_key("git_ref") => {
            r#"Set git_ref once at the top level: {"git_ref":"origin/main","queries":[{"kind":"lexical","pattern":"foo"}]}"#
        }
        "lexical" | "regex" if obj.contains_key("start_line") || obj.contains_key("end_line") => {
            r#"Use read_files for line ranges: {"queries":[{"kind":"regex","pattern":"foo","path":"src"}],"read_files":["src/lib.rs:1-40"]}"#
        }
        "outline" if obj.contains_key("pattern") => {
            r#"Separate the outline and search: {"queries":[{"kind":"outline","paths":["src/lib.rs"]},{"kind":"lexical","pattern":"foo","path":"src/lib.rs"}]}"#
        }
        _ => ex,
    };
    check_keys(obj, allowed, &format!("queries[{i}] ({kind})"), example)?;
    if matches!(kind, "lexical" | "regex" | "ast") {
        match obj.get("pattern") {
            Some(Value::String(p)) if p.trim().is_empty() => {
                return Err(fail_fast_err(
                    "E_EMPTY_PATTERN",
                    &format!(
                        "queries[{i}].pattern is empty; an empty {kind} pattern matches every line"
                    ),
                    ex,
                ));
            }
            Some(Value::String(_)) => {}
            Some(other) => {
                return Err(fail_fast_err(
                    "E_INVALID_TYPE",
                    &format!("queries[{i}].pattern must be a non-empty string, got {other}"),
                    ex,
                ));
            }
            None => {
                return Err(fail_fast_err(
                    "E_MISSING_PATTERN",
                    &format!("queries[{i}] ({kind}) is missing required string field 'pattern'"),
                    ex,
                ));
            }
        }
    }
    if matches!(kind, "lexical" | "regex")
        && let Some(mode) = obj.get("output_mode").filter(|v| !v.is_null())
        && !matches!(
            mode.as_str(),
            Some("content" | "files_with_matches" | "count")
        )
    {
        return Err(fail_fast_err(
            "E_INVALID_OUTPUT_MODE",
            &format!(
                "queries[{i}].output_mode must be \"content\", \"files_with_matches\", or \"count\" (got {mode})"
            ),
            r#"{"kind":"lexical","pattern":"foo","output_mode":"files_with_matches"}"#,
        ));
    }
    if matches!(kind, "lexical" | "regex" | "ast" | "files")
        && obj.get("max_results").and_then(Value::as_u64) == Some(0)
    {
        return Err(fail_fast_err(
            "E_INVALID_MAX_RESULTS",
            &format!("queries[{i}].max_results must be >= 1; omit it for the default"),
            ex,
        ));
    }
    if kind == "spill" {
        if obj
            .get("spill_id")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(fail_fast_err(
                "E_INVALID_SPILL_ID",
                &format!("queries[{i}] (spill) requires a non-empty string 'spill_id'"),
                ex,
            ));
        }
        if obj.get("limit").and_then(Value::as_u64) == Some(0) {
            return Err(fail_fast_err(
                "E_INVALID_LIMIT",
                &format!("queries[{i}].limit must be >= 1; omit it for the default"),
                ex,
            ));
        }
    }
    if kind == "outline" {
        let paths = obj.get("paths").and_then(Value::as_array).ok_or_else(|| {
            fail_fast_err(
                "E_INVALID_OUTLINE_PATHS",
                &format!("queries[{i}] (outline) requires non-empty 'paths' array"),
                r#"{"kind":"outline","paths":["src/lib.rs"]}"#,
            )
        })?;
        anyhow::ensure!(
            !paths.is_empty(),
            "[E_INVALID_OUTLINE_PATHS] queries[{i}] (outline) requires a non-empty 'paths' array"
        );
        check_outline_paths(paths, &format!("queries[{i}].paths"))?;
        *outline_count += paths.len();
    }
    if matches!(kind, "git" | "svn") {
        match obj.get("args") {
            Some(Value::String(s)) if !s.trim().is_empty() => {}
            Some(Value::Array(_)) => {
                return Err(fail_fast_err(
                    "E_INVALID_TYPE",
                    &format!(
                        "queries[{i}].args ({kind}) must be a single space-separated string, not an array (e.g. \"diff --stat\")"
                    ),
                    ex,
                ));
            }
            Some(other) => {
                return Err(fail_fast_err(
                    "E_INVALID_QUERY",
                    &format!(
                        "queries[{i}].args ({kind}) must be a non-empty string starting with a read-only subcommand (got {other})"
                    ),
                    ex,
                ));
            }
            None => {
                return Err(fail_fast_err(
                    "E_INVALID_QUERY",
                    &format!(
                        "queries[{i}] ({kind}) requires 'args' starting with a read-only subcommand"
                    ),
                    ex,
                ));
            }
        }
    }
    Ok(())
}

fn prepare_explore(args: &mut JsonObject) -> Result<()> {
    const EX: &str = olem_proto::query_args::EXPLORE_EXAMPLE;
    for field in ["queries", "read_files", "outline_paths", "read_slices"] {
        match args.get(field) {
            Some(Value::Null) => {
                args.remove(field);
            }
            Some(val) if !val.is_array() => {
                return Err(fail_fast_err(
                    "E_INVALID_TYPE",
                    &format!("'{field}' must be a JSON array, got {val}"),
                    EX,
                ));
            }
            _ => {}
        }
    }
    if args.get("path").is_some_and(Value::is_null) {
        args.remove("path");
    }
    apply_outer_path(args);
    if args.contains_key("path") {
        return Err(fail_fast_err(
            "E_INVALID_FIELD",
            "top-level 'path' only scopes unscoped lexical/regex/ast/files/outline queries (or a bare read when no queries/read_files are set); put paths inside the relevant query or remove top-level 'path'",
            EX,
        ));
    }
    let mut outline_count = 0;
    prepare_queries(args, QuerySource::Mcp, |i, q| {
        prepare_search(i, q, &mut outline_count)
    })?;
    append_git_args(args)?;
    let budget_from_alias = normalize_output_budget_aliases(args, "olem_explore", EX)?;
    check_keys(
        args,
        &[
            "queries",
            "git_ref",
            "svn_rev",
            "outline_paths",
            "read_slices",
            "read_files",
            "max_inline_bytes",
            "worktree_root",
            "warp_grep",
        ],
        "olem_explore",
        EX,
    )?;
    if budget_from_alias {
        args.insert("economic_budget".into(), Value::Bool(true));
    }
    let query_count = array_len(args, "queries");
    anyhow::ensure!(
        query_count <= MAX_EXPLORE_QUERIES,
        "[E_TOO_MANY_QUERIES] queries has {query_count} items; max supported per request is {MAX_EXPLORE_QUERIES}"
    );
    let slice_count = array_len(args, "read_slices") + array_len(args, "read_files");
    anyhow::ensure!(
        slice_count <= MAX_EXPLORE_SLICES,
        "[E_TOO_MANY_SLICES] read_slices/read_files has {slice_count} items; max supported per request is {MAX_EXPLORE_SLICES}"
    );
    if let Some(Value::Array(paths)) = args.get("outline_paths") {
        check_outline_paths(paths, "outline_paths")?;
        outline_count += paths.len();
    }
    anyhow::ensure!(
        outline_count <= MAX_EXPLORE_OUTLINES,
        "[E_TOO_MANY_OUTLINES] outline paths has {outline_count} items; max supported per request is {MAX_EXPLORE_OUTLINES}"
    );
    if let Some(Value::Array(slices)) = args.get_mut("read_slices") {
        for (i, s) in slices.iter_mut().enumerate() {
            let obj = s.as_object_mut().ok_or_else(|| {
                fail_fast_err(
                    "E_INVALID_SLICE",
                    &format!("read_slices[{i}] must be a JSON object"),
                    r#"{"path":"src/lib.rs","start_line":1,"end_line":40}"#,
                )
            })?;
            normalize_slice_aliases(obj);
            check_keys(
                obj,
                SLICE_FIELDS,
                &format!("read_slices[{i}]"),
                r#"{"path":"src/lib.rs","start_line":1,"end_line":40}"#,
            )?;
        }
    }
    Ok(())
}

fn prepare_impact(args: &mut JsonObject) -> Result<()> {
    const EX: &str = r#"{"symbols":["my_fn"],"paths":["src/lib.rs"]}"#;
    if args.contains_key("queries")
        || args.contains_key("read_files")
        || args.contains_key("outline_paths")
    {
        return Err(fail_fast_err(
            "E_WRONG_TOOL_FOR_QUERIES",
            "olem_impact analyzes callers/co-changes for 'symbols'/'paths' and does not accept 'queries'/'read_files'; call 'olem_explore' for search queries or file slices",
            r#"olem_explore: {"queries":[{"kind":"lexical","pattern":"my_fn"}]} | olem_impact: {"symbols":["my_fn"],"paths":["src/lib.rs"]}"#,
        ));
    }
    discard_output_limits(args);
    normalize_impact_args(args, QuerySource::Mcp);
    check_keys(
        args,
        &[
            "calls",
            "symbols",
            "paths",
            "line",
            "var",
            "error_hint",
            "run_checks",
            "worktree_root",
        ],
        "olem_impact",
        EX,
    )?;
    if let Some(calls) = args.get("calls").filter(|value| !value.is_null())
        && !calls.is_object()
    {
        return Err(fail_fast_err(
            "E_INVALID_TYPE",
            &format!("'calls' must be a JSON object, got {calls}"),
            EX,
        ));
    }
    for key in ["symbols", "paths"] {
        if let Some(val) = args.get(key)
            && !val.is_null()
            && !val.is_array()
        {
            return Err(fail_fast_err(
                "E_INVALID_TYPE",
                &format!("olem_impact '{key}' must be a JSON array of strings, got {val}"),
                EX,
            ));
        }
    }
    let syms_len = array_len(args, "symbols");
    let paths_len = array_len(args, "paths");
    let has_hint = args
        .get("error_hint")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if syms_len == 0
        && paths_len == 0
        && !has_hint
        && !args.get("calls").is_some_and(Value::is_object)
    {
        return Err(fail_fast_err(
            "E_EMPTY_IMPACT_TARGET",
            "olem_impact requires at least one of 'symbols', 'paths', 'error_hint', or 'calls'",
            EX,
        ));
    }
    let has_line = args.get("line").is_some_and(|v| !v.is_null());
    let has_var = args.get("var").is_some_and(|v| !v.is_null());
    if (has_line || has_var) && paths_len != 1 {
        return Err(fail_fast_err(
            "E_SLICE_REQUIRES_SINGLE_PATH",
            "'line' and 'var' backward slicing require 'paths' with exactly 1 file path",
            r#"{"paths":["src/lib.rs"],"line":42,"var":"total"}"#,
        ));
    }
    if has_var && (!has_line || args["var"].as_str().is_none_or(|v| v.trim().is_empty())) {
        return Err(fail_fast_err(
            "E_INVALID_VARIABLE",
            "provide a nonempty 'var' with a 1-based 'line', or omit 'var'",
            r#"{"paths":["src/lib.rs"],"line":42,"var":"total"}"#,
        ));
    }
    for (key, hint) in [
        (
            "symbols",
            "the symbol name, e.g. \"run_verify\" or \"Type::method\"",
        ),
        ("paths", "a workspace-relative file path"),
    ] {
        if let Some(items) = args.get(key).and_then(Value::as_array)
            && let Some(i) = items
                .iter()
                .position(|v| v.as_str().is_none_or(|s| s.trim().is_empty()))
        {
            return Err(fail_fast_err(
                "E_BLANK_IMPACT_TARGET",
                &format!("{key}[{i}] is blank; pass {hint}"),
                EX,
            ));
        }
    }
    if let Some(line) = args.get("line").filter(|v| !v.is_null())
        && line.as_u64().is_none_or(|n| n < 1)
    {
        return Err(fail_fast_err(
            "E_INVALID_LINE",
            &format!("'line' is 1-based; got {line}"),
            r#"{"paths":["src/lib.rs"],"line":42}"#,
        ));
    }
    Ok(())
}

fn validate_exec_workdir_syntax(raw: &str) -> Result<()> {
    const EX: &str = r#"{"command":["cargo","test"],"workdir":"crates/app"}"#;
    if raw.contains('\0') {
        return Err(fail_fast_err(
            "E_NUL_WORKDIR",
            "olem_exec workdir must not contain NUL bytes",
            EX,
        ));
    }
    let path = Path::new(raw.trim());
    if path.as_os_str().is_empty() {
        return Err(fail_fast_err(
            "E_INVALID_WORKDIR",
            "olem_exec workdir must be a non-empty relative path",
            EX,
        ));
    }
    if path.is_absolute() {
        return Err(fail_fast_err(
            "E_ABSOLUTE_WORKDIR",
            "olem_exec workdir must be relative to the workspace root",
            EX,
        ));
    }
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                return Err(fail_fast_err(
                    "E_ABSOLUTE_WORKDIR",
                    "olem_exec workdir must be relative to the workspace root",
                    EX,
                ));
            }
            Component::ParentDir if depth == 0 => {
                return Err(fail_fast_err(
                    "E_WORKDIR_ESCAPE",
                    "olem_exec workdir escapes the workspace root",
                    EX,
                ));
            }
            Component::ParentDir => depth -= 1,
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
        }
    }
    Ok(())
}

fn validate_exec_workdir_in_root(raw: &str, root: &Path) -> Result<()> {
    validate_exec_workdir_syntax(raw)?;
    let path = root.join(raw.trim());
    let resolved = normalize_existing_or_ancestor(&path).unwrap_or(path);
    let root = olem_proto::normalize_canon_path(root);
    anyhow::ensure!(
        resolved == root || resolved.strip_prefix(&root).is_ok(),
        "[E_WORKDIR_ESCAPE] olem_exec workdir escapes the workspace root"
    );
    Ok(())
}

fn validate_and_prepare_mcp_args(tool: &str, args: &mut JsonObject) -> Result<()> {
    if tool == "olem_exec" {
        // `workdir` is an exec option, while the shared root aliases also contain
        // that spelling. Preserve the option before normalizing the root alias.
        let workdir = args.remove("workdir");
        normalize_worktree_root_aliases(args)?;
        if let Some(workdir) = workdir {
            args.insert("workdir".to_owned(), workdir);
        }
    } else if matches!(
        tool,
        "olem_explore" | "olem_apply" | "olem_verify" | "olem_impact" | "olem_code_mode"
    ) {
        normalize_worktree_root_aliases(args)?;
    }
    match tool {
        "olem_explore" => prepare_explore(args),
        "olem_apply" => {
            discard_output_limits(args);
            check_keys(
                args,
                &["edits", "best_effort", "verify", "op_id", "worktree_root"],
                "olem_apply",
                APPLY_EXAMPLE,
            )?;
            lift_edit_verify(args)?;
            let edits = args
                .get_mut("edits")
                .and_then(Value::as_array_mut)
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    fail_fast_err(
                        "E_EMPTY_EDITS",
                        "olem_apply requires a non-empty 'edits' array",
                        APPLY_EXAMPLE,
                    )
                })?;
            let mut has_lines = false;
            for (i, edit) in edits.iter_mut().enumerate() {
                has_lines |= prepare_edit(edit, i)?;
            }
            if has_lines {
                expand_line_blocks(edits);
            }
            Ok(())
        }
        "olem_verify" => {
            const EX: &str = r#"{"scope":"affected","changed_files":["src/lib.rs"]}"#;
            if args.contains_key("run_checks") {
                return Err(fail_fast_err(
                    "E_UNKNOWN_FIELD",
                    "unknown field 'run_checks' in olem_verify ('run_checks' belongs on olem_impact, not olem_verify)",
                    EX,
                ));
            }
            discard_output_limits(args);
            normalize_verify_lists(args);
            for key in ["scope", "allow_network", "rules", "mutate"] {
                if args.get(key).is_some_and(Value::is_null) {
                    args.remove(key);
                }
            }
            if let Some(scope) = args.get_mut("scope") {
                normalize_scope(scope);
                if !matches!(scope.as_str(), Some("affected" | "full")) {
                    return Err(fail_fast_err(
                        "E_INVALID_VERIFY_SCOPE",
                        &format!(
                            "olem_verify 'scope' must be \"affected\" or \"full\" (got {scope})"
                        ),
                        EX,
                    ));
                }
            }
            check_keys(
                args,
                &[
                    "scope",
                    "changed_files",
                    "commands",
                    "mutate",
                    "rules",
                    "worktree_root",
                    "allow_network",
                ],
                "olem_verify",
                EX,
            )?;
            for list_key in ["commands", "changed_files"] {
                if let Some(Value::Array(items)) = args.get(list_key)
                    && let Some(idx) = items
                        .iter()
                        .position(|v| v.as_str().is_none_or(|s| s.trim().is_empty()))
                {
                    return Err(fail_fast_err(
                        "E_INVALID_FIELD",
                        &format!("olem_verify {list_key}[{idx}] must be a non-empty string"),
                        EX,
                    ));
                }
            }
            if let Some(v) = args.get("allow_network").filter(|v| !v.is_null()) {
                match v.as_bool() {
                    Some(false) => {}
                    Some(true) => {
                        return Err(fail_fast_err(
                            "E_NETWORK_DISABLED_VIA_MCP",
                            "allow_network=true cannot be enabled via MCP tool arguments; configure user settings outside MCP if needed",
                            r#"{"scope":"affected","allow_network":false}"#,
                        ));
                    }
                    None => {
                        return Err(fail_fast_err(
                            "E_INVALID_FIELD_TYPE",
                            "allow_network must be boolean false",
                            r#"{"scope":"affected","allow_network":false}"#,
                        ));
                    }
                }
            }
            Ok(())
        }
        "olem_impact" => prepare_impact(args),
        "olem_code_mode" => {
            const EX: &str = r#"{"code":"return olem.outline(['src/lib.rs']);"}"#;
            for alias in ["script", "ts", "js"] {
                take_alias(args, "code", alias);
            }
            normalize_output_budget_aliases(args, tool, EX)?;
            check_keys(
                args,
                &["code", "max_output_bytes", "worktree_root"],
                "olem_code_mode",
                EX,
            )?;
            if args
                .get("code")
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
            {
                return Err(fail_fast_err(
                    "E_MISSING_CODE",
                    "olem_code_mode requires a non-empty 'code' string",
                    EX,
                ));
            }
            Ok(())
        }
        "olem_exec" => {
            const EX: &str = r#"{"command":["cargo","test"],"workdir":"."}"#;
            discard_output_limits(args);
            if args.get("workdir").is_some_and(Value::is_null) {
                args.remove("workdir");
            }
            check_keys(
                args,
                &["command", "workdir", "worktree_root"],
                "olem_exec",
                EX,
            )?;
            let command = args
                .get("command")
                .and_then(Value::as_array)
                .filter(|items| !items.is_empty())
                .ok_or_else(|| {
                    fail_fast_err(
                        "E_EMPTY_COMMAND",
                        "olem_exec requires a non-empty 'command' array",
                        EX,
                    )
                })?;
            for (index, value) in command.iter().enumerate() {
                let Some(arg) = value.as_str() else {
                    return Err(fail_fast_err(
                        "E_INVALID_COMMAND",
                        &format!("olem_exec command[{index}] must be a string"),
                        EX,
                    ));
                };
                if index == 0 && arg.trim().is_empty() {
                    return Err(fail_fast_err(
                        "E_INVALID_COMMAND",
                        "olem_exec command[0] must not be empty",
                        EX,
                    ));
                }
                if arg.contains('\0') {
                    return Err(fail_fast_err(
                        "E_NUL_COMMAND",
                        &format!("olem_exec command[{index}] must not contain NUL bytes"),
                        EX,
                    ));
                }
            }
            let argv = command
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .expect("validated command argv string")
                        .to_owned()
                })
                .collect();
            if let Err(message) = (ExecRequest {
                command: argv,
                ..Default::default()
            })
            .validate()
            {
                return Err(fail_fast_err(
                    "E_UNSAFE_COMMAND",
                    &format!("olem_exec {message}"),
                    EX,
                ));
            }
            if let Some(value) = args.get("workdir") {
                let Some(workdir) = value.as_str() else {
                    return Err(fail_fast_err(
                        "E_INVALID_WORKDIR",
                        "olem_exec workdir must be a string",
                        EX,
                    ));
                };
                validate_exec_workdir_syntax(workdir)?;
            }
            Ok(())
        }
        other => Err(fail_fast_err(
            "E_UNKNOWN_TOOL",
            &format!("unknown MCP tool '{other}'"),
            "olem_explore | olem_apply | olem_verify | olem_impact | olem_code_mode | olem_exec",
        )),
    }
}

fn next_mcp_session_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    format!(
        "mcp-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Startup messages share the short hint. Only tools/list carries the full table.
pub const EXPLORE_QUERY_HINT: &str =
    "olem_explore (? optional). One path per search, paths[] for outline, args for git/svn.";

const EXPLORE_DESCRIPTION: &str = "Batch read/search/outline/spill queries";
#[cfg(test)]
const MAX_TOOL_SCHEMA_BYTES: usize = 3_000;

pub fn tool_definitions_for_mode(mode: OlemMode) -> Vec<McpToolDef> {
    tool_definitions_with_sidecar(mode, false)
}

pub fn tool_definitions_with_sidecar(mode: OlemMode, sidecar_active: bool) -> Vec<McpToolDef> {
    tool_definitions_with_options(mode, sidecar_active, false)
}

pub fn tool_definitions_with_options(
    mode: OlemMode,
    sidecar_active: bool,
    dynamic_root: bool,
) -> Vec<McpToolDef> {
    let string = json!({ "type": "string" });
    let strings = json!({ "type": "array", "items": string });
    let boolean = json!({ "type": "boolean" });
    let integer = json!({ "type": "integer" });
    // The enum already restricts values to strings, including in the shared verify schema.
    let scope = json!({ "enum": ["affected", "full"] });
    let mut explore = json!({
        "git_ref": string,
        "svn_rev": string,
        "queries": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["lexical", "regex", "ast", "files", "git", "svn", "outline", "spill"] },
                    "pattern": string,
                    "path": string,
                    "glob": string,
                    "case_sensitive": boolean,
                    "word": boolean,
                    "output_mode": { "type": "string", "enum": ["content", "files_with_matches", "count"] },
                    "lang": string,
                    "args": string,
                    "paths": strings,
                    "spill_id": string,
                    "query": string,
                    "offset": integer,
                    "limit": integer,
                    "max_results": integer
                }
            }
        },
        "outline_paths": strings,
        "read_files": strings
    });
    let mut edit = json!({
        "path": string,
        "target": string,
        "replacement": string,
        "symbol": string,
        "start_line": integer,
        "end_line": integer,
        "rev": string,
        "create": string,
        "overwrite": boolean
    });
    // Spend the remaining space on block types before repeating fields from the
    // enclosing edit. A revision and line bounds can take the place of target.
    let full_tools = mode != OlemMode::Lite;
    let mut block = json!({ "type": "object" });
    let apply_description = if full_tools && dynamic_root && sidecar_active {
        "blocks[{replacement, target (+replace_all?) or start_line+end_line+rev}]"
    } else {
        let mut fields = json!({ "target": string, "replacement": string, "replace_all": boolean });
        let hint = if full_tools && dynamic_root {
            "start_line,end_line+rev"
        } else {
            fields["start_line"] = integer.clone();
            fields["end_line"] = integer.clone();
            if !full_tools || !sidecar_active {
                block["required"] = json!(["replacement"]);
            }
            "blocks target/lines+rev"
        };
        block["properties"] = fields;
        hint
    };
    edit["blocks"] = json!({ "type": "array", "items": block });
    if sidecar_active {
        explore["warp_grep"] = boolean.clone();
        edit["draft"] = string.clone();
    }

    let mut tools = vec![
        McpToolDef::new(
            "olem_explore",
            EXPLORE_DESCRIPTION,
            json!({ "type": "object", "properties": explore }),
        )
        .read_only(),
        McpToolDef::new(
            "olem_apply",
            apply_description,
            json!({
                "type": "object",
                "required": ["edits"],
                "properties": {
                    "edits": {
                        "type": "array",
                        "items": { "type": "object", "required": ["path"], "properties": edit }
                    },
                    "best_effort": boolean,
                    "op_id": string,
                    "verify": scope
                }
            }),
        ),
        McpToolDef::new(
            "olem_verify",
            "mutation tests",
            json!({
                "type": "object",
                "properties": {
                    "scope": scope,
                    "changed_files": strings,
                    "commands": strings,
                    "rules": boolean,
                    "mutate": boolean,
                    "allow_network": { "enum": [false] }
                }
            }),
        ),
    ];
    if full_tools {
        tools.push(McpToolDef::new(
            "olem_impact",
            "Calls",
            json!({
                "type": "object",
                "properties": {
                    "symbols": strings,
                    "calls": {"type":"object"},
                    "paths": strings,
                    "line": integer,
                    "var": string,
                    "error_hint": string,
                    "run_checks": boolean
                }
            }),
        ));
        tools.push(McpToolDef::new(
            "olem_code_mode",
            "TS SDK",
            json!({
                "type": "object",
                "required": ["code"],
                "properties": {
                    "code": string,
                    "max_output_bytes": integer
                }
            }),
        ));
        tools.push(McpToolDef::new(
            "olem_exec",
            "Isolated snapshot argv",
            json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": strings,
                    "workdir": string
                }
            }),
        ));
    }
    if dynamic_root {
        for tool in &mut tools {
            tool.input_schema["properties"]["cwd"] = string.clone();
        }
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
        let joined = targets.join("` && `");
        format!(
            "`{}`",
            olem_firewall::clip_long_line(&joined, olem_firewall::MAX_SINGLE_LINE_CHARS)
        )
    }
}

pub fn render_verify_mcp_text(v: &VerifyResponse) -> String {
    let mut lines = Vec::new();
    let cmds = format_cmds_backticked(&v.executed_targets);
    let secs = v.duration_ms as f64 / 1000.0;

    if v.tainted_by_concurrent_edit {
        lines
            .push("verify: TAINTED — files changed during verification; re-run olem_verify".into());
    } else if v.zero_tests_executed {
        let uncov = if v.uncovered_scope.is_empty() {
            "none listed".into()
        } else {
            olem_firewall::clip_long_line(
                &v.uncovered_scope.join(", "),
                olem_firewall::MAX_SINGLE_LINE_CHARS,
            )
        };
        let total = v.executed_test_count.unwrap_or(0);
        lines.push(format!(
            "[E_ZERO_TESTS_MATCHED] At least one target ran zero tests (tests={total}, uncovered={uncov}). Check the filters and skipped tests in {cmds}."
        ));
    } else if v.blocked_by_requirements() {
        lines.push(format!(
            "verify FAILED [E_MISSING_PREREQUISITES] exit={} ({secs:.1}s). No local retry.",
            v.exit_code
        ));
    } else if v.passed {
        let is_explicit = v.verified_scope == olem_proto::VerifiedCoverage::ExplicitCommands;
        let cnt = match v.executed_test_count {
            Some(n) => format!("{n} tests passed"),
            None if is_explicit => "explicit command succeeded (no test count reported)".into(),
            None => "passed".into(),
        };
        let scope_str = match v.scope {
            VerifyScope::Affected => "affected",
            VerifyScope::Full => "full",
        };
        let verified_str = match v.verified_scope {
            olem_proto::VerifiedCoverage::FullSuite => "full_suite",
            olem_proto::VerifiedCoverage::AffectedTargets => "affected_targets",
            olem_proto::VerifiedCoverage::ExplicitCommands => "explicit_commands",
            olem_proto::VerifiedCoverage::Uncovered => "uncovered",
        };
        let uncov_str = if v.uncovered_scope.is_empty() {
            "uncovered=none".to_string()
        } else {
            format!(
                "uncovered=[{}]",
                olem_firewall::clip_long_line(
                    &v.uncovered_scope.join(", "),
                    olem_firewall::MAX_SINGLE_LINE_CHARS
                )
            )
        };
        let flags: Vec<&str> = [
            v.snapshot_isolated.then_some("isolated snapshot"),
            v.write_fenced.then_some("write-fenced"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(", {}", flags.join(", "))
        };
        let (header_label, stop_note) = if is_explicit {
            (
                "verify PASSED (explicit commands only)",
                " — only specified command(s) ran; workspace test suite was not verified",
            )
        } else if v.verified_scope == olem_proto::VerifiedCoverage::FullSuite
            && v.uncovered_scope.is_empty()
            && v.executed_test_count.is_some_and(|n| n > 0)
        {
            (
                "verify PASSED",
                " — full scope verified; do not re-run tests unless files change",
            )
        } else if v.uncovered_scope.is_empty() && v.executed_test_count.is_some_and(|n| n > 0) {
            (
                "verify PASSED",
                " — stop repeating verification if affected scope satisfies task and files remain unchanged",
            )
        } else {
            ("verify PASSED", "")
        };
        lines.push(format!(
            "{header_label}: {cmds} [scope={scope_str}, verified={verified_str}, {uncov_str}] → {cnt} ({secs:.1}s{flag_str}){stop_note}"
        ));
    } else {
        lines.push(format!(
            "verify FAILED: {cmds} exit={} ({secs:.1}s)",
            v.exit_code
        ));
        if v.output.contains("RequireJavaVersion failed") && v.output.contains("Detected JDK") {
            lines.push("Maven rejected the active JDK. Set JAVA_HOME for this command to a JDK in the reported range, then rerun the same goal.".into());
        }
        if v.output.contains("code_mode worker capacity exhausted") && cmds.contains("cargo test") {
            lines.push(
                "Run the worker tests serially with cargo test … -- --test-threads=1.".into(),
            );
        }
        if v.snapshot_isolated && v.output.contains("sandbox_init: Operation not permitted") {
            lines.push("macOS denied nested sandbox initialization. Run the sandbox integration test separately in its own worktree.".into());
        }
        if v.snapshot_isolated
            && (v.output.contains("fatal: not a git repository")
                || v.output.contains("warning: Not a git repository"))
        {
            lines.push("The verification snapshot has no Git metadata. Use olem_explore with kind=git for working-tree checks such as diff --check.".into());
        }
        let cleaned = strip_zero_test_cargo_blocks(strip_verify_internal_banners(&v.output));
        let focused = if !cleaned.trim().is_empty() {
            let f = olem_firewall::focus_failure_windows(
                cleaned.trim(),
                olem_firewall::VERIFY_FAILURE_PREVIEW_BYTES,
            );
            lines.push(f.clone());
            f
        } else {
            String::new()
        };
        if let Some(ref diag) = v.diagnostic_snapshot {
            let has_locals = diag.frames.iter().any(|fr| !fr.locals.is_empty());
            let shown = diag
                .source_slice
                .iter()
                .map(|s| s.trim())
                .find(|s| !s.is_empty())
                .is_some_and(|first| cleaned.contains(first));
            let need_slice = !diag.source_slice.is_empty() && !shown;
            let reason_head = diag.reason.split('|').next().unwrap_or(&diag.reason).trim();
            let generic_empty_fallback = diag.frames.is_empty()
                && diag.failed_test.is_none()
                && (reason_head.is_empty() || reason_head == "test verification failed");
            let redundant_fallback = diag.diagnostic_source
                == olem_proto::DiagnosticSource::FallbackBacktraceSlice
                && !has_locals
                && !need_slice
                && (generic_empty_fallback
                    || focused.contains("panicked at ")
                    || (!reason_head.is_empty() && focused.contains(reason_head)));
            if !redundant_fallback {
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
                    if !fr.locals.is_empty() {
                        let vars: Vec<String> = fr
                            .locals
                            .iter()
                            .take(5)
                            .map(|v| format!("{}={}", v.name, v.value))
                            .collect();
                        lines.push(format!("    locals: {}", vars.join(", ")));
                    }
                }
            }
            if need_slice {
                if let (Some(f), Some(s), Some(e), Some(rev)) = (
                    diag.source_file.as_deref(),
                    diag.source_start_line,
                    diag.source_end_line,
                    diag.source_rev.as_deref(),
                ) {
                    let total_part = diag
                        .source_total_lines
                        .map_or_else(String::new, |t| format!("{t}L, "));
                    lines.push(format!(
                        "=== Slice {f}:L{s}-L{e} ({total_part}rev={rev}) ===\n{}",
                        diag.source_slice.join("\n")
                    ));
                } else {
                    lines.push(format!(
                        "  slice:\n    {}",
                        diag.source_slice.join("\n    ")
                    ));
                }
            }
        }
    }
    if let Some(ref sid) = v.spill_id
        && !lines.iter().any(|line| line.contains(sid))
    {
        lines.push(format!("spill_id={sid}"));
    }

    if (!v.passed || v.duration_ms >= 5_000)
        && let Some(t) = &v.phase_timings
    {
        lines.push(format!(
            "timing_ms queue={} scan={} snapshot={} dependency_check={} dependency_sync={} command={} logs={}",
            t.queue_wait_ms, t.pre_scan_ms.saturating_add(t.post_scan_ms), t.snapshot_sync_ms,
            t.dep_check_ms, t.dep_sync_ms, t.command_ms, t.log_process_ms
        ));
    }
    for rule in &v.rule_results {
        let status = match rule.status {
            olem_proto::VerifyRuleStatus::Passed => "passed",
            olem_proto::VerifyRuleStatus::Failed => "failed",
            olem_proto::VerifyRuleStatus::Skipped => "skipped",
        };
        let mut line = format!("rule {} ({}) {status}", rule.name, rule.kind);
        if !rule.tests.is_empty() {
            line.push_str(&format!(" tests={}", rule.tests.len()));
        }
        if let Some(reason) = &rule.reason {
            line.push_str(&format!(" — {reason}"));
        }
        lines.push(line);
    }
    for sc in v.shell_checks.iter().filter(|sc| !sc.valid) {
        let err = sc.error.as_deref().unwrap_or("invalid shell syntax");
        let command =
            olem_firewall::clip_long_line(&sc.command, olem_firewall::MAX_SINGLE_LINE_CHARS);
        lines.push(format!("shell_check invalid `{command}`: {err}"));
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

/// The engine owns the log store in both direct and daemon sessions. When the
/// firewall has kept the whole log, account for any further loss at rendering.
pub(crate) async fn ensure_exec_log_recovery(
    store: &olem_store::StoreHandle,
    report: &mut VerifyResponse,
    host_cap: Option<usize>,
) {
    if report.spill_id.is_some() || report.persistence_warning.is_some() {
        return;
    }
    if !exec_failure_preview_clipped(report)
        && host_cap.is_none_or(|cap| render_exec_mcp_text(report).len() <= cap)
    {
        return;
    }
    let safe = redact_secrets_keep_lines(&report.output).0;
    match store.spill_put("olem_exec", safe).await {
        Ok(meta) => report.spill_id = Some(meta.spill_id),
        Err(error) => {
            report.persistence_warning =
                Some(format!("stage=log_spill source=olem_exec: {error:#}"));
        }
    }
}

fn exec_failure_preview_clipped(v: &VerifyResponse) -> bool {
    !v.passed && v.output.trim().len() > olem_firewall::VERIFY_FAILURE_PREVIEW_BYTES
}

pub fn render_exec_mcp_text(v: &VerifyResponse) -> String {
    let mut lines = Vec::new();
    let cmds = format_cmds_backticked(&v.executed_targets);
    let secs = v.duration_ms as f64 / 1000.0;
    let flags: Vec<&str> = [
        v.snapshot_isolated.then_some("isolated snapshot"),
        v.write_fenced.then_some("write-fenced"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let flag_str = if flags.is_empty() {
        String::new()
    } else {
        format!(", {}", flags.join(", "))
    };
    if v.tainted_by_concurrent_edit {
        lines.push("exec FAILED: TAINTED — files changed during execution; re-run olem_exec".into());
    } else if v.passed {
        lines.push(format!("exec PASSED: {cmds} exit=0 ({secs:.1}s{flag_str})"));
    } else {
        lines.push(format!(
            "exec FAILED: {cmds} exit={} ({secs:.1}s{flag_str})",
            v.exit_code
        ));
    }
    if !v.passed {
        if v.snapshot_isolated && v.output.contains("sandbox_init: Operation not permitted") {
            lines.push("macOS denied nested sandbox initialization. Run the sandbox integration test separately in its own worktree.".into());
        }
        if v.snapshot_isolated
            && (v.output.contains("fatal: not a git repository")
                || v.output.contains("warning: Not a git repository"))
        {
            lines.push("The execution snapshot has no Git metadata. Use olem_explore with kind=git for working-tree checks such as diff --check.".into());
        }
    }
    let log = v.output.trim();
    if exec_failure_preview_clipped(v) {
        lines.push(olem_firewall::focus_failure_windows(
            log,
            olem_firewall::VERIFY_FAILURE_PREVIEW_BYTES,
        ));
    } else if !log.is_empty() {
        lines.push(log.to_owned());
    }
    if let Some(ref sid) = v.spill_id
        && !lines.iter().any(|line| line.contains(sid))
    {
        lines.push(format!("spill_id={sid}"));
    }
    if (!v.passed || v.duration_ms >= 5_000)
        && let Some(t) = &v.phase_timings
    {
        lines.push(format!(
            "timing_ms queue={} scan={} snapshot={} dependency_check={} dependency_sync={} command={} logs={}",
            t.queue_wait_ms,
            t.pre_scan_ms.saturating_add(t.post_scan_ms),
            t.snapshot_sync_ms,
            t.dep_check_ms,
            t.dep_sync_ms,
            t.command_ms,
            t.log_process_ms
        ));
    }
    if let Some(ref warn) = v.persistence_warning {
        lines.push(format!("warning: {warn}"));
    }
    lines.join("\n")
}

/// Preserve recovery information even when optional diagnostics and rule lists overflow.
fn fit_text_with_notice(
    text: &mut String,
    report: Option<&VerifyResponse>,
    cap: usize,
    notice: &str,
) {
    if text.len() <= cap {
        return;
    }
    let id = report.and_then(|v| v.spill_id.as_deref());
    let warning = report
        .and_then(|v| v.persistence_warning.as_deref())
        .map(|w| {
            let safe = redact_secrets_keep_lines(w).0;
            olem_firewall::clip_long_line(&safe, 120)
        });
    let reserve = notice.len()
        + id.map_or(0, |s| s.len() + "\nspill_id=".len())
        + warning
            .as_ref()
            .map_or(0, |w| w.len() + "\nwarning: ".len());
    text.truncate(text.floor_char_boundary(cap.saturating_sub(reserve)));
    if let Some(id) = id
        && !text.contains(id)
    {
        text.push_str(&format!("\nspill_id={id}"));
    }
    if let Some(warning) = warning
        && !text.contains(&warning)
    {
        text.push_str(&format!("\nwarning: {warning}"));
    }
    text.push_str(notice);
    text.truncate(text.floor_char_boundary(cap));
}

fn fit_verify_text(text: &mut String, report: Option<&VerifyResponse>, cap: usize) {
    fit_text_with_notice(text, report, cap, "\n… [verify log truncated to fit budget]");
}

fn fit_exec_text(text: &mut String, report: Option<&VerifyResponse>, cap: usize) {
    fit_text_with_notice(text, report, cap, "\n… [exec log truncated to fit budget]");
}

pub fn render_apply_mcp_text(resp: &ApplyResponse) -> String {
    render_apply_mcp_text_bounded(resp, None)
}

fn bounded_ast_context(diag: &olem_proto::AstDiagnostic, budget: usize) -> Cow<'_, str> {
    // Limit surrounding context, but let the marked line use the remaining host budget.
    let snippet = diag.context_snippet.as_str();
    let context_limit = budget.min(420);
    if snippet.len() <= context_limit {
        return Cow::Borrowed(snippet);
    }
    let lines: Vec<_> = snippet.lines().collect();
    let prefix = format!(">{}|", diag.line);
    let Some(center) = lines.iter().position(|line| line.starts_with(&prefix)) else {
        // A missing token at EOF can point just past the last numbered line.
        let start = snippet.ceil_char_boundary(snippet.len() - context_limit);
        return Cow::Borrowed(&snippet[start..]);
    };
    let marked = lines[center];
    if marked.len() > budget {
        // Columns count characters in the source, excluding the numbered prefix.
        let source = &marked[prefix.len()..];
        let focus = source
            .char_indices()
            .nth(diag.column.saturating_sub(1))
            .map_or(source.len(), |(offset, _)| offset);
        let chrome = prefix.len() + 2 * '…'.len_utf8();
        let Some(width) = budget.checked_sub(chrome).filter(|&w| w > 0) else {
            return Cow::Owned(marked[..marked.floor_char_boundary(budget)].to_owned());
        };
        let start = source.ceil_char_boundary(
            focus
                .saturating_sub(width / 2)
                .min(source.len().saturating_sub(width)),
        );
        let end = source.floor_char_boundary((start + width).min(source.len()));
        let before = if start > 0 { "…" } else { "" };
        let after = if end < source.len() { "…" } else { "" };
        return Cow::Owned(format!("{prefix}{before}{}{after}", &source[start..end]));
    }
    let (mut first, mut last) = (center, center);
    let mut remaining = context_limit.saturating_sub(marked.len());
    loop {
        let previous = remaining;
        if first > 0 && lines[first - 1].len() < remaining {
            first -= 1;
            remaining -= lines[first].len() + 1;
        }
        if last + 1 < lines.len() && lines[last + 1].len() < remaining {
            last += 1;
            remaining -= lines[last].len() + 1;
        }
        if remaining == previous {
            break;
        }
    }
    Cow::Owned(lines[first..=last].join("\n"))
}

pub fn render_apply_mcp_text_bounded(resp: &ApplyResponse, max_bytes: Option<usize>) -> String {
    let (status_word, disk_tag) = match resp.edit_status {
        EditStatus::Committed => ("committed", "saved"),
        EditStatus::PartiallyCommitted => ("partially_committed", "partial"),
        EditStatus::AbortedAst => ("aborted_ast", "not_written"),
        EditStatus::AbortedConflict => ("aborted_conflict", "not_written"),
    };
    let verify_tag = match resp.verify_status {
        VerifyStatus::NotRequested => "not_requested",
        VerifyStatus::SkippedEditAborted => "skipped_edit_aborted",
        VerifyStatus::SkippedPartialCommit => "skipped_partial_commit",
        VerifyStatus::Passed => "PASSED",
        VerifyStatus::Failed => "FAILED",
        VerifyStatus::UncoveredZeroTests => "UNCOVERED_ZERO_TESTS",
        VerifyStatus::TaintedByConcurrentEdit => "TAINTED",
        VerifyStatus::InfraError => "INFRA_ERROR",
    };
    let op_suffix = resp
        .op_id
        .as_deref()
        .map_or_else(String::new, |id| format!(" op={id}"));
    let mut lines = Vec::new();
    lines.push(format!(
        "{status_word} {} file(s) [disk={disk_tag}, verify={verify_tag}]{op_suffix}",
        resp.files.len()
    ));

    let had_failure = !resp.succeeded()
        || !resp.failed_files.is_empty()
        || !resp.ast_diagnostics.is_empty()
        || resp.error.is_some();

    if resp.edit_status == EditStatus::Committed && !resp.succeeded() {
        lines.push(
            "disk_state: edits ARE already committed on disk (do NOT re-submit the same olem_apply); fix the failing code/test or run olem_verify".into(),
        );
    } else if !resp.wrote_files() {
        lines.push(
            "disk_state: 0 files modified on disk; fix the rejected edits and re-apply the full batch".into(),
        );
    } else if resp.edit_status == EditStatus::PartiallyCommitted {
        lines.push(
            "disk_state: committed files are saved on disk; only re-apply failed_files with a new op_id or omit op_id".into(),
        );
    }

    // Emit verification summary, failure diagnostics, and recovery commands BEFORE the per-file list
    // so host output truncation (e.g. DSH 8 KiB limit) never hides verification failures.
    let mut verify_line = match resp.verify_status {
        VerifyStatus::NotRequested => "verify: not requested".into(),
        VerifyStatus::SkippedEditAborted => "verify: skipped_edit_aborted".into(),
        VerifyStatus::SkippedPartialCommit => "verify: skipped_partial_commit".into(),
        VerifyStatus::Passed => resp
            .verify_report
            .as_ref()
            .map_or_else(|| "verify PASSED".into(), render_verify_mcp_text),
        VerifyStatus::Failed => resp
            .verify_report
            .as_ref()
            .map_or_else(|| "verify FAILED".into(), render_verify_mcp_text),
        VerifyStatus::UncoveredZeroTests => resp.verify_report.as_ref().map_or_else(
            || "verify: ZERO tests executed — add or select tests".into(),
            render_verify_mcp_text,
        ),
        VerifyStatus::TaintedByConcurrentEdit => {
            "verify: TAINTED — files changed during verification; re-run olem_verify".into()
        }
        VerifyStatus::InfraError => {
            if let Some(ref vr) = resp.verify_report {
                let snippet = truncate_utf8_chars(&vr.output, 800);
                let mut msg = if snippet.is_empty() {
                    "verify: infra_error".to_string()
                } else {
                    format!("verify: infra_error\n{snippet}")
                };
                if let Some(ref warn) = vr.persistence_warning {
                    msg.push_str(&format!("\nwarning: {warn}"));
                }
                msg
            } else {
                "verify: infra_error".into()
            }
        }
    };

    // Aborted requests have IDs for correlation, but only writes produce receipts.
    let receipt_id = resp.op_id.as_deref().filter(|_| resp.wrote_files());
    let details_line = receipt_id
        .filter(|_| had_failure)
        .map(|id| format!("details: olem status --op {id}"));

    if let Some(cap) = max_bytes {
        let base_so_far: usize = lines.iter().map(|l| l.len() + 1).sum();
        let details_reserve = details_line.as_ref().map_or(0, |d| d.len() + 1) + 256;
        let max_verify_bytes = cap.saturating_sub(base_so_far + details_reserve).max(320);
        fit_verify_text(
            &mut verify_line,
            resp.verify_report.as_ref(),
            max_verify_bytes,
        );
    }
    lines.push(verify_line);
    if let Some(det) = details_line {
        lines.push(det);
    }

    let ast_header = |ad: &olem_proto::AstDiagnostic| {
        let anchor = ad
            .original_line
            .map_or_else(String::new, |line| format!(", on disk near L{line}"));
        let counts = match ad.kind.as_str() {
            "PARSER_ERROR" | "DELIMITER_IMBALANCE" => String::new(),
            _ => format!(" [errors: {} -> {}]", ad.baseline_errors, ad.new_errors),
        };
        format!(
            "ast {}:{}:{} {} (staged{anchor}){counts}\n",
            ad.path, ad.line, ad.column, ad.kind
        )
    };
    let mut failed_entries = Vec::new();
    let mut shown = HashSet::new();
    for ff in &resp.failed_files {
        let mut entry = format!("FAILED {}: {}", ff.path, ff.error);
        if let Some(ad) = &ff.ast_diagnostic {
            entry.push_str("\n  ");
            entry.push_str(&ast_header(ad));
            shown.insert((&ad.path, ad.line, ad.column));
        }
        failed_entries.push((entry, ff.ast_diagnostic.as_ref()));
    }
    for ad in &resp.ast_diagnostics {
        if !shown.contains(&(&ad.path, ad.line, ad.column)) {
            failed_entries.push((ast_header(ad), Some(ad)));
        }
    }
    if let Some(ref err) = resp.error
        && !resp.failed_files.iter().any(|ff| &ff.error == err)
    {
        failed_entries.push((format!("error: {err}"), None));
    }

    // Format committed file entries, budgeting within remaining `max_bytes` when set.
    let mut file_entries = Vec::with_capacity(resp.files.len());
    for f in &resp.files {
        let rev = if f.new_hash.len() >= 6 {
            format!(" (rev={})", &f.new_hash[..6])
        } else {
            String::new()
        };
        let summary = if !f.modified_symbols.is_empty() {
            let has_tests_mod = f.modified_symbols.iter().any(|s| s.starts_with("tests ("));
            let filtered: Vec<&str> = f
                .modified_symbols
                .iter()
                .map(String::as_str)
                .filter(|s| !(has_tests_mod && s.starts_with("tests::")))
                .collect();
            if filtered.len() <= 6 {
                filtered.join(", ")
            } else {
                format!("{}, +{} more", filtered[..5].join(", "), filtered.len() - 5)
            }
        } else {
            f.changed_ranges.join(",")
        };
        let mut entry = if summary.is_empty() {
            format!("  {}{rev}", f.path)
        } else {
            format!("  {}{rev}: {summary}", f.path)
        };
        for note in &f.notes {
            entry.push_str(&format!("\n    note: {note}"));
        }
        file_entries.push((entry, None));
    }

    let cap = max_bytes.unwrap_or(usize::MAX);
    let mut out = lines.join("\n");
    let op_hint = receipt_id.map_or_else(String::new, |id| {
        format!("; run `olem status --op {id}` for full receipt")
    });

    let footer = |count: usize, kind: &str| {
        if count == 0 {
            String::new()
        } else {
            format!("\n  ... (+{count} more {kind} omitted to fit {cap} B budget{op_hint})")
        }
    };
    let mut append = |entries: &[(String, Option<&olem_proto::AstDiagnostic>)],
                      kind: &str,
                      limit: usize| {
        let total: usize = entries
            .iter()
            .map(|(entry, diag)| 1 + entry.len() + diag.map_or(0, |ad| ad.context_snippet.len()))
            .sum();
        let needs_footer = out.len() + total > limit;
        for (i, (entry, diag)) in entries.iter().enumerate() {
            let left = entries.len() - i;
            let reserve = if needs_footer {
                footer(left - 1, kind).len()
            } else {
                0
            };
            let used = out.len() + 1 + entry.len() + reserve;
            // Do not emit a diagnostic header without room for its marker and source.
            let minimum = diag.map_or(0, |ad| ad.context_snippet.len().min(64));
            if used + minimum > limit {
                let note = footer(left, kind);
                if out.len() + note.len() <= cap {
                    out.push_str(&note);
                }
                break;
            }
            out.push('\n');
            out.push_str(entry);
            if let Some(ad) = diag {
                if max_bytes.is_some() {
                    out.push_str(&bounded_ast_context(ad, limit - used));
                } else {
                    out.push_str(&ad.context_snippet);
                }
            }
        }
    };
    let committed = "committed file(s)";
    if !failed_entries.is_empty() {
        let reserve = footer(file_entries.len(), committed).len();
        append(
            &failed_entries,
            "failure diagnostic(s)",
            cap.saturating_sub(reserve),
        );
    }
    append(&file_entries, committed, cap);
    if out.len() > cap {
        out.truncate(out.floor_char_boundary(cap.saturating_sub(4)));
        out.push_str(&"..."[..cap.min(3)]);
    }
    out
}

fn strip_verify_internal_banners(mut rest: &str) -> &str {
    loop {
        let trimmed = rest.trim_start_matches('\n');
        if trimmed.starts_with("[Verified PASS |")
            || trimmed.starts_with("[Verified FAIL |")
            || trimmed.starts_with("[Diagnostic |")
        {
            match trimmed.find('\n') {
                Some(nl) => rest = &trimmed[nl + 1..],
                None => return "",
            }
        } else {
            return trimmed;
        }
    }
}

fn append_archive_capped_lines<'a, T: 'a, W, FPath, FRender>(
    out: &mut W,
    items: impl ExactSizeIterator<Item = &'a T> + Clone,
    path_fn: FPath,
    mut render_fn: FRender,
) -> fmt::Result
where
    W: fmt::Write + ?Sized,
    FPath: Fn(&T) -> &str,
    FRender: FnMut(&mut W, &'a T) -> fmt::Result,
{
    let is_aux = |item: &&T| olem_graph::map::is_aux_or_archive_rel(path_fn(item));
    let aux_count = items.clone().filter(is_aux).count();
    if aux_count < items.len() && aux_count > 2 {
        for item in items.clone().filter(|i| !is_aux(i)) {
            render_fn(out, item)?;
        }
        for item in items.clone().filter(is_aux).take(2) {
            render_fn(out, item)?;
        }
        let mut dirs = Vec::with_capacity(3);
        for item in items.filter(is_aux).skip(2) {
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
            "\n  ... [+{} more in archive/fixture dirs ({}); pass path=\"{}/\" to inspect]",
            aux_count - 2,
            dirs.join(", "),
            dirs.first().copied().unwrap_or("legacy")
        )?;
    } else {
        for item in items {
            render_fn(out, item)?;
        }
    }
    Ok(())
}

pub(crate) fn format_not_shown_list<S: AsRef<str>>(omitted: &[(S, usize)]) -> String {
    let mut out = String::new();
    let _ = write_not_shown_list(&mut out, omitted);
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
pub(crate) struct TextByteCount(usize);

impl fmt::Write for TextByteCount {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

pub(crate) fn text_len<T>(
    write: impl FnOnce(&mut TextByteCount) -> Result<T, fmt::Error>,
) -> usize {
    let mut counter = TextByteCount::default();
    write(&mut counter).expect("counting bytes cannot fail");
    counter.0
}

pub(crate) fn explore_item_text_len(item: &ExploreResultItem) -> usize {
    text_len(|out| write_explore_item_text(out, item, false))
}

pub(crate) fn slice_section_len(s: &olem_proto::FileSliceResult) -> usize {
    text_len(|out| write_slice_section(out, s))
}

pub(crate) fn outline_text_len(o: &olem_proto::FileOutline) -> usize {
    text_len(|out| write_outline_section(out, o, &o.symbols, &mut false))
}

/// Total rendered bytes (including section separators) of outlines not suppressed
/// by a co-requested full raw source slice.
pub(crate) fn visible_outlines_bytes(
    results: &[ExploreResultItem],
    is_suppressed: impl Fn(&str) -> bool,
) -> usize {
    let mut total = TextByteCount::default();
    for item in results {
        let ExploreResultItem::Outlines { outlines } = item else {
            continue;
        };
        let mut tip_emitted = false;
        for outline in outlines.iter().filter(|o| !is_suppressed(&o.path)) {
            let _ = write_outline_section(&mut total, outline, &outline.symbols, &mut tip_emitted);
            total.0 += 2;
        }
    }
    total.0
}

#[cfg(test)]
pub(crate) fn render_explore_item_text(item: &ExploreResultItem) -> Option<String> {
    let mut out = String::new();
    write_explore_item_text(&mut out, item, false)
        .ok()?
        .then_some(out)
}

pub(crate) fn write_matches<'a, W: fmt::Write + ?Sized>(
    out: &mut W,
    query_index: usize,
    pattern: &str,
    total_matches: usize,
    count_truncated: bool,
    files: &[String],
    matches: impl ExactSizeIterator<Item = &'a olem_proto::SearchMatch> + Clone,
) -> fmt::Result {
    let plus = if count_truncated { "+" } else { "" };
    write!(
        out,
        "=== Matches [q#{query_index} pattern=\"{pattern}\" total={total_matches}{plus}] ==="
    )?;
    if !files.is_empty() {
        append_archive_capped_lines(out, files.iter(), |f| f.as_str(), |o, f| write!(o, "\n{f}"))?;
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
                let trimmed = m.text.trim_start();
                let (mut suffix_container, mut suffix_end) = (None, None);
                match &m.scope {
                    Some(sc) if m.line == sc.start_line => {
                        suffix_container = sc
                            .name
                            .rsplit_once("::")
                            .map(|(c, _)| c)
                            .filter(|c| !c.is_empty() && !trimmed.contains(c));
                        suffix_end = (sc.end_line > sc.start_line).then_some(sc.end_line);
                        last_scope = Some(sc);
                    }
                    Some(sc) => {
                        if last_scope != Some(sc) {
                            write!(
                                out,
                                "\n  @ {} (def L{}, L{}-{})",
                                sc.name, sc.start_line, sc.start_line, sc.end_line
                            )?;
                            last_scope = Some(sc);
                        }
                    }
                    None => last_scope = None,
                }
                write!(out, "\n  {}: {}", m.line, trimmed)?;
                match (suffix_container, suffix_end) {
                    (Some(c), Some(end)) => write!(out, " [in {c} →L{end}]"),
                    (Some(c), None) => write!(out, " [in {c}]"),
                    (None, Some(end)) => write!(out, " [→L{end}]"),
                    (None, None) => Ok(()),
                }
            },
        )?;
    }
    Ok(())
}

pub(crate) fn write_spill_page<W: fmt::Write + ?Sized>(
    out: &mut W,
    page: &olem_proto::SpillPage,
    count: usize,
) -> fmt::Result {
    write!(
        out,
        "=== SpillPage [spill_id={} offset={}/{}",
        page.spill_id, page.offset, page.total_chunks
    )?;
    let next = if count < page.chunks.len() {
        Some(page.offset + count)
    } else {
        page.next_offset
    };
    if let Some(offset) = next {
        write!(out, " next_offset={offset}")?;
    }
    out.write_str("] ===")?;
    for ch in &page.chunks[..count] {
        write!(
            out,
            "\n--- chunk #{} (score={:.2}) ---\n{}",
            ch.chunk_index, ch.score, ch.content
        )?;
    }
    Ok(())
}

fn write_explore_item_text<W: fmt::Write + ?Sized>(
    out: &mut W,
    item: &ExploreResultItem,
    separated: bool,
) -> Result<bool, fmt::Error> {
    if matches!(item, ExploreResultItem::Outlines {outlines} if outlines.is_empty())
        || matches!(item, ExploreResultItem::Slices {slices} if slices.is_empty())
    {
        return Ok(false);
    }
    if separated {
        out.write_str("\n\n")?;
    }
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
            write_matches(
                out,
                *query_index,
                pattern,
                *total_matches,
                *count_truncated,
                files,
                matches.iter(),
            )?;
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
        ExploreResultItem::Svn {
            query_index,
            args,
            output,
        } => {
            writeln!(out, "=== SVN [q#{query_index} svn {args}] ===")?;
            out.write_str(output)?;
        }
        ExploreResultItem::Git {
            query_index,
            args,
            output,
            file,
        } => {
            writeln!(out, "=== Git [q#{query_index} git {args}] ===")?;
            if let Some(file) = file {
                writeln!(
                    out,
                    "[git_ref={}, {}/{} lines]",
                    file.git_commit, file.end_line, file.total_lines
                )?;
            }
            out.write_str(output)?;
            if let Some(file) = file
                && file.end_line < file.total_lines
            {
                let range = olem_proto::query_args::read_range(
                    &file.path,
                    file.end_line + 1,
                    file.total_lines,
                );
                let next = olem_proto::query_args::read_request(Some(&file.git_commit), &[range]);
                write!(out, "\n[deferred (budget): continue with {next}]")?;
            }
        }
        ExploreResultItem::Outlines { outlines } => {
            let mut tip_emitted = false;
            for (i, o) in outlines.iter().enumerate() {
                if i > 0 {
                    out.write_str("\n\n")?;
                }
                write_outline_section(out, o, &o.symbols, &mut tip_emitted)?;
            }
        }
        ExploreResultItem::Slices { slices } => {
            for (i, s) in slices.iter().enumerate() {
                if i > 0 {
                    out.write_str("\n\n")?;
                }
                write_slice_section(out, s)?;
            }
        }
        ExploreResultItem::Spill(page) => write_spill_page(out, page, page.chunks.len())?,
        ExploreResultItem::Spilled {
            label,
            spill_id,
            summary,
            ..
        } => write!(
            out,
            "=== {label} [Spill spill_id={spill_id}] ===\n{summary}"
        )?,
        ExploreResultItem::Error {
            query_index,
            message,
        } => write!(out, "=== Error [q#{query_index}] ===\n{message}")?,
        ExploreResultItem::Note { text } => out.write_str(text)?,
    }
    Ok(true)
}

fn append_slices_within_cap(
    text: &mut String,
    slices: &[FileSliceResult],
    cap: usize,
    mut heading: &str,
) -> Vec<(String, usize, usize)> {
    let mut delivered = Vec::new();
    for s in slices {
        let extra = redact_secrets_keep_lines(&render_slice_section(s)).0;
        if text.len() + heading.len() + 2 + extra.len() <= cap {
            text.push_str(heading);
            heading = "";
            text.push_str("\n\n");
            text.push_str(&extra);
            delivered.push((s.path.clone(), s.start_line, s.end_line));
        }
    }
    delivered
}

pub(crate) fn render_slice_section(s: &olem_proto::FileSliceResult) -> String {
    let mut out = String::new();
    let _ = write_slice_section(&mut out, s);
    out
}

fn write_slice_section<W: fmt::Write + ?Sized>(
    out: &mut W,
    s: &olem_proto::FileSliceResult,
) -> fmt::Result {
    if s.content.starts_with("[Error]") {
        write!(out, "=== Slice {} (unavailable) ===", s.path)?;
    } else if s.cache_hit {
        write!(
            out,
            "=== Slice {}:L{}-L{} ({}L",
            s.path, s.start_line, s.end_line, s.total_lines
        )?;
        if let Some(rev) = &s.rev {
            write!(out, ", rev={rev}")?;
        }
        out.write_str(", cache_hit=true) ===")?;
    } else {
        let cov_tag = if full_slice(s) { "full" } else { "partial" };
        write!(
            out,
            "=== Slice {}:L{}-L{} ({cov_tag} {}-{}/{}L",
            s.path, s.start_line, s.end_line, s.start_line, s.end_line, s.total_lines
        )?;
        if let Some(rev) = &s.rev {
            write!(out, ", rev={rev}")?;
        }
        if let Some(sc) = &s.scope {
            write!(out, ", in {} L{}-{}", sc.name, sc.start_line, sc.end_line)?;
        }
        out.write_str(") ===")?;
    }
    if !s.content.is_empty() {
        write!(out, "\n{}", s.content)?;
    }
    Ok(())
}

pub(crate) fn write_outline_section<'a, W: fmt::Write + ?Sized>(
    out: &mut W,
    o: &olem_proto::FileOutline,
    symbols: impl IntoIterator<Item = &'a olem_proto::SymbolEntry>,
    tip_emitted: &mut bool,
) -> fmt::Result {
    write!(
        out,
        "=== Outline {} ({}, {}L) ===",
        o.path,
        o.grammar.as_str(),
        o.total_lines
    )?;
    for s in symbols {
        out.write_char('\n')?;
        write_outline_symbol_line(out, s)?;
    }
    if o.total_lines >= 200 && !*tip_emitted {
        *tip_emitted = true;
        write!(
            out,
            "\n  [Tip: read spans via read_files \"{}#Symbol\", \"{}:1-{}\", or \"{}?full\"]",
            o.path,
            o.path,
            o.total_lines.clamp(1, 200),
            o.path
        )?;
    }
    Ok(())
}

pub(crate) fn write_outline_symbol_line<W: fmt::Write + ?Sized>(
    out: &mut W,
    s: &olem_proto::SymbolEntry,
) -> fmt::Result {
    write!(out, "  L{}", s.start_line)?;
    if s.start_line != s.end_line {
        write!(out, "-{}", s.end_line)?;
    }
    let sig = s
        .signature
        .trim_end()
        .strip_suffix('{')
        .unwrap_or(s.signature.trim_end())
        .trim_end();
    let last_seg = s.name.rsplit("::").next().unwrap_or(&s.name);
    if sig.is_empty() || !sig.contains(last_seg) {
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

pub(crate) fn effective_explore_budget(user: Option<usize>, host: HostKind) -> Option<usize> {
    match (user, host.total_inline_cap_bytes()) {
        (Some(u), Some(h)) => Some(u.min(h)),
        (u, h) => u.or(h),
    }
}

/// Minimum serialized JSON envelope budget when `host_cap` bounds the full `CodeModeResponse` packet.
pub(crate) const MIN_CODE_MODE_ENVELOPE_BYTES: usize = 192;

/// Serializes `CodeModeResponse` while cleanly separating:
/// - `user_output_max_bytes`: caps script `resp.output` content (JSON-escaped bytes, defaulting to
///   `DEFAULT_MAX_OUTPUT_BYTES` = 6,144 B), preserving small content budgets (e.g. 64 B, 200 B)
///   without wiping `output` against fixed JSON envelope fields;
/// - `host_envelope_cap`: caps the total serialized JSON packet length to fit host inline limits
///   (e.g. 7,700 B on DSH, 9,500 B on Antigravity, 46,000 B on Claude).
#[cfg(test)]
pub(crate) fn serialize_code_mode_bounded(
    resp: olem_proto::CodeModeResponse,
    user_output_max_bytes: Option<usize>,
    host_envelope_cap: Option<usize>,
) -> Result<(String, bool)> {
    let (json, is_err, _) = serialize_code_mode_bounded_with_revisions(
        resp,
        user_output_max_bytes,
        host_envelope_cap,
        Vec::new(),
    )?;
    Ok((json, is_err))
}

fn serialize_code_mode_bounded_with_revisions(
    mut resp: olem_proto::CodeModeResponse,
    user_output_max_bytes: Option<usize>,
    host_envelope_cap: Option<usize>,
    pending: Vec<olem_proto::ChangeSnapshot>,
) -> Result<(String, bool, Vec<olem_proto::ChangeSnapshot>)> {
    let is_err = resp.status != CodeModeStatus::Ok;
    resp.output = redact_secrets(&resp.output).0;
    if let Some(err) = resp.error.take() {
        resp.error = Some(redact_secrets(&err).0);
    }

    for warning in &mut resp.warnings {
        *warning = redact_secrets(warning).0;
    }
    let content = user_output_max_bytes.unwrap_or(olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES);
    resp.truncated |= olem_proto::json_frame::trim_code_output(&mut resp.output, content);
    if resp.truncated && !is_err {
        resp.warnings.push("Partial output. Return fewer rows or narrower line ranges, or increase max_output_bytes.".into());
    }
    let Some(limit) = host_envelope_cap else {
        let matched = if !pending.is_empty()
            && !is_err
            && !resp.truncated
        {
            pending
                .into_iter()
                .filter(|v| resp.output.contains(&v.revision))
                .collect()
        } else {
            Vec::new()
        };
        return Ok((serde_json::to_string(&resp)?, is_err, matched));
    };
    let cap = limit.max(MIN_CODE_MODE_ENVELOPE_BYTES);
    let mut serialized = serde_json::to_string(&resp)?;
    if serialized.len() > cap {
        // Keep the error before output. Empty strings retain exactly the
        // fields and punctuation that will be present on the wire.
        if !resp.truncated && !is_err {
            resp.warnings.push("Partial output. The host message limit was reached. Return fewer rows or split the request.".into());
        }
        resp.truncated = true;
        let mut output = std::mem::take(&mut resp.output);
        let mut error = resp.error.as_mut().map(std::mem::take);
        // A tiny host cap must still leave room for an error and a valid result.
        while !resp.warnings.is_empty() && olem_proto::json_frame::encoded_len(&resp)? + 64 > cap {
            resp.warnings.pop();
        }
        let mut remaining = cap.saturating_sub(olem_proto::json_frame::encoded_len(&resp)?);
        if let Some(message) = &mut error {
            olem_proto::json_frame::trim_string(message, &mut remaining);
        }
        olem_proto::json_frame::trim_code_output(&mut output, remaining);
        resp.error = error;
        resp.output = output;
        serialized = serde_json::to_string(&resp)?;
        anyhow::ensure!(
            serialized.len() <= cap,
            "code_mode serialized envelope ({} B) exceeds effective cap ({cap} B)",
            serialized.len()
        );
    }
    let matched = if !pending.is_empty() && !is_err && !resp.truncated {
        pending
            .into_iter()
            .filter(|v| resp.output.contains(&v.revision))
            .collect()
    } else {
        Vec::new()
    };
    Ok((serialized, is_err, matched))
}

fn extract_safe_dotenv_keys(root: &Path, rel_path: &str) -> Option<Vec<String>> {
    if olem_proto::is_drive_relative_path(rel_path) {
        return None;
    }
    let p = Path::new(rel_path);
    let fname = p.file_name()?.to_str()?;
    let lower = fname.to_ascii_lowercase();
    if lower != ".env" && !lower.starts_with(".env.") {
        return None;
    }
    let canon_root = olem_proto::try_normalize_canon_path(root).ok()?;
    let canon = olem_proto::try_normalize_canon_path(&if p.is_absolute() {
        p.to_path_buf()
    } else {
        canon_root.join(p)
    })
    .ok()?;
    olem_proto::strip_prefix_platform(&canon, &canon_root)?;
    let mut bytes = Vec::new();
    let (file, _) = olem_proto::encoding::open_regular_file(&canon).ok()?;
    file.take(16 * 1024).read_to_end(&mut bytes).ok()?;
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
        if !key.is_empty()
            && key.len() <= 64
            && key.as_bytes()[0].is_ascii_uppercase()
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && redact_secrets(key).1 == 0
            && !keys.iter().any(|k| k == key)
        {
            keys.push(key.to_string());
            if keys.len() >= 32 {
                break;
            }
        }
    }
    (!keys.is_empty()).then_some(keys)
}

pub fn render_explore_mcp_text(resp: &ExploreResponse) -> String {
    render_explore_mcp_text_for_root(resp, None)
}

// Each worktree runs three Git commands. Share four slots across requests and
// keep these blocking waits off the Rayon pool used for search and indexing.
const MAX_DOTENV_WORKTREES: usize = 4;
static DOTENV_GIT_POOL: std::sync::LazyLock<Result<rayon::ThreadPool>> =
    std::sync::LazyLock::new(|| {
        Ok(rayon::ThreadPoolBuilder::new()
            .num_threads(MAX_DOTENV_WORKTREES)
            .thread_name(|i| format!("olem-dotenv-{i}"))
            .build()?)
    });

fn batch_git_dotenv_statuses<'a>(root: &Path, rels: &[&'a str]) -> HashMap<&'a str, String> {
    use rayon::prelude::*;

    let mut groups: HashMap<PathBuf, Vec<(&str, String)>> = HashMap::new();
    for &original in rels {
        // A superproject tracks the gitlink, while the submodule owns its files.
        let file = root.join(original);
        let (Some(raw_parent), Some(file_name)) = (file.parent(), file.file_name()) else {
            continue;
        };
        let parent = olem_proto::normalize_canon_path(raw_parent);
        let repo = olem_proto::discover_repo_fast(&parent);
        if repo.is_git_repo {
            let Some(rel_dir) = olem_proto::strip_prefix_platform(&parent, &repo.worktree_root)
            else {
                continue;
            };
            let path = olem_proto::git::slash_path(&rel_dir.join(file_name));
            groups
                .entry(repo.worktree_root)
                .or_default()
                .push((original, path));
        }
    }
    if groups.is_empty() {
        return HashMap::new();
    }
    let unavailable = |(path, _)| (path, "Git status unavailable".to_owned());
    let pool = match &*DOTENV_GIT_POOL {
        Ok(pool) => pool,
        Err(error) => {
            olem_proto::log_daemon_event("warn", "dotenv_git_pool_failed", &format!("{error:#}"));
            return groups.into_values().flatten().map(unavailable).collect();
        }
    };
    pool.install(|| {
        groups
            .into_par_iter()
            .flat_map_iter(|(worktree, entries)| {
                git_dotenv_statuses_in_worktree(&worktree, &entries).unwrap_or_else(|error| {
                    olem_proto::log_daemon_event(
                        "warn",
                        "dotenv_git_status_failed",
                        &format!("root={} {error:#}", worktree.display()),
                    );
                    entries.into_iter().map(unavailable).collect()
                })
            })
            .collect()
    })
}

/// Three bounded queries per worktree. A cached diff works before the first commit too.
fn git_dotenv_statuses_in_worktree<'a>(
    root: &Path,
    entries: &[(&'a str, String)],
) -> Result<HashMap<&'a str, String>> {
    let paths: Vec<_> = entries.iter().map(|(_, path)| path.as_str()).collect();
    let run = |command: &str, flags: &[&str]| {
        olem_proto::git::git_path_status(root, command, flags, &paths)
    };
    let (index, staged, ignored) = std::thread::scope(|s| {
        let index = s.spawn(|| run("ls-files", &["--cached", "-z"]));
        let staged = s.spawn(|| {
            run(
                "diff",
                &[
                    "--cached",
                    "--relative",
                    "--name-status",
                    "-z",
                    "--no-renames",
                    "--diff-filter=ADU",
                ],
            )
        });
        let ignored = run("check-ignore", &[]);
        (index.join().unwrap(), staged.join().unwrap(), ignored)
    });
    let (index, staged, ignored) = (index?, staged?, ignored?);
    let index: HashSet<_> = index.split_terminator('\0').collect();
    let ignored: HashSet<_> = ignored.split_terminator('\0').collect();
    let mut changes = HashMap::new();
    let mut fields = staged.split_terminator('\0');
    while let Some(status) = fields.next() {
        let path = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("stage=git_diff missing path"))?;
        changes.insert(path, status);
    }

    let mut out = HashMap::new();
    for (original, path) in entries {
        let disk = if root.join(path).is_file() {
            "present on disk"
        } else {
            "not on disk"
        };
        let tracked = match (
            index.contains(path.as_str()),
            changes.get(path.as_str()).copied(),
        ) {
            (true, None) => "git-tracked in index & HEAD",
            (true, Some("A")) => "git-tracked in index",
            (false, Some("D")) => "committed in HEAD (removed from index)",
            (false, None) => "untracked",
            (_, Some("U")) => "unmerged in index",
            _ => "Git status unavailable (index changed during query)",
        };
        let ignore = if ignored.contains(path.as_str()) {
            "git-ignored"
        } else {
            "not in .gitignore"
        };
        out.insert(*original, format!("{disk}; {tracked}, {ignore}"));
    }
    Ok(out)
}

fn sibling_dotenv_template_note(
    root: &Path,
    rp: &str,
    keys: &[String],
    redacted_paths: &[String],
) -> String {
    let norm = rp.replace('\\', "/");
    let (parent, fname) = match norm.rsplit_once('/') {
        Some((p, f)) => (p, f),
        None => ("", norm.as_str()),
    };
    if fname != ".env" {
        return String::new();
    }
    let mut notes = Vec::new();
    for tpl_name in [".env.example", ".env.sample", ".env.template"] {
        let tpl_rel = if parent.is_empty() {
            tpl_name.to_string()
        } else {
            format!("{parent}/{tpl_name}")
        };
        if redacted_paths
            .iter()
            .any(|x| x.replace('\\', "/") == tpl_rel)
            || !root.join(&tpl_rel).is_file()
        {
            continue;
        }
        if let Some(tpl_keys) = extract_safe_dotenv_keys(root, &tpl_rel) {
            let same_set =
                tpl_keys.len() == keys.len() && tpl_keys.iter().all(|k| keys.contains(k));
            if same_set {
                notes.push(format!("{tpl_rel} has identical keys"));
            } else {
                let extra: Vec<&str> = tpl_keys
                    .iter()
                    .map(String::as_str)
                    .filter(|k| !keys.iter().any(|x| x == k))
                    .collect();
                if extra.is_empty() {
                    notes.push(format!(
                        "{tpl_rel} has subset of keys ({}/{})",
                        tpl_keys.len(),
                        keys.len()
                    ));
                } else {
                    notes.push(format!("{tpl_rel} additional keys: {}", extra.join(", ")));
                }
            }
        }
    }
    if notes.is_empty() {
        String::new()
    } else {
        format!("; {}", notes.join("; "))
    }
}

pub(crate) fn format_redacted_paths_section(
    redacted_paths: &[String],
    root: Option<&Path>,
) -> Option<String> {
    if redacted_paths.is_empty() {
        return None;
    }
    let dotenv_entries: Vec<_> = redacted_paths
        .iter()
        .map(|rp| {
            (
                rp.as_str(),
                root.and_then(|r| extract_safe_dotenv_keys(r, rp)),
            )
        })
        .collect();
    let targets: Vec<_> = dotenv_entries
        .iter()
        .filter_map(|(path, keys)| keys.as_ref().map(|_| *path))
        .take(16)
        .collect();
    let statuses = if let Some(root) = root {
        batch_git_dotenv_statuses(root, &targets)
    } else {
        HashMap::new()
    };

    let formatted: Vec<String> = dotenv_entries
        .into_iter()
        .map(|(rp, keys_opt)| match keys_opt {
            Some(keys) => {
                let status = statuses
                    .get(rp)
                    .map_or_else(String::new, |s| format!("{s}; "));
                let tpl_note = root
                    .map(|r| sibling_dotenv_template_note(r, rp, &keys, redacted_paths))
                    .unwrap_or_default();
                format!(
                    "{rp} ({status}omitted from files/git listings & values withheld; keys: {}{tpl_note})",
                    keys.join(", ")
                )
            }
            None => rp.to_owned(),
        })
        .collect();
    Some(format!(
        "[Redacted sensitive paths: {}]",
        formatted.join(", ")
    ))
}

pub(crate) fn redacted_section<'a>(
    resp: &'a ExploreResponse,
    root: Option<&Path>,
) -> Option<Cow<'a, str>> {
    resp.redacted_section
        .as_deref()
        .map(Cow::Borrowed)
        .or_else(|| {
            let root = root.filter(|_| resp.snapshot_id().is_none());
            format_redacted_paths_section(&resp.redacted_paths, root).map(Cow::Owned)
        })
}

pub(crate) fn snapshot_header(commit: &str) -> String {
    if commit.starts_with('r') {
        format!("[SVN snapshot, read-only, svn_rev={commit}]\n\n")
    } else {
        format!("[Git snapshot, read-only, git_ref={commit}]\n\n")
    }
}

pub(crate) fn explore_problem_header(resp: &ExploreResponse) -> Option<String> {
    let mut count = 0;
    resp.for_each_problem(|_, _| count += 1);
    (count > 0 && !resp.all_failed())
        .then(|| format!("[Partial results: {count} failed. See errors below.]\n"))
}

fn write_explore_response(
    out: &mut impl fmt::Write,
    resp: &ExploreResponse,
    root: Option<&Path>,
) -> fmt::Result {
    if let Some(commit) = resp.snapshot_id() {
        out.write_str(&snapshot_header(commit))?;
    }
    if let Some(header) = explore_problem_header(resp) {
        out.write_str(&header)?;
    }
    let mut shown = resp.summary.is_some() || resp.spill_id.is_some();
    if let Some(sid) = &resp.spill_id {
        writeln!(out, "[Spill spill_id={sid}]")?;
    }
    if let Some(body) = &resp.summary {
        out.write_str(body)?;
    }
    for item in &resp.results {
        shown |= write_explore_item_text(out, item, shown)?;
    }
    if let Some(redacted) = redacted_section(resp, root) {
        if shown {
            out.write_str("\n\n")?;
        }
        out.write_str(&redacted)?;
    } else if !shown {
        out.write_str("[No explore results]")?;
    }
    Ok(())
}

pub(crate) fn explore_response_text_len(resp: &ExploreResponse, root: Option<&Path>) -> usize {
    text_len(|out| write_explore_response(out, resp, root))
}

pub fn render_explore_mcp_text_for_root(resp: &ExploreResponse, root: Option<&Path>) -> String {
    let mut text = String::new();
    write_explore_response(&mut text, resp, root).expect("writing to a String cannot fail");
    text
}

fn strip_zero_test_cargo_blocks(raw: &str) -> String {
    let src: Vec<&str> = raw.lines().collect();
    let mut out: Vec<&str> = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        if src[i].trim() == "running 0 tests" {
            let mut j = i + 1;
            while j < src.len() && src[j].trim().is_empty() {
                j += 1;
            }
            if j < src.len()
                && src[j]
                    .trim()
                    .starts_with("test result: ok. 0 passed; 0 failed;")
            {
                i = j + 1;
                while i < src.len() && src[i].trim().is_empty() {
                    i += 1;
                }
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
    out.join("\n")
}

enum CallSites<'a> {
    Imports(Vec<&'a str>),
    Calls { lines: Vec<usize>, hop2: bool },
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
    hop2_targets: &HashSet<(&'a str, &'a str)>,
    cap: usize,
) -> impl Iterator<Item = String> {
    let mut groups = Vec::new();
    let mut index = HashMap::new();
    let mut imports = HashSet::new();
    for e in edges {
        let target = (e.kind != olem_proto::EdgeKind::Imports).then_some((
            &e.from_symbol,
            &e.to_symbol,
            e.to_line,
        ));
        let key = (e.source, e.kind, &e.from_file, &e.to_file, target);
        let i = *index.entry(key).or_insert_with(|| {
            let sites = if target.is_none() {
                CallSites::Imports(Vec::new())
            } else {
                CallSites::Calls {
                    lines: Vec::new(),
                    hop2: true,
                }
            };
            groups.push((e, sites));
            groups.len() - 1
        });
        match &mut groups[i].1 {
            CallSites::Imports(symbols) => {
                if imports.insert((i, &e.to_symbol)) {
                    symbols.push(&e.to_symbol);
                }
            }
            CallSites::Calls { lines, hop2 } => {
                lines.push(e.from_line);
                *hop2 &= is_hop2_detail(&e.detail);
            }
        }
    }

    drop(index);

    // A call to A::B::run also accounts for imports of A and A::B from the same file.
    let mut covered = HashSet::new();
    if !imports.is_empty() {
        drop(imports);
        for (e, sites) in &groups {
            if matches!(sites, CallSites::Calls { .. }) {
                let name = e.to_symbol.as_str();
                covered.insert((&e.from_file, &e.to_file, name));
                for (i, _) in name.match_indices("::") {
                    covered.insert((&e.from_file, &e.to_file, &name[..i]));
                }
            }
        }
    }

    let mut out = Vec::with_capacity(groups.len());
    let mut bytes = 0;
    for (e, sites) in groups {
        let tag = edge_tag(prefix, e.source);
        let (from, to, caller) = (&e.from_file, &e.to_file, &e.from_symbol);
        let target = if to == from {
            format!("L{}", e.to_line)
        } else {
            format!("{to}:{}", e.to_line)
        };
        let line = match sites {
            CallSites::Imports(mut names) => {
                names.retain(|&name| !covered.contains(&(from, to, name)));
                let line = e.from_line;
                match names.as_slice() {
                    [] => continue,
                    [name] => format!("  {tag}{from}:{line} (<module>) -> {target} ({name})"),
                    _ => {
                        let mut list = names[..names.len().min(6)].join(", ");
                        if names.len() > 6 {
                            list.push_str(&format!(", +{} more", names.len() - 6));
                        }
                        format!("  {tag}{from}:{line} (<module>) -> {to} ({list})")
                    }
                }
            }
            CallSites::Calls { mut lines, hop2 } => {
                lines.sort_unstable();
                lines.dedup();
                let mut line_str = lines
                    .iter()
                    .take(4)
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                if lines.len() > 4 {
                    line_str.push_str(&format!(",+{}", lines.len() - 4));
                }
                let tail = caller.rsplit("::").next().unwrap();
                let note = if e.kind != olem_proto::EdgeKind::Calls {
                    e.kind.as_str()
                } else if hop2 {
                    " [2-hop]"
                } else if from != to
                    && !caller.starts_with("tests::")
                    && !from.starts_with("tests/")
                    && !from.contains("/tests/")
                    && !hop2_targets.contains(&(from, caller))
                    && !hop2_targets.contains(&(from, tail))
                {
                    " [0 indexed callers]"
                } else {
                    ""
                };
                let note = if e.kind == olem_proto::EdgeKind::Calls {
                    std::borrow::Cow::Borrowed(note)
                } else {
                    std::borrow::Cow::Owned(format!(" [{note}]"))
                };
                format!(
                    "  {tag}{from}:{line_str} ({caller}{note}) -> {target} ({})",
                    e.to_symbol
                )
            }
        };
        bytes += line.len() + 1;
        out.push((e, line));
    }
    // Test callers also appear in Associated Tests. Under a tight cap, keep
    // source callers first without changing the order within either group.
    if bytes > cap {
        let tests: Vec<_> = out
            .extract_if(.., |(e, _)| {
                e.from_symbol.starts_with("tests::")
                    || olem_graph::impact::is_test_path(&e.from_file)
            })
            .collect();
        out.extend(tests);
    }
    out.into_iter().map(|(_, line)| line)
}

const UNCOVERED_GUIDANCE: &str =
    "edit full slices directly via olem_apply without re-reading; query only uncovered callers";

fn full_slice(s: &FileSliceResult) -> bool {
    s.total_lines > 0
        && s.start_line == 1
        && s.end_line >= s.total_lines
        && !s.content.contains("… [")
}

fn slice_description(s: &FileSliceResult, start: usize, end: usize, full: bool) -> String {
    let coverage = if full { "full" } else { "partial" };
    let rev = s
        .rev
        .as_ref()
        .map_or_else(String::new, |r| format!(", rev={r}"));
    format!(
        "{} ({coverage} L{start}-{end}/{}{rev})",
        s.path, s.total_lines
    )
}

fn source_prelude(descriptions: &[String], guidance: &str) -> String {
    format!(
        "[Source slices attached below with rev for: {} — {guidance}]",
        descriptions.join(", ")
    )
}

struct ImpactSection<'a> {
    text: String,
    after: usize,
    source: Option<(&'a FileSliceResult, usize)>,
    dropped: usize,
}

impl ImpactSection<'_> {
    fn fit_slice(&mut self) -> Option<String> {
        let (s, header_len) = self.source.as_mut()?;
        if s.cache_hit {
            return None;
        }
        let rev = s
            .rev
            .as_ref()
            .map_or_else(String::new, |r| format!(", rev={r}"));
        let body = &self.text[*header_len..];
        if body.is_empty() {
            self.text = format!(
                "=== Slice {}:L0-L0 (partial 0/{}L{rev}) ===",
                s.path, s.total_lines
            );
            *header_len = self.text.len();
            return None;
        }
        if !crate::followup::has_slice_content(body) {
            // Trimming can also leave only a leading blank line.
            self.text.clear();
            *header_len = 0;
            self.after = 0;
            self.dropped = 0;
            return None;
        }
        let (start, end) = numbered_span(body)?;
        if self.dropped != 0 {
            let header = format!(
                "=== Slice {}:L{start}-L{end} (partial {start}-{end}/{}L{rev}) ===",
                s.path, s.total_lines
            );
            self.text.replace_range(..*header_len, &header);
            *header_len = header.len();
        }
        let full = self.dropped == 0 && start == 1 && end >= s.total_lines;
        Some(slice_description(s, start, end, full))
    }
}

#[derive(Default)]
struct ImpactText<'a> {
    sections: Vec<ImpactSection<'a>>,
    group_break: bool,
}

impl<'a> ImpactText<'a> {
    fn push(&mut self, text: String, source: Option<&'a FileSliceResult>) {
        if let Some(prev) = self.sections.last_mut() {
            prev.after = if self.group_break { 2 } else { 1 };
        }
        self.group_break = false;
        let source = source.map(|s| {
            let header_len = text.len() - s.content.len() - usize::from(!s.content.is_empty());
            (s, header_len)
        });
        self.sections.push(ImpactSection {
            text,
            after: 0,
            source,
            dropped: 0,
        });
    }

    fn lines(&mut self, title: &str, lines: impl IntoIterator<Item = impl AsRef<str>>) {
        self.list(title, lines.into_iter(), usize::MAX, |line| line);
    }

    fn list<T, S: AsRef<str>>(
        &mut self,
        title: &str,
        mut items: impl Iterator<Item = T>,
        budget: usize,
        render: impl Fn(T) -> S,
    ) {
        let mut body = String::new();
        let mut shown = 0;
        let mut dropped = 0;
        while let Some(item) = items.next() {
            let line = render(item);
            let line = line.as_ref();
            if shown > 0 && body.len() + 1 + line.len() > budget {
                // Count the remaining entries without formatting every command.
                dropped = 1 + items.count();
                break;
            }
            body.push('\n');
            body.push_str(line);
            shown += 1;
        }
        if shown > 0 {
            let count = shown + dropped;
            body.insert_str(0, &format!("=== {title} ({count}) ==="));
            self.push(body, None);
            self.sections.last_mut().unwrap().dropped = dropped;
        }
    }

    fn fit(&mut self, mut size: usize, cap: usize) {
        for label in IMPACT_SACRIFICE_ORDER.iter().chain(["=== "].iter()) {
            for part in &mut self.sections {
                if size <= cap {
                    return;
                }
                if !part.text.starts_with(label) {
                    continue;
                }
                let body_end = part.text.trim_end_matches('\n').len();
                part.after += part.text.len() - body_end;
                part.text.truncate(body_end);
                let header_end = part.source.map_or(0, |(_, end)| end);
                let lines = part.text[header_end..].matches('\n').count();
                // Keep a sample of each analysis section until all longer lists
                // have been shortened. The final pass can reclaim these too.
                let keep = if *label == "=== " || part.source.is_some() {
                    0
                } else {
                    2
                };
                if lines <= keep {
                    continue;
                }
                if part.dropped == 0 {
                    // A shortened slice also needs room for its new coverage label.
                    size += impact_more_lines_note(lines).len()
                        + 1
                        + if part.source.is_some() { 24 } else { 0 };
                } else {
                    // A previously shortened list may gain another count digit.
                    size += ((part.dropped + lines).ilog10() - part.dropped.ilog10()) as usize;
                }
                let max_drop = part.dropped + lines - keep;
                while size > cap && part.dropped < max_drop {
                    let nl = part.text.rfind('\n').unwrap();
                    size -= part.text.len() - nl;
                    part.text.truncate(nl);
                    part.dropped += 1;
                }
            }
        }
    }

    fn finish(
        mut self,
        resp: &ImpactResponse,
        cap: usize,
    ) -> (String, Vec<(String, usize, usize)>) {
        let mut out = resp
            .warnings
            .iter()
            .map(|w| format!("[Warning] {w}"))
            .collect::<Vec<_>>()
            .join("\n");
        if let Some(a) = &resp.analysis {
            if !out.is_empty() {
                out.push('\n');
            }
            if let Some(index) = &a.index_status {
                if index.scip_stale_count > 0 {
                    let plural = if index.scip_stale_count == 1 { "" } else { "s" };
                    out.push_str(&format!(
                        "[SCIP out of date for {} relevant file{plural}",
                        index.scip_stale_count
                    ));
                    if !index.scip_stale_files.is_empty() {
                        out.push_str(&format!(": {}", index.scip_stale_files.join(", ")));
                    }
                    out.push_str(". Regenerate the SCIP index to refresh exact calls.]\n");
                }
                if let Some(issue) = index.watcher {
                    let reason = match issue {
                        olem_proto::WatcherIssue::Disabled => "disabled",
                        olem_proto::WatcherIssue::Unavailable => "unavailable",
                        olem_proto::WatcherIssue::Stopped => "stopped",
                    };
                    out.push_str(&format!(
                        "[File watcher {reason}. Using on-demand file checks.]\n"
                    ));
                }
            }
            out.push_str(&format!(
                "[Indexed calls: {} exact, {} inferred, {} unresolved",
                a.exact_calls, a.inferred_calls, a.unresolved_candidates
            ));
            if a.scope_limited {
                out.push_str(", scoped");
            }
            if !a.scan_complete {
                out.push_str(", incomplete: ");
                out.push_str(&a.unresolved_reasons.join(", "));
            }
            if a.truncated {
                out.push_str(", truncated");
            }
            out.push(']');
            if let Some(search) = &resp.test_search {
                let complete = search.complete(a);
                let count = resp.affected_tests.len();
                let matches = match (count, complete) {
                    (0, true) => "no candidates in this scope".to_owned(),
                    (0, false) => "no candidates confirmed".to_owned(),
                    (1, _) => "1 candidate".to_owned(),
                    _ => format!("{count} candidates"),
                };
                out.push_str(&format!(
                    "\n[Test search: up to {} caller hops plus imports and names, {matches}",
                    search.max_caller_hops
                ));
                if !complete {
                    out.push_str(", incomplete");
                }
                if search.no_search_terms {
                    out.push_str(", no searchable names");
                }
                if search.incomplete_files != 0 {
                    let plural = if search.incomplete_files == 1 {
                        ""
                    } else {
                        "s"
                    };
                    out.push_str(&format!(
                        ", {} file{plural} not fully inspected",
                        search.incomplete_files
                    ));
                }
                out.push_str(", coverage not measured]");
            }
            for entry in a
                .targets
                .iter()
                .filter(|e| a.targets.len() == 1 || e.status != olem_proto::SymbolStatus::Found)
                .take(8)
            {
                let status = match entry.status {
                    olem_proto::SymbolStatus::Found => "found",
                    olem_proto::SymbolStatus::Ambiguous => "ambiguous",
                    olem_proto::SymbolStatus::NotFound => "definition not found in index",
                    olem_proto::SymbolStatus::Unresolved => "definition unresolved",
                    olem_proto::SymbolStatus::Unsupported => "unsupported language",
                };
                out.push_str(&format!("\n{}: {status}", entry.query));
                for c in entry.candidates.iter().take(6) {
                    out.push_str(&format!(
                        "\n  {}:{} {} id={}",
                        c.file, c.line, c.symbol, c.id
                    ));
                }
                if entry.candidates.len() > 6 {
                    out.push_str("\n  … more candidates, narrow with paths");
                }
            }
        }
        if self.sections.is_empty() {
            if out.is_empty() {
                out.push_str("[No callers, co-changes, or affected tests found]");
            }
        } else if !out.is_empty() {
            out.push('\n');
        }
        let size = out.len()
            + self
                .sections
                .iter()
                .map(|s| {
                    let note = if s.dropped == 0 {
                        0
                    } else {
                        1 + impact_more_lines_note(s.dropped).len()
                    };
                    s.text.len() + s.after + note
                })
                .sum::<usize>();
        if size > cap {
            self.fit(size, cap);
            if !resp.caller_slices.is_empty() {
                let descriptions: Vec<_> = self
                    .sections
                    .iter_mut()
                    .filter_map(ImpactSection::fit_slice)
                    .collect();
                let first = &mut self.sections[0];
                if descriptions.is_empty() {
                    first.text.clear();
                    first.after -= 1;
                } else {
                    first.text = source_prelude(&descriptions, UNCOVERED_GUIDANCE);
                }
            }
        }

        let mut bodies = Vec::new();
        out.reserve(size.min(cap));
        for part in self.sections {
            if let Some((s, end)) = part.source
                && !s.cache_hit
                && end < part.text.len()
            {
                bodies.push((s, out.len() + end + 1, out.len() + part.text.len()));
            }
            out.push_str(&part.text);
            if part.dropped > 0 {
                out.push('\n');
                out.push_str(&impact_more_lines_note(part.dropped));
            }
            out.extend(std::iter::repeat_n('\n', part.after));
        }
        if let Some(index) = resp.analysis.as_ref().and_then(|a| a.index_status.as_ref())
            && index.scip_stale_elsewhere > 0
        {
            let plural = if index.scip_stale_elsewhere == 1 {
                ""
            } else {
                "s"
            };
            let note = format!(
                "\n[SCIP out of date in {} other file{plural}]",
                index.scip_stale_elsewhere
            );
            if out.len() + note.len() <= cap {
                out.push_str(&note);
            }
        }
        let mut visible = out.len();
        if out.len() > cap {
            const SUFFIX: &str = "\n… [truncated (budget)]";
            if cap <= SUFFIX.len() {
                out.truncate(out.floor_char_boundary(cap));
                return (out, Vec::new());
            }
            let cut = out.floor_char_boundary(cap - SUFFIX.len());
            visible = out[..cut].rfind('\n').filter(|&n| n > 0).unwrap_or(cut);
            out.truncate(visible);
            out.push_str(SUFFIX);
        }
        let delivered = bodies
            .into_iter()
            .filter_map(|(slice, start, end)| {
                let (lo, hi) = if size <= cap {
                    (slice.start_line, slice.end_line)
                } else {
                    numbered_span(out.get(start..end.min(visible))?)?
                };
                Some((slice.path.clone(), lo, hi))
            })
            .collect();
        (out, delivered)
    }
}

fn numbered_span(body: &str) -> Option<(usize, usize)> {
    let mut numbers = body.lines().filter_map(parse_numbered_slice_line);
    let first = numbers.next()?;
    Some((first, numbers.next_back().unwrap_or(first)))
}

pub fn render_impact_u_shaped(resp: &ImpactResponse) -> String {
    render_impact_u_shaped_capped(resp, usize::MAX)
}

pub fn render_impact_u_shaped_capped(resp: &ImpactResponse, cap: usize) -> String {
    render_impact_u_shaped_capped_with_delivered(resp, cap).0
}

fn render_impact_u_shaped_capped_with_delivered(
    resp: &ImpactResponse,
    cap: usize,
) -> (String, Vec<(String, usize, usize)>) {
    let mut out = ImpactText::default();
    let has_cochange_slice = resp
        .co_changes
        .iter()
        .any(|c| resp.caller_slices.iter().any(|s| s.path == c.co_file));
    let edges = || {
        resp.exact_edges
            .iter()
            .chain(&resp.inferred_edges)
            .chain(&resp.dynamic_candidates)
            .filter(|e| !e.source.is_co_change())
    };
    let mut hop2_targets = HashSet::new();
    for e in edges().filter(|e| is_hop2_detail(&e.detail)) {
        let name = e.to_symbol.as_str();
        hop2_targets.insert((e.to_file.as_str(), name));
        hop2_targets.insert((e.to_file.as_str(), name.rsplit("::").next().unwrap()));
    }

    if !resp.caller_slices.is_empty() {
        let mut descriptors = Vec::new();
        let mut coverage: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
        for s in &resp.caller_slices {
            let full = full_slice(s);
            descriptors.push(slice_description(s, s.start_line, s.end_line, full));
            if !s.content.contains("… [") {
                // A whole file covers references for which no line is known, too.
                let range = if full {
                    (0, usize::MAX)
                } else {
                    (s.start_line.max(1), s.end_line)
                };
                coverage.entry(&s.path).or_default().push(range);
            }
        }
        let covers = |file: &str, line: usize| {
            coverage
                .get(file)
                .is_some_and(|spans| spans.iter().any(|&(s, e)| s <= line && line <= e))
        };
        let mut callers = edges().peekable();
        let all_callers_covered = callers.peek().is_some()
            && callers.all(|e| covers(&e.from_file, e.from_line) && covers(&e.to_file, e.to_line));
        let graph_exhaustive =
            resp.unresolved_lexical_hits.is_empty() && !resp.lexical_audit_incomplete;
        let guidance = if all_callers_covered && graph_exhaustive {
            "all discovered 1-hop & 2-hop sites shown; dynamic references may be missing"
                .to_string()
        } else if all_callers_covered && !resp.unresolved_lexical_hits.is_empty() {
            format!(
                "all discovered static callers sliced below, plus {} unverified lexical candidate(s) listed below — inspect those before cross-module signature edits",
                resp.unresolved_lexical_hits.len()
            )
        } else if all_callers_covered {
            "all discovered static callers sliced below (lexical audit incomplete — verify via olem_apply)".to_string()
        } else {
            UNCOVERED_GUIDANCE.to_owned()
        };
        out.push(source_prelude(&descriptors, &guidance), None);
    }
    out.list("Call Paths", resp.call_paths.iter(), cap, |path| {
        let mut names = path[0].edge.from_symbol.clone();
        let mut sites = Vec::with_capacity(path.len() + 1);
        for step in path {
            let edge = &step.edge;
            names.push_str(" -> ");
            names.push_str(&edge.to_symbol);
            sites.push(format!(
                "{}:{} {}",
                edge.from_file,
                edge.from_line,
                edge.source.as_str()
            ));
        }
        let end = &path.last().expect("call path").edge;
        sites.push(format!("{}:{}", end.to_file, end.to_line));
        format!("  {names} [{}]", sites.join(" -> "))
    });
    out.lines("Signature Changes", &resp.signature_changes);
    if !resp.co_changes.is_empty() {
        let mut dedup: Vec<&olem_proto::CoChangeMatch> = Vec::new();
        let mut idx_by_pair: HashMap<(&str, &str), usize> = HashMap::new();
        for c in &resp.co_changes {
            let key = if c.target_file <= c.co_file {
                (c.target_file.as_str(), c.co_file.as_str())
            } else {
                (c.co_file.as_str(), c.target_file.as_str())
            };
            if let Some(&idx) = idx_by_pair.get(&key) {
                let cur = dedup[idx];
                if (c.confidence.to_bits(), c.support) > (cur.confidence.to_bits(), cur.support) {
                    dedup[idx] = c;
                }
            } else {
                idx_by_pair.insert(key, dedup.len());
                dedup.push(c);
            }
        }
        let show_examples = has_cochange_slice || resp.caller_slices.is_empty();
        let lines: Vec<String> = dedup
            .iter()
            .map(|c| {
                let mut entry = format!(
                    "  ! {} <-> {} (support={}/{}, conf={:.2})",
                    c.target_file, c.co_file, c.support, c.total_target_commits, c.confidence
                );
                if show_examples {
                    for ex in &c.examples {
                        entry.push_str(&format!(
                            "\n      e.g. {} {}",
                            ex.commit,
                            redact_secrets(&ex.subject).0
                        ));
                        for l in &ex.lines {
                            entry.push_str(&format!("\n        {}", redact_secrets(l).0));
                        }
                    }
                }
                entry
            })
            .collect();
        let scanned = dedup
            .iter()
            .map(|c| c.total_target_commits)
            .max()
            .unwrap_or(0);
        let vcs = if dedup
            .iter()
            .all(|c| c.source == olem_proto::EdgeSource::GitCoChange)
        {
            "Git"
        } else if dedup
            .iter()
            .all(|c| c.source == olem_proto::EdgeSource::SvnCoChange)
        {
            "SVN"
        } else {
            "Git/SVN"
        };
        out.push(format!(
            "=== {vcs} Co-Changes ({}) — historically modified together across {} target commits; verify schema/type coupling before co-editing ===\n{}",
            lines.len(),
            scanned,
            lines.join("\n")
        ), None);
    }
    if !resp.exact_edges.is_empty() {
        let lines =
            format_grouped_semantic_edges("exact", resp.exact_edges.iter(), &hop2_targets, cap);
        out.list("Exact Edges", lines, cap, |line| line);
    }
    if let Some(ref sl) = resp.slice {
        let sl_lines: Vec<String> = sl
            .lines
            .iter()
            .map(|l| format!("  L{} [{:?}]: {}", l.line, l.reason, l.text))
            .collect();
        let rev_suffix = sl
            .rev
            .as_deref()
            .map_or_else(String::new, |r| format!(", rev={r}"));
        let tot_suffix = sl
            .total_lines
            .map_or_else(String::new, |t| format!(", {t}L"));
        out.push(
            format!(
                "=== Backward Slice {}:L{} ({}{tot_suffix}{rev_suffix}) ===\n{}",
                sl.path,
                sl.target_line,
                sl.enclosing_symbol.as_deref().unwrap_or("<top>"),
                sl_lines.join("\n")
            ),
            None,
        );
    }
    out.group_break = true;
    for s in &resp.caller_slices {
        out.group_break = true;
        out.push(render_slice_section(s), Some(s));
    }
    if !resp.inferred_edges.is_empty() {
        let lines = format_grouped_semantic_edges(
            "inferred",
            resp.inferred_edges
                .iter()
                .filter(|e| resp.co_changes.is_empty() || !e.source.is_co_change()),
            &hop2_targets,
            cap,
        );
        out.list("Inferred Edges", lines, cap, |line| line);
    }
    out.lines(
        "Dynamic Candidates",
        resp.dynamic_candidates.iter().map(|e| {
            format!(
                "  [dynamic] {} -> {} ({})",
                e.from_symbol, e.to_symbol, e.from_file
            )
        }),
    );
    out.lines(
        "Unresolved Lexical Candidates",
        resp.unresolved_lexical_hits
            .iter()
            .map(|h| format!("  [lexical?] {h}")),
    );
    out.lines(
        "Historical Fix Hints",
        resp.historical_hints
            .iter()
            .map(|h| format!("  [{}] {} (basis: {})", h.symbol, h.hint, h.match_basis)),
    );
    out.group_break = true;
    // Render complete lists when they fit. For a large graph, cap the work
    // spent formatting tests and let fit() reclaim those lines first.
    let used = out
        .sections
        .iter()
        .map(|s| s.text.len() + s.after)
        .sum::<usize>();
    let test_budget = cap.saturating_sub(used).max(cap / 8);
    out.list(
        "Associated Tests",
        resp.affected_tests.iter(),
        test_budget,
        |test| format!("  {test}"),
    );
    let compact = !resp.caller_slices.is_empty();
    out.list(
        "Suggested Checks",
        resp.suggested_checks.iter().filter(|c| {
            !compact || has_cochange_slice || c.command.as_ref().is_some_and(|cmd| !cmd.is_empty())
        }),
        test_budget,
        |c| {
            let label = format!("  [{}] {}", c.kind, c.target);
            match c.command.as_deref().filter(|cmd| !cmd.is_empty()) {
                Some(cmd) if compact => format!("{label}: `{cmd}`"),
                Some(cmd) => format!("{label}: `{cmd}` ({})", c.reason),
                None => format!("{label} ({})", c.reason),
            }
        },
    );
    if let Some(ref vr) = resp.verify_report {
        // Fit the graph and its delivered source spans around the verification result.
        let mut verify = render_verify_mcp_text(vr);
        if out.sections.is_empty() && resp.warnings.is_empty() && resp.analysis.is_none() {
            fit_verify_text(&mut verify, Some(vr), cap);
            return (verify, Vec::new());
        }
        fit_verify_text(&mut verify, Some(vr), cap - cap / 3);
        let (mut text, delivered) = out.finish(resp, cap.saturating_sub(verify.len() + 2));
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(&verify);
        return (text, delivered);
    }
    out.finish(resp, cap)
}

const IMPACT_SACRIFICE_ORDER: [&str; 11] = [
    "=== Suggested Checks",
    "=== Associated Tests",
    "=== Slice ",
    "=== Unresolved Lexical Candidates",
    "=== Inferred Edges",
    "=== Dynamic Candidates",
    "=== Exact Edges",
    "=== Git Co-Changes",
    "=== SVN Co-Changes",
    "=== Git/SVN Co-Changes",
    "=== Call Paths",
];

fn impact_more_lines_note(n: usize) -> String {
    format!("  … +{n} more lines (budget) — narrow with symbols=[…] or a single path")
}

fn parse_numbered_slice_line(line: &str) -> Option<usize> {
    let (lhs, _) = line.split_once('|')?;
    let trimmed = lhs.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

#[derive(Default)]
struct RouterState {
    runtimes: HashMap<PathBuf, Arc<WorkspaceRuntime>>,
    workspace_locks: KeyedAsyncLocks<PathBuf>,
    pending_inits: usize,
}

struct PendingInitGuard {
    state: Arc<Lock<RouterState>>,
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
            let mut st = self.state.lock();
            st.pending_inits = st.pending_inits.saturating_sub(1);
        }
    }
}

#[derive(Clone)]
pub(crate) enum ClientRoots {
    Ready(Arc<[PathBuf]>),
    Waiting(tokio::time::Instant),
    Unavailable,
}

#[derive(Clone)]
pub struct DynamicDaemonRouter {
    default_root: PathBuf,
    explicit_default_root: bool,
    home_override: Option<PathBuf>,
    olem_bin: Option<PathBuf>,
    session_id: String,
    client_pid: Option<u32>,
    state: Arc<Lock<RouterState>>,
    requests: Arc<Lock<RouterRequests>>,
    drained: Arc<tokio::sync::Notify>,
    roots: tokio::sync::watch::Sender<ClientRoots>,
    shutdown_lock: Arc<tokio::sync::Mutex<()>>,
    in_flight: Arc<AtomicUsize>,
    capacity: usize,
    idle_timeout: Duration,
    identity_check_ttl: Duration,
}

#[derive(Default)]
struct RouterRequests {
    closed: bool,
    active: usize,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

struct RouterRequestGuard {
    requests: Arc<Lock<RouterRequests>>,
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
                    let s = route_path_stamp(&p);
                    (p, s)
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

#[derive(Clone)]
enum WorkspaceBackend {
    Direct(Arc<OlemEngine>),
    Managed(Arc<DaemonSessionClient>),
}

struct WorkspaceRuntime {
    identity: WorkspaceIdentity,
    backend: WorkspaceBackend,
    last_used: Lock<Instant>,
    identity_verified_at: Lock<Instant>,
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
            *self.identity_verified_at.lock() = Instant::now();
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
                let detach = DaemonRequest::DetachSession {
                    session_id: client.session_id.clone(),
                };
                if DaemonClient::send(&live_ep, &detach).await.is_err()
                    && live_ep != client.socket_path
                {
                    let _ = DaemonClient::send(&client.socket_path, &detach).await;
                }
            }
        }
    }
}

impl WorkspaceBackend {
    fn client(&self) -> Result<&DaemonSessionClient> {
        match self {
            Self::Managed(client) => Ok(client),
            Self::Direct(_) => anyhow::bail!("workspace is running in direct mode"),
        }
    }

    async fn send(&self, mut request: DaemonRequest) -> Result<DaemonResponse> {
        let client = self.client()?;
        // A routed workspace may have reattached with a new session ID.
        match &mut request {
            DaemonRequest::ExploreSession { session_id, .. } => {
                session_id.clone_from(&client.session_id)
            }
            DaemonRequest::ClearSessionReads {
                session_id: Some(session_id),
                drop_spans,
                ..
            } if !drop_spans.is_empty() => session_id.clone_from(&client.session_id),
            _ => {}
        }
        client.send(&request).await
    }
}

struct WorkspaceLease(Arc<WorkspaceRuntime>);

impl Drop for WorkspaceLease {
    fn drop(&mut self) {
        *self.0.last_used.lock() = Instant::now();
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
        let request = request.clone();
        self.router
            .execute(self.root.clone(), move |backend| async move {
                backend.send(request).await
            })
            .await
    }

    pub async fn apply_two_phase(&self, request: ApplyRequest) -> Result<ApplyResponse> {
        self.router
            .execute(self.root.clone(), move |backend| async move {
                backend
                    .client()?
                    .apply_two_phase(request, OlemMode::default())
                    .await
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
    ) -> Self {
        Self {
            default_root,
            explicit_default_root: false,
            home_override: None,
            olem_bin,
            session_id,
            client_pid,
            state: Arc::new(Lock::new(RouterState::default())),
            requests: Arc::new(Lock::new(RouterRequests::default())),
            drained: Arc::new(tokio::sync::Notify::new()),
            roots: tokio::sync::watch::Sender::new(ClientRoots::Ready(Arc::default())),
            shutdown_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight: Arc::new(AtomicUsize::new(0)),
            capacity: MAX_WORKSPACE_RUNTIMES,
            idle_timeout: WORKSPACE_RUNTIME_IDLE,
            identity_check_ttl: WORKSPACE_CHECK_CACHE_TTL,
        }
    }

    pub fn with_explicit_default_root(mut self, explicit: bool) -> Self {
        self.explicit_default_root = explicit;
        self
    }

    pub fn with_home_dir_override(mut self, home: PathBuf) -> Self {
        self.home_override = Some(home);
        self
    }

    fn hinted_root(explicit: Option<&Path>, hint: Option<&Path>) -> Option<PathBuf> {
        if let Some(path) = explicit {
            let base = if path.is_file() {
                path.parent().unwrap_or(path)
            } else {
                path
            };
            return Some(olem_proto::discover_repo_fast(base).worktree_root);
        }
        if let Some(base) = hint
            .filter(|p| p.is_absolute())
            .and_then(existing_path_hint_dir)
        {
            return Some(olem_proto::discover_repo_fast(base).worktree_root);
        }
        None
    }

    fn client_worktrees(roots: &[PathBuf]) -> Vec<PathBuf> {
        let mut candidates = Vec::new();
        for path in roots.iter().filter(|p| p.exists()) {
            let root = olem_proto::discover_repo_fast(path).worktree_root;
            if !candidates.contains(&root) {
                candidates.push(root);
            }
        }
        candidates
    }

    fn environment_root(&self) -> Option<PathBuf> {
        if self.home_override.is_some() {
            return None;
        }
        [
            "ANTIGRAVITY_WORKSPACE_ROOT",
            "CLAUDE_PROJECT_DIR",
            "CODEX_WORKSPACE_ROOT",
        ]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .map(|s| PathBuf::from(s.trim()))
        .find(|path| path.exists())
        .map(|path| olem_proto::discover_repo_fast(&path).worktree_root)
    }

    pub fn resolve_worktree(
        &self,
        explicit_wt: Option<&Path>,
        hint_path: Option<&Path>,
    ) -> PathBuf {
        if let Some(root) = Self::hinted_root(explicit_wt, hint_path) {
            return root;
        }
        let snapshot = self.roots.borrow().clone();
        if let ClientRoots::Ready(roots) = snapshot {
            let mut candidates = Self::client_worktrees(&roots);
            if candidates.len() == 1 {
                return candidates.remove(0);
            }
        }
        self.environment_root()
            .unwrap_or_else(|| olem_proto::discover_repo_fast(&self.default_root).worktree_root)
    }

    async fn resolve_request_root(
        &self,
        explicit: Option<&Path>,
        args: &mut JsonObject,
    ) -> Result<PathBuf> {
        let (mut absolute, mut relative) = (None, None);
        if let Some(path) = explicit {
            anyhow::ensure!(
                path.exists(),
                "worktree_root '{}' does not exist",
                path.display()
            );
        } else {
            map_arg_paths(args, |path| {
                if path.is_absolute() {
                    absolute.get_or_insert_with(|| path.to_owned());
                } else if relative.is_none()
                    && !path.as_os_str().is_empty()
                    && path != Path::new(".")
                    && !path.to_string_lossy().contains(['*', '?', '[', '{'])
                {
                    relative = Some(path.to_owned());
                }
                None
            });
        }
        if let Some(root) = Self::hinted_root(explicit, absolute.as_deref()) {
            return Ok(root);
        }
        let mut snapshot = self.roots.borrow().clone();
        if let ClientRoots::Waiting(until) = snapshot {
            let mut updates = self.roots.subscribe();
            let ready = updates.wait_for(|s| !matches!(s, ClientRoots::Waiting(_)));
            snapshot = match tokio::time::timeout_at(until, ready).await {
                Ok(Ok(current)) => current.clone(),
                _ => anyhow::bail!(
                    "[E_WORKSPACE_ROOT_REQUIRED] stage=roots_list timed out. Pass cwd explicitly or refresh the workspace roots."
                ),
            };
        }
        let ClientRoots::Ready(paths) = snapshot else {
            anyhow::bail!(
                "[E_WORKSPACE_ROOT_REQUIRED] stage=roots_list failed. Pass cwd explicitly or refresh the workspace roots."
            );
        };
        let mut roots = Self::client_worktrees(&paths);
        anyhow::ensure!(
            paths.is_empty() || !roots.is_empty(),
            "[E_WORKSPACE_ROOT_REQUIRED] Active workspace roots no longer exist. Pass cwd explicitly or refresh the workspace roots."
        );
        if roots.len() == 1 {
            return Ok(roots.remove(0));
        }
        if !roots.is_empty() {
            if let Some(path) = relative {
                let mut matches = roots.iter().filter(|root| root.join(&path).exists());
                if let Some(only) = matches.next()
                    && matches.next().is_none()
                {
                    return Ok(only.clone());
                }
            }
            let list = roots
                .iter()
                .map(|p| p.to_string_lossy())
                .collect::<Vec<_>>()
                .join(", ");
            anyhow::bail!(
                "[E_WORKSPACE_ROOT_REQUIRED] Multiple workspace roots are active ({list}); retry with \"cwd\": \"<workspace_root>\" to select the target repository or git worktree."
            );
        }
        if let Some(root) = self.environment_root() {
            return Ok(root);
        }
        let fallback = olem_proto::discover_repo_fast(&self.default_root);
        let is_home = match self.home_override.as_deref() {
            Some(home) => {
                olem_proto::is_user_home_dir_with_home(&fallback.worktree_root, Some(home))
            }
            None => olem_proto::is_user_home_dir(&fallback.worktree_root),
        };
        if !self.explicit_default_root
            && !fallback.is_git_repo
            && (is_home || fallback.worktree_root.parent().is_none())
        {
            anyhow::bail!(
                "[E_WORKSPACE_ROOT_REQUIRED] Global Olem MCP server started in unbound directory '{}' without an active workspace root; retry this tool call with \"cwd\": \"<current_workspace_root>\".",
                fallback.worktree_root.display()
            );
        }
        Ok(fallback.worktree_root)
    }

    pub async fn client_for(&self, worktree_root: &Path) -> Result<DynamicDaemonClient> {
        anyhow::ensure!(
            !self.requests.lock().closed,
            "workspace router is shutting down"
        );
        Ok(DynamicDaemonClient {
            router: self.clone(),
            root: worktree_root.to_path_buf(),
        })
    }

    async fn execute<T, F, Fut>(&self, root: PathBuf, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(WorkspaceBackend) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let root_display = {
            let mut requests = self.requests.lock();
            anyhow::ensure!(!requests.closed, "workspace router is shutting down");
            requests.tasks.retain(|task| !task.is_finished());
            requests.active += 1;
            let in_flight_guard = InFlightGuard::acquire(Arc::clone(&self.in_flight));
            let guard = RouterRequestGuard {
                requests: self.requests.clone(),
                drained: self.drained.clone(),
            };
            let router = self.clone();
            let root_display = root.clone();
            requests.tasks.push(tokio::spawn(async move {
                let (_in_flight, _guard) = (in_flight_guard, guard);
                let res = match router.runtime_for(&root).await {
                    Ok(lease) => operation(lease.0.backend.clone()).await,
                    Err(err) => Err(err),
                };
                let _ = tx.send(res);
            }));
            root_display
        };
        rx.await.map_err(|recv_err| {
            anyhow::anyhow!(
                "workspace request task failed for '{}': {recv_err}",
                root_display.display()
            )
        })?
    }

    fn workspace_lock_for(&self, root: &Path) -> Arc<tokio::sync::Mutex<()>> {
        weak_async_lock(
            &mut self.state.lock().workspace_locks,
            root,
            self.capacity.saturating_mul(4).max(16),
        )
    }

    fn pop_evictable_locked(
        state: &mut RouterState,
        idle_timeout: Duration,
        capacity: usize,
        reserve_slot: bool,
    ) -> Vec<Arc<WorkspaceRuntime>> {
        let mut evicted = Vec::new();
        loop {
            let candidate = state
                .runtimes
                .iter()
                .filter(|(_, rt)| rt.active_leases.load(Ordering::Acquire) == 0)
                .map(|(root, rt)| (root.clone(), *rt.last_used.lock()))
                .min_by_key(|(_, used)| *used);
            let Some((root, used)) = candidate else { break };
            let over_cap = reserve_slot && (state.runtimes.len() + state.pending_inits >= capacity);
            if used.elapsed() < idle_timeout && !over_cap {
                break;
            }
            if let Some(rt) = state.runtimes.remove(&root) {
                evicted.push(rt);
            }
        }
        evicted
    }

    async fn reserve_init_slot(&self) -> Result<PendingInitGuard> {
        let (evicted, guard) = {
            let mut state = self.state.lock();
            let evicted =
                Self::pop_evictable_locked(&mut state, self.idle_timeout, self.capacity, true);
            let guard = (state.runtimes.len() + state.pending_inits < self.capacity).then(|| {
                state.pending_inits += 1;
                PendingInitGuard {
                    state: Arc::clone(&self.state),
                    armed: true,
                }
            });
            (evicted, guard)
        };
        for rt in evicted {
            rt.close().await;
        }
        guard.ok_or_else(|| {
            anyhow::anyhow!(
                "workspace runtime capacity reached; all workspaces have active requests"
            )
        })
    }

    async fn runtime_for(&self, root: &Path) -> Result<WorkspaceLease> {
        let canon = olem_proto::try_normalize_canon_path(root)?;
        if let Some(rt) = self.state.lock().runtimes.get(&canon)
            && rt.is_identity_fresh(self.identity_check_ttl)
        {
            return Ok(rt.acquire_lease());
        }

        let ws_lock = self.workspace_lock_for(&canon);
        let _ws_guard = ws_lock.lock().await;

        let existing = self.state.lock().runtimes.get(&canon).cloned();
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
                            anyhow::ensure!(
                                cur.active_leases.load(Ordering::Acquire) == 0,
                                "workspace identity changed while requests are active; retry after they finish"
                            );
                            state.runtimes.remove(&canon)
                        }
                        _ => None,
                    }
                };
                if let Some(old) = to_close {
                    old.close().await;
                }
            }
        }

        let mut pending_slot = self.reserve_init_slot().await?;
        let root_d = canon.clone();
        let repo = tokio::task::spawn_blocking(move || {
            let mut repo = olem_proto::discover_repo(&root_d);
            let _ = repo.ensure_olem_data_dir_in_place();
            repo
        })
        .await
        .map_err(|err| anyhow::anyhow!("workspace discovery task failed: {err}"))?;
        anyhow::ensure!(
            repo.worktree_root == canon,
            "workspace root changed; retry with the current repository root"
        );

        let backend = if let Some(bin) = &self.olem_bin {
            DaemonClient::ensure_running(bin, &canon, &repo.default_ipc_endpoint()).await?;
            // Another host can win startup using a different temporary directory.
            let endpoint = repo.socket_path();
            match DaemonClient::send(&endpoint, &DaemonRequest::Ping).await? {
                DaemonResponse::Pong { repo_id, .. } if repo_id == repo.repo_id => {}
                DaemonResponse::Pong {
                    repo_id,
                    worktree_root,
                    ..
                } => anyhow::bail!(
                    "daemon endpoint {} belongs to repo_id={repo_id} ({}) instead of expected repo_id={} ({})",
                    endpoint.display(),
                    worktree_root.display(),
                    repo.repo_id,
                    repo.worktree_root.display()
                ),
                other => anyhow::bail!(
                    "daemon endpoint {} returned unexpected ping response for {}: {other:?}",
                    endpoint.display(),
                    repo.worktree_root.display()
                ),
            }
            let session_id = format!("{}:{}", self.session_id, next_mcp_session_id());
            let attach = DaemonRequest::AttachSession {
                session_id: session_id.clone(),
                worktree_root: canon.clone(),
                client_pid: self.client_pid,
            };
            match DaemonClient::send(&endpoint, &attach).await {
                Ok(DaemonResponse::SessionAck { .. }) => {}
                res => {
                    let _ =
                        DaemonClient::send(&endpoint, &DaemonRequest::DetachSession { session_id })
                            .await;
                    anyhow::bail!("failed to attach workspace session: {res:?}");
                }
            }
            let client = DaemonSessionClient::new(
                canon.clone(),
                endpoint.clone(),
                self.olem_bin.clone(),
                session_id,
                self.client_pid,
            );
            client.seed_verified_endpoint(repo.clone(), endpoint);
            WorkspaceBackend::Managed(Arc::new(client))
        } else {
            let engine = open_direct_engine(canon.clone()).await?;
            WorkspaceBackend::Direct(Arc::new(engine))
        };
        let now = Instant::now();
        let runtime = Arc::new(WorkspaceRuntime {
            identity: WorkspaceIdentity::capture(&repo),
            backend,
            last_used: Lock::new(now),
            identity_verified_at: Lock::new(now),
            active_leases: AtomicUsize::new(0),
        });
        let mut state = self.state.lock();
        pending_slot.disarm_locked(&mut state);
        let lease = runtime.acquire_lease();
        state.runtimes.insert(canon, runtime);
        Ok(lease)
    }

    async fn reap_idle(&self) {
        let evicted = {
            let mut state = self.state.lock();
            Self::pop_evictable_locked(&mut state, self.idle_timeout, self.capacity, false)
        };
        for rt in evicted {
            rt.close().await;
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
        for rt in drained {
            rt.close().await;
        }
    }
}

fn existing_path_hint_dir(hp: &Path) -> Option<&Path> {
    for anc in hp.ancestors() {
        if anc.exists() {
            if anc.is_dir() {
                return anc.parent().is_some().then_some(anc);
            }
            if let Some(parent) = anc.parent()
                && parent.exists()
            {
                return parent.parent().is_some().then_some(parent);
            }
        }
    }
    None
}

// Routing and rewriting must inspect the same fields, in the same order.
// Only read_files accepts a range, symbol or query suffix.
fn map_arg_paths(args: &mut JsonObject, mut map: impl FnMut(&Path) -> Option<String>) {
    let mut visit = |v: &mut Value, read_spec: bool| {
        let Value::String(raw) = v else { return };
        let trimmed = raw.trim();
        let parsed;
        let path = if read_spec && trimmed.contains(['#', ':', '?']) {
            parsed = olem_proto::query_args::parse_read_file_spec(trimmed);
            parsed.path.as_str()
        } else {
            trimmed
        };
        if let Some(mut changed) = map(Path::new(path)) {
            changed.push_str(&trimmed[path.len()..]);
            *raw = changed;
        }
    };
    for key in ["read_files", "outline_paths", "changed_files", "paths"] {
        if let Some(Value::Array(items)) = args.get_mut(key) {
            for item in items {
                visit(item, key == "read_files");
            }
        }
    }
    for key in ["read_slices", "edits", "queries"] {
        if let Some(Value::Array(items)) = args.get_mut(key) {
            for obj in items.iter_mut().filter_map(Value::as_object_mut) {
                if let Some(path) = obj.get_mut("path") {
                    visit(path, false);
                }
                if let Some(Value::Array(paths)) = obj.get_mut("paths") {
                    for path in paths {
                        visit(path, false);
                    }
                }
            }
        }
    }
    if let Some(Value::Object(calls)) = args.get_mut("calls") {
        for key in ["to_file", "toFile"] {
            if let Some(to_file) = calls.get_mut(key) {
                visit(to_file, false);
            }
        }
        if let Some(Value::Array(scope)) = calls.get_mut("scope") {
            for item in scope {
                visit(item, false);
            }
        }
    }
}

fn normalize_existing_or_ancestor(path: &Path) -> Option<PathBuf> {
    for ancestor in path.ancestors() {
        if let Ok(base) = olem_proto::try_normalize_canon_path(ancestor) {
            return Some(if path == ancestor {
                base
            } else {
                base.join(path.strip_prefix(ancestor).unwrap())
            });
        }
    }
    None
}

fn relativize_arg_paths_to_root(args: &mut JsonObject, root: &Path) {
    let mut canonical_root = None;
    map_arg_paths(args, |path| {
        if !path.is_absolute() {
            return None;
        }
        let normalized;
        let relative = if let Ok(rel) = path.strip_prefix(root) {
            rel
        } else {
            let canon =
                canonical_root.get_or_insert_with(|| olem_proto::normalize_canon_path(root));
            normalized = normalize_existing_or_ancestor(path)?;
            normalized.strip_prefix(canon).ok()?
        };
        if relative.as_os_str().is_empty() {
            return Some(".".to_owned());
        }
        let value = relative.to_string_lossy();
        #[cfg(windows)]
        let value = value.replace('\\', "/");
        Some(value.to_string())
    });
}

#[derive(Clone)]
enum ExecutionBackend {
    Fixed(WorkspaceBackend),
    DynamicDaemon(DynamicDaemonRouter),
}

impl ExecutionBackend {
    fn root(&self) -> &Path {
        match self {
            Self::Fixed(WorkspaceBackend::Direct(engine)) => engine.worktree_root(),
            Self::Fixed(WorkspaceBackend::Managed(client)) => &client.root,
            Self::DynamicDaemon(router) => &router.default_root,
        }
    }

    async fn execute<T, F, Fut>(&self, root: PathBuf, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(WorkspaceBackend) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        match self {
            Self::Fixed(backend) => operation(backend.clone()).await,
            Self::DynamicDaemon(router) => router.execute(root, operation).await,
        }
    }

    async fn request(&self, root: PathBuf, request: DaemonRequest) -> Result<DaemonResponse> {
        self.execute(root, move |backend| async move {
            match backend {
                WorkspaceBackend::Direct(engine) => {
                    engine.run_worktree_request(request, None).await
                }
                WorkspaceBackend::Managed(_) => backend.send(request).await?.into_result(),
            }
        })
        .await
    }
}

enum PendingAttachment {
    Direct(Arc<OlemEngine>, PendingExploreCommit),
    Daemon(PendingExploreAck),
}

#[derive(Default)]
struct FollowupSlices {
    slices: Vec<FileSliceResult>,
    pending: Vec<PendingAttachment>,
}

impl FollowupSlices {
    async fn confirm(self, delivered: &[(String, usize, usize)]) {
        for batch in self.pending {
            match batch {
                PendingAttachment::Direct(engine, pending) => {
                    engine.commit_attached_slices(pending, delivered)
                }
                PendingAttachment::Daemon(ack) => ack.confirm(Some(delivered)).await,
            }
        }
    }
}

pub(crate) struct InFlightGuard(Arc<AtomicUsize>);
impl InFlightGuard {
    pub(crate) fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct CallIdentity {
    id: Option<String>,
    window: Option<String>,
}

struct SessionRevision {
    root: PathBuf,
    view: olem_proto::ChangeSnapshot,
}

fn global_only_host(host: HostKind) -> bool {
    matches!(
        host,
        HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder | HostKind::Custom
    )
}

#[derive(Clone)]
pub struct OlemMcpServer {
    backend: ExecutionBackend,
    session_id: String,
    mode: OlemMode,
    host: HostKind,
    workflow_rules: crate::RulePolicy,
    tools: Arc<[McpToolDef]>,
    in_flight: Arc<AtomicUsize>,
    host_id: Option<String>,
    read_tracker: Arc<Lock<ReadTracker>>,
    revisions: Option<Arc<Lock<Vec<SessionRevision>>>>,
    started_at_secs: u64,
    l0_checked_roots: Arc<Lock<HashSet<(PathBuf, CallIdentity)>>>,
    followup_batch1_calls: Arc<AtomicU64>,
    followup_batch2_calls: Arc<AtomicU64>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl OlemMcpServer {
    pub fn direct(engine: OlemEngine) -> Self {
        Self::direct_with_options(engine, OlemMode::Full, HostKind::Auto)
    }

    pub fn direct_with_options(engine: OlemEngine, mode: OlemMode, host: HostKind) -> Self {
        Self::new(
            ExecutionBackend::Fixed(WorkspaceBackend::Direct(Arc::new(engine))),
            next_mcp_session_id(),
            mode,
            host,
        )
    }

    fn new(backend: ExecutionBackend, session_id: String, mode: OlemMode, host: HostKind) -> Self {
        let sidecar = olem_edit::sidecar::is_sidecar_active(backend.root());
        let in_flight = match &backend {
            ExecutionBackend::Fixed(_) => Arc::default(),
            ExecutionBackend::DynamicDaemon(router) => Arc::clone(&router.in_flight),
        };
        let dynamic = matches!(backend, ExecutionBackend::DynamicDaemon(_));
        Self {
            backend,
            session_id,
            mode,
            host,
            workflow_rules: crate::RulePolicy::Off,
            tools: tool_definitions_with_options(mode, sidecar, dynamic).into(),
            in_flight,
            host_id: None,
            read_tracker: Arc::default(),
            // Do not retain a previous_revision baseline on shared client connections.
            revisions: (!global_only_host(host)).then(Arc::default),
            started_at_secs: now_unix_secs(),
            l0_checked_roots: Arc::default(),
            followup_batch1_calls: Arc::default(),
            followup_batch2_calls: Arc::default(),
        }
    }

    pub fn via_daemon_with_options(
        root: PathBuf,
        socket_path: PathBuf,
        session_id: String,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        Self::via_daemon_managed(root, socket_path, None, session_id, None, mode, host)
    }

    pub fn via_daemon_managed(
        root: PathBuf,
        socket_path: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        let client =
            DaemonSessionClient::new(root, socket_path, olem_bin, session_id.clone(), client_pid);
        Self::new(
            ExecutionBackend::Fixed(WorkspaceBackend::Managed(Arc::new(client))),
            session_id,
            mode,
            host,
        )
    }

    pub fn via_dynamic_daemon(
        default_root: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        let router =
            DynamicDaemonRouter::new(default_root, olem_bin, session_id.clone(), client_pid);
        Self::new(
            ExecutionBackend::DynamicDaemon(router),
            session_id,
            mode,
            host,
        )
    }

    pub fn with_explicit_default_root(mut self, explicit: bool) -> Self {
        if let ExecutionBackend::DynamicDaemon(ref mut router) = self.backend {
            router.explicit_default_root = explicit;
        }
        self
    }

    pub fn with_home_dir_override(mut self, home: PathBuf) -> Self {
        if let ExecutionBackend::DynamicDaemon(ref mut router) = self.backend {
            router.home_override = Some(home);
        }
        self
    }

    pub(crate) fn client_roots(&self) -> Option<&tokio::sync::watch::Sender<ClientRoots>> {
        match &self.backend {
            ExecutionBackend::DynamicDaemon(router) => Some(&router.roots),
            ExecutionBackend::Fixed(_) => None,
        }
    }

    pub fn bound_root(&self) -> &Path {
        self.backend.root()
    }

    pub fn is_dynamic(&self) -> bool {
        matches!(self.backend, ExecutionBackend::DynamicDaemon(_))
    }

    async fn prepare_call(&self, name: &str, mut args: JsonObject) -> Result<(PathBuf, Value)> {
        strip_host_wrapper_fields(&mut args);
        validate_and_prepare_mcp_args(name, &mut args)?;
        let explicit = match args.remove("worktree_root") {
            Some(Value::String(s)) => Some(PathBuf::from(s.trim())),
            Some(_) => anyhow::bail!("worktree_root must be a string when provided"),
            None => None,
        };
        let root = match &self.backend {
            ExecutionBackend::DynamicDaemon(router) => {
                router
                    .resolve_request_root(explicit.as_deref(), &mut args)
                    .await?
            }
            ExecutionBackend::Fixed(_) => {
                let root = self.bound_root();
                if let Some(path) = explicit {
                    let actual = olem_proto::try_normalize_canon_path(&path)?;
                    let bound = olem_proto::normalize_canon_path(root);
                    if actual != bound
                        && let Ok(subdir) = actual.strip_prefix(&bound)
                    {
                        anyhow::bail!(
                            "This server is bound to '{}'. Use that cwd and prefix relative paths with '{}/'.",
                            root.display(),
                            subdir.display()
                        );
                    }
                    anyhow::ensure!(
                        actual == bound,
                        "worktree_root '{}' is outside bound workspace '{}'",
                        path.display(),
                        root.display()
                    );
                }
                root.to_owned()
            }
        };
        if name == "olem_exec"
            && let Some(workdir) = args.get("workdir").and_then(Value::as_str)
        {
            validate_exec_workdir_in_root(workdir, &root)?;
        }
        relativize_arg_paths_to_root(&mut args, &root);
        Ok((root, Value::Object(args)))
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
    pub(crate) fn acquire_in_flight(&self) -> InFlightGuard {
        InFlightGuard::acquire(Arc::clone(&self.in_flight))
    }
    pub fn tools(&self) -> &[McpToolDef] {
        &self.tools
    }

    async fn explore_session(&self, root: PathBuf, req: ExploreRequest) -> Result<ExploreResponse> {
        let request = DaemonRequest::ExploreSession {
            session_id: self.session_id.clone(),
            request: req,
        };
        match self.backend.request(root, request).await? {
            DaemonResponse::Explore(response) => Ok(response),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub fn session_followup_batch_calls(&self) -> (u64, u64) {
        (
            self.followup_batch1_calls.load(Ordering::Relaxed),
            self.followup_batch2_calls.load(Ordering::Relaxed),
        )
    }

    fn partition_followup_slice_batches(mut requests: Vec<SliceRequest>) -> [Vec<SliceRequest>; 2] {
        if requests.is_empty() {
            return [Vec::new(), Vec::new()];
        }
        let split_at = requests
            .iter()
            .position(|r| r.path != requests[0].path)
            .unwrap_or(requests.len());
        let rest = requests.split_off(split_at);
        [requests, rest]
    }

    async fn prepare_followup_batch(
        &self,
        root: &Path,
        req: ExploreRequest,
    ) -> Result<(ExploreResponse, Option<PendingAttachment>)> {
        let session_id = self.session_id.clone();
        self.backend
            .execute(root.to_owned(), move |backend| async move {
                match backend {
                    WorkspaceBackend::Direct(engine) => {
                        let (response, pending) =
                            engine.prepare_explore(req, Some(&session_id), None).await?;
                        Ok((
                            response,
                            pending.map(|p| PendingAttachment::Direct(engine, p)),
                        ))
                    }
                    WorkspaceBackend::Managed(client) => {
                        let request = DaemonRequest::ExploreSession {
                            session_id: client.session_id.clone(),
                            request: req,
                        };
                        let (response, ack) = client.receive(&request).await?;
                        match response.into_result()? {
                            DaemonResponse::Explore(response) => {
                                Ok((response, ack.map(PendingAttachment::Daemon)))
                            }
                            other => anyhow::bail!("unexpected daemon response: {other:?}"),
                        }
                    }
                }
            })
            .await
    }

    /// Read primary windows first. Both batches stay pending until the enclosing
    /// tool finishes trimming its own response, including partial impact ranges.
    async fn read_followup_slice_requests(
        &self,
        root: &Path,
        requests: Vec<SliceRequest>,
        budget: usize,
        read_context: ReadContext,
    ) -> FollowupSlices {
        if requests.is_empty() || budget < MIN_FOLLOWUP_BYTES {
            return FollowupSlices::default();
        }
        let batches = Self::partition_followup_slice_batches(requests);
        let mut left = budget.min(AUTO_ATTACH_SLICE_BUDGET_CAP_BYTES);
        let mut out = FollowupSlices::default();
        for (batch_idx, batch) in batches.into_iter().enumerate() {
            if batch.is_empty() || left < MIN_FOLLOWUP_BYTES {
                continue;
            }
            let req = ExploreRequest {
                read_context,
                read_slices: batch,
                max_inline_bytes: Some(left),
                worktree_root: Some(root.to_path_buf()),
                internal_peek: true,
                defer_session_commit: true,
                ..Default::default()
            };
            let result = self.prepare_followup_batch(root, req).await;
            if batch_idx == 0 {
                self.followup_batch1_calls.fetch_add(1, Ordering::Relaxed);
            } else {
                self.followup_batch2_calls.fetch_add(1, Ordering::Relaxed);
            }
            let (response, pending) = match result {
                Ok(batch) => batch,
                Err(err) => {
                    olem_proto::log_daemon_event(
                        "warn",
                        "followup_read_failed",
                        &format!("{err:#}"),
                    );
                    continue;
                }
            };
            let slices = attachable_slices(response);
            for s in &slices {
                left = left.saturating_sub(slice_section_len(s) + 2);
            }
            out.slices.extend(slices);
            out.pending.extend(pending);
        }
        out
    }

    /// Return the tool text on success and the full diagnostic on a failed operation.
    pub async fn invoke_tool_json(&self, name: &str, raw_args: Value) -> Result<String> {
        let args = match raw_args {
            Value::Null => JsonObject::new(),
            Value::Object(m) => m,
            _ => anyhow::bail!("MCP tool arguments must be a JSON object"),
        };
        match self.call_tool(name, args, None, None).await {
            McpCallOutcome::Ok(text) => Ok(text),
            McpCallOutcome::ToolError(message) | McpCallOutcome::InvalidParams(message) => {
                anyhow::bail!(message)
            }
        }
    }

    fn call_identity(&self, meta: &Value) -> CallIdentity {
        // Codex may reuse one stdio child for multiple threads. Only trust
        // transport metadata here, never model-provided tool arguments.
        if self.host == HostKind::Codex {
            let nonempty = |v: &Value| {
                v.as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
            };
            if let Some(id) = nonempty(&meta["threadId"])
                .or_else(|| nonempty(&meta["x-codex-turn-metadata"]["thread_id"]))
            {
                return CallIdentity {
                    id: Some(id),
                    window: nonempty(&meta["windowId"]),
                };
            }
        }
        CallIdentity {
            id: self.host_id.clone(),
            window: None,
        }
    }

    async fn tool_context(&self, root: &Path, identity: &CallIdentity, name: &str) -> ToolContext {
        let host = self.host;
        // A shared MCP process (e.g. Kimi) can serve unrelated sessions. Hook IDs
        // alone cannot establish which session owns a particular tool call.
        if global_only_host(host) {
            return ToolContext::reads_only(ReadContext::Unbound);
        }
        if name == "olem_code_mode"
            || (identity.id.is_none() && matches!(host, HostKind::Auto | HostKind::Dsh))
        {
            return ToolContext::reads_only(ReadContext::Connection);
        }
        if host == HostKind::Pi && identity.id.is_none() {
            return ToolContext::reads_only(ReadContext::Unbound);
        }
        let tracker = Arc::clone(&self.read_tracker);
        let root = root.to_path_buf();
        let identity = identity.clone();
        let want_progress = matches!(name, "olem_apply" | "olem_verify");
        let result = tokio::task::spawn_blocking(move || {
            let repo = olem_proto::discover_repo_fast(&root);
            let mut tracker = tracker.lock();
            let context = tracker.observe(&repo, host, identity.id, identity.window, want_progress);
            if context.is_err() {
                tracker.forget_reads();
            }
            context
        })
        .await;
        match result.map_err(anyhow::Error::from).and_then(|v| v) {
            Ok(context) => context,
            Err(err) => {
                eprintln!(
                    "[olem] cannot read session, returning full source without progress: {err:#}"
                );
                ToolContext::reads_only(ReadContext::Unbound)
            }
        }
    }

    async fn dispatch_tool_text(
        &self,
        name: &str,
        effective_root: &Path,
        args_val: Value,
        identity: &CallIdentity,
    ) -> Result<(String, bool)> {
        let host_cap = self.host.total_inline_cap_bytes();
        let invalid = |e| anyhow::anyhow!("[E_INVALID_ARGS] invalid {name} arguments: {e}");
        let context = self.tool_context(effective_root, identity, name).await;
        match name {
            "olem_explore" => {
                let mut req: ExploreRequest = serde_json::from_value(args_val).map_err(invalid)?;
                if req.queries.is_empty()
                    && req.outline_paths.is_empty()
                    && req.read_slices.is_empty()
                    && req.read_files.is_empty()
                {
                    return Err(fail_fast_err(
                        "E_EMPTY_EXPLORE",
                        "olem_explore needs at least one of 'queries', 'outline_paths' or 'read_files'",
                        r#"{"queries":[{"kind":"lexical","pattern":"fn main"}],"read_files":["src/lib.rs:1-40"]}"#,
                    ));
                }
                if !req.internal_peek && (req.economic_budget || req.max_inline_bytes.is_none()) {
                    req.economic_budget = true;
                    let default_max = if req.queries.len() >= 3 {
                        12
                    } else if req.queries.len() == 2 {
                        15
                    } else {
                        18
                    };
                    for q in &mut req.queries {
                        match q {
                            olem_proto::ExploreQuery::Lexical { max_results, .. }
                            | olem_proto::ExploreQuery::Regex { max_results, .. }
                                if max_results.is_none() =>
                            {
                                *max_results = Some(default_max);
                            }
                            _ => {}
                        }
                    }
                }
                req.worktree_root = Some(effective_root.to_owned());
                req.read_context = context.reads;
                req.max_inline_bytes = effective_explore_budget(req.max_inline_bytes, self.host);
                let resp = self.explore_session(effective_root.to_owned(), req).await?;
                let is_err = resp.all_failed();
                let rendered = render_explore_mcp_text_for_root(&resp, Some(effective_root));
                let already_redacted_slices_only = resp.summary.is_none()
                    && !resp.results.is_empty()
                    && resp
                        .results
                        .iter()
                        .all(|it| matches!(it, ExploreResultItem::Slices { .. }));
                let safe_text = if already_redacted_slices_only {
                    rendered
                } else {
                    redact_secrets_keep_lines(&rendered).0
                };
                Ok((safe_text, is_err))
            }
            "olem_apply" => {
                let mut req: ApplyRequest = serde_json::from_value(args_val).map_err(invalid)?;
                req.worktree_root = Some(effective_root.to_owned());
                let locations = edit_locations(&req);
                let mode = self.mode;
                let resp = self
                    .backend
                    .execute(effective_root.to_owned(), move |backend| async move {
                        match backend {
                            WorkspaceBackend::Direct(engine) => {
                                Box::pin(engine.apply_cancellable(req, None, mode)).await
                            }
                            WorkspaceBackend::Managed(client) => {
                                client.apply_two_phase(req, mode).await
                            }
                        }
                    })
                    .await?;
                if resp.wrote_files()
                    && let Some(target) = context.progress
                    && let Err(e) = target.record_apply(&resp).await
                {
                    eprintln!("[olem] edit committed but progress not saved: {e:#}");
                }
                let cap = host_cap.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                let mut text =
                    redact_secrets_keep_lines(&render_apply_mcp_text_bounded(&resp, Some(cap))).0;
                if text.len() > cap {
                    text = render_apply_mcp_text_bounded(
                        &resp,
                        Some(cap.saturating_sub(text.len() - cap + 32)),
                    );
                    text = redact_secrets_keep_lines(&text).0;
                }
                let requests = apply_failure_slice_requests(effective_root, locations, &resp);
                if !requests.is_empty() {
                    let heading = if resp.failed_files.is_empty() {
                        ""
                    } else {
                        "\n\nOn-disk source for rejected edits"
                    };
                    let rem = cap.saturating_sub(text.len() + heading.len() + 4);
                    let slices = self
                        .read_followup_slice_requests(effective_root, requests, rem, context.reads)
                        .await;
                    let delivered =
                        append_slices_within_cap(&mut text, &slices.slices, cap, heading);
                    slices.confirm(&delivered).await;
                }
                Ok((text, !resp.succeeded()))
            }
            "olem_verify" => {
                let mut req: VerifyRequest = serde_json::from_value(args_val).map_err(invalid)?;
                req.allow_network = false;
                req.worktree_root = Some(effective_root.to_owned());
                req.mode.get_or_insert(self.mode);
                if req.client_env.is_empty() {
                    req.client_env = olem_proto::capture_client_toolchain_env();
                }
                let mut resp = match self
                    .backend
                    .request(effective_root.to_owned(), DaemonRequest::Verify(req))
                    .await?
                {
                    DaemonResponse::Verify(response) => response,
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                };
                if let Some(target) = context.progress
                    && let Err(e) = target.record_verify(&resp).await
                {
                    eprintln!("[olem] verification completed but progress not saved: {e:#}");
                }
                let cap = host_cap.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                let mut text = redact_secrets_keep_lines(&render_verify_mcp_text(&resp)).0;
                fit_verify_text(&mut text, Some(&resp), cap);
                if !resp.passed && !resp.blocked_by_requirements() {
                    let rem = cap.saturating_sub(text.len() + 4);
                    let slices = self
                        .read_followup_slice_requests(
                            effective_root,
                            verify_failure_slice_requests(effective_root, &resp),
                            rem,
                            context.reads,
                        )
                        .await;
                    let covered = resp.diagnostic_snapshot.as_ref().is_some_and(|d| {
                        matches!(
                            (d.source_file.as_deref(), d.source_start_line, d.source_end_line),
                            (Some(f), Some(s), Some(e)) if slices.slices.iter().any(|sl| sl.path == f && sl.start_line <= s && sl.end_line >= e)
                        )
                    });
                    if covered && let Some(d) = resp.diagnostic_snapshot.as_mut() {
                        d.source_slice.clear();
                        text = redact_secrets_keep_lines(&render_verify_mcp_text(&resp)).0;
                        fit_verify_text(&mut text, Some(&resp), cap);
                    }
                    let delivered = append_slices_within_cap(&mut text, &slices.slices, cap, "");
                    slices.confirm(&delivered).await;
                }
                Ok((text, !resp.passed))
            }
            "olem_impact" => {
                let mut req: ImpactRequest = serde_json::from_value(args_val).map_err(invalid)?;
                req.worktree_root = Some(effective_root.to_owned());
                let req_f = req.clone();
                let mut resp = match self
                    .backend
                    .request(effective_root.to_owned(), DaemonRequest::Impact(req))
                    .await?
                {
                    DaemonResponse::Impact(response) => *response,
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                };
                let cap = host_cap.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                if let Some(query) = &req_f.calls {
                    return Ok((
                        redact_secrets_keep_lines(&resp.call_json(cap, query)?).0,
                        false,
                    ));
                }
                let base = render_impact_u_shaped_capped_with_delivered(&resp, cap);
                let rem = cap.saturating_sub(base.0.len() + 480);
                if rem < MIN_FOLLOWUP_BYTES {
                    return Ok((redact_secrets_keep_lines(&base.0).0, false));
                }
                let requests = impact_followup_slice_requests(effective_root, &req_f, &resp);
                let mut fetched = self
                    .read_followup_slice_requests(effective_root, requests, rem, context.reads)
                    .await;
                let original = resp.caller_slices.len();
                let mut used = 0usize;
                resp.caller_slices
                    .extend(fetched.slices.drain(..).take_while(|sl| {
                        used += slice_section_len(sl) + 2;
                        used <= rem
                    }));
                let (rendered_impact, delivered) = if resp.caller_slices.len() == original {
                    base
                } else {
                    render_impact_u_shaped_capped_with_delivered(&resp, cap)
                };
                fetched.confirm(&delivered).await;
                Ok((redact_secrets_keep_lines(&rendered_impact).0, false))
            }
            "olem_code_mode" => {
                let mut req: CodeModeRequest = serde_json::from_value(args_val).map_err(invalid)?;
                req.previous_revisions = if let Some(revisions) = &self.revisions {
                    revisions
                        .lock()
                        .iter()
                        .filter(|entry| entry.root == effective_root)
                        .map(|entry| entry.view.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                let user_max_bytes = req.max_output_bytes;
                req.host_envelope_cap = host_cap;
                if user_max_bytes.is_none_or(|u| u <= olem_sandbox::worker::MAX_OUTPUT_BYTES) {
                    let base_gen = user_max_bytes.unwrap_or(olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES);
                    req.max_output_bytes = Some(match host_cap {
                        Some(h) => base_gen.min(h),
                        None => base_gen,
                    });
                }
                req.worktree_root = Some(effective_root.to_owned());
                let mut resp = match self
                    .backend
                    .request(effective_root.to_owned(), DaemonRequest::CodeMode(req))
                    .await?
                {
                    DaemonResponse::CodeMode { result: response } => response,
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                };
                let pending = std::mem::take(&mut resp.revisions);
                let (json, is_err, matched) = serialize_code_mode_bounded_with_revisions(
                    resp,
                    user_max_bytes,
                    host_cap,
                    pending,
                )?;
                if let Some(revisions) = &self.revisions
                    && !matched.is_empty()
                {
                    let mut history = revisions.lock();
                    for view in matched {
                        history
                            .retain(|entry| entry.root != effective_root || entry.view.retain);
                        if history.len() == olem_proto::REVISION_HISTORY_LIMIT {
                            history.remove(0);
                        }
                        history.push(SessionRevision {
                            root: effective_root.to_owned(),
                            view,
                        });
                    }
                }
                Ok((json, is_err))
            }
            "olem_exec" => {
                let mut req: ExecRequest = serde_json::from_value(args_val).map_err(invalid)?;
                req.worktree_root = Some(effective_root.to_owned());
                req.host_envelope_cap = host_cap;
                if req.client_env.is_empty() {
                    req.client_env = olem_proto::capture_client_toolchain_env();
                }
                let response = match self
                    .backend
                    .request(effective_root.to_owned(), DaemonRequest::Exec(req))
                    .await?
                {
                    DaemonResponse::Exec(response) => response,
                    other => anyhow::bail!("unexpected daemon response: {other:?}"),
                };
                let report = response.report;
                let cap = host_cap.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                let mut text = redact_secrets_keep_lines(&render_exec_mcp_text(&report)).0;
                fit_exec_text(&mut text, Some(&report), cap);
                // A command's non-zero exit is a structured result. Keep the MCP
                // call successful so clients can inspect the exec FAILED text.
                Ok((text, false))
            }
            other => anyhow::bail!("[E_UNKNOWN_TOOL] unknown tool '{other}'"),
        }
    }

    pub fn base_instructions(&self) -> &'static str {
        match self.mode {
            OlemMode::Lite => {
                "Olem (lite): olem_explore (lexical is literal, regex for | and .*, ?fresh forces a reread), olem_apply (repeat the file rev on every line-range edit), olem_verify (isolated snapshot, no write-back or local fallback, rules:true runs trusted olem.verify.json checks including requires_files). Use explore git for diff --check, separate from git_ref."
            }
            OlemMode::Full => {
                "Olem: olem_explore (lexical is literal, regex for | and .*, ?fresh forces a reread), olem_apply (repeat the file rev on every line-range edit), olem_verify (isolated snapshot, no write-back or local fallback, rules:true runs trusted olem.verify.json checks including requires_files), olem_impact, olem_code_mode (sync TS, String.raw for regex, olem.read, callers/callees, callChain/callPath, tests/changes), olem_exec (command:string[], workdir:string). Use explore git for diff --check, separate from git_ref."
            }
        }
    }

    pub fn build_instructions(&self) -> String {
        let mut instructions = format!("{}\n{EXPLORE_QUERY_HINT}", self.base_instructions());
        if self.workflow_rules != crate::RulePolicy::Off {
            instructions.push('\n');
            instructions.push_str(&crate::installer::workflow(
                self.host.as_str(),
                self.mode,
                self.workflow_rules,
                self.is_dynamic(),
            ));
        }
        if self.host == HostKind::Dsh {
            let repo = olem_proto::discover_repo_fast(self.bound_root());
            match crate::installer::effective_installation(&repo.worktree_root, "dsh") {
                Ok(Some((state, _))) if state.policy.rules != crate::RulePolicy::Off => {
                    instructions.push('\n');
                    instructions.push_str(&crate::installer::workflow(
                        "dsh",
                        self.mode,
                        state.policy.rules,
                        self.is_dynamic(),
                    ));
                }
                Err(e) => eprintln!("[olem] cannot read DSH policy: {e:#}"),
                _ => {}
            }
            let allow_l0 = !self.is_dynamic()
                || repo.is_git_repo
                || olem_proto::has_any_vcs_marker(&repo.worktree_root)
                || !olem_proto::discover_container_topology(&repo.worktree_root)
                    .subrepos
                    .is_empty();
            if allow_l0 {
                let l0 = olem_graph::build_l0_map_fast(
                    &repo.worktree_root,
                    olem_graph::map::DEFAULT_L0_MAX_BYTES,
                    6,
                );
                if l0.total_files > 0 && !l0.rendered.trim().is_empty() {
                    instructions.push_str("\n\n");
                    instructions.push_str(&l0.rendered);
                    if let Some(red) =
                        format_redacted_paths_section(&l0.redacted_paths, Some(&repo.worktree_root))
                    {
                        instructions.push('\n');
                        instructions.push_str(&red);
                    }
                }
            }
        }
        instructions
    }

    async fn pending_l0(
        &self,
        root: PathBuf,
        compact_if_clean: bool,
        owner: Option<String>,
    ) -> Option<String> {
        let (ref_ts, dynamic) = (self.started_at_secs, self.is_dynamic());
        let host = self.host;
        tokio::task::spawn_blocking(move || {
            let repo = olem_proto::discover_repo_fast(&root);
            let session = owner.map(|id| Session::new(&repo, host.as_str(), &id));
            let delivered = session.is_some_and(|session| match session.delivered_since(ref_ts) {
                Ok(delivered) => delivered,
                Err(err) => {
                    eprintln!("[olem] cannot check map delivery: {err:#}");
                    false
                }
            });
            let allow_dynamic_l0 = repo.is_git_repo
                || olem_proto::has_any_vcs_marker(&repo.worktree_root)
                || !olem_proto::discover_container_topology(&repo.worktree_root)
                    .subrepos
                    .is_empty();
            if delivered || (dynamic && !allow_dynamic_l0) {
                return None;
            }
            let l0 = olem_graph::build_l0_map_fast(&repo.worktree_root, 760, 6);
            if l0.total_files == 0 || l0.rendered.trim().is_empty() {
                return None;
            }
            if compact_if_clean && l0.redacted_paths.is_empty() {
                return Some(
                    l0.rendered
                        .lines()
                        .next()
                        .unwrap_or(&l0.rendered)
                        .to_string(),
                );
            }
            let mut rendered = l0.rendered;
            if let Some(red) =
                format_redacted_paths_section(&l0.redacted_paths, Some(&repo.worktree_root))
            {
                rendered.push('\n');
                rendered.push_str(&red);
            }
            Some(rendered)
        })
        .await
        .ok()
        .flatten()
    }

    pub async fn handle_tool_call(&self, name: &str, raw_args_obj: JsonObject) -> McpCallOutcome {
        self.call_tool(name, raw_args_obj, Some(&Value::Null), None)
            .await
    }

    pub(crate) async fn call_tool(
        &self,
        name: &str,
        args: JsonObject,
        meta: Option<&Value>,
        request_id: Option<&Value>,
    ) -> McpCallOutcome {
        let _guard = self.acquire_in_flight();
        if self.mode == OlemMode::Lite && matches!(name, "olem_impact" | "olem_code_mode") {
            return McpCallOutcome::InvalidParams(format!(
                "tool '{name}' is disabled in lite mode; enable full mode"
            ));
        }
        if !self.tools.iter().any(|tool| tool.name == name) {
            return McpCallOutcome::InvalidParams(format!("unknown tool '{name}'"));
        }
        let (effective_root, args_val) = match self.prepare_call(name, args).await {
            Ok(v) => v,
            Err(err) => {
                let message = err.to_string();
                if let Some(id) = request_id {
                    olem_proto::log_daemon_event(
                        "warn",
                        "mcp_request_rejected",
                        &validation_detail(name, id, self.bound_root(), &message),
                    );
                }
                return McpCallOutcome::ToolError(redact_secrets(&message).0);
            }
        };
        let identity = self.call_identity(meta.unwrap_or(&Value::Null));
        let reads_snapshot = args_val.get("git_ref").is_some_and(Value::is_string)
            || args_val.get("svn_rev").is_some_and(|v| !v.is_null())
            || args_val
                .get("queries")
                .and_then(Value::as_array)
                .is_some_and(|queries| {
                    queries.iter().any(|q| {
                        q.get("args")
                            .and_then(Value::as_str)
                            .and_then(olem_graph::search::git_show_file)
                            .is_some()
                    })
                });
        match Box::pin(self.dispatch_tool_text(name, &effective_root, args_val, &identity)).await {
            Ok((mut text, is_err)) => {
                let can_attach_l0 =
                    !reads_snapshot && meta.is_some() && (!is_err || name == "olem_verify");
                let compact_l0 = name == "olem_explore"
                    && !is_err
                    && !text.contains("total=0]")
                    && !text.contains("=== Files ")
                    && (text.contains("=== Matches ")
                        || text.contains("=== Slice ")
                        || text.contains("=== Outline "));
                if can_attach_l0
                    && matches!(self.host, HostKind::Codex | HostKind::Pi)
                    && matches!(name, "olem_explore" | "olem_verify")
                    && {
                        let key = (effective_root.clone(), identity.clone());
                        let mut seen = self.l0_checked_roots.lock();
                        if seen.len() >= 64 && !seen.contains(&key) {
                            seen.clear();
                        }
                        seen.insert(key)
                    }
                    && let Some(l0) = self
                        .pending_l0(effective_root, compact_l0, identity.id)
                        .await
                    && text.len() + 2 + l0.len()
                        <= self
                            .host
                            .total_inline_cap_bytes()
                            .unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES)
                {
                    text.push_str("\n\n");
                    text.push_str(&l0);
                }
                if is_err {
                    McpCallOutcome::ToolError(text)
                } else {
                    McpCallOutcome::Ok(text)
                }
            }
            Err(err) => {
                McpCallOutcome::ToolError(redact_secrets(&olem_proto::format_concise_error(&err)).0)
            }
        }
    }
}

async fn serve_with_binary_watcher(
    mut srv: Arc<OlemMcpServer>,
    exe_watch: Option<PathBuf>,
) -> Result<()> {
    let server = Arc::make_mut(&mut srv);
    server.host_id = host_session_id(server.host);
    if server.host == HostKind::Pi && server.host_id.is_none() {
        eprintln!(
            "[olem] no Pi session ID, disabling cross-call source omission and progress recovery"
        );
    }
    let initial_sig = exe_watch.as_deref().and_then(BinarySignature::from_path);
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let watcher = exe_watch.zip(initial_sig).map(|(path, sig)| {
        let (in_flight, flag, notify) = (
            srv.in_flight_handle(),
            Arc::clone(&shutdown_flag),
            Arc::clone(&shutdown_notify),
        );
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            interval.tick().await;
            loop {
                interval.tick().await;
                if in_flight.load(Ordering::Acquire) == 0 && has_binary_changed(&path, sig) {
                    flag.store(true, Ordering::Release);
                    notify.notify_one();
                    break;
                }
            }
        })
    });
    let res = serve_stdio_jsonrpc(srv, shutdown_flag, shutdown_notify).await;
    if let Some(h) = watcher {
        h.abort();
    }
    res
}

async fn open_direct_engine(root: PathBuf) -> Result<OlemEngine> {
    tokio::task::spawn_blocking(move || {
        let engine = OlemEngine::open(root)?;
        crate::session::gc_if_due(&engine.repo);
        Ok(engine)
    })
    .await?
}

pub async fn run_stdio_mcp_with_options(
    root: &Path,
    direct: bool,
    olem_bin: Option<&Path>,
    mode: OlemMode,
    host: HostKind,
) -> Result<()> {
    anyhow::ensure!(
        !global_only_host(host),
        "--host {} requires --global",
        host.as_str()
    );
    let repo = olem_proto::discover_repo(root);
    let exe_watch = olem_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok());

    if !direct && let Some(ref bin) = exe_watch {
        match DaemonClient::ensure_running(bin, &repo.worktree_root, &repo.socket_path()).await {
            Ok(()) => {
                let session_id = next_mcp_session_id();
                let client_pid = Some(std::process::id());
                if let Err(err) = DaemonClient::send(
                    &repo.socket_path(),
                    &DaemonRequest::AttachSession {
                        session_id: session_id.clone(),
                        worktree_root: repo.worktree_root.clone(),
                        client_pid,
                    },
                )
                .await
                {
                    olem_proto::log_daemon_event(
                        "warn",
                        "mcp_attach_session_failed",
                        &format!(
                            "worktree={} error={}",
                            repo.worktree_root.display(),
                            olem_proto::format_concise_error(&err)
                        ),
                    );
                }
                let srv = Arc::new(OlemMcpServer::via_daemon_managed(
                    repo.worktree_root.clone(),
                    repo.socket_path(),
                    Some(bin.clone()),
                    session_id.clone(),
                    client_pid,
                    mode,
                    host,
                ));
                let res = serve_with_binary_watcher(srv, exe_watch).await;
                if let Err(err) = DaemonClient::send(
                    &repo.socket_path(),
                    &DaemonRequest::DetachSession { session_id },
                )
                .await
                {
                    olem_proto::log_daemon_event(
                        "warn",
                        "mcp_detach_session_failed",
                        &format!(
                            "worktree={} error={}",
                            repo.worktree_root.display(),
                            olem_proto::format_concise_error(&err)
                        ),
                    );
                }
                return res;
            }
            Err(err) => {
                olem_proto::log_daemon_event(
                    "warn",
                    "mcp_daemon_fallback_direct",
                    &format!(
                        "worktree={} error={}",
                        repo.worktree_root.display(),
                        olem_proto::format_concise_error(&err)
                    ),
                );
                eprintln!(
                    "[olem] daemon unavailable for {}, falling back to direct mode: {}",
                    repo.worktree_root.display(),
                    olem_proto::format_concise_error(&err)
                );
            }
        }
    }

    if mode != OlemMode::Lite {
        olem_sandbox::spawn_worker_warmup_background();
    }
    let server = Arc::new(OlemMcpServer::direct_with_options(
        open_direct_engine(repo.worktree_root).await?,
        mode,
        host,
    ));
    serve_with_binary_watcher(server, exe_watch).await
}

/// Global clients without a SessionStart hook can request workflow guidance at initialize.
pub async fn run_stdio_mcp_global_with_rules(
    default_root: &Path,
    explicit_default_root: bool,
    direct: bool,
    olem_bin: Option<&Path>,
    mode: OlemMode,
    host: HostKind,
    rules: Option<crate::RulePolicy>,
) -> Result<()> {
    anyhow::ensure!(
        rules.is_none() || matches!(host, HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder),
        "mcp --rules requires --host codebuddy, kimi or qoder"
    );
    let exe_watch = olem_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok());
    let daemon_bin = (!direct).then(|| exe_watch.clone()).flatten();
    // Only warm up a local worker when this MCP process executes Code Mode in-process;
    // daemon-backed global routers delegate execution (and warmup) to per-workspace daemons.
    if daemon_bin.is_none() && mode != OlemMode::Lite {
        olem_sandbox::spawn_worker_warmup_background();
    }
    let mut server = OlemMcpServer::via_dynamic_daemon(
        default_root.to_path_buf(),
        daemon_bin,
        next_mcp_session_id(),
        Some(std::process::id()),
        mode,
        host,
    )
    .with_explicit_default_root(explicit_default_root);
    server.workflow_rules = rules.unwrap_or(crate::RulePolicy::Off);
    let srv = Arc::new(server);
    let router_ref = match &srv.backend {
        ExecutionBackend::DynamicDaemon(r) => Some(r.clone()),
        _ => None,
    };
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
    let res = serve_with_binary_watcher(srv, exe_watch).await;
    if let Some(h) = reaper {
        h.abort();
        let _ = h.await;
    }
    if let Some(router) = router_ref {
        router.shutdown().await;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_project::write_file;
    use tempfile::tempdir;

    const TEST_PY_BIN: &str = if cfg!(windows) { "python" } else { "python3" };

    fn assert_arrays_have_items(v: &Value, path: &str) {
        match v {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("array") {
                    assert!(
                        map.contains_key("items"),
                        "array schema missing items at {path}"
                    );
                }
                for (k, child) in map {
                    assert_arrays_have_items(child, &format!("{path}.{k}"));
                }
            }
            Value::Array(arr) => {
                for (i, child) in arr.iter().enumerate() {
                    assert_arrays_have_items(child, &format!("{path}[{i}]"));
                }
            }
            _ => {}
        }
    }

    #[test]
    fn schemas_are_complete_nested_and_under_budget() {
        for (sidecar, dynamic_root) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let tools = tool_definitions_with_options(OlemMode::Full, sidecar, dynamic_root);
            assert_eq!(tools.len(), 6);
            let serialized = serde_json::to_string(&tools).unwrap();
            assert!(
                serialized.len() <= MAX_TOOL_SCHEMA_BYTES,
                "6-tool schema (sidecar={sidecar}, dynamic={dynamic_root}) must be <= {MAX_TOOL_SCHEMA_BYTES} bytes, got {}",
                serialized.len()
            );
            assert!(!serialized.contains("read_slices"));
            let explore = tools.iter().find(|t| t.name == "olem_explore").unwrap();
            assert_eq!(explore.description, EXPLORE_DESCRIPTION);
            let props = &explore.input_schema["properties"];
            assert_eq!(props["git_ref"]["type"], "string");
            assert_eq!(props["svn_rev"]["type"], "string");
            let fields = &props["queries"]["items"]["properties"];
            assert_eq!(fields["path"]["type"], "string");
            assert_eq!(
                fields["paths"],
                json!({"type":"array","items":{"type":"string"}})
            );
            for (name, ty) in [
                ("spill_id", "string"),
                ("query", "string"),
                ("offset", "integer"),
                ("limit", "integer"),
            ] {
                assert_eq!(fields[name]["type"], ty);
                assert!(props.get(name).is_none());
            }
            for t in &tools {
                assert_eq!(
                    t.annotations,
                    (t.name == "olem_explore").then(|| json!({"readOnlyHint": true}))
                );
                assert_arrays_have_items(&t.input_schema, &t.name);
                let has_cwd = t.input_schema["properties"].get("cwd").is_some();
                assert_eq!(has_cwd, dynamic_root, "tool {} cwd schema mismatch", t.name);
            }
            let apply = tools.iter().find(|t| t.name == "olem_apply").unwrap();
            let verify = tools.iter().find(|t| t.name == "olem_verify").unwrap();
            assert!(apply.description.contains("rev"));
            assert!(verify.description.contains("mutation tests"));
            assert_eq!(fields["case_sensitive"]["type"], "boolean");
            assert_eq!(fields["word"]["type"], "boolean");
            assert_eq!(fields["lang"]["type"], "string");
            assert_eq!(
                fields["output_mode"]["enum"],
                json!(["content", "files_with_matches", "count"])
            );
            let cm = tools.iter().find(|t| t.name == "olem_code_mode").unwrap();
            assert_eq!(cm.description, "TS SDK");
            assert_eq!(cm.input_schema["properties"]["max_output_bytes"]["type"], "integer");
        }
    }

    #[test]
    fn tools_list_keeps_query_signatures_and_only_compacts_blocks_when_needed() {
        let regular = tool_definitions_for_mode(OlemMode::Lite);
        let block_path = "/properties/edits/items/properties/blocks/items";
        let regular_apply = regular.iter().find(|t| t.name == "olem_apply").unwrap();
        let block = regular_apply.input_schema.pointer(block_path).unwrap();
        assert_eq!(block["required"], json!(["replacement"]));
        let fields = block["properties"].as_object().unwrap();
        for (key, ty) in [
            ("target", "string"),
            ("replacement", "string"),
            ("start_line", "integer"),
            ("end_line", "integer"),
            ("replace_all", "boolean"),
        ] {
            assert_eq!(fields[key]["type"], ty);
        }
        for mode in [OlemMode::Lite, OlemMode::Full] {
            for (sidecar, global) in [(false, false), (true, false), (false, true), (true, true)] {
                let mut tools = tool_definitions_with_options(mode, sidecar, global);
                let bytes = serde_json::to_vec(&tools).unwrap().len();
                assert!(bytes <= MAX_TOOL_SCHEMA_BYTES, "schema bytes {bytes}");
                let explore = tools.iter().find(|t| t.name == "olem_explore").unwrap();
                assert_eq!(explore.description, EXPLORE_DESCRIPTION);
                let apply = tools.iter_mut().find(|t| t.name == "olem_apply").unwrap();
                let item = apply.input_schema.pointer_mut(block_path).unwrap();
                assert_eq!(item["type"], "object");
                let typed = match (mode, global, sidecar) {
                    (OlemMode::Lite, _, _) | (_, false, _) => 5,
                    (_, true, false) => 3,
                    (_, true, true) => 0,
                };
                assert_eq!(
                    item["properties"].as_object().map_or(0, JsonObject::len),
                    typed
                );
                for (key, ty) in fields {
                    if let Some(declared) = item["properties"].get(key) {
                        assert_eq!(declared, ty, "{key}");
                    } else {
                        assert!(apply.description.contains(key), "missing {key}");
                    }
                }
                assert!(apply.description.contains("rev"));
            }
        }
    }

    fn prep_explore(v: Value) -> Result<olem_proto::ExploreRequest> {
        let mut args = call_args(json!({ "queries": [v] }));
        validate_and_prepare_mcp_args("olem_explore", &mut args)?;
        Ok(serde_json::from_value(Value::Object(args))?)
    }

    #[test]
    fn explore_guide_matches_query_schema_and_validation() {
        let hint_bytes = serde_json::to_vec(EXPLORE_QUERY_HINT).unwrap().len();
        assert!(hint_bytes <= 90, "startup hint uses {hint_bytes} bytes");
        let tools = tool_definitions_for_mode(OlemMode::Lite);
        let explore = tools.iter().find(|t| t.name == "olem_explore").unwrap();
        assert_eq!(explore.description, EXPLORE_DESCRIPTION);
        let fields = &explore.input_schema["properties"]["queries"]["items"]["properties"];
        for (key, mut sample) in [
            ("kind", json!({"kind": "lexical", "pattern": "x"})),
            ("pattern", json!({"kind": "lexical", "pattern": "x"})),
            (
                "path",
                json!({"kind": "lexical", "pattern": "x", "path": "src"}),
            ),
            (
                "glob",
                json!({"kind": "lexical", "pattern": "x", "glob": "*.rs"}),
            ),
            (
                "case_sensitive",
                json!({"kind": "lexical", "pattern": "x", "case_sensitive": true}),
            ),
            (
                "word",
                json!({"kind": "regex", "pattern": "x", "word": true}),
            ),
            (
                "output_mode",
                json!({"kind": "lexical", "pattern": "x", "output_mode": "count"}),
            ),
            ("lang", json!({"kind": "ast", "pattern": "fn $A()", "lang": "rust"})),
            ("args", json!({"kind": "git", "args": "status --short"})),
            (
                "paths",
                json!({"kind": "outline", "paths": ["src/lib.rs"]}),
            ),
            ("spill_id", json!({"kind": "spill", "spill_id": "spill-1"})),
            (
                "query",
                json!({"kind": "spill", "spill_id": "spill-1", "query": "x"}),
            ),
            (
                "offset",
                json!({"kind": "spill", "spill_id": "spill-1", "offset": 0}),
            ),
            (
                "limit",
                json!({"kind": "spill", "spill_id": "spill-1", "limit": 5}),
            ),
            (
                "max_results",
                json!({"kind": "lexical", "pattern": "x", "max_results": 10}),
            ),
        ] {
            assert!(fields.get(key).is_some(), "schema missing {key}");
            prep_explore(std::mem::take(&mut sample))
                .unwrap_or_else(|err| panic!("declared query field {key} rejected: {err}"));
        }
        let declared = fields.as_object().unwrap().len();
        assert_eq!(
            declared, 15,
            "unexpected extra undeclared-kind fields: {fields}"
        );
        let kinds = fields["kind"]["enum"].as_array().unwrap();
        for kind in kinds.iter().filter_map(Value::as_str) {
            let query = match kind {
                "lexical" | "regex" | "ast" => json!({"kind":kind,"pattern":"example"}),
                "files" => json!({"kind":"files"}),
                "git" | "svn" => json!({"kind":kind,"args":"log -- f"}),
                "outline" => json!({"kind":"outline","paths":["src/lib.rs"]}),
                "spill" => json!({"kind":"spill","spill_id":"spill-test"}),
                _ => continue,
            };
            prep_explore(query).unwrap_or_else(|err| panic!("{kind}: {err}"));
        }
        let err = prep_explore(json!({"kind":"lexical","unknown":true}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field 'unknown'"), "{err}");
    }

    #[test]
    fn mcp_tool_schema_and_validator_contracts_for_core_fields() {
        let tools = tool_definitions_with_options(OlemMode::Full, false, false);
        let schema = |name: &str| {
            &tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap()
                .input_schema["properties"]
        };

        let explore_fields = schema("olem_explore");
        for (field, ty) in [
            ("kind", "string"),
            ("pattern", "string"),
            ("path", "string"),
            ("glob", "string"),
            ("args", "string"),
            ("spill_id", "string"),
            ("query", "string"),
            ("offset", "integer"),
            ("limit", "integer"),
            ("max_results", "integer"),
        ] {
            assert_eq!(
                explore_fields["queries"]["items"]["properties"][field]["type"], ty,
                "missing or mistyped olem_explore query field {field}"
            );
        }
        assert_eq!(
            explore_fields["queries"]["items"]["properties"]["paths"],
            json!({"type":"array","items":{"type":"string"}})
        );

        for query in [
            json!({"kind":"lexical","query":"needle","file":"src"}),
            json!({"kind":"regex","pattern":"needle","dir":"src"}),
            json!({"kind":"ast","query":"fn $N()","language":"rust"}),
            json!({"kind":"files","limit":3,"file":"src"}),
            json!({"kind":"git","command":"status --short"}),
            json!({"kind":"outline","path":"src/lib.rs"}),
            json!({"kind":"spill","id":"spill-1","pattern":"err","max_results":3}),
        ] {
            prep_explore(query).expect("compatibility alias must remain accepted");
        }

        let verify_fields = schema("olem_verify");
        assert_eq!(verify_fields["allow_network"]["enum"], json!([false]));
        let mut allow_network = call_args(json!({"allow_network":false}));
        validate_and_prepare_mcp_args("olem_verify", &mut allow_network).unwrap();
        assert_eq!(allow_network["allow_network"], false);
        for value in [json!(true), json!("false"), json!(1)] {
            let mut args = call_args(json!({"allow_network":value}));
            assert!(
                validate_and_prepare_mcp_args("olem_verify", &mut args)
                    .unwrap_err()
                    .to_string()
                    .contains("allow_network")
            );
        }

        let impact_fields = schema("olem_impact");
        assert_eq!(impact_fields["calls"]["type"], "object");
        let mut calls = call_args(json!({
            "symbols":["run"],
            "calls":{"direction":"callers","depth":2}
        }));
        validate_and_prepare_mcp_args("olem_impact", &mut calls).unwrap();
        let request: ImpactRequest = serde_json::from_value(Value::Object(calls)).unwrap();
        request.validate_calls().unwrap();
        for value in [json!([]), json!("callers"), json!(true)] {
            let mut args = call_args(json!({"symbols":["run"],"calls":value}));
            assert!(
                validate_and_prepare_mcp_args("olem_impact", &mut args)
                    .unwrap_err()
                    .to_string()
                    .contains("E_INVALID_TYPE")
            );
        }

        let code_mode_fields = schema("olem_code_mode");
        assert_eq!(code_mode_fields["code"]["type"], "string");
        let mut code = call_args(json!({
            "script":"return 1;",
            "max_output_tokens":500
        }));
        validate_and_prepare_mcp_args("olem_code_mode", &mut code).unwrap();
        let request: CodeModeRequest = serde_json::from_value(Value::Object(code)).unwrap();
        assert_eq!(request.code, "return 1;");
        assert_eq!(request.max_output_bytes, Some(2_000));
    }

    #[test]
    fn embedded_reads_preserve_query_indices_in_errors() {
        let mut args = call_args(json!({"queries":[
            {"kind":"read", "path":"src/lib.rs"},
            {"kind":"regex", "pattern":"ok"},
            {"kind":"outline", "paths":["src/lib.rs", " "]}
        ]}));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut args)
            .unwrap_err()
            .to_string();
        assert!(err.contains("queries[2].paths[1]"), "{err}");
    }

    #[test]
    fn explore_unknown_fields_show_where_to_put_each_argument() {
        for (input, expected) in [
            (
                json!({"queries":[{"kind":"regex","pattern":"foo"}],"max_results":10}),
                r#""path":"src","max_results":10}"#,
            ),
            (json!({"symbols":["my_fn"]}), r#""pattern":"my_fn""#),
            (
                json!({"queries":[{"kind":"regex","pattern":"foo","start_line":1}]}),
                "read_files",
            ),
            (
                json!({"queries":[{"kind":"outline","paths":["a.rs"],"pattern":"foo"}]}),
                "Separate the outline and search",
            ),
        ] {
            let err = validate_and_prepare_mcp_args("olem_explore", &mut call_args(input))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("E_UNKNOWN_FIELD") && err.contains(expected),
                "{err}"
            );
        }
    }

    #[test]
    fn git_path_errors_show_a_valid_scoped_query() {
        for (field, value) in [
            ("path", json!("src/lib.rs")),
            ("paths", json!(["src/lib.rs"])),
        ] {
            let mut args = call_args(json!({
                "read_files": ["README.md"],
                "queries": [{"kind":"git", "args":"diff", (field):value}]
            }));
            let err = validate_and_prepare_mcp_args("olem_explore", &mut args)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!(
                    "[E_UNKNOWN_FIELD] unknown field '{field}' in queries[0] (git)"
                )) && err.contains("in 'args' after '--'"),
                "{err}"
            );
            let (_, example) = err.split_once("\nExample: ").unwrap();
            args.get_mut("queries").unwrap()[0] = serde_json::from_str(example).unwrap();
            validate_and_prepare_mcp_args("olem_explore", &mut args).unwrap();
            assert_eq!(args["queries"][0]["args"], "diff -- src/lib.rs");
            assert_eq!(args["read_files"], json!(["README.md"]));
        }
    }

    #[test]
    fn text_block_aliases_are_normalized_before_validation_and_line_expansion() {
        let mut args = call_args(json!({"edits":[{
            "path":"a.rs", "rev":"abc123", "blocks":[
                {"old_string":"one", "new_string":"two", "replace_all":true},
                {"start_line":1, "end_line":2, "new_text":"header"},
                {"old_text":"three", "new_text":"", "start_line":3},
                {"target":"four", "old_string":"four", "new_string":"five"}
            ]
        }]}));
        validate_and_prepare_mcp_args("olem_apply", &mut args).unwrap();
        assert_eq!(args["edits"][0]["replacement"], "header");
        assert_eq!(
            args["edits"][1]["blocks"],
            json!([
                {"target":"one", "replacement":"two", "replace_all":true},
                {"target":"three", "replacement":"", "start_line":3},
                {"target":"four", "replacement":"five"}
            ])
        );
        let req: ApplyRequest = serde_json::from_value(Value::Object(args)).unwrap();
        assert_eq!(req.edits.len(), 2);
    }

    #[test]
    fn text_blocks_reject_unknown_fields_and_conflicting_aliases() {
        for extra in [
            json!({"old_text":"other"}),
            json!({"new_string":"other"}),
            json!({"new_text":"other"}),
            json!({"content":"other"}),
            json!({"typo":true}),
        ] {
            let mut block = call_args(json!({"target":"before", "replacement":"after"}));
            block.extend(call_args(extra));
            let mut args = call_args(json!({"edits":[{"path":"a.rs", "blocks":[block]}]}));
            let error = validate_and_prepare_mcp_args("olem_apply", &mut args).unwrap_err();
            assert!(error.to_string().contains("edits[0].blocks[0]"), "{error}");
        }
    }

    #[test]
    fn line_blocks_reject_conflicting_revisions_and_replacements_before_expansion() {
        for conflict in [json!({"hash":"bbb222"}), json!({"new_text":"other"})] {
            let mut block = call_args(json!({
                "start_line":1,"end_line":2,"rev":"aaa111","replacement":"new"
            }));
            block.extend(call_args(conflict));
            let mut args = call_args(json!({"edits":[{"path":"file.rs","blocks":[
                {"target":"old","replacement":"new"}, block
            ]}]}));
            let err = validate_and_prepare_mcp_args("olem_apply", &mut args)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("edits[0].blocks[1]") && err.contains("conflicting"),
                "{err}"
            );
        }
    }

    #[test]
    fn line_expansion_reports_the_original_edit_and_block_indices() {
        let line = json!({"start_line":1, "end_line":2, "replacement":"new"});
        let group = json!({"path":"a.rs", "rev":"abc123", "blocks":[line, line]});
        let incomplete = json!({"target":"old"});
        for (edits, field) in [
            (
                json!([group, {"path":"b.rs", "blocks":[incomplete]}]),
                "edits[1].blocks[0]",
            ),
            (
                json!([{"path":"a.rs", "rev":"abc123", "blocks":[line, incomplete]}]),
                "edits[0].blocks[1]",
            ),
        ] {
            let mut args = call_args(json!({"edits": edits}));
            let err = validate_and_prepare_mcp_args("olem_apply", &mut args)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(field) && err.contains("E_MISSING_BLOCK_REPLACEMENT"),
                "{err}"
            );
        }
    }

    #[test]
    fn batch_queries_and_edit_conflicts_identify_the_failing_item() {
        let mut batch = call_args(json!({"queries":[
            {"kind":"regex","pattern":"const |DEFAULT_|foo","path":"pkg"},
            {"kind":"lexical","pattern":"bar","path":"lib"},
            {"kind":"git"}
        ]}));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut batch)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("queries[2]") && err.contains(r#""args":"status --short""#),
            "{err}"
        );
        batch.get_mut("queries").unwrap()[2]["args"] = json!("status --short");
        validate_and_prepare_mcp_args("olem_explore", &mut batch).unwrap();
        let req: olem_proto::ExploreRequest = serde_json::from_value(Value::Object(batch)).unwrap();
        assert_eq!(req.queries.len(), 3);

        let mut edits = call_args(json!({"edits":[
            {"path":"a.rs","target":"x","replacement":"y","start_line":1,"end_line":5},
            {"path":"b.rs","rev":"084667","target":"old","blocks":[{"target":"old","replacement":"new"}]}
        ]}));
        let err = validate_and_prepare_mcp_args("olem_apply", &mut edits)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("edits[1]") && err.contains("'target' and 'blocks'"),
            "{err}"
        );
        edits.get_mut("edits").unwrap()[1]
            .as_object_mut()
            .unwrap()
            .remove("target");
        validate_and_prepare_mcp_args("olem_apply", &mut edits).unwrap();
    }

    #[test]
    fn explore_query_arguments_are_normalized() {
        use olem_proto::ExploreQuery as Q;
        let one = |v: Value| prep_explore(v).unwrap().queries.remove(0);
        assert!(
            matches!(one(json!({"kind":"lexical","query":"dispatch_apply"})), Q::Lexical { pattern, .. } if pattern == "dispatch_apply")
        );
        assert!(matches!(one(json!({"query":"ping"})), Q::Lexical { .. }));
        assert!(
            matches!(one(json!({"kind":"files","path":"crates/x"})), Q::Files { pattern, path, .. } if pattern == "*" && path.as_deref() == Some("crates/x"))
        );
        assert!(
            matches!(one(json!({"kind":"regex","pattern":"const ","paths":["crates/x/src"]})), Q::Regex { path, .. } if path.as_deref() == Some("crates/x/src"))
        );
        assert!(
            matches!(one(json!({"kind":"ast","args":"foo","pattern":"foo($$$A)","max_results":20})), Q::Ast { pattern, .. } if pattern == "foo($$$A)")
        );
        assert!(
            matches!(one(json!({"kind":"git","query":"status"})), Q::Git { args } if args == "status")
        );
        assert!(
            matches!(one(json!({"kind":"outline","path":"a.rs"})), Q::Outline { paths } if paths == ["a.rs"])
        );
        assert!(matches!(
            one(json!({"kind":"spill","spill_id":"s","query":"err","offset":1,"limit":2})),
            Q::Spill { spill_id, query, offset: Some(1), limit: Some(2) }
                if spill_id == "s" && query.as_deref() == Some("err")
        ));
        assert!(matches!(
            one(json!({"kind":"spill","spill_id":"s","pattern":"err","max_results":3})),
            Q::Spill { query, limit, .. } if query.as_deref() == Some("err") && limit == Some(3)
        ));
        assert!(matches!(
            one(json!({"kind":"spill","spill_id":"s","pattern":"err","query":"err","max_results":3,"limit":3})),
            Q::Spill { query, limit, .. } if query.as_deref() == Some("err") && limit == Some(3)
        ));
        for bad in [
            json!({"kind":"lexical","pattern":"a","query":"b"}),
            json!({"kind":"spill","spill_id":"s","pattern":"a","query":"b"}),
            json!({"kind":"regex","pattern":"a","paths":["x","y"]}),
            json!({"kind":"git","args":"log","path":"src"}),
            json!({"kind":"git","args":"log --oneline","max_results":20}),
            json!({"kind":"git","args":"status","max_bytes":8000}),
            json!({"kind":"outline","path":"a.rs","max_results":1}),
            json!({"kind":"lexical","pattern":"a","bogus":1}),
        ] {
            let err = prep_explore(bad).unwrap_err().to_string();
            assert!(err.contains("E_UNKNOWN_FIELD"), "{err}");
        }
        let mut v = call_args(json!({"run_checks":true,"scope":"affected"}));
        let verr = validate_and_prepare_mcp_args("olem_verify", &mut v)
            .unwrap_err()
            .to_string();
        assert!(
            verr.contains("E_UNKNOWN_FIELD") && verr.contains("olem_impact"),
            "{verr}"
        );
        let mut a = call_args(json!({"edits":[{"path":"a.rs","overwrite":true,"rev":"abc123"}]}));
        let err = validate_and_prepare_mcp_args("olem_apply", &mut a)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("E_EDIT_WITHOUT_CONTENT") && err.contains("\"create\""),
            "{err}"
        );

        // Top-level `path` in olem_explore propagates into unscoped queries without double-prefixing `files`
        let mut ep = call_args(json!({
            "queries": [
                {"kind": "lexical", "pattern": "settlement"},
                {"kind": "files", "pattern": "docs/*"}
            ],
            "path": "docs"
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut ep).unwrap();
        let ereq: olem_proto::ExploreRequest = serde_json::from_value(Value::Object(ep)).unwrap();
        assert!(
            matches!(&ereq.queries[0], Q::Lexical { path, .. } if path.as_deref() == Some("docs"))
        );
        assert!(
            matches!(&ereq.queries[1], Q::Files { path, pattern, .. } if path.is_none() && pattern == "docs/*")
        );

        // Top-level `path` alone in olem_explore becomes `read_files`
        let mut ep_solo = call_args(json!({"path": "src/lib.rs:1-20"}));
        validate_and_prepare_mcp_args("olem_explore", &mut ep_solo).unwrap();
        let ereq_solo: olem_proto::ExploreRequest =
            serde_json::from_value(Value::Object(ep_solo)).unwrap();
        assert_eq!(ereq_solo.read_files, vec!["src/lib.rs:1-20"]);

        // `kind: "ast"` without `pattern` but with `path` rewrites to `outline`
        assert!(matches!(
            one(json!({"kind":"ast","max_results":40,"path":"crates/olem-host/src/engine"})),
            Q::Outline { paths } if paths == ["crates/olem-host/src/engine"]
        ));

        // `overwrite: true` + `replacement` without in-place anchors normalizes to `create`
        let mut ao = call_args(json!({
            "edit_op_note": "full rewrite",
            "edits": [{"path": "src/main.rs", "overwrite": true, "replacement": "fn main() {}\n"}]
        }));
        strip_host_wrapper_fields(&mut ao);
        validate_and_prepare_mcp_args("olem_apply", &mut ao).unwrap();
        let areq: olem_proto::ApplyRequest = serde_json::from_value(Value::Object(ao)).unwrap();
        assert!(matches!(
            &areq.edits[0],
            olem_proto::FileEdit::CreateFile { path, create, overwrite }
                if path == "src/main.rs" && create == "fn main() {}\n" && *overwrite
        ));
    }

    #[test]
    fn explore_rejects_outline_and_batch_limits_with_actionable_errors() {
        let mut blank_outline = call_args(json!({
            "queries": [{ "kind": "outline", "paths": [" "] }]
        }));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut blank_outline)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("E_BLANK_OUTLINE_PATH") && err.contains("queries[0].paths[0]"),
            "{err}"
        );

        let mut too_many_queries = call_args(json!({
            "queries": (0..=MAX_EXPLORE_QUERIES)
                .map(|i| json!({ "kind": "lexical", "pattern": format!("p{i}") }))
                .collect::<Vec<_>>()
        }));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut too_many_queries)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("E_TOO_MANY_QUERIES") && err.contains("max supported"),
            "{err}"
        );

        let mut too_many_outlines = call_args(json!({
            "outline_paths": (0..MAX_EXPLORE_OUTLINES)
                .map(|i| format!("top-{i}.rs"))
                .collect::<Vec<_>>(),
            "queries": [{ "kind": "outline", "paths": ["query.rs"] }]
        }));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut too_many_outlines)
            .unwrap_err()
            .to_string();
        let total = (MAX_EXPLORE_OUTLINES + 1).to_string();
        assert!(
            err.contains("E_TOO_MANY_OUTLINES") && err.contains(&total),
            "{err}"
        );
    }

    fn call_args(v: Value) -> JsonObject {
        let Value::Object(m) = v else { unreachable!() };
        m
    }

    impl OlemMcpServer {
        async fn expect_ok(&self, tool: &str, args: Value) -> String {
            match self.handle_tool_call(tool, call_args(args)).await {
                McpCallOutcome::Ok(text) => text,
                other => panic!("{tool} on {:?} expected Ok, got {other:?}", self.host),
            }
        }

        async fn expect_tool_error(&self, tool: &str, args: Value) -> String {
            match self.handle_tool_call(tool, call_args(args)).await {
                McpCallOutcome::ToolError(text) => text,
                other => panic!(
                    "{tool} on {:?} expected ToolError, got {other:?}",
                    self.host
                ),
            }
        }
    }

    #[tokio::test]
    async fn impact_attaches_session_registered_slices_with_rev() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        crate::write_calc_fixture(root);
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let txt = srv
            .expect_ok(
                "olem_impact",
                json!({ "symbols": ["compute"], "paths": ["src/calc.rs"] }),
            )
            .await;
        assert!(
            txt.contains("=== Slice src/calc.rs:")
                && txt.contains("rev=")
                && txt.contains("[Source slices attached below"),
            "{txt}"
        );
        let again = srv
            .expect_ok("olem_explore", json!({ "read_files": ["src/calc.rs"] }))
            .await;
        assert!(again.contains("[Cache Hit]"), "{again}");
    }

    #[tokio::test]
    async fn impact_followup_keeps_edit_target_under_tight_dsh_cap() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub mod calc;\npub mod a;\npub mod b;\npub mod c;\n",
        );
        let mut calc = String::from(
            "pub fn compute(v: i32) -> i32 {\n    let doubled = v * 2;\n    doubled + 1\n}\n",
        );
        for i in 0..14 {
            calc.push_str(&format!("\npub fn filler_{i}(v: i32) -> i32 {{\n    // filler number {i} scales the input before wrapping the sum\n    let scaled = v * {i} + 1000;\n    scaled.wrapping_add(v)\n}}\n"));
        }
        std::fs::write(root.join("src/calc.rs"), &calc).unwrap();
        for m in ["a", "b", "c"] {
            let mut body = format!(
                "use crate::calc;\npub fn run_{m}(v: i32) -> i32 {{\n    calc::compute(v)\n}}\n"
            );
            for i in 0..9 {
                body.push_str(&format!("\npub fn helper_{m}_{i}(v: i32) -> i32 {{\n    // helper {m}{i} adds fixed offsets to the input\n    v + {i} + 1000 + 2000\n}}\n"));
            }
            std::fs::write(root.join(format!("src/{m}.rs")), body).unwrap();
        }
        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Full,
            HostKind::Dsh,
        );
        let txt = srv
            .expect_ok(
                "olem_impact",
                json!({ "symbols": ["compute"], "paths": ["src/calc.rs"] }),
            )
            .await;
        assert!(txt.contains("=== Slice src/calc.rs:"), "{txt}");
        assert!(
            txt.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
            "{}",
            txt.len()
        );
        assert!(!txt.contains("more lines (budget)"), "{txt}");
    }

    #[tokio::test]
    async fn failed_verify_attaches_failing_site_slice() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn a() {}\npub fn b() {}\npub fn c() {}\npub fn d() {}\npub fn e() {}\npub fn f() {}\n").unwrap();
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let txt = srv.expect_tool_error(
            "olem_verify",
            json!({
                "commands": [format!("{TEST_PY_BIN} -c \"import sys; print('thread \\x27t\\x27 panicked at src/lib.rs:2:5:'); sys.exit(1)\"")]
            }),
        ).await;
        assert!(
            txt.contains("=== Slice src/lib.rs:") && txt.contains("rev="),
            "{txt}"
        );
    }

    #[tokio::test]
    async fn failed_apply_attaches_fresh_slice_of_failed_file() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("a.rs"),
            "pub fn check(a: bool, b: bool) -> bool { a || b }\n",
        )
        .unwrap();
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let txt = srv
            .expect_tool_error(
                "olem_apply",
                json!({
                    "edits": [{
                        "path": "a.rs",
                        "target": "NO_SUCH_TEXT",
                        "replacement": "x"
                    }]
                }),
            )
            .await;
        assert!(
            txt.contains("=== Slice a.rs:") && txt.contains("rev="),
            "{txt}"
        );
    }

    fn l0_fixture() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        write_file(
            dir.path().join("src/alpha.rs"),
            "pub fn alpha_marker() -> i32 { 1 }\n",
        );
        write_file(
            dir.path().join("src/beta.rs"),
            "pub fn beta_marker() -> i32 { 2 }\n",
        );
        dir
    }

    async fn first_explore_text(srv: &OlemMcpServer) -> String {
        srv.expect_ok(
            "olem_explore",
            json!({ "queries": [{ "pattern": "alpha_marker" }] }),
        )
        .await
    }

    #[tokio::test]
    async fn codex_first_tool_call_carries_l0_map_once() {
        let dir = l0_fixture();
        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(dir.path()).unwrap(),
            OlemMode::Full,
            HostKind::Codex,
        );
        assert_eq!(
            srv.build_instructions(),
            format!("{}\n{EXPLORE_QUERY_HINT}", srv.base_instructions())
        );
        assert!(first_explore_text(&srv).await.contains("[olem L0 map]"));
        assert!(!first_explore_text(&srv).await.contains("[olem L0 map]"));

        let other = l0_fixture();
        let plain = OlemMcpServer::direct_with_options(
            OlemEngine::open(other.path()).unwrap(),
            OlemMode::Full,
            HostKind::Auto,
        );
        assert!(!first_explore_text(&plain).await.contains("[olem L0 map]"));

        let fail_first = l0_fixture();
        let codex_verify_srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(fail_first.path()).unwrap(),
            OlemMode::Full,
            HostKind::Codex,
        );
        let v_err = codex_verify_srv
            .expect_tool_error("olem_verify", json!({ "commands": ["exit 1"] }))
            .await;
        assert!(v_err.contains("[olem L0 map]"), "{v_err}");
        assert!(
            !first_explore_text(&codex_verify_srv)
                .await
                .contains("[olem L0 map]")
        );
    }

    #[tokio::test]
    async fn codex_l0_skipped_when_session_start_hook_already_delivered() {
        let dir = l0_fixture();
        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(dir.path()).unwrap(),
            OlemMode::Full,
            HostKind::Codex,
        );
        let mut srv = srv;
        srv.host_id = Some("session-A".into());
        Session::new(
            &olem_proto::discover_repo_fast(dir.path()),
            "codex",
            "session-A",
        )
        .start(crate::session::StartKind::Initial)
        .unwrap();
        let mut other = OlemMcpServer::direct_with_options(
            OlemEngine::open(dir.path()).unwrap(),
            OlemMode::Full,
            HostKind::Codex,
        );
        other.host_id = Some("session-B".into());
        assert!(first_explore_text(&other).await.contains("[olem L0 map]"));
        assert!(!first_explore_text(&srv).await.contains("[olem L0 map]"));
    }

    #[tokio::test]
    async fn codex_explore_caps_under_30kb_and_delivers_deferred_slices_without_false_cache_hit() {
        assert_eq!(
            HostKind::Codex.total_inline_cap_bytes(),
            Some(olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES)
        );
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"codex_cap_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        for name in ["f1", "f2", "f3"] {
            let mut body = String::new();
            for i in 1..=400 {
                body.push_str(&format!(
                    "pub fn {name}_line_{i}() -> usize {{ {i} * 1234567 }} // filler_padding_line\n"
                ));
            }
            std::fs::write(root.join(format!("src/{name}.rs")), body).unwrap();
        }
        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Full,
            HostKind::Codex,
        );
        let resp1 = srv
            .expect_ok(
                "olem_explore",
                json!({
                    "read_files": [
                        "src/f1.rs:1-400",
                        "src/f2.rs:1-400",
                        "src/f3.rs:1-400"
                    ]
                }),
            )
            .await;
        assert!(
            resp1.len() <= olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES,
            "codex explore exceeded 30 KB cap: {} B",
            resp1.len()
        );
        assert!(
            resp1.contains("deferred (budget)"),
            "expected deferred budget note in resp1 tail: {}",
            &resp1[resp1.len().saturating_sub(400)..]
        );

        let resp2 = srv
            .expect_ok(
                "olem_explore",
                json!({
                    "read_files": ["src/f3.rs:350-400"]
                }),
            )
            .await;
        assert!(
            !resp2.contains("[Cache Hit]"),
            "deferred slice must not falsely hit session cache: {resp2}"
        );
        assert!(
            resp2.contains("f3_line_395"),
            "expected actual content from deferred f3 slice: {resp2}"
        );
    }

    fn git_ok(root: &Path, args: &[&str]) {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }

    #[tokio::test]
    async fn full_verify_honors_opt_out_and_samples_only_changed_core_sources() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        write_file(root.join("core/calc.py"), "def calc(a): return a + 1\n");
        write_file(
            root.join("core/untouched.py"),
            "def same(a): return a + 1\n",
        );
        write_file(root.join("other.py"), "def other(b): return b - 1\n");
        write_file(
            root.join(".olem/config.toml"),
            "[verify.mutation]\ncore_dirs = ['core']\n",
        );
        git_ok(&root, &["init", "-q"]);
        git_ok(&root, &["add", "."]);
        git_ok(
            &root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "base",
            ],
        );
        let server = OlemMcpServer::direct_with_options(
            OlemEngine::open_with_db(&root, dir.path().join("index.sqlite")).unwrap(),
            OlemMode::Full,
            HostKind::Auto,
        );
        let args = json!({"commands":["echo baseline"]});
        let clean = server.expect_ok("olem_verify", args.clone()).await;
        assert!(
            clean.contains("verify PASSED") && !clean.contains("[Mutation"),
            "{clean}"
        );

        write_file(root.join("other.py"), "def other(b): return b - 2\n");
        write_file(
            root.join("core/test_calc.py"),
            "def test_calc(): assert 1 + 1 == 2\n",
        );
        let ordinary = server.expect_ok("olem_verify", args.clone()).await;
        assert!(
            ordinary.contains("verify PASSED") && !ordinary.contains("[Mutation"),
            "{ordinary}"
        );

        write_file(root.join("core/calc.py"), "def calc(a): return a + 2\n");
        let mut disabled = args.clone();
        disabled["mutate"] = false.into();
        let text = server.expect_ok("olem_verify", disabled).await;
        assert!(
            text.contains("verify PASSED") && !text.contains("[Mutation"),
            "{text}"
        );
        let changed = server.expect_ok("olem_verify", args).await;
        assert!(
            changed.contains("trigger=core_dir:core | total=1") && changed.contains("survived=1"),
            "{changed}"
        );
        assert!(
            changed.contains("[Warning]") && changed.contains("verify PASSED"),
            "{changed}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("core/calc.py")).unwrap(),
            "def calc(a): return a + 2\n"
        );
    }

    #[tokio::test]
    async fn full_verify_reuses_impact_callers_and_leaves_lite_and_explicit_choices_alone() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        write_file(
            root.join("calc.py"),
            "def shared(a): return a + 1\ndef local(a): return a - 1\n",
        );
        for i in 0..3 {
            write_file(
                root.join(format!("caller{i}.py")),
                "from calc import shared\ndef use(a): return shared(a)\n",
            );
        }
        let engine = OlemEngine::open_with_db(&root, dir.path().join("index.sqlite")).unwrap();
        let store = engine.store.clone();
        let full =
            OlemMcpServer::direct_with_options(engine.clone(), OlemMode::Full, HostKind::Auto);
        let lite = OlemMcpServer::direct_with_options(engine, OlemMode::Lite, HostKind::Auto);
        let args = json!({"commands":["echo baseline"], "changed_files":["calc.py"]});
        store.reset_performance_snapshot();
        let cold = full.expect_ok("olem_verify", args.clone()).await;
        assert!(cold.contains("trigger=high_impact | total=1"), "{cold}");
        let stats = store.performance_snapshot();
        assert_eq!(
            (
                stats.csr_cache_misses,
                stats.csr_bytes_written,
                stats.csr_decode_us
            ),
            (0, 0, 0)
        );
        let impact = full
            .expect_ok("olem_impact", json!({"paths":["calc.py"]}))
            .await;
        store.reset_performance_snapshot();
        let changed = full.expect_ok("olem_verify", args.clone()).await;
        let stats = store.performance_snapshot();
        assert_eq!(
            (
                stats.csr_cache_misses,
                stats.csr_bytes_written,
                stats.csr_decode_us
            ),
            (0, 0, 0)
        );
        assert!(
            changed.contains("trigger=high_impact | total=1"),
            "{impact}\n{changed}"
        );
        let minimal = lite.expect_ok("olem_verify", args.clone()).await;
        assert!(!minimal.contains("[Mutation"), "{minimal}");
        let mut explicit = args;
        explicit["mutate"] = false.into();
        let disabled = full.expect_ok("olem_verify", explicit.clone()).await;
        assert!(!disabled.contains("[Mutation"), "{disabled}");
        explicit["mutate"] = true.into();
        let forced = full.expect_ok("olem_verify", explicit).await;
        assert!(
            forced.contains("trigger=explicit_request | total=2"),
            "{forced}"
        );

        let failed = full
            .expect_tool_error(
                "olem_verify",
                json!({
                    "commands":["exit 1"], "changed_files":["calc.py"], "mutate":true
                }),
            )
            .await;
        assert!(
            failed.contains("verify FAILED") && !failed.contains("[Mutation"),
            "{failed}"
        );

        write_file(
            root.join("test_calc.py"),
            "import unittest\nfrom calc import shared\nclass TestCalc(unittest.TestCase):\n    def test_increase(self): self.assertGreater(shared(10), 10)\n",
        );
        let edit = |from: &str, to: &str| {
            json!({
                "edits":[{"path":"calc.py","target":from,"replacement":to}], "verify":"affected"
            })
        };
        let applied = full.expect_ok("olem_apply", edit("a + 1", "a + 2")).await;
        assert!(
            applied.contains("trigger=high_impact | total=1") && applied.contains("killed=1"),
            "{applied}"
        );
        let mut retry = edit("a + 2", "a + 3");
        retry["op_id"] = json!("replay-mode");
        let minimal = lite.expect_ok("olem_apply", retry.clone()).await;
        assert!(
            minimal.contains("verify PASSED") && !minimal.contains("[Mutation"),
            "{minimal}"
        );
        let upgraded = full.expect_ok("olem_apply", retry.clone()).await;
        assert!(
            upgraded.contains("trigger=high_impact | total=1"),
            "{upgraded}"
        );
        full.expect_ok("olem_apply", retry.clone()).await;
        let receipt = store.kv_get("op:replay-mode").await.unwrap().unwrap();
        let operation: Value = serde_json::from_str(&receipt).unwrap();
        // One Lite run and one Full run. The same-mode retry reused the report.
        assert_eq!(operation["verify_attempt"], 2);
        let minimal = lite.expect_ok("olem_apply", retry).await;
        assert!(
            minimal.contains("verify PASSED") && !minimal.contains("[Mutation"),
            "{minimal}"
        );
    }

    #[test]
    fn unreadable_git_index_cannot_report_a_secret_as_untracked_or_removed() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git_ok(root, &["init", "-q"]);
        std::fs::write(root.join(".env"), "TENANT_KEY=hidden_value\n").unwrap();
        git_ok(root, &["add", "-f", ".env"]);
        git_ok(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-qm",
                "base",
            ],
        );
        std::fs::write(root.join(".git/index"), b"broken index").unwrap();
        let text = format_redacted_paths_section(&[".env".into()], Some(root)).unwrap();
        assert!(text.contains("Git status unavailable"), "{text}");
        assert!(!text.contains("untracked") && !text.contains("removed from index"));
        assert!(text.contains("TENANT_KEY") && !text.contains("hidden_value"));
    }

    #[test]
    fn parallel_dotenv_statuses_keep_path_order_and_isolate_index_errors() {
        let dir = tempdir().unwrap();
        let mut paths = Vec::new();
        let mut expected = Vec::new();
        for i in (0..MAX_DOTENV_WORKTREES + 2).rev() {
            let path = format!("repo-{i}/.env");
            let repo = dir.path().join(format!("repo-{i}"));
            std::fs::create_dir(&repo).unwrap();
            git_ok(&repo, &["init", "-q"]);
            std::fs::write(repo.join(".env"), "APP_PORT=8765\n").unwrap();
            let status = if i == 1 {
                std::fs::write(repo.join(".git/index"), b"broken index").unwrap();
                "Git status unavailable"
            } else if i % 2 == 0 {
                git_ok(&repo, &["add", "-f", ".env"]);
                "present on disk; git-tracked in index, not in .gitignore"
            } else {
                std::fs::write(repo.join(".gitignore"), ".env\n").unwrap();
                "present on disk; untracked, git-ignored"
            };
            expected.push(format!("{path} ({status};"));
            paths.push(path);
        }
        let text = format_redacted_paths_section(&paths, Some(dir.path())).unwrap();
        assert_eq!(text.matches("keys: APP_PORT").count(), paths.len());
        assert!(!text.contains("8765"));
        let mut rest = text.as_str();
        for entry in expected {
            rest = rest
                .split_once(&entry)
                .unwrap_or_else(|| panic!("missing or out of order: {entry} in {text}"))
                .1;
        }
    }

    #[test]
    fn dotenv_status_uses_the_owning_worktree_for_each_path() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git_ok(root, &["init", "-q"]);
        let child = root.join("modules/web");
        std::fs::create_dir_all(&child).unwrap();
        git_ok(&child, &["init", "-q", "--separate-git-dir=../../.git/web"]);
        std::fs::write(root.join(".env"), "PARENT_PORT=1234\n").unwrap();
        std::fs::write(child.join(".env"), "APP_PORT=5678\n").unwrap();
        git_ok(&child, &["add", ".env"]);
        git_ok(
            &child,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-qm",
                "config",
            ],
        );
        std::fs::write(child.join(".gitignore"), ".env\n.env.local\n").unwrap();
        std::fs::write(child.join(".env.local"), "LOCAL_PORT=9012\n").unwrap();
        let paths = [".env", "modules/web/.env", "modules/web/.env.local"].map(String::from);
        let text = format_redacted_paths_section(&paths, Some(root)).unwrap();
        assert!(
            text.contains(".env (present on disk; untracked, not in .gitignore"),
            "{text}"
        );
        assert!(
            text.contains(
                "modules/web/.env (present on disk; git-tracked in index & HEAD, git-ignored"
            ),
            "{text}"
        );
        assert!(
            text.contains("modules/web/.env.local (present on disk; untracked, git-ignored"),
            "{text}"
        );
        assert!(!text.contains("5678") && !text.contains("9012"));
    }

    #[test]
    fn redacted_dotenv_section_reports_git_status() {
        let paths = vec![".env".to_string()];

        let tracked = tempdir().unwrap();
        std::fs::write(tracked.path().join(".env"), "API_KEY=abc\n").unwrap();
        git_ok(tracked.path(), &["init", "-q"]);
        git_ok(tracked.path(), &["add", ".env"]);
        git_ok(
            tracked.path(),
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        );
        let out = format_redacted_paths_section(&paths, Some(tracked.path())).unwrap();
        assert!(
            out.contains(".env (present on disk; git-tracked in index & HEAD, not in .gitignore; omitted from files/git listings & values withheld; keys: API_KEY)"),
            "{out}"
        );

        let ignored = tempdir().unwrap();
        git_ok(ignored.path(), &["init", "-q"]);
        std::fs::write(ignored.path().join(".gitignore"), ".env\n").unwrap();
        std::fs::write(ignored.path().join(".env"), "API_KEY=abc\n").unwrap();
        let out = format_redacted_paths_section(&paths, Some(ignored.path())).unwrap();
        assert!(
            out.contains(".env (present on disk; untracked, git-ignored; omitted from files/git listings & values withheld; keys: API_KEY)"),
            "{out}"
        );

        let untracked_git = tempdir().unwrap();
        git_ok(untracked_git.path(), &["init", "-q"]);
        std::fs::write(untracked_git.path().join(".env"), "API_KEY=abc\n").unwrap();
        let out = format_redacted_paths_section(&paths, Some(untracked_git.path())).unwrap();
        assert!(
            out.contains(".env (present on disk; untracked, not in .gitignore; omitted from files/git listings & values withheld; keys: API_KEY)"),
            "{out}"
        );

        let plain = tempdir().unwrap();
        std::fs::write(plain.path().join(".env"), "API_KEY=abc\n").unwrap();
        let out = format_redacted_paths_section(&paths, Some(plain.path())).unwrap();
        assert!(
            out.contains(".env (omitted from files/git listings & values withheld; keys: API_KEY)"),
            "{out}"
        );

        std::fs::write(plain.path().join(".env.example"), "API_KEY=placeholder\n").unwrap();
        let out_same = format_redacted_paths_section(&paths, Some(plain.path())).unwrap();
        assert!(
            out_same.contains("keys: API_KEY; .env.example has identical keys)"),
            "{out_same}"
        );

        std::fs::write(
            plain.path().join(".env.example"),
            "API_KEY=placeholder\nEXTRA_FLAG=1\n",
        )
        .unwrap();
        let out_extra = format_redacted_paths_section(&paths, Some(plain.path())).unwrap();
        assert!(
            out_extra.contains("keys: API_KEY; .env.example additional keys: EXTRA_FLAG)"),
            "{out_extra}"
        );
    }

    #[tokio::test]
    async fn issue5_dynamic_receivers_survive_projection_and_never_prove_a_path() {
        let dir = tempdir().unwrap();
        write_file(
            dir.path().join("checkout.ts"),
            r#"export class PaymentService { pay(){} }
export function known(p: PaymentService){p.pay();}
export function dynamic(container:any){ const service=container.get("PaymentService"); service.pay(); }
export function other(x:any){ x.refund(); }
export function outer(c:any){dynamic(c);}"#,
        );
        for _ in 0..2 {
            let engine = OlemEngine::open(dir.path()).unwrap();
            let srv = OlemMcpServer::direct(engine);
            for (name, calls) in [
                (
                    "PaymentService.pay",
                    json!({"direction":"callers","depth":3}),
                ),
                (
                    "dynamic",
                    json!({"direction":"callees","includeReferences":true}),
                ),
                (
                    "dynamic",
                    json!({"direction":"callees","to":"PaymentService.pay"}),
                ),
            ] {
                let output = srv
                    .expect_ok("olem_impact", json!({"symbols":[name],"calls":calls}))
                    .await;
                let data: Value = serde_json::from_str(&output).unwrap();
                assert_eq!(data["analysis"]["scan_complete"], false, "{output}");
                assert!(
                    data["analysis"]["unresolved_reasons"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("dynamic_dispatch")),
                    "{output}"
                );
                assert!(
                    data["candidates"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|e| e["to_symbol"] == "pay" && e["from_symbol"] == "dynamic"),
                    "{output}"
                );
                assert!(data.get("path_found").is_none());
                if name == "PaymentService.pay" {
                    assert_eq!(data["analysis"]["unresolved_candidates"], 1);
                    assert_eq!(data["edges"].as_array().unwrap().len(), 1);
                    assert_eq!(data["edges"][0]["from_symbol"], "known", "{output}");
                }
            }
            let output = srv
                .expect_ok(
                    "olem_code_mode",
                    json!({"code":"return olem.callers('PaymentService.pay')"}),
                )
                .await;
            let response: olem_proto::CodeModeResponse = serde_json::from_str(&output).unwrap();
            let data: Value = serde_json::from_str(&response.output).unwrap();
            assert_eq!(data["analysis"]["scan_complete"], false, "{data}");
            assert!(
                data["dynamic_candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["from_symbol"] == "dynamic"),
                "{data}"
            );
            assert!(
                !data["inferred_edges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["from_symbol"] == "outer")
            );
        }
    }

    #[tokio::test]
    async fn issue5_retained_baselines_select_symbols_and_support_large_summaries() {
        async fn query(srv: &OlemMcpServer, code: &str) -> Value {
            let text = srv.expect_ok("olem_code_mode", json!({"code":code})).await;
            let resp: olem_proto::CodeModeResponse = serde_json::from_str(&text).unwrap();
            assert!(resp.revisions.is_empty() && !resp.truncated, "{text}");
            serde_json::from_str(&resp.output).unwrap()
        }
        let dir = tempdir().unwrap();
        let file = dir.path().join("big.ts");
        let text = (0..700)
            .map(|i| format!("export function f{i}() {{}}\n"))
            .collect::<String>();
        write_file(file.clone(), &text);
        let srv = OlemMcpServer::direct(OlemEngine::open(dir.path()).unwrap());
        let keys=query(&srv,"return [olem.changes({retain:true,summary:true,include:['symbols']}),olem.changes({retain:true,symbols:['f2'],include:['symbols']})]").await;
        assert_eq!(keys[0]["total"], 700, "{keys}");
        assert_eq!(keys[1]["items"].as_array().unwrap().len(), 1);
        write_file(
            file,
            &text
                .replace("f2()", "f2(x:number)")
                .replace("f3()", "f3(y:string)"),
        );
        for (i, count) in [(0, 2), (1, 1), (0, 2)] {
            let id = keys[i]["revision"].as_str().unwrap();
            let result = query(
                &srv,
                &format!("return olem.changes({{since:'{id}',summary:true}})"),
            )
            .await;
            assert_eq!(result["changed"], count, "{result}");
        }
    }

    #[tokio::test]
    async fn unbound_clients_keep_progress_and_change_baselines_private() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let engine = OlemEngine::open(root).unwrap();
        for host in [
            HostKind::CodeBuddy,
            HostKind::Kimi,
            HostKind::Qoder,
            HostKind::Custom,
        ] {
            let srv = OlemMcpServer::direct_with_options(engine.clone(), OlemMode::Full, host);
            let identity = srv.call_identity(&json!({"threadId":"A", "session_id":"A"}));
            assert!(identity.id.is_none());
            assert!(srv.revisions.is_none());
            for name in ["olem_apply", "olem_verify", "olem_impact", "olem_code_mode"] {
                let context = srv.tool_context(root, &identity, name).await;
                assert_eq!(context.reads, ReadContext::Unbound);
                assert!(context.progress.is_none());
            }
        }
        assert!(OlemMcpServer::direct(engine).revisions.is_some());
    }

    #[tokio::test]
    async fn issue5_changes_tracks_only_delivered_revisions_in_the_same_session() {
        async fn query(srv: &OlemMcpServer, code: &str) -> Value {
            let outer = srv.expect_ok("olem_code_mode", json!({"code":code})).await;
            let response: olem_proto::CodeModeResponse = serde_json::from_str(&outer).unwrap();
            assert!(
                response.revisions.is_empty() && !response.truncated,
                "{outer}"
            );
            serde_json::from_str(&response.output).unwrap()
        }
        let dir = tempdir().unwrap();
        let root = dir.path();
        let src = root.join("client.ts");
        write_file(
            root.join("lib.ts"),
            "export function pay() {}\nexport function save() {}\n",
        );
        write_file(
            src.clone(),
            "import {pay} from './lib';\nexport function run() { pay(); }\n",
        );
        let engine = OlemEngine::open(root).unwrap();
        let srv = OlemMcpServer::direct(engine.clone());
        let first = query(&srv, "return olem.changes({paths:['client.ts']})").await;
        assert_eq!(first["status"], "baseline");
        let id = first["revision"].as_str().unwrap();
        let code = format!("return olem.changes({{since:'{id}'}})");
        assert_eq!(
            query(&OlemMcpServer::direct(engine), &code).await["status"],
            "expired"
        );
        assert_eq!(
            query(
                &srv,
                "return olem.changes({since:'previous_revision',paths:['other.ts']})"
            )
            .await["status"],
            "scope_mismatch"
        );
        write_file(
            src.clone(),
            "import {save} from './lib';\nexport function run(x: number) { save(); }\nexport function extra() {}\n",
        );
        let _ = srv
            .expect_ok("olem_impact", json!({"symbols":["save"]}))
            .await;
        let clipped = srv
            .expect_ok(
                "olem_code_mode",
                json!({"code":code, "max_output_bytes":80}),
            )
            .await;
        assert!(serde_json::from_str::<Value>(&clipped).unwrap()["truncated"] == true);
        let delta = query(&srv, &code).await;
        assert_eq!(delta["status"], "delta", "{delta}");
        let matches = |key: &str, symbol: &str| {
            delta[key]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["target"]["symbol"] == symbol && e["kind"] == "calls")
        };
        assert!(
            matches("added", "save") && matches("removed", "pay"),
            "{delta}"
        );
        assert!(
            delta["changed"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["before"]["symbol"] == "run"),
            "{delta}"
        );
        assert!(
            delta["added"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["symbol"] == "extra"),
            "{delta}"
        );
        assert_eq!(query(&srv, &code).await["status"], "expired");
        let same = query(&srv, "return olem.changes({since:'previous_revision'})").await;
        for key in ["added", "removed", "changed"] {
            assert_eq!(same[key], json!([]));
        }
    }

    #[tokio::test]
    async fn requires_files_explains_snapshot_gap_and_mcp_rejects_local_execution() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("backend/.env"), "TEST_VALUE_MUST_STAY_PRIVATE");
        write_file(root.join(".gitignore"), "/backend/.env\n");
        write_file(root.join("backend/test.php"), "<?php echo 1;");
        write_file(
            root.join("olem.verify.json"),
            r#"{"rules":[{"name":"db","kind":"integration","requires_files":["backend/.env"],"commands":["echo ran > ran.txt"]}]}"#,
        );
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let text = srv
            .expect_tool_error("olem_verify", json!({"rules":true}))
            .await;
        for hint in [
            "E_MISSING_PREREQUISITES",
            "rule db (integration) skipped",
            "backend/.env",
            "workspace: present",
            "snapshot: missing",
            "explicit user approval",
            "olem verify --local",
        ] {
            assert!(text.contains(hint), "missing {hint} in {text}");
        }
        assert!(!text.contains("TEST_VALUE_MUST_STAY_PRIVATE"));
        assert!(!text.contains("=== Slice"));
        let mut args = call_args(json!({"rules":true,"local":true}));
        let error = validate_and_prepare_mcp_args("olem_verify", &mut args).unwrap_err();
        assert!(error.to_string().contains("local"));
        assert!(!root.join("ran.txt").exists());
    }

    #[tokio::test]
    async fn issue5_rules_are_opt_in_and_report_unmatched_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("src/a.ts"), "export const a=1;");
        write_file(
            root.join("olem.verify.json"),
            r#"{"rules":[
            {"name":"client","kind":"unit","paths":["src/**"],"commands":["echo rule-ok"]},
            {"name":"server","kind":"integration","paths":["api/**"],"commands":["exit 4"]}
        ]}"#,
        );
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let mut args = json!({"commands":["echo baseline"],"changed_files":["src/a.ts"]});
        let plain = srv.expect_ok("olem_verify", args.clone()).await;
        assert!(!plain.contains("rule-ok"), "{plain}");
        args["rules"] = json!(true);
        let text = srv.expect_ok("olem_verify", args).await;
        assert!(
            text.contains("rule client (unit) passed")
                && text.contains("rule server (integration) skipped")
                && text.contains("echo baseline")
                && text.contains("rule-ok"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn step1_fail_fast_validation_and_is_error_semantics() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("a.rs"),
            "pub fn check(a: bool, b: bool) -> bool { a || b }\n",
        );
        write_file(
            root.join("only_a.rs"),
            "pub fn just_a(a: bool) -> bool { a }\n",
        );
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());

        let exp_txt = srv
            .expect_ok(
                "olem_explore",
                json!({ "queries": [{ "pattern": "a || b" }] }),
            )
            .await;
        assert!(
            exp_txt.contains("a.rs")
                && exp_txt.contains("a || b")
                && !exp_txt.contains("only_a.rs")
        );

        let bad_apply = srv
            .handle_tool_call(
                "olem_apply",
                serde_json::from_value(json!({
                    "edits": [{ "path": "a.rs", "start_line": 1, "end_line": 1, "content": "clobbered", "overwrite": true }]
                })).unwrap(),
            )
            .await;
        assert!(
            matches!(bad_apply, McpCallOutcome::ToolError(ref m) if m.contains("[E_AMBIGUOUS_APPLY_EDIT]"))
        );
        assert!(
            std::fs::read_to_string(root.join("a.rs"))
                .unwrap()
                .contains("a || b")
        );

        let failed_apply = srv
            .handle_tool_call(
                "olem_apply",
                serde_json::from_value(json!({ "edits": [{ "path": "a.rs", "target": "NO_SUCH_TEXT", "replacement": "x" }] })).unwrap(),
            )
            .await;
        assert!(matches!(failed_apply, McpCallOutcome::ToolError(_)));

        let empty_imp = srv
            .handle_tool_call("olem_impact", serde_json::Map::new())
            .await;
        assert!(
            matches!(empty_imp, McpCallOutcome::ToolError(ref m) if m.contains("[E_EMPTY_IMPACT_TARGET]"))
        );
        let bad_slice = srv
            .handle_tool_call(
                "olem_impact",
                serde_json::from_value(json!({ "paths": ["a.rs", "b.rs"], "line": 1, "var": "a" }))
                    .unwrap(),
            )
            .await;
        assert!(
            matches!(bad_slice, McpCallOutcome::ToolError(ref m) if m.contains("[E_SLICE_REQUIRES_SINGLE_PATH]"))
        );
        for (args, code) in [
            (
                json!({ "symbols": ["ok", "  "] }),
                "[E_BLANK_IMPACT_TARGET]",
            ),
            (json!({ "symbols": [7] }), "[E_BLANK_IMPACT_TARGET]"),
            (json!({ "paths": [""] }), "[E_BLANK_IMPACT_TARGET]"),
            (json!({ "paths": ["a.rs"], "line": 0 }), "[E_INVALID_LINE]"),
            (
                json!({ "paths": ["a.rs"], "line": "3" }),
                "[E_INVALID_LINE]",
            ),
        ] {
            let out = srv
                .handle_tool_call("olem_impact", serde_json::from_value(args.clone()).unwrap())
                .await;
            assert!(
                matches!(out, McpCallOutcome::ToolError(ref m) if m.contains(code)),
                "{args}: {out:?}"
            );
        }
        let null_line = srv
            .handle_tool_call(
                "olem_impact",
                serde_json::from_value(json!({ "paths": ["a.rs"], "line": null })).unwrap(),
            )
            .await;
        assert!(
            !matches!(null_line, McpCallOutcome::ToolError(ref m) if m.contains("[E_INVALID_LINE]")),
            "{null_line:?}"
        );
        let empty_explore = srv
            .handle_tool_call("olem_explore", serde_json::Map::new())
            .await;
        assert!(
            matches!(empty_explore, McpCallOutcome::ToolError(ref m) if m.contains("[E_EMPTY_EXPLORE]")),
            "{empty_explore:?}"
        );
        let missing_outline = srv
            .expect_ok("olem_explore", json!({ "outline_paths": ["no/such.rs"] }))
            .await;
        assert!(
            missing_outline.contains("not found or unreadable"),
            "{missing_outline}"
        );
        let missing_path = srv
            .expect_ok("olem_impact", json!({ "paths": ["no/such.rs"] }))
            .await;
        assert!(
            missing_path.starts_with("[Warning] path 'no/such.rs' not found"),
            "{missing_path}"
        );
        let far_line = srv
            .expect_ok("olem_impact", json!({ "paths": ["a.rs"], "line": 9999 }))
            .await;
        assert!(
            far_line.contains("no backward slice for a.rs:9999"),
            "{far_line}"
        );

        let net_err = srv
            .handle_tool_call(
                "olem_verify",
                serde_json::from_value(json!({ "allow_network": true, "commands": ["echo ok"] }))
                    .unwrap(),
            )
            .await;
        assert!(
            matches!(net_err, McpCallOutcome::ToolError(ref m) if m.contains("[E_NETWORK_DISABLED_VIA_MCP]"))
        );
        let fail_verify = srv
            .handle_tool_call(
                "olem_verify",
                serde_json::from_value(json!({ "allow_network": false, "commands": ["exit 1"] }))
                    .unwrap(),
            )
            .await;
        assert!(matches!(fail_verify, McpCallOutcome::ToolError(_)));
    }

    #[tokio::test]
    async fn explore_rejects_degenerate_queries_and_flags_all_failed_reads() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a.rs"), "pub fn alpha() -> u8 { 1 }\n").unwrap();
        std::fs::write(root.join("b.rs"), "pub fn beta() -> u8 { 2 }\n").unwrap();
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let call = |args: Value| {
            let srv = &srv;
            async move {
                srv.handle_tool_call("olem_explore", serde_json::from_value(args).unwrap())
                    .await
            }
        };

        for (kind, pattern) in [("lexical", ""), ("lexical", "   "), ("regex", " \t")] {
            let out = call(json!({ "queries": [{ "kind": kind, "pattern": pattern }] })).await;
            assert!(
                matches!(out, McpCallOutcome::ToolError(ref m) if m.contains("[E_EMPTY_PATTERN]")),
                "{kind} {pattern:?}: {out:?}"
            );
        }
        let out = call(
            json!({ "queries": [{ "kind": "lexical", "pattern": "alpha", "max_results": 0 }] }),
        )
        .await;
        assert!(
            matches!(out, McpCallOutcome::ToolError(ref m) if m.contains("[E_INVALID_MAX_RESULTS]")),
            "{out:?}"
        );

        let out = call(json!({ "read_files": ["missing.rs"] })).await;
        assert!(
            matches!(out, McpCallOutcome::ToolError(ref m) if m.contains("not found")),
            "{out:?}"
        );
        for request in [
            json!({ "read_files": ["a.rs:99999999999999999999999"] }),
            json!({ "read_slices": [{ "path": "a.rs", "start_line": 2 }] }),
        ] {
            let out = call(request).await;
            assert!(
                matches!(out, McpCallOutcome::ToolError(ref m) if m.contains("past EOF") && !m.contains("pub fn alpha")),
                "{out:?}"
            );
        }

        let McpCallOutcome::Ok(mixed) = call(json!({ "read_files": ["a.rs", "missing.rs"] })).await
        else {
            panic!("mixed success must stay non-error");
        };
        assert!(
            mixed.contains("pub fn alpha") && mixed.contains("[Error]"),
            "{mixed}"
        );

        let McpCallOutcome::Ok(huge) =
            call(json!({ "read_files": ["b.rs:1-99999999999999999999999"] })).await
        else {
            panic!("past-the-end range must read to EOF");
        };
        assert!(
            huge.contains("pub fn beta") && !huge.contains("not found"),
            "{huge}"
        );

        std::fs::write(root.join("c.rs"), "pub fn gamma() -> u8 { 3 }\n").unwrap();
        let McpCallOutcome::Ok(probe_ok) = call(json!({
            "queries": [
                { "kind": "regex", "pattern": "alpha" },
                { "kind": "regex", "pattern": "", "path": "c.rs", "max_results": 1 }
            ]
        }))
        .await
        else {
            panic!("empty-pattern file probe in batch must normalize to head slice");
        };
        assert!(
            probe_ok.contains("pub fn alpha") && probe_ok.contains("pub fn gamma"),
            "{probe_ok}"
        );
    }

    #[test]
    fn impact_budget_retains_source_callers_when_tests_sort_first() {
        let mut resp = ImpactResponse::default();
        for path in (0..100)
            .map(|i| format!("tests/test_{i}.py"))
            .chain(["tgdl/app.py".into(), "tgdl/web.py".into()])
        {
            resp.inferred_edges.push(olem_proto::SemanticEdge::new(
                (path, "check", 1),
                ("tgdl/errors.py", "fail", 5),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            ));
        }
        let full = render_impact_u_shaped(&resp);
        assert_eq!(render_impact_u_shaped_capped(&resp, full.len()), full);
        assert!(full.find("tests/test_0.py").unwrap() < full.find("tgdl/app.py").unwrap());
        let small = render_impact_u_shaped_capped(&resp, 640);
        assert!(small.contains("Inferred Edges (102)"));
        assert!(small.find("tgdl/app.py").unwrap() < small.find("tgdl/web.py").unwrap());
        assert!(small.find("tgdl/web.py").unwrap() < small.find("tests/test_0.py").unwrap());
        let shown = small.matches(" -> ").count();
        assert!(
            small.contains(&format!("+{} more lines", 102 - shown)),
            "{small}"
        );
    }

    #[test]
    fn impact_budget_keeps_examples_from_large_sections_before_listing_more_checks() {
        let mut resp = ImpactResponse::default();
        for i in 0..144 {
            let target = format!("tests/test_module_{i}.py");
            resp.affected_tests.push(target.clone());
            resp.suggested_checks.push(olem_proto::SuggestedCheck {
                kind: "test".into(),
                command: Some(format!("pytest -q {target}")),
                target,
                reason: "affected test referencing target or 1-hop callers".into(),
            });
        }
        for i in 0..223 {
            let edge = olem_proto::SemanticEdge::new(
                (format!("caller_{i}.py"), format!("caller_{i}"), i + 1),
                ("errors.py", "fail", 5),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            );
            if i < 23 {
                resp.co_changes.push(olem_proto::CoChangeMatch {
                    source: olem_proto::EdgeSource::GitCoChange,
                    target_file: "errors.py".into(),
                    co_file: format!("related_{i}.py"),
                    support: 4,
                    total_target_commits: 5,
                    confidence: 0.8,
                    examples: vec![],
                });
                resp.dynamic_candidates.push(edge.clone());
            }
            resp.inferred_edges.push(edge);
        }
        let full = render_impact_u_shaped(&resp);
        assert!(full.contains("pytest -q tests/test_module_143.py"));
        assert_eq!(render_impact_u_shaped_capped(&resp, full.len()), full);
        for cap in [4096, 8192] {
            let text = render_impact_u_shaped_capped(&resp, cap);
            assert!(text.len() <= cap);
            for sample in [
                "errors.py <-> related_0.py",
                "caller_0.py:1",
                "[dynamic] caller_0 -> fail",
                "Associated Tests (144)",
                "Suggested Checks (144)",
                "pytest -q tests/test_module_0.py",
            ] {
                assert!(text.contains(sample), "missing {sample}: {text}");
            }
            assert!(
                !text.contains("pytest -q tests/test_module_10.py"),
                "{text}"
            );
        }
    }

    #[test]
    fn impact_shows_relevant_index_issues_first_and_other_files_only_when_they_fit() {
        let response = ImpactResponse {
            analysis: Some(olem_proto::CallAnalysis {
                index_status: Some(olem_proto::IndexStatus {
                    scip_stale_count: 1,
                    scip_stale_files: vec!["stale.ts".into()],
                    scip_stale_elsewhere: 5,
                    watcher: Some(olem_proto::WatcherIssue::Stopped),
                }),
                unresolved_reasons: vec!["stale_scip".into()],
                ..Default::default()
            }),
            test_search: Some(olem_proto::TestSearch {
                max_caller_hops: 2,
                incomplete_files: 1,
                walk_failed: false,
                no_search_terms: false,
            }),
            ..Default::default()
        };
        let full = render_impact_u_shaped(&response);
        assert!(
            full.starts_with("[SCIP out of date for 1 relevant file: stale.ts"),
            "{full}"
        );
        assert!(full.contains("File watcher stopped"));
        assert!(full.contains(
            "no candidates confirmed, incomplete, 1 file not fully inspected, coverage not measured"
        ));
        assert!(full.ends_with("[SCIP out of date in 5 other files]"));
        let capped = render_impact_u_shaped_capped(&response, full.len() - 1);
        assert_eq!(capped, full.rsplit_once('\n').unwrap().0);
    }

    #[test]
    fn impact_warnings_render_at_the_top_and_survive_the_cap() {
        let edge = |i: usize| {
            olem_proto::SemanticEdge::new(
                (format!("src/caller_{i}.rs"), format!("caller_{i}"), i + 1),
                ("src/lib.rs", "target", 1),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            )
        };
        let resp = |edges: usize| ImpactResponse {
            exact_edges: (0..edges).map(edge).collect(),
            warnings: vec!["first warning".into(), "second warning".into()],
            duration_ms: 1,
            ..Default::default()
        };
        let full = render_impact_u_shaped(&resp(40));
        assert!(
            full.starts_with("[Warning] first warning\n[Warning] second warning\n"),
            "{full}"
        );
        assert!(full.find("[Warning]").unwrap() < full.find("=== ").unwrap());
        let capped = render_impact_u_shaped_capped(&resp(40), 400);
        assert!(capped.len() < full.len());
        assert!(
            capped.contains("[Warning] first warning")
                && capped.contains("[Warning] second warning"),
            "{capped}"
        );
        let only = render_impact_u_shaped(&resp(0));
        assert_eq!(only, "[Warning] first warning\n[Warning] second warning");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_paths_fail_fast_in_explore_and_impact_instead_of_hanging() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a.rs"), "pub fn a() {}\n").unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("pipe.fifo"))
                .status()
                .unwrap()
                .success()
        );
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        for args in [
            json!({ "read_files": ["pipe.fifo"] }),
            json!({ "outline_paths": ["pipe.fifo"] }),
        ] {
            let call = srv.handle_tool_call("olem_explore", call_args(args.clone()));
            let out = tokio::time::timeout(std::time::Duration::from_secs(5), call)
                .await
                .unwrap_or_else(|_| panic!("olem_explore {args} must not hang"));
            let text = match out {
                McpCallOutcome::Ok(t) | McpCallOutcome::ToolError(t) => t,
                other => panic!("unexpected outcome {other:?}"),
            };
            assert!(text.contains("not a regular file"), "{args}: {text}");
        }
        let call = srv.handle_tool_call(
            "olem_impact",
            call_args(json!({ "paths": ["pipe.fifo"], "line": 1 })),
        );
        let out = tokio::time::timeout(std::time::Duration::from_secs(5), call)
            .await
            .expect("olem_impact must not hang");
        let McpCallOutcome::Ok(text) = out else {
            panic!("unexpected outcome {out:?}")
        };
        assert!(text.contains("not a regular file"), "{text}");
    }

    #[tokio::test]
    async fn workspace_selection_parses_read_ranges_only_for_read_files() {
        let home = tempdir().unwrap();
        let left = home.path().join("left");
        let right = home.path().join("right");
        for dir in [&left, &right] {
            std::fs::create_dir(dir).unwrap();
            git_ok(dir, &["init", "-q"]);
        }
        std::fs::write(left.join("a"), "chosen-left\n").unwrap();
        std::fs::write(right.join("a#b.txt"), "chosen-right\n").unwrap();
        let server = OlemMcpServer::via_dynamic_daemon(
            home.path().to_owned(),
            None,
            next_mcp_session_id(),
            None,
            OlemMode::Full,
            HostKind::Auto,
        )
        .with_home_dir_override(home.path().to_owned());
        server
            .client_roots()
            .unwrap()
            .send_replace(ClientRoots::Ready(
                vec![left.clone(), right.clone(), left].into(),
            ));

        for (request, expected) in [
            (json!({"read_files":["a:L1-L2?fresh"]}), "chosen-left"),
            (
                json!({"read_slices":[{"path":"a#b.txt","start_line":1}]}),
                "chosen-right",
            ),
        ] {
            let outcome = server
                .handle_tool_call("olem_explore", call_args(request))
                .await;
            assert!(
                matches!(&outcome, McpCallOutcome::Ok(text) if text.contains(expected)),
                "{outcome:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn absolute_edit_path_preserves_a_literal_backslash() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("src")).unwrap();
        let literal = root.join(r"src\data.txt");
        std::fs::write(&literal, "old\n").unwrap();
        std::fs::write(root.join("src/data.txt"), "old\n").unwrap();
        let server = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let outcome = server
            .handle_tool_call(
                "olem_apply",
                call_args(json!({
                    "edits": [{"path": literal, "target":"old", "replacement":"new"}]
                })),
            )
            .await;
        assert!(matches!(&outcome, McpCallOutcome::Ok(_)), "{outcome:?}");
        assert_eq!(std::fs::read_to_string(&literal).unwrap(), "new\n");
        assert_eq!(
            std::fs::read_to_string(root.join("src/data.txt")).unwrap(),
            "old\n"
        );
    }

    #[tokio::test]
    async fn direct_invocation_returns_a_failed_edit_as_an_error() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "unchanged\n").unwrap();
        let server = OlemMcpServer::direct(OlemEngine::open(dir.path()).unwrap());
        let err = server
            .invoke_tool_json(
                "olem_apply",
                json!({
                    "edits":[{"path":"a.txt","target":"missing","replacement":"new"}]
                }),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("a.txt"), "{err}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
            "unchanged\n"
        );
    }

    #[tokio::test]
    async fn global_router_supports_cwd_aliases_rejects_unbound_home_and_isolates_worktrees() {
        // 1. All 4 workspace aliases normalize cleanly to `worktree_root` on all 6 tools.
        for alias in ["cwd", "root", "workspace_root", "repo_root"] {
            for (tool, mut base) in [
                (
                    "olem_explore",
                    call_args(json!({ "queries": [{ "pattern": "x" }] })),
                ),
                (
                    "olem_apply",
                    call_args(
                        json!({ "edits": [{ "path": "a.rs", "target": "a", "replacement": "b" }] }),
                    ),
                ),
                ("olem_verify", call_args(json!({ "scope": "affected" }))),
                ("olem_impact", call_args(json!({ "symbols": ["foo"] }))),
                ("olem_code_mode", call_args(json!({ "code": "return 1;" }))),
            ] {
                base.insert(alias.into(), Value::String("/tmp/example".into()));
                validate_and_prepare_mcp_args(tool, &mut base)
                    .unwrap_or_else(|e| panic!("alias '{alias}' failed for {tool}: {e}"));
                assert_eq!(
                    base.get("worktree_root").and_then(Value::as_str),
                    Some("/tmp/example"),
                    "alias '{alias}' must map to worktree_root on {tool}"
                );
                assert!(!base.contains_key(alias));
            }
        }

        let sandbox = tempdir().unwrap();
        let fake_home = sandbox.path().join("fake-home");
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::write(fake_home.join("noise.txt"), "home_secret_noise\n").unwrap();

        // 2. Dynamic global server started in unbound `$HOME` fails fast with `[E_WORKSPACE_ROOT_REQUIRED]`
        //    and NEVER creates `.olem-data` in `$HOME`.
        let srv = OlemMcpServer::via_dynamic_daemon(
            fake_home.clone(),
            None,
            next_mcp_session_id(),
            None,
            OlemMode::Full,
            HostKind::Codex,
        )
        .with_home_dir_override(fake_home.clone());

        let err_msg = srv
            .expect_tool_error(
                "olem_explore",
                json!({ "queries": [{ "kind": "lexical", "pattern": "home_secret_noise" }] }),
            )
            .await;
        assert!(
            err_msg.contains("[E_WORKSPACE_ROOT_REQUIRED]") && err_msg.contains("\"cwd\""),
            "unexpected unbound home error: {err_msg}"
        );
        assert!(
            !fake_home.join(".olem-data").exists(),
            "unbound HOME must never be indexed or have .olem-data created"
        );

        // 3. Non-git parent workspace (like `E:\wd`) containing a nested git repo (`wd_web/src/lib.rs`)
        //    routes cleanly via `"cwd": parent_ws`.
        let parent_ws = sandbox.path().join("wd");
        let nested_repo = parent_ws.join("wd_web");
        std::fs::create_dir_all(nested_repo.join("src")).unwrap();
        git_ok(&nested_repo, &["init", "-q"]);
        std::fs::write(
            nested_repo.join("src/lib.rs"),
            "pub fn pre_entrust_import() -> i32 { 7 }\n",
        )
        .unwrap();
        let parent_txt = srv
            .expect_ok(
                "olem_explore",
                json!({
                    "cwd": parent_ws.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "pre_entrust_import" }]
                }),
            )
            .await;
        assert!(parent_txt.contains("pre_entrust_import"), "{parent_txt}");

        // 4. Parallel linked Git worktrees (T3 Code / Orca isolation) sharing one global Codex MCP server:
        //    edits apply strictly to each worktree's `cwd` without touching main or sibling, and each
        //    worktree gets `[olem L0 map]` once on its first tool call.
        let main_repo = sandbox.path().join("main-repo");
        let wt_a = sandbox.path().join("wt-a");
        let wt_b = sandbox.path().join("wt-b");
        std::fs::create_dir_all(main_repo.join("src")).unwrap();
        git_ok(&main_repo, &["init", "-q"]);
        std::fs::write(
            main_repo.join("src/lib.rs"),
            "pub fn shared_fn() -> i32 { 1 }\n",
        )
        .unwrap();
        git_ok(&main_repo, &["add", "."]);
        git_ok(
            &main_repo,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        );
        git_ok(
            &main_repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "branch-a",
                wt_a.to_str().unwrap(),
            ],
        );
        git_ok(
            &main_repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "branch-b",
                wt_b.to_str().unwrap(),
            ],
        );

        let exp_a1 = srv
            .expect_ok(
                "olem_explore",
                json!({
                    "cwd": wt_a.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "shared_fn" }]
                }),
            )
            .await;
        assert!(
            exp_a1.contains("[olem L0 map]"),
            "first call on wt_a should carry L0 map: {exp_a1}"
        );
        let exp_a2 = srv
            .expect_ok(
                "olem_explore",
                json!({
                    "cwd": wt_a.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "shared_fn" }]
                }),
            )
            .await;
        assert!(
            !exp_a2.contains("[olem L0 map]"),
            "second call on wt_a must not repeat L0 map"
        );

        let exp_b1 = srv
            .expect_ok(
                "olem_explore",
                json!({
                    "cwd": wt_b.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "shared_fn" }]
                }),
            )
            .await;
        assert!(
            exp_b1.contains("[olem L0 map]"),
            "first call on sibling wt_b should also carry L0 map: {exp_b1}"
        );

        let apply_a = srv
            .expect_ok(
                "olem_apply",
                json!({
                    "cwd": wt_a.to_string_lossy(),
                    "edits": [{
                        "path": "src/lib.rs",
                        "target": "pub fn shared_fn() -> i32 { 1 }",
                        "replacement": "pub fn shared_fn() -> i32 { 101 }"
                    }]
                }),
            )
            .await;
        assert!(apply_a.starts_with("committed 1 file(s)"), "{apply_a}");
        assert!(
            std::fs::read_to_string(wt_a.join("src/lib.rs"))
                .unwrap()
                .contains("101")
        );
        assert!(
            std::fs::read_to_string(wt_b.join("src/lib.rs"))
                .unwrap()
                .contains("{ 1 }")
        );
        assert!(
            std::fs::read_to_string(main_repo.join("src/lib.rs"))
                .unwrap()
                .contains("{ 1 }")
        );
    }

    #[test]
    fn mcp_arg_validation_covers_blocks_target_outer_bounds_impact_queries_and_verify_none_and_schema_budget() {
        let schema_bytes = serde_json::to_string(&tool_definitions_for_mode(OlemMode::Full))
            .unwrap()
            .len();
        assert!(
            schema_bytes <= MAX_TOOL_SCHEMA_BYTES,
            "6-tool schema must stay <= {MAX_TOOL_SCHEMA_BYTES} bytes, got {schema_bytes}"
        );

        let mut missing_blk_target = call_args(json!({
            "edits": [{ "path": "src/a.rs", "blocks": [{ "start_line": 1, "end_line": 3, "replacement": "x" }] }]
        }));
        let err1 = validate_and_prepare_mcp_args("olem_apply", &mut missing_blk_target)
            .unwrap_err()
            .to_string();
        assert!(
            err1.contains("[E_MISSING_BLOCK_TARGET]") && err1.contains("target"),
            "{err1}"
        );

        let mut outer_bounds_blk = call_args(json!({
            "edits": [{
                "path": "src/a.rs",
                "start_line": 1,
                "end_line": 5,
                "blocks": [{ "target": "a", "replacement": "b" }]
            }]
        }));
        let err2 = validate_and_prepare_mcp_args("olem_apply", &mut outer_bounds_blk)
            .unwrap_err()
            .to_string();
        assert!(
            err2.contains("[E_BLOCKS_OUTER_LINE_BOUNDS]") && err2.contains("blocks[j]"),
            "{err2}"
        );

        let mut verify_none = call_args(json!({
            "edits": [{ "path": "src/a.rs", "target": "a", "replacement": "b" }],
            "verify": "none"
        }));
        let err3 = validate_and_prepare_mcp_args("olem_apply", &mut verify_none)
            .unwrap_err()
            .to_string();
        assert!(
            err3.contains("[E_INVALID_VERIFY_SCOPE]") && err3.contains("omit the 'verify' field"),
            "{err3}"
        );

        let mut impact_queries = call_args(json!({
            "queries": [{ "kind": "lexical", "pattern": "foo" }]
        }));
        let err4 = validate_and_prepare_mcp_args("olem_impact", &mut impact_queries)
            .unwrap_err()
            .to_string();
        assert!(
            err4.contains("[E_WRONG_TOOL_FOR_QUERIES]") && err4.contains("olem_explore"),
            "{err4}"
        );
    }

    #[test]
    fn exec_schema_is_full_only_and_validation_rejects_unsafe_inputs() {
        let lite = tool_definitions_for_mode(OlemMode::Lite);
        assert!(!lite.iter().any(|tool| tool.name == "olem_exec"));
        let full = tool_definitions_for_mode(OlemMode::Full);
        let exec = full.iter().find(|tool| tool.name == "olem_exec").unwrap();
        assert_eq!(exec.input_schema["properties"]["command"]["type"], "array");
        assert_eq!(exec.input_schema["properties"]["workdir"]["type"], "string");
        assert!(
            exec.input_schema["properties"]
                .get("max_output_bytes")
                .is_none()
        );

        for (index, (args, code)) in [
            (json!({"command": []}), "E_EMPTY_COMMAND"),
            (json!({"command": ["printf\u{0}x"]}), "E_NUL_COMMAND"),
            (
                json!({"command": ["printf"], "workdir": "/tmp"}),
                "E_ABSOLUTE_WORKDIR",
            ),
            (
                json!({"command": ["printf"], "workdir": "../outside"}),
                "E_WORKDIR_ESCAPE",
            ),
            (
                json!({"command": ["/bin/sh", "-c", "echo ok"]}),
                "E_UNSAFE_COMMAND",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let err = match validate_and_prepare_mcp_args("olem_exec", &mut call_args(args)) {
                Ok(()) => "OK".to_owned(),
                Err(err) => err.to_string(),
            };
            assert!(err.contains(code), "case {index} {code}: {err}");
        }
        validate_and_prepare_mcp_args(
            "olem_exec",
            &mut call_args(json!({"command": ["printf", "ok"], "workdir": "src/../."})),
        )
        .unwrap();
        let mut relaxed = call_args(json!({
            "command": ["printf", "%s", ""],
            "workdir": null,
            "max_output_bytes": 4096
        }));
        validate_and_prepare_mcp_args("olem_exec", &mut relaxed).unwrap();
        assert!(!relaxed.contains_key("workdir"));
        assert!(!relaxed.contains_key("max_output_bytes"));
        let blank_err = validate_and_prepare_mcp_args(
            "olem_exec",
            &mut call_args(json!({"command": ["   "]})),
        )
        .unwrap_err()
        .to_string();
        assert!(blank_err.contains("E_INVALID_COMMAND"), "{blank_err}");
    }

    #[test]
    fn exec_render_keeps_command_failures_as_structured_results() {
        let response: VerifyResponse = serde_json::from_value(json!({
            "passed": false,
            "exit_code": 2,
            "scope": "affected",
            "toolchain": "direct-argv",
            "executed_targets": ["printf"],
            "selection_rationale": "direct argv command supplied by caller",
            "raw_bytes": 12,
            "folded_bytes": 12,
            "output": "bad command",
            "snapshot_isolated": true,
            "write_fenced": true,
            "duration_ms": 1
        }))
        .unwrap();
        let rendered = render_exec_mcp_text(&response);
        assert!(rendered.starts_with("exec FAILED:"), "{rendered}");
        assert!(rendered.contains("exit=2"), "{rendered}");
        assert!(rendered.contains("bad command"), "{rendered}");

        let ok_response: VerifyResponse = serde_json::from_value(json!({
            "passed": true,
            "exit_code": 0,
            "scope": "affected",
            "toolchain": "direct-argv",
            "executed_targets": ["rustc --version"],
            "selection_rationale": "direct argv command supplied by caller",
            "raw_bytes": 14,
            "folded_bytes": 14,
            "output": "rustc 1.96.0\n",
            "snapshot_isolated": true,
            "write_fenced": true,
            "duration_ms": 1
        }))
        .unwrap();
        let ok_rendered = render_exec_mcp_text(&ok_response);
        assert!(ok_rendered.starts_with("exec PASSED:"), "{ok_rendered}");
        assert!(ok_rendered.contains("rustc 1.96.0"), "{ok_rendered}");
        assert!(
            !ok_rendered.contains("only explicit commands were executed"),
            "{ok_rendered}"
        );
    }

    #[test]
    fn verification_failures_suggest_scoped_environment_fixes() {
        let mut v: VerifyResponse = serde_json::from_value(json!({
            "passed": false, "exit_code": 129, "scope": "affected", "toolchain": "generic",
            "executed_targets": ["git diff --check"], "selection_rationale": "explicit",
            "raw_bytes": 64, "folded_bytes": 64, "output": "warning: Not a git repository. Use --no-index",
            "snapshot_isolated": true, "write_fenced": true, "duration_ms": 1
        })).unwrap();
        assert!(render_verify_mcp_text(&v).contains("kind=git"));
        v.output = "fatal: not a git repository (or any of the parent directories): .git".into();
        assert!(render_verify_mcp_text(&v).contains("kind=git"));
        v.snapshot_isolated = false;
        assert!(!render_verify_mcp_text(&v).contains("kind=git"));
        v.output = "RequireJavaVersion failed with message:\nDetected JDK 23 not in the allowed range [21,22).".into();
        assert!(render_verify_mcp_text(&v).contains("JAVA_HOME"));
        v.executed_targets = vec!["cargo test --locked".into()];
        v.output = "code_mode worker capacity exhausted".into();
        assert!(render_verify_mcp_text(&v).contains("--test-threads=1"));
    }

    #[test]
    fn code_mode_post_serialization_enforces_host_and_user_budgets_with_valid_json() {
        let mk_resp = |output: String, error: Option<String>| olem_proto::CodeModeResponse {
            revisions: Vec::new(),
            warnings: Vec::new(),
            status: if error.is_some() {
                CodeModeStatus::RuntimeError
            } else {
                CodeModeStatus::Ok
            },
            output,
            truncated: false,
            js_heap_peak_bytes: 12_345,
            managed_heap_peak_bytes: 23_456,
            rss_bytes: 10_000_000,
            duration_ms: 4,
            sdk_calls: 2,
            error,
        };

        // Both escaping and the outer packet can shrink a complete worker result.
        for (requested, host) in [(96, 7_700), (7_700, 300)] {
            let content = json!({"count": 1, "rows": ["ready", "\"中\n".repeat(500)]});
            let (wire, failed) = serialize_code_mode_bounded(
                mk_resp(content.to_string(), None),
                Some(requested),
                Some(host),
            )
            .unwrap();
            assert!(!failed && wire.len() <= host);
            let result: olem_proto::CodeModeResponse = serde_json::from_str(&wire).unwrap();
            assert!(result.truncated);
            assert!(olem_proto::json_frame::encoded_len(&result.output).unwrap() - 2 <= requested);
            assert_eq!(
                serde_json::from_str::<Value>(&result.output).unwrap(),
                json!({"count":1,"rows":["ready"]})
            );
        }

        // 1. DSH (7,700 B): user requests 20,000 B with 12,000 'x' -> final JSON <= 7,700 B
        let (s1, err1) = serialize_code_mode_bounded(
            mk_resp("x".repeat(12_000), None),
            Some(20_000),
            HostKind::Dsh.total_inline_cap_bytes(),
        )
        .unwrap();
        assert!(
            !err1 && s1.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
            "len={}",
            s1.len()
        );
        let p1: olem_proto::CodeModeResponse = serde_json::from_str(&s1).unwrap();
        assert!(p1.truncated && !p1.output.is_empty());
        assert!(p1.warnings.iter().any(|w| w.contains("host message limit")));

        // 2. 10,000 double quotes '"' (2x JSON escape inflation) with default 6,144 B content cap on DSH -> output <= 6,144 escaped B & packet <= 7,700 B
        let (s2, _) = serialize_code_mode_bounded(
            mk_resp("\"".repeat(10_000), None),
            None,
            HostKind::Dsh.total_inline_cap_bytes(),
        )
        .unwrap();
        assert!(
            s2.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
            "escaped quotes exceeded host budget: len={}",
            s2.len()
        );
        let p2: olem_proto::CodeModeResponse = serde_json::from_str(&s2).unwrap();
        assert!(
            p2.truncated
                && p2.output.len() * 2 <= olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES
                && p2.output.chars().all(|c| c == '"')
        );

        // 3. Multi-byte Chinese UTF-8 + newlines + tabs on Antigravity (9,500 B) and Claude (46,000 B)
        let mixed = "中文行测试\t\"引用\"\n".repeat(2_000);
        for (host, expected_cap) in [
            (HostKind::Agy, olem_proto::AGY_TOTAL_INLINE_CAP_BYTES),
            (HostKind::Claude, olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES),
        ] {
            let (s, _) = serialize_code_mode_bounded(
                mk_resp(mixed.clone(), None),
                Some(60_000),
                host.total_inline_cap_bytes(),
            )
            .unwrap();
            assert!(
                s.len() <= expected_cap,
                "{host:?} len={} > {expected_cap}",
                s.len()
            );
            let parsed: olem_proto::CodeModeResponse = serde_json::from_str(&s).unwrap();
            assert!(parsed.truncated);
        }

        // 4. Small script content budgets (64 B, 200 B with error) preserve requested content without wiping output, while small host_cap (400 B) bounds full JSON packet
        let (s_small64, err64) = serialize_code_mode_bounded(
            mk_resp("a".repeat(200), None),
            Some(64),
            HostKind::Dsh.total_inline_cap_bytes(),
        )
        .unwrap();
        let p_small64: olem_proto::CodeModeResponse = serde_json::from_str(&s_small64).unwrap();
        assert!(!err64 && p_small64.truncated && p_small64.output.len() == 64);
        assert!(s_small64.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);

        let secret_err = format!(
            "TypeError: invalid argument token=ghp_1234567890abcdefghijklmnopqrstuv1234 {}",
            "stack_frame\n".repeat(400)
        );
        let (s_small200, err200) = serialize_code_mode_bounded(
            mk_resp("b".repeat(500), Some(secret_err.clone())),
            Some(200),
            HostKind::Dsh.total_inline_cap_bytes(),
        )
        .unwrap();
        let p_small200: olem_proto::CodeModeResponse = serde_json::from_str(&s_small200).unwrap();
        assert!(err200 && p_small200.truncated && p_small200.output.len() == 200);
        assert!(!s_small200.contains("ghp_1234567890"));
        assert!(s_small200.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);

        let (s4, err4) = serialize_code_mode_bounded(
            mk_resp("output_body".repeat(200), Some(secret_err)),
            Some(400),
            Some(400),
        )
        .unwrap();
        assert!(
            err4 && s4.len() <= 400,
            "small host envelope cap exceeded: len={} json={s4}",
            s4.len()
        );
        assert!(
            !s4.contains("ghp_1234567890"),
            "secret leaked in code_mode error: {s4}"
        );
        let p4: olem_proto::CodeModeResponse = serde_json::from_str(&s4).unwrap();
        assert_eq!(p4.status, CodeModeStatus::RuntimeError);
        assert!(p4.truncated);
        assert!(
            p4.error
                .as_deref()
                .is_some_and(|e| e.contains("TypeError:"))
        );
    }

    #[test]
    fn slice_coverage_headers_and_capped_impact_reflect_actual_delivered_lines() {
        let full_slice = olem_proto::FileSliceResult {
            path: "src/settlement.rs".into(),
            start_line: 1,
            end_line: 4,
            total_lines: 4,
            cache_hit: false,
            saved_bytes: 0,
            content: "1|line1\n2|line2\n3|line3\n4|line4".into(),
            rev: Some("bfe684".into()),
            scope: None,
        };
        let rendered_full = render_slice_section(&full_slice);
        assert!(
            rendered_full.contains("(full 1-4/4L, rev=bfe684)"),
            "{rendered_full}"
        );

        let mut resp = ImpactResponse {
            co_changes: vec![olem_proto::CoChangeMatch {
                source: olem_proto::EdgeSource::GitCoChange,
                target_file: "src/settlement.rs".into(),
                co_file: "web/dto.ts".into(),
                support: 4,
                total_target_commits: 4,
                confidence: 1.0,
                examples: vec![],
            }],
            caller_slices: vec![olem_proto::FileSliceResult {
                path: "src/big.rs".into(),
                start_line: 1,
                end_line: 20,
                total_lines: 20,
                cache_hit: false,
                saved_bytes: 0,
                content: (1..=20)
                    .map(|i| format!("{i}|pub fn line_{i}_padding_text() {{}}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
                rev: Some("a1b2c3".into()),
                scope: None,
            }],
            duration_ms: 1,
            ..Default::default()
        };
        let uncapped = render_impact_u_shaped(&resp);
        assert!(
            uncapped.contains("verify schema/type coupling before co-editing"),
            "{uncapped}"
        );
        assert!(
            uncapped.contains("src/big.rs (full L1-20/20, rev=a1b2c3)"),
            "{uncapped}"
        );

        let capped_partial = render_impact_u_shaped_capped(&resp, 720);
        assert!(
            capped_partial.contains("(partial 1-"),
            "budget-trimmed full slice must downgrade to partial: {capped_partial}"
        );
        assert!(
            !capped_partial.contains("(full L1-20/20"),
            "prelude must reflect partial delivery: {capped_partial}"
        );

        let capped_zero = render_impact_u_shaped_capped(&resp, 400);
        assert!(
            capped_zero.contains("(partial 0/20L"),
            "0-line slice must not claim full coverage: {capped_zero}"
        );
        assert!(!capped_zero.contains("(full "), "{capped_zero}");
        resp.caller_slices.clear();
    }

    #[test]
    fn call_options_are_nested_and_validate_before_indexing() {
        let mut args = call_args(json!({"symbol":"create","calls":{"direction":"both","depth":3}}));
        validate_and_prepare_mcp_args("olem_impact", &mut args).unwrap();
        let mut req: ImpactRequest = serde_json::from_value(Value::Object(args)).unwrap();
        req.validate_calls().unwrap();
        req.calls.as_mut().unwrap().depth = 0;
        assert!(
            req.validate_calls()
                .unwrap_err()
                .to_string()
                .contains("depth")
        );
    }

    #[tokio::test]
    async fn impact_accepts_its_own_python_candidate_ids_and_file_selectors() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("project");
        write_file(root.join("tgdl/__init__.py"), "");
        write_file(
            root.join("tgdl/auto_throttle.py"),
            "class MonitorAutoThrottle:\n    def enabled(self): return True\n    def monitor(self): return self.enabled()\n",
        );
        write_file(
            root.join("tgdl/preview_policy.py"),
            "class PreviewFiltered: pass\n\ndef enabled(): return False\n\ndef preview(): return enabled()\n",
        );
        let db = dir.path().join("index.sqlite");
        let server = || OlemMcpServer::direct(OlemEngine::open_with_db(&root, &db).unwrap());
        let first = server();
        let choices = first
            .expect_ok(
                "olem_impact",
                json!({"symbols":["PreviewFiltered", "enabled"]}),
            )
            .await;
        assert!(choices.contains("enabled: ambiguous"), "{choices}");
        let id = choices
            .lines()
            .filter_map(|line| line.split_once(" id=").map(|(_, id)| id))
            .find(|id| id.starts_with("tgdl/preview_policy.py#enabled@3:"))
            .unwrap_or_else(|| panic!("{choices}"));
        drop(first);
        // Reopening forces the query through the stored graph projection.
        let srv = server();
        let chosen = srv.expect_ok("olem_impact", json!({"symbols":[id]})).await;
        assert!(
            chosen.contains(&format!("{id}: found"))
                && chosen.contains("(preview) -> L3 (enabled)"),
            "{chosen}"
        );
        assert!(!chosen.contains("MonitorAutoThrottle::monitor"), "{chosen}");
        let scoped = srv
            .expect_ok(
                "olem_impact",
                json!({"symbols":["tgdl/preview_policy.py#PreviewFiltered"]}),
            )
            .await;
        assert!(scoped.contains("#PreviewFiltered: found"), "{scoped}");
        for selector in [id, "tgdl/preview_policy.py#enabled"] {
            let calls = srv
                .expect_ok(
                    "olem_impact",
                    json!({"symbols":[selector],"calls":{"direction":"callers"}}),
                )
                .await;
            let result: Value = serde_json::from_str(&calls).unwrap();
            assert_eq!(result["analysis"]["targets"][0]["candidates"][0]["id"], id);
            assert_eq!(result["edges"][0]["from_symbol"], "preview");
        }
        let stale = srv
            .expect_ok("olem_impact", json!({"symbols":[format!("{id}0")]}))
            .await;
        assert!(
            stale.contains("definition not found") && !stale.contains("Inferred Edges"),
            "{stale}"
        );
    }

    #[tokio::test]
    async fn impact_reports_static_coverage_and_calls_returns_only_graph_json() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("billing.ts"), "export function pay() {}\n");
        write_file(
            root.join("client.ts"),
            "import * as billing from './billing';\nexport function checkout() { billing['pay'](); }\n",
        );
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let text = srv
            .expect_ok("olem_impact", json!({"symbols":["pay"]}))
            .await;
        assert!(
            text.contains("checkout")
                && text.contains("1 inferred")
                && !text.contains("have 0 references"),
            "{text}"
        );
        assert!(
            text.contains("no candidates in this scope, coverage not measured"),
            "{text}"
        );
        let multi = srv
            .expect_ok("olem_impact", json!({"symbols":["checkout","pay"]}))
            .await;
        assert!(
            multi.contains("Call Paths (1)") && multi.contains("checkout -> pay"),
            "{multi}"
        );
        let result=srv.expect_ok("olem_impact",json!({"symbols":["checkout"],"calls":{"direction":"callees","depth":3,"to":"pay"}})).await;
        let graph: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(graph["path_found"], true, "{graph}");
        assert_eq!(graph["edges"][0]["kind"], "calls");
        assert_eq!(graph["edges"][0]["to_symbol"], "pay");
        assert!(graph.get("caller_slices").is_none());
    }

    #[test]
    fn impact_2hop_closure_verify_compaction_and_files_audit() {
        // All indexed sites are visible. This says nothing about dynamic callers.
        let resp = ImpactResponse {
            inferred_edges: vec![olem_proto::SemanticEdge::new(
                ("crates/api/src/handlers.rs", "handle_single", 5),
                ("crates/core/src/settlement.rs", "build_record", 18),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "hop1",
            )],
            co_changes: vec![olem_proto::CoChangeMatch {
                source: olem_proto::EdgeSource::GitCoChange,
                target_file: "crates/core/src/settlement.rs".into(),
                co_file: "migrations/002.sql".into(),
                support: 6,
                total_target_commits: 6,
                confidence: 1.0,
                examples: vec![olem_proto::CoChangeExample {
                    commit: "7979113".into(),
                    subject: "chore: rev 6".into(),
                    lines: vec!["+ -- rev 6".into()],
                }],
            }],
            caller_slices: vec![
                olem_proto::FileSliceResult {
                    path: "crates/core/src/settlement.rs".into(),
                    start_line: 1,
                    end_line: 10,
                    total_lines: 10,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: "1|pub fn build_record() {}".into(),
                    rev: Some("bfe684".into()),
                    scope: None,
                },
                olem_proto::FileSliceResult {
                    path: "crates/api/src/handlers.rs".into(),
                    start_line: 1,
                    end_line: 10,
                    total_lines: 10,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: "1|pub fn handle_single() {}".into(),
                    rev: Some("451f7f".into()),
                    scope: None,
                },
            ],
            suggested_checks: vec![
                olem_proto::SuggestedCheck {
                    kind: "test".into(),
                    target: "workspace".into(),
                    command: Some("cargo test --lib".into()),
                    reason: "affected".into(),
                },
                olem_proto::SuggestedCheck {
                    kind: "schema_sync".into(),
                    target: "migrations/002.sql".into(),
                    command: None,
                    reason: "historical co-change".into(),
                },
            ],
            duration_ms: 1,
            ..Default::default()
        };
        let rendered = render_impact_u_shaped(&resp);
        assert!(
            rendered.contains("handle_single [0 indexed callers]"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "all discovered 1-hop & 2-hop sites shown; dynamic references may be missing"
            ) && !rendered.contains("have 0 references"),
            "{rendered}"
        );
        // A partial slice may cover every known site without proving completeness.
        let mut partial_target = resp.clone();
        partial_target.caller_slices[0].end_line = 64;
        partial_target.caller_slices[0].total_lines = 400;
        let partial_rendered = render_impact_u_shaped(&partial_target);
        assert!(
            partial_rendered.contains(
                "all discovered 1-hop & 2-hop sites shown; dynamic references may be missing"
            ) && !partial_rendered.contains("have 0 references"),
            "partial target slice should report indexed coverage only: {partial_rendered}"
        );
        assert!(
            !rendered.contains("e.g. 7979113"),
            "pure function query should omit co-change commit diff bloat: {rendered}"
        );
        assert!(
            !rendered.contains("[schema_sync] migrations/002.sql"),
            "{rendered}"
        );
        assert!(rendered.contains("`cargo test --lib`"), "{rendered}");

        // 2. Failing verify strips `running 0 tests` noise and redundant FallbackBacktraceSlice block.
        let v: VerifyResponse = serde_json::from_value(json!({
            "passed": false,
            "exit_code": 101,
            "scope": "affected",
            "toolchain": "cargo",
            "executed_targets": ["cargo test"],
            "selection_rationale": "affected",
            "raw_bytes": 180,
            "folded_bytes": 180,
            "output": "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\nrunning 1 test\ntest foo ... FAILED\nthread 'foo' panicked at tests/t.rs:7:5:\nboom\n",
            "snapshot_isolated": true,
            "write_fenced": true,
            "duration_ms": 100,
            "diagnostic_snapshot": {
                "diagnostic_source": "fallback_backtrace_slice",
                "reason": "thread 'foo' panicked at tests/t.rs:7:5: | boom",
                "failed_test": "foo",
                "frames": [{
                    "function": "panic_site",
                    "file": "tests/t.rs",
                    "line": 7,
                    "locals": []
                }],
                "source_file": "tests/t.rs",
                "source_start_line": 1,
                "source_end_line": 10,
                "source_total_lines": 10,
                "source_rev": "112233",
                "source_slice": [],
                "serialized_bytes": 96
            }
        }))
        .unwrap();
        let v_txt = render_verify_mcp_text(&v);
        assert!(!v_txt.contains("running 0 tests"), "{v_txt}");
        assert!(
            !v_txt.contains("diagnostic (FallbackBacktraceSlice)"),
            "{v_txt}"
        );
        assert!(v_txt.contains("panicked at tests/t.rs:7:5:"), "{v_txt}");

        // 3. `*sandbox*` directory-segment matching, bare crate sub_path fallback, and git-ignored `.env` audit.
        let dir = tempdir().unwrap();
        let root = dir.path();
        git_ok(root, &["init", "-q"]);
        write_file(root.join(".gitignore"), ".env\n");
        write_file(
            root.join(".env"),
            "APP_TIMEOUT=30s\nSTRIPE_SECRET_KEY=sk_live_secret123456789\n",
        );
        write_file(
            root.join("crates/olem-sandbox/src/worker.rs"),
            "pub const DEFAULT_COOP_TIMEOUT_MS: u64 = 500;\n",
        );
        let exp_req: olem_proto::ExploreRequest = serde_json::from_value(json!({
            "queries": [
                { "kind": "files", "pattern": "*sandbox*" },
                { "kind": "lexical", "pattern": "DEFAULT_COOP_TIMEOUT_MS", "path": "olem-sandbox" }
            ]
        }))
        .unwrap();
        let exp = olem_graph::execute_explore(root, &exp_req).unwrap();
        assert!(
            exp.redacted_paths.contains(&".env".to_string()),
            "{:?}",
            exp.redacted_paths
        );
        let exp_txt = render_explore_mcp_text_for_root(&exp, Some(root));
        assert!(
            exp_txt.contains("crates/olem-sandbox/src/worker.rs"),
            "{exp_txt}"
        );
        assert!(exp_txt.contains("DEFAULT_COOP_TIMEOUT_MS"), "{exp_txt}");
        assert!(exp_txt.contains(".env (present on disk; untracked, git-ignored; omitted from files/git listings & values withheld; keys: APP_TIMEOUT, STRIPE_SECRET_KEY)"), "{exp_txt}");
        assert!(!exp_txt.contains("sk_live_secret"), "{exp_txt}");
    }

    #[tokio::test]
    async fn dsh_batch_apply_120_files_surfaces_verify_failure_and_disk_state_within_7700_bytes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("test_fail.py"),
            "import unittest\nclass FailTest(unittest.TestCase):\n    def test_boom(self): self.assertEqual(10, 20)\n",
        )
        .unwrap();

        let edits: Vec<Value> = (0..120)
            .map(|i| {
                json!({
                    "path": format!("packages/module_{:03}/deeply/nested/component_handler_{:03}.py", i / 10, i),
                    "create": format!("VALUE_{i} = {i}\n"),
                    "overwrite": true
                })
            })
            .collect();

        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Full,
            HostKind::Dsh,
        );
        let text = srv
            .expect_tool_error("olem_apply", json!({ "edits": edits, "verify": "full" }))
            .await;
        assert!(
            text.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
            "DSH apply receipt exceeded 7,700 B budget: {} B",
            text.len()
        );
        let first_window = &text[..text.len().min(olem_proto::DSH_TOTAL_INLINE_CAP_BYTES)];
        let first_line = first_window.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("committed 120 file(s) [disk=saved, verify=FAILED] op="),
            "line 1 must carry edit count, disk state, verify failure, and op_id: {first_line}"
        );
        assert!(first_window.contains("disk_state: edits ARE already committed on disk"));
        assert!(first_window.contains("verify FAILED:"));
        assert!(first_window.contains("details: olem status --op "));
        let fail_offset = first_window.find("verify FAILED:").unwrap();
        let file_offset = first_window
            .find("  packages/module_")
            .unwrap_or(usize::MAX);
        assert!(
            fail_offset < file_offset,
            "verify failure ({fail_offset}) must precede committed file list ({file_offset})"
        );

        let blank_rev = srv
            .handle_tool_call(
                "olem_apply",
                call_args(json!({
                    "edits": [{ "path": "test_fail.py", "target": "10", "replacement": "20", "rev": "   " }]
                })),
            )
            .await;
        assert!(
            matches!(blank_rev, McpCallOutcome::ToolError(ref m) if m.contains("[E_INVALID_REV]"))
        );

        let aborted_txt = srv.expect_tool_error("olem_apply", json!({
                "edits": [{ "path": "test_fail.py", "target": "NONEXISTENT_TOKEN", "replacement": "20" }],
                "verify": "full"
            })).await;
        assert!(aborted_txt.starts_with(
            "aborted_conflict 0 file(s) [disk=not_written, verify=skipped_edit_aborted]"
        ));
        assert!(aborted_txt.contains("disk_state: 0 files modified on disk"));
        assert!(!aborted_txt.contains("status --op"), "{aborted_txt}");
    }

    #[tokio::test]
    async fn mcp_verify_distinguishes_explicit_commands_and_zero_tests_from_full_suite() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("test_always_fail.py"),
            "import unittest\nclass T(unittest.TestCase):\n    def test_fail(self): self.assertEqual(1, 2)\n",
        )
        .unwrap();
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());

        let ok_explicit = srv
            .expect_ok(
                "olem_verify",
                json!({
                    "scope": "full",
                    "commands": [format!("{TEST_PY_BIN} -c \"print('compile ok')\"")]
                }),
            )
            .await;
        assert!(
            ok_explicit.contains("verify PASSED (explicit commands only)"),
            "{ok_explicit}"
        );
        assert!(
            ok_explicit.contains("verified=explicit_commands"),
            "{ok_explicit}"
        );
        assert!(
            !ok_explicit.contains("full scope verified"),
            "{ok_explicit}"
        );

        let zero_txt = srv
            .expect_tool_error(
                "olem_verify",
                json!({
                    "scope": "full",
                    "commands": [format!("{TEST_PY_BIN} -m unittest -k no_such_case_xyz")]
                }),
            )
            .await;
        assert!(
            zero_txt.contains("timing_ms queue=")
                && zero_txt.contains("dependency_sync=")
                && zero_txt.contains("command="),
            "{zero_txt}"
        );
        assert!(
            zero_txt.contains("[E_ZERO_TESTS_MATCHED]") && zero_txt.contains("tests=0"),
            "{zero_txt}"
        );
    }

    #[tokio::test]
    async fn dotenv_explore_batches_at_most_3_git_processes_and_reports_tracked_gitignored() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git_ok(root, &["init", "-q"]);
        std::fs::write(root.join(".env"), "SECRET_ONE=super_secret_val_1\n").unwrap();
        git_ok(root, &["add", ".env"]);
        git_ok(
            root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-q",
                "-m",
                "commit env",
            ],
        );
        std::fs::write(root.join(".gitignore"), ".env\n.env.local\n").unwrap();
        std::fs::write(root.join(".env.local"), "LOCAL_TOKEN=super_secret_val_2\n").unwrap();
        std::fs::write(root.join(".env.staging"), "STAGING_PORT=8080\n").unwrap();

        let engine = OlemEngine::open(root).unwrap();
        let req = ExploreRequest {
            worktree_root: Some(root.to_path_buf()),
            read_files: vec![".env".into(), ".env.local".into(), ".env.staging".into()],
            max_inline_bytes: Some(olem_proto::DSH_TOTAL_INLINE_CAP_BYTES),
            economic_budget: true,
            ..Default::default()
        };
        let resp = engine
            .explore_with_session(req, Some("dotenv-bench"))
            .await
            .unwrap();
        let rendered = render_explore_mcp_text_for_root(&resp, Some(root));

        let serialized_resp = serde_json::to_string(&resp).unwrap();
        assert!(
            !serialized_resp.contains("super_secret_val_1")
                && !serialized_resp.contains("super_secret_val_2")
        );
        assert!(
            resp.redacted_section.is_some(),
            "redacted_section must be precomputed once on ExploreResponse"
        );
        assert!(
            rendered.contains(".env (present on disk; git-tracked in index & HEAD, git-ignored;"),
            "tracked file matching .gitignore must report both states: {rendered}"
        );
        assert!(
            rendered.contains(".env.local (present on disk; untracked, git-ignored;"),
            "{rendered}"
        );
        assert!(
            rendered.contains(".env.staging (present on disk; untracked, not in .gitignore;"),
            "{rendered}"
        );
        engine.shutdown().await;
    }

    #[test]
    fn codex_installed_rules_evaluate_cleanly_in_js_and_stay_compact() {
        let eval_with_rquickjs = |js_body: &str| -> Vec<(String, Value)> {
            let rt = rquickjs::Runtime::new().expect("rquickjs runtime");
            let ctx = rquickjs::Context::full(&rt).expect("rquickjs context");
            let script = format!(
                "globalThis.__calls = [];\n\
                 globalThis.__err = null;\n\
                 const tools = new Proxy({{}}, {{ get: (_, k) => async (arg) => {{ globalThis.__calls.push([k, arg]); return {{}}; }} }});\n\
                 (async () => {{\n{js_body};\n}})().catch(e => {{ globalThis.__err = String(e && e.stack ? e.stack : e); }});"
            );
            ctx.with(|ctx| {
                ctx.eval::<(), _>(script.as_bytes()).expect("rquickjs eval");
                ctx.drain_jobs().map_err(|_| "drain_jobs error").unwrap();
            });
            let json_out: String = ctx.with(|ctx| {
                let err: Option<String> = ctx.globals().get("__err").expect("read __err");
                if let Some(e) = err {
                    panic!("QuickJS Codex rule evaluation failed: {e}");
                }
                ctx.eval::<String, _>("JSON.stringify(globalThis.__calls)")
                    .expect("stringify __calls")
            });
            serde_json::from_str(&json_out).expect("parse QuickJS calls")
        };

        let has_node = std::process::Command::new("node")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());

        for mode in [OlemMode::Lite, OlemMode::Full] {
            for is_global in [false, true] {
                let dir = tempdir().unwrap();
                let policy = crate::InstallPolicy {
                    rules: crate::RulePolicy::Strict,
                    rewrite: false,
                };
                let config_dir = if is_global {
                    let gpaths = crate::installer::GlobalHostPaths::under_home(dir.path());
                    let fake_bin = dir.path().join("fake-olem");
                    std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
                    crate::installer::install_codex_global(&gpaths, &fake_bin, mode, policy, false)
                        .unwrap();
                    gpaths.codex_dir
                } else {
                    let opts = crate::installer::InstallOptions {
                        target_dir: dir.path().to_path_buf(),
                        policy,
                        olem_binary: PathBuf::from("/usr/local/bin/olem"),
                        repo_root: dir.path().to_path_buf(),
                        mode,
                        dry_run: false,
                    };
                    crate::installer::install_codex(&opts).unwrap();
                    dir.path().join(".codex")
                };
                let settings = crate::installer::installation(&config_dir)
                    .unwrap()
                    .unwrap();
                let md = crate::installer::workflow(
                    "codex",
                    settings.mode,
                    settings.policy.rules,
                    is_global,
                );
                let byte_cap = match (mode, is_global) {
                    (OlemMode::Lite, false) => 1_020,
                    (OlemMode::Lite, true) => 1_130,
                    (OlemMode::Full, false) => 1_450,
                    (OlemMode::Full, true) => 1_600,
                };
                assert!(
                    md.len() <= byte_cap,
                    "Codex AGENTS.md ({mode:?}, global={is_global}) exceeded {byte_cap} B cap: {} B:\n{md}",
                    md.len()
                );

                let expected_tools = crate::installer::active_tool_names(mode);
                for tool in expected_tools {
                    let token = format!("tools.mcp__olem__{tool}");
                    assert_eq!(
                        md.matches(&token).count(),
                        1,
                        "expected {token} exactly once (deduped) in {mode:?} global={is_global}:\n{md}"
                    );
                }

                let mut snippets = Vec::new();
                let mut rest = md.as_str();
                while let Some(s) = rest.find('`') {
                    let after_s = &rest[s + 1..];
                    let Some(e) = after_s.find('`') else { break };
                    let code = &after_s[..e];
                    if code.starts_with("await tools.mcp__olem__") {
                        snippets.push(code.to_string());
                    }
                    rest = &after_s[e + 1..];
                }
                assert_eq!(
                    snippets.len(),
                    expected_tools.len(),
                    "unexpected snippet count for {mode:?} global={is_global}: {snippets:?}"
                );

                let js_body = snippets.join(";\n");
                let mut call_sets = vec![("rquickjs", eval_with_rquickjs(&js_body))];
                if has_node {
                    let script = format!(
                        "const calls = [];\nconst tools = new Proxy({{}}, {{ get: (_, k) => async (arg) => {{ calls.push([k, arg]); return {{}}; }} }});\n(async () => {{\n{js_body};\nconsole.log(JSON.stringify(calls));\n}})().catch(e => {{ console.error(e); process.exit(1); }});"
                    );
                    let out = std::process::Command::new("node")
                        .args(["-e", &script])
                        .output()
                        .expect("node execution");
                    assert!(
                        out.status.success(),
                        "Codex rule Node JS evaluation failed ({mode:?}, global={is_global}): {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    call_sets.push(("node", serde_json::from_slice(&out.stdout).unwrap()));
                }

                for (engine_label, calls) in call_sets {
                    assert_eq!(
                        calls.len(),
                        snippets.len(),
                        "{engine_label} call count mismatch"
                    );
                    let mut called_short_names: Vec<String> = Vec::new();
                    for (full_name, arg_val) in calls {
                        let short = full_name
                            .strip_prefix("mcp__olem__")
                            .expect("mcp__olem__ prefix");
                        called_short_names.push(short.to_string());
                        let raw_obj = arg_val.as_object().expect("object args");
                        if is_global {
                            assert_eq!(
                                raw_obj.get("cwd").and_then(Value::as_str),
                                Some("<workspace_root>"),
                                "{engine_label} global {short} missing cwd"
                            );
                        } else {
                            assert!(
                                !raw_obj.contains_key("cwd"),
                                "{engine_label} project {short} must not pass cwd"
                            );
                        }
                        if short == "olem_verify" {
                            let sc = raw_obj
                                .get("scope")
                                .and_then(Value::as_str)
                                .expect("scope must be string, not bitwise-OR number");
                            assert!(matches!(sc, "affected" | "full"), "invalid scope {sc}");
                        }
                        if short == "olem_apply" {
                            let vf = raw_obj
                                .get("verify")
                                .and_then(Value::as_str)
                                .expect("verify must be string, not bitwise-OR number");
                            assert!(matches!(vf, "affected" | "full"), "invalid verify {vf}");
                        }
                        let mut obj = raw_obj.clone();
                        validate_and_prepare_mcp_args(short, &mut obj).unwrap_or_else(|e| {
                            panic!("{engine_label} {short} failed MCP validation: {e} ({obj:?})")
                        });
                        let prepared = Value::Object(obj);
                        match short {
                            "olem_verify" => {
                                let r: VerifyRequest = serde_json::from_value(prepared).unwrap();
                                assert_eq!(r.scope, VerifyScope::Affected);
                            }
                            "olem_explore" => {
                                let r: ExploreRequest = serde_json::from_value(prepared).unwrap();
                                assert!(!r.queries.is_empty());
                            }
                            "olem_impact" => {
                                let r: ImpactRequest = serde_json::from_value(prepared).unwrap();
                                assert!(!r.symbols.is_empty() && !r.paths.is_empty());
                            }
                            "olem_code_mode" => {
                                let r: CodeModeRequest = serde_json::from_value(prepared).unwrap();
                                assert!(!r.code.is_empty());
                            }
                            "olem_apply" => {
                                let r: ApplyRequest = serde_json::from_value(prepared).unwrap();
                                assert!(!r.edits.is_empty());
                                assert_eq!(r.verify, Some(VerifyScope::Affected));
                            }
                            "olem_exec" => {
                                let r: ExecRequest = serde_json::from_value(prepared).unwrap();
                                assert!(!r.command.is_empty());
                            }
                            other => panic!("unexpected tool {other}"),
                        }
                    }
                    let expected_set: HashSet<&str> = expected_tools.iter().copied().collect();
                    let actual_set: HashSet<&str> =
                        called_short_names.iter().map(String::as_str).collect();
                    assert_eq!(
                        actual_set, expected_set,
                        "{engine_label} active tool coverage mismatch"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn impact_91_92_line_same_file_target_and_caller_keeps_slices_and_reconciles_dedup() {
        for total_lines in [90usize, 91, 92] {
            let dir = tempdir().unwrap();
            let root = dir.path();
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"same_file_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            let mut lines = vec![
                "pub fn target_calc(x: i32) -> i32 {".to_string(),
                "    x + 1".to_string(),
                "}".to_string(),
            ];
            while lines.len() + 4 < total_lines {
                lines.push(format!("// line {}", lines.len() + 1));
            }
            lines.push("pub fn internal_caller(v: i32) -> i32 {".to_string());
            lines.push("    target_calc(v) * 2".to_string());
            lines.push("}".to_string());
            while lines.len() < total_lines {
                lines.push(format!("// tail {}", lines.len() + 1));
            }
            let content = format!("{}\n", lines.join("\n"));
            assert!(content.len() < 3_600 && content.lines().count() == total_lines);
            std::fs::write(root.join("src/lib.rs"), &content).unwrap();

            let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
            let txt = srv
                .expect_ok(
                    "olem_impact",
                    json!({ "symbols": ["target_calc"], "paths": ["src/lib.rs"] }),
                )
                .await;
            assert!(
                txt.contains("=== Slice src/lib.rs:") && txt.contains("rev="),
                "{total_lines}-line file lost target slice: {txt}"
            );
            assert!(
                txt.contains("pub fn target_calc") && txt.contains("target_calc(v) * 2"),
                "{total_lines}-line file must include both definition and internal call site: {txt}"
            );

            // For 92 lines, middle lines (e.g. L35-L50) not delivered in the merged definition + call windows
            // must NOT be falsely deduplicated as a cache hit on a subsequent read.
            if total_lines == 92 {
                let mid_read = srv
                    .expect_ok(
                        "olem_explore",
                        json!({ "read_files": ["src/lib.rs:35-50"] }),
                    )
                    .await;
                assert!(
                    mid_read.contains("// line 40")
                        && !mid_read.contains("Verified identical on disk"),
                    "uncovered middle lines must be delivered raw: {mid_read}"
                );
            }
        }

        let dir2 = tempdir().unwrap();
        let root2 = dir2.path();
        std::fs::create_dir_all(root2.join("src")).unwrap();
        std::fs::create_dir_all(root2.join("tests")).unwrap();
        std::fs::write(
            root2.join("src/target.rs"),
            "pub fn core_api() -> i32 { 1 }\n",
        )
        .unwrap();
        for i in 0..6 {
            std::fs::write(
                root2.join(format!("src/caller_{i}.rs")),
                format!("pub fn c_{i}() -> i32 {{ crate::target::core_api() }}\n"),
            )
            .unwrap();
        }
        std::fs::write(
            root2.join("tests/core_it.rs"),
            "#[test] fn t() { assert_eq!(1, 1); }\n",
        )
        .unwrap();
        let mut edges = Vec::new();
        for i in 0..3 {
            edges.push(olem_proto::SemanticEdge::new(
                (format!("src/caller_{i}.rs"), format!("c_{i}"), 1),
                ("src/target.rs", "core_api", 1),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            ));
        }
        for i in 3..6 {
            edges.push(olem_proto::SemanticEdge::new(
                (format!("src/caller_{i}.rs"), "<module>", 1),
                ("src/target.rs", "core_api", 1),
                olem_proto::EdgeKind::Imports,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            ));
        }
        let imp_req = ImpactRequest {
            symbols: vec!["core_api".into()],
            paths: vec!["src/target.rs".into()],
            ..Default::default()
        };
        let imp_resp = ImpactResponse {
            exact_edges: edges,
            affected_tests: vec!["tests/core_it.rs".into()],
            duration_ms: 1,
            ..Default::default()
        };
        let reqs = crate::followup::impact_followup_slice_requests(root2, &imp_req, &imp_resp);
        assert!(
            reqs.iter().any(|r| r.path == "tests/core_it.rs"),
            "affected external test must retain a candidate slot even with 6+ callers: {reqs:?}"
        );
    }

    #[tokio::test]
    async fn targetless_rev_guarded_blocks_expand_pure_and_mixed_atomically_and_reject_stale_rev() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let initial = "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n\n// Schema rev 6\n";
        std::fs::write(root.join("a.rs"), initial).unwrap();
        let rev: String = blake3::hash(initial.as_bytes()).to_hex()[..6].to_string();

        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let stale = srv
            .handle_tool_call(
                "olem_apply",
                call_args(json!({
                    "edits": [{
                        "path": "a.rs",
                        "rev": "000000",
                        "blocks": [
                            { "start_line": 1, "end_line": 3, "replacement": "pub fn alpha() -> i32 {\n    10\n    + 5\n}" }
                        ]
                    }]
                })),
            )
            .await;
        assert!(
            matches!(stale, McpCallOutcome::ToolError(ref t) if t.contains("stale rev")),
            "expected stale rev rejection, got {stale:?}"
        );

        let ok_txt = srv.expect_ok("olem_apply", json!({
                "edits": [{
                    "path": "a.rs",
                    "rev": rev,
                    "blocks": [
                        { "start_line": 1, "end_line": 3, "replacement": "pub fn alpha() -> i32 {\n    10\n    + 5\n}" },
                        { "start_line": 5, "end_line": 7, "replacement": "pub fn beta() -> i32 {\n    20\n}" },
                        { "target": "// Schema rev 6", "replacement": "// Schema rev 7" }
                    ]
                }]
            })).await;
        assert!(ok_txt.contains("committed 1 file(s)"), "{ok_txt}");
        let updated = std::fs::read_to_string(root.join("a.rs")).unwrap();
        assert_eq!(
            updated,
            "pub fn alpha() -> i32 {\n    10\n    + 5\n}\n\npub fn beta() -> i32 {\n    20\n}\n\n// Schema rev 7\n"
        );
    }

    #[test]
    fn monorepo_l0_covers_all_9_packages_skipping_stubs_and_oversized_files() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        for idx in 0..9 {
            let pkg = format!("pkg-{idx}");
            let src = root.join("crates").join(&pkg).join("src");
            std::fs::create_dir_all(&src).unwrap();
            std::fs::write(src.join("lib.rs"), "pub mod core;\npub mod tiny;\n").unwrap();
            std::fs::write(src.join("tiny.rs"), "pub fn helper() -> i32 { 1 }\n").unwrap();
            let mut body = format!(
                "pub const DEFAULT_LIMIT_{idx}: usize = {};\n",
                (idx + 1) * 64
            );
            for line_no in 0..40 {
                body.push_str(&format!(
                    "pub fn work_{idx}_{line_no}() -> usize {{ DEFAULT_LIMIT_{idx} }}\n"
                ));
            }
            std::fs::write(src.join("core.rs"), body).unwrap();
            if idx == 4 {
                let huge = "pub fn giant() {}\n".repeat(9_000);
                assert!(huge.len() > 128 * 1024);
                std::fs::write(src.join("oversized.rs"), huge).unwrap();
            }
        }
        let l0 = olem_graph::build_l0_map_fast(root, 760, 50);
        for idx in 0..9 {
            let expected_pkg = format!("crates/pkg-{idx}/src/core.rs");
            assert!(
                l0.rendered.contains(&expected_pkg),
                "expected {expected_pkg} in 9-crate L0 map, got:\n{}",
                l0.rendered
            );
        }
    }

    #[tokio::test]
    async fn impact_followup_dropped_slice_is_not_cache_hit_across_direct_and_daemon() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let pkg_rel = "crates/subsystems/billing_ledger_settlement_engine/src";
        std::fs::create_dir_all(root.join(pkg_rel)).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"reconcile_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"crates/subsystems/billing_ledger_settlement_engine/src/lib.rs\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join(pkg_rel).join("core.rs"),
            "pub fn fee_calc(v: i64) -> i64 {\n    v + 10\n}\n",
        )
        .unwrap();
        let caller_names = [
            "deeply_nested_workflow_caller_alpha",
            "deeply_nested_workflow_caller_beta",
            "deeply_nested_workflow_caller_gamma",
        ];
        for (idx, cname) in caller_names.iter().enumerate() {
            let mut body = String::from("use crate::core::fee_calc;\n");
            for i in 1..=36 {
                body.push_str(&format!(
                    "pub fn step_{idx}_{i}(x: i64) -> i64 {{ x + {} }}\n",
                    idx * 100 + i
                ));
            }
            body.push_str(&format!(
                "pub fn invoke_{idx}(x: i64) -> i64 {{ fee_calc(x) }}\n"
            ));
            assert!(body.len() <= 3_500, "{cname} len={}", body.len());
            std::fs::write(root.join(pkg_rel).join(format!("{cname}.rs")), body).unwrap();
        }
        // Add an external test with a long path so 5 long-path slice descriptors exceed the 480 B prelude reserve,
        // guaranteeing `explore_session` fetches & registers all 5 full slices before U-shape capping trims tail lines!
        let test_rel_dir = "tests/subsystems/billing_ledger_settlement_engine";
        std::fs::create_dir_all(root.join(test_rel_dir)).unwrap();
        let test_rel_file = format!("{test_rel_dir}/deeply_nested_settlement_integration_test.rs");
        let mut test_body = String::from("use reconcile_demo::core::fee_calc;\n");
        for i in 1..=22 {
            test_body.push_str(&format!(
                "fn helper_case_{i}(v: i64) -> i64 {{ v + {i} }}\n"
            ));
        }
        test_body.push_str("#[test]\nfn fee_calc_roundtrip() { assert_eq!(fee_calc(5), 15); }\n");
        assert!(test_body.len() <= 3_500);
        std::fs::write(root.join(&test_rel_file), test_body).unwrap();

        std::fs::write(
            root.join(pkg_rel).join("lib.rs"),
            format!(
                "pub mod core;\npub mod {};\npub mod {};\npub mod {};\n",
                caller_names[0], caller_names[1], caller_names[2]
            ),
        )
        .unwrap();

        let core_rel = format!("{pkg_rel}/core.rs");
        // Verify helper: finds a slice partially trimmed (`(partial 1-E/TL`) or omitted by post-hoc impact capping,
        // then reads the omitted lines via `olem_explore` and asserts raw lines (never `[Cache Hit]`).
        let find_omitted_spec = |impact_txt: &str| -> String {
            for line in impact_txt.lines() {
                if let Some(rest) = line.strip_prefix("=== Slice ")
                    && line.contains("(partial ")
                    && let Some((path, rhs)) = rest.split_once(":L1-L")
                    && let Some((end_s, after_e)) = rhs.split_once(" (partial ")
                    && let Some((_, tot_part)) = after_e.split_once('/')
                    && let Some((tot_s, _)) = tot_part.split_once('L')
                    && let (Ok(end_l), Ok(tot_l)) = (end_s.parse::<usize>(), tot_s.parse::<usize>())
                    && end_l < tot_l
                {
                    return format!("{}:{}-{tot_l}", path.trim(), end_l + 1);
                }
            }
            for cname in caller_names.iter().rev() {
                let p = format!("{pkg_rel}/{cname}.rs");
                if !impact_txt.contains(&format!("=== Slice {p}:")) {
                    return p;
                }
            }
            if !impact_txt.contains(&format!("=== Slice {test_rel_file}:")) {
                return test_rel_file.clone();
            }
            panic!(
                "expected at least one partially trimmed or omitted slice under DSH 7,700 B cap:\n{impact_txt}"
            );
        };

        let engine = OlemEngine::open(&root).unwrap();

        // 1. Direct backend under tight DSH cap (7,700 B)
        let direct_srv =
            OlemMcpServer::direct_with_options(engine.clone(), OlemMode::Full, HostKind::Dsh);
        let impact_direct = direct_srv
            .invoke_tool_json(
                "olem_impact",
                json!({ "paths": [&core_rel], "symbols": ["fee_calc"] }),
            )
            .await
            .unwrap();
        assert!(impact_direct.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
        let omitted_direct = find_omitted_spec(&impact_direct);
        let explore_direct = direct_srv
            .invoke_tool_json("olem_explore", json!({ "read_files": [&omitted_direct] }))
            .await
            .unwrap();
        assert!(
            !explore_direct.contains("cache_hit=true") && !explore_direct.contains("[Cache Hit]"),
            "Direct backend must reconcile omitted followup lines ({omitted_direct}):\n{explore_direct}"
        );

        // 2. DynamicDaemon direct backend (`--global --direct` style)
        let dyn_direct_srv = OlemMcpServer::via_dynamic_daemon(
            root.clone(),
            None,
            "dyn-direct-sess".into(),
            None,
            OlemMode::Full,
            HostKind::Dsh,
        )
        .with_explicit_default_root(true);
        let impact_dyn = dyn_direct_srv
            .invoke_tool_json(
                "olem_impact",
                json!({ "paths": [&core_rel], "symbols": ["fee_calc"] }),
            )
            .await
            .unwrap();
        let omitted_dyn = find_omitted_spec(&impact_dyn);
        let explore_dyn = dyn_direct_srv
            .invoke_tool_json("olem_explore", json!({ "read_files": [&omitted_dyn] }))
            .await
            .unwrap();
        assert!(
            !explore_dyn.contains("cache_hit=true") && !explore_dyn.contains("[Cache Hit]"),
            "DynamicDaemon direct backend must reconcile omitted followup lines ({omitted_dyn}):\n{explore_dyn}"
        );

        // 3. Managed Daemon IPC backend (`via_daemon_with_options`)
        let sock = root.join("reconcile-g1.sock");
        let daemon_srv = crate::daemon::DaemonServer::new(engine.clone(), sock.clone());
        let daemon_task = tokio::spawn(daemon_srv.serve());
        for _ in 0..80 {
            if matches!(
                DaemonClient::send(&sock, &DaemonRequest::Ping).await,
                Ok(DaemonResponse::Pong { .. })
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ipc_srv = OlemMcpServer::via_daemon_with_options(
            root.clone(),
            sock.clone(),
            "daemon-g1-sess".into(),
            OlemMode::Full,
            HostKind::Dsh,
        );
        let impact_ipc = ipc_srv
            .invoke_tool_json(
                "olem_impact",
                json!({ "paths": [&core_rel], "symbols": ["fee_calc"] }),
            )
            .await
            .unwrap();
        let omitted_ipc = find_omitted_spec(&impact_ipc);
        let explore_ipc = ipc_srv
            .invoke_tool_json("olem_explore", json!({ "read_files": [&omitted_ipc] }))
            .await
            .unwrap();
        assert!(
            !explore_ipc.contains("cache_hit=true") && !explore_ipc.contains("[Cache Hit]"),
            "Daemon IPC backend must reconcile omitted followup lines ({omitted_ipc}) via ClearSessionReads.drop_spans:\n{explore_ipc}"
        );

        let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
        let _ = daemon_task.await;
        engine.shutdown().await;
    }

    #[test]
    fn capped_impact_does_not_deliver_a_blank_prefix_as_source() {
        let response = ImpactResponse {
            caller_slices: vec![FileSliceResult {
                path: "links.py".into(),
                start_line: 99,
                end_line: 100,
                total_lines: 191,
                content: format!("99|\n100|{}", "x".repeat(800)),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (text, delivered) = render_impact_u_shaped_capped_with_delivered(&response, 500);
        assert!(
            !text.contains("99|") && !text.contains("Slice links.py"),
            "{text}"
        );
        assert!(delivered.is_empty());
    }

    #[test]
    fn capped_impact_keeps_the_original_path_when_it_looks_like_a_header() {
        for path in [
            "src/parser:L12.rs",
            "src/cache_hit=true.ts",
            "src/filename\n123|not source.rs",
            "src/文件 — rev=example.rs",
        ] {
            let response = ImpactResponse {
                caller_slices: vec![FileSliceResult {
                    path: path.into(),
                    start_line: 1,
                    end_line: 60,
                    total_lines: 60,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: (1..=60)
                        .map(|i| format!("{i}|fn run_step_{i}() {{}}"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    rev: Some("45ff".into()),
                    scope: None,
                }],
                ..Default::default()
            };
            let (text, delivered) = render_impact_u_shaped_capped_with_delivered(&response, 750);
            let last = text
                .lines()
                .filter_map(parse_numbered_slice_line)
                .next_back()
                .unwrap();
            assert!(last < 60 && text.len() <= 750);
            assert_eq!(delivered, [(path.to_string(), 1, last)]);
            assert!(text.contains(&format!(
                "=== Slice {path}:L1-L{last} (partial 1-{last}/60L, rev=45ff)"
            )));
        }
    }

    #[test]
    fn impact_u_shaped_hard_truncate_clamps_delivered_spans_to_surviving_complete_lines() {
        let mut slice_lines = Vec::new();
        for i in 1..=30 {
            slice_lines.push(format!("{i}|pub fn line_fn_{i}() -> usize {{ {i} }}"));
        }
        let resp = ImpactResponse {
            exact_edges: (0..25)
                .map(|i| {
                    olem_proto::SemanticEdge::new(
                        (
                            format!("crates/module_{i}/src/handler.rs"),
                            format!("very_long_caller_symbol_name_{i}"),
                            i + 1,
                        ),
                        ("crates/core/src/lib.rs", "core_target", 1),
                        olem_proto::EdgeKind::Calls,
                        olem_proto::EdgeSource::SyntaxInferred,
                        "",
                    )
                })
                .collect(),
            duration_ms: 1,
            caller_slices: vec![FileSliceResult {
                path: "crates/core/src/lib.rs".into(),
                scope: None,
                rev: Some("a1b2c3".into()),
                start_line: 1,
                end_line: 30,
                total_lines: 30,
                cache_hit: false,
                saved_bytes: 0,
                content: slice_lines.join("\n"),
            }],
            ..Default::default()
        };

        // Force tight caps where hard truncation triggers across or before the slice body.
        for cap in [360usize, 650, 1_100, 1_500] {
            let (rendered, delivered) = render_impact_u_shaped_capped_with_delivered(&resp, cap);
            assert!(
                rendered.len() <= cap,
                "rendered impact ({}) exceeded cap ({cap}):\n{rendered}",
                rendered.len()
            );
            let actual_numbered: Vec<usize> = rendered
                .lines()
                .filter_map(parse_numbered_slice_line)
                .collect();
            if actual_numbered.is_empty() {
                assert!(
                    delivered.is_empty(),
                    "no numbered slice lines survived at cap={cap}, yet delivered={delivered:?}"
                );
            } else if let Some((_, s, e)) = delivered.last() {
                let last_printed = *actual_numbered.last().unwrap();
                assert!(
                    *s == *actual_numbered.first().unwrap() && *e <= last_printed,
                    "delivered ({s}, {e}) exceeded surviving printed lines {:?} at cap={cap}",
                    actual_numbered
                );
            }
        }
    }

    #[tokio::test]
    async fn read_followup_slice_requests_keeps_all_primary_file_windows_in_batch1() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let mut big = String::new();
        for i in 1..=140 {
            big.push_str(&format!("pub fn big_fn_{i}() -> usize {{ {i} }}\n"));
        }
        std::fs::write(root.join("src/big.rs"), big).unwrap();
        std::fs::write(root.join("src/caller.rs"), "pub fn call() -> usize { 1 }\n").unwrap();

        let engine = OlemEngine::open(&root).unwrap();
        let srv = OlemMcpServer::direct(engine.clone());

        // 1. Primary file ONLY with 2 disjoint windows -> Batch 2 must have 0 requests (no Batch 2 RPC).
        let primary_only = vec![
            SliceRequest {
                path: "src/big.rs".into(),
                start_line: Some(1),
                end_line: Some(15),
                ..Default::default()
            },
            SliceRequest {
                path: "src/big.rs".into(),
                start_line: Some(110),
                end_line: Some(125),
                ..Default::default()
            },
        ];
        let [b1, b2] = OlemMcpServer::partition_followup_slice_batches(primary_only.clone());
        assert_eq!(b1.len(), 2);
        assert!(b2.is_empty());

        let out = srv
            .read_followup_slice_requests(&root, primary_only, 6_000, ReadContext::Connection)
            .await;
        assert_eq!(out.slices.len(), 2);
        assert_eq!(
            srv.session_followup_batch_calls(),
            (1, 0),
            "both windows of primary file must execute together in Batch 1 without spilling to Batch 2"
        );

        // 2. Two primary-file windows + one secondary caller -> Batch 1 (2 windows) + Batch 2 (1 caller).
        let mixed = vec![
            SliceRequest {
                path: "src/big.rs".into(),
                start_line: Some(20),
                end_line: Some(30),
                ..Default::default()
            },
            SliceRequest {
                path: "src/big.rs".into(),
                start_line: Some(60),
                end_line: Some(70),
                ..Default::default()
            },
            SliceRequest {
                path: "src/caller.rs".into(),
                start_line: Some(1),
                end_line: Some(1),
                ..Default::default()
            },
        ];
        let [mb1, mb2] = OlemMcpServer::partition_followup_slice_batches(mixed.clone());
        assert_eq!((mb1.len(), mb2.len()), (2, 1));
        let out_mixed = srv
            .read_followup_slice_requests(&root, mixed, 6_000, ReadContext::Connection)
            .await;
        assert_eq!(out_mixed.slices.len(), 3);
        assert_eq!(srv.session_followup_batch_calls(), (2, 1));
        engine.shutdown().await;
    }

    #[test]
    fn verify_and_impact_keep_failure_status_and_recovery_under_the_host_cap() {
        let cap = olem_proto::DSH_TOTAL_INLINE_CAP_BYTES;
        let v: VerifyResponse = serde_json::from_value(json!({
            "passed":false, "exit_code":9, "scope":"affected", "toolchain":"custom-shell",
            "executed_targets":[format!("python3 -c '{}'", "长".repeat(4000))],
            "selection_rationale":"explicit", "raw_bytes":12000, "folded_bytes":400,
            "output":"error: payment mismatch", "snapshot_isolated":true, "duration_ms":100,
            "spill_id":"spill-test-continue", "persistence_warning":"receipt write failed"
        }))
        .unwrap();
        let check = |text: String| {
            assert!(text.len() <= cap, "{} > {cap}", text.len());
            for token in [
                "verify FAILED",
                "exit=9",
                "error: payment mismatch",
                "spill-test-continue",
                "receipt write failed",
            ] {
                assert!(text.contains(token), "missing {token} in {text}");
            }
        };
        check(render_verify_mcp_text(&v));
        let mut v = v;
        v.rule_results.push(olem_proto::VerifyRuleResult {
            name: "integration".into(),
            kind: "checks".into(),
            status: olem_proto::VerifyRuleStatus::Skipped,
            reason: Some("长说明".repeat(1500)),
            missing_env: vec![],
            missing_files: vec![],
            executed_commands: vec![],
            tests: vec![],
            exit_code: None,
        });
        let mut text = render_verify_mcp_text(&v);
        assert!(text.len() > cap);
        fit_verify_text(&mut text, Some(&v), cap);
        check(text);
        let impact = ImpactResponse {
            warnings: vec!["long dependency warning ".repeat(500)],
            verify_report: Some(v),
            ..Default::default()
        };
        check(render_impact_u_shaped_capped(&impact, cap));
    }

    #[tokio::test]
    async fn apply_ast_failure_shows_staged_line_and_disk_revision_for_retry() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("query.py");
        let original = format!("# {}\nresult = 1\n", "前文".repeat(100));
        std::fs::write(&file, &original).unwrap();
        let rev = blake3::hash(original.as_bytes()).to_hex()[..6].to_owned();
        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(dir.path()).unwrap(),
            OlemMode::Full,
            HostKind::Dsh,
        );
        let failed = srv
            .expect_tool_error(
                "olem_apply",
                json!({
                    "op_id": "query-edit",
                    "edits": [{ "path": "query.py", "rev": rev, "start_line": 2, "end_line": 2,
                                "replacement": "count = 1\nresult = @ 3" }],
                    "verify": "affected"
                }),
            )
            .await;
        assert!(
            failed.starts_with(
                "aborted_ast 0 file(s) [disk=not_written, verify=skipped_edit_aborted]"
            ),
            "{failed}"
        );
        assert!(failed.contains("(staged, on disk near L2)"), "{failed}");
        assert_eq!(failed.matches(">3|result = @ 3").count(), 1, "{failed}");
        assert!(failed.contains(" 2|count = 1"), "{failed}");
        let (staged, disk) = failed
            .split_once("On-disk source for rejected edits")
            .unwrap();
        assert!(staged.contains(">3|result = @ 3"));
        assert!(
            disk.contains(&format!("rev={rev}")) && disk.contains("2|result = 1"),
            "{failed}"
        );
        assert!(!failed.contains("status --op") && !failed.contains("closing braces"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);

        let fixed = srv
            .expect_ok(
                "olem_apply",
                json!({
                    "op_id": "query-edit",
                    "edits": [{ "path": "query.py", "target": "result = 1", "replacement": "result = 3", "rev": rev }]
                }),
            )
            .await;
        assert!(
            fixed.starts_with("committed 1 file(s) [disk=saved"),
            "{fixed}"
        );
        assert_eq!(
            std::fs::read_to_string(file).unwrap(),
            original.replace("result = 1", "result = 3")
        );
    }

    #[test]
    fn apply_ast_context_keeps_long_lines_or_centers_on_the_character_column() {
        let mut resp = ApplyResponse::aborted(
            Some("op-no-receipt".into()),
            false,
            EditStatus::AbortedAst,
            "rejected".into(),
        );
        let marked = format!(">69|{}@bad{}", "前".repeat(200), "后".repeat(200));
        resp.ast_diagnostics.push(olem_proto::AstDiagnostic {
            path: "query.py".into(),
            grammar: olem_proto::GrammarId::Python,
            baseline_errors: 0,
            new_errors: 1,
            line: 69,
            original_line: None,
            column: 201,
            kind: "ERROR".into(),
            context_snippet: format!(" 68|{}\n{marked}\n 70|after", "long".repeat(300)),
        });
        let cap = olem_proto::DSH_TOTAL_INLINE_CAP_BYTES;
        let text = render_apply_mcp_text_bounded(&resp, Some(cap));
        assert!(text.contains(&marked), "{text}");
        assert!(!text.contains("status --op"));
        let diag = &mut resp.ast_diagnostics[0];
        diag.column = 4501;
        diag.context_snippet = format!(">69|{}@bad{}", "前".repeat(4500), "后".repeat(4500));
        let mut second = diag.clone();
        second.path = "other.py".into();
        resp.ast_diagnostics.push(second);
        let full = render_apply_mcp_text(&resp);
        assert!(full.contains(&resp.ast_diagnostics[0].context_snippet));
        assert!(!full.contains("status --op"));
        let text = render_apply_mcp_text_bounded(&resp, Some(cap));
        assert!(text.len() <= cap);
        let line = text.lines().find(|line| line.starts_with(">69|")).unwrap();
        assert!(line.starts_with(">69|…") && line.ends_with('…'));
        assert!(line.contains("前@bad后"));
        assert!(text.contains("more failure diagnostic(s) omitted"));
        assert!(!text.contains("status --op"));
    }

    #[test]
    fn apply_receipt_budgets_failed_files_and_preserves_details_across_host_caps() {
        let resp = ApplyResponse {
            op_id: Some("op-partial-budget-99".into()),
            edit_status: EditStatus::PartiallyCommitted,
            verify_status: VerifyStatus::SkippedPartialCommit,
            files: (0..60)
                .map(|i| olem_proto::EditedFileSummary {
                    path: format!("crates/pkg_{i:02}/src/committed_module_{i:02}.rs"),
                    encoding: "utf-8".into(),
                    line_ending: "lf".into(),
                    old_hash: "111111".into(),
                    new_hash: "222222".into(),
                    bytes_before: 100,
                    bytes_after: 120,
                    changed_ranges: vec!["L10-L20".into()],
                    modified_symbols: vec![format!("fn_committed_{i}")],
                    notes: vec![],
                })
                .collect(),
            failed_files: (0..90)
                .map(|i| olem_proto::FailedFileEdit {
                    path: format!("crates/pkg_{i:02}/src/broken_handler_{i:02}.rs"),
                    error: "syntax error rejected by AST gate".into(),
                    ast_diagnostic: Some(olem_proto::AstDiagnostic {
                        path: format!("crates/pkg_{i:02}/src/broken_handler_{i:02}.rs"),
                        original_line: None,
                        grammar: olem_proto::GrammarId::Rust,
                        line: 42,
                        column: 5,
                        kind: "ERROR".into(),
                        baseline_errors: 0,
                        new_errors: 1,
                        context_snippet: "41| fn broken() {\n42|     let x = ;\n".repeat(16),
                    }),
                })
                .collect(),
            ast_diagnostics: vec![],
            error: Some("partial commit completed with 90 rejected files".into()),
            verify_report: None,
        };

        for cap in [
            olem_proto::DSH_TOTAL_INLINE_CAP_BYTES,
            olem_proto::AGY_TOTAL_INLINE_CAP_BYTES,
            olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES,
        ] {
            let text = render_apply_mcp_text_bounded(&resp, Some(cap));
            assert!(
                text.len() <= cap,
                "bounded apply receipt ({} B) exceeded {cap} B cap",
                text.len()
            );
            assert!(
                text.contains("details: olem status --op op-partial-budget-99")
                    && text.contains("only re-apply failed_files")
                    && text.contains("new op_id or omit op_id"),
                "details recovery command must never be truncated at cap={cap}:\n{text}"
            );
            assert!(
                text.contains("more failure diagnostic(s) omitted")
                    || text.contains("more committed file(s) omitted"),
                "expected budget omission footer at cap={cap}:\n{text}"
            );
        }
    }

    #[test]
    fn mcp_arg_normalization_lifts_query_read_files_fresh_and_edit_verify_without_weakening_m8() {
        // 1. queries[] kind:"read_files" & kind:"file" lift into top-level read_files/read_slices
        let mut q_rf = call_args(json!({
            "queries": [
                { "kind": "lexical", "pattern": "foo" },
                { "kind": "read_files", "paths": ["src/a.rs:1-20", "src/b.rs"] },
                { "kind": "file", "path": "src/c.rs" },
                { "kind": "slice", "path": "src/d.rs", "start_line": 5, "end_line": 15 }
            ]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut q_rf).expect("read_files/file lift ok");
        let exp: ExploreRequest = serde_json::from_value(Value::Object(q_rf)).unwrap();
        assert_eq!(exp.queries.len(), 1);
        assert_eq!(
            exp.read_files,
            vec!["src/a.rs:1-20", "src/b.rs", "src/c.rs"]
        );
        assert_eq!(exp.read_slices.len(), 1);
        assert_eq!(exp.read_slices[0].path, "src/d.rs");
        assert_eq!(
            (exp.read_slices[0].start_line, exp.read_slices[0].end_line),
            (Some(5), Some(15))
        );

        // 2. Top-level fresh: true propagates to read_files and read_slices
        let mut top_fresh = call_args(json!({
            "read_files": ["src/a.rs:1-10", "src/b.rs?fresh"],
            "read_slices": [{ "path": "src/c.rs", "start_line": 1, "end_line": 5 }],
            "fresh": true
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut top_fresh).expect("top fresh ok");
        let exp2: ExploreRequest = serde_json::from_value(Value::Object(top_fresh)).unwrap();
        assert_eq!(
            exp2.read_files,
            vec!["src/a.rs:1-10?fresh", "src/b.rs?fresh"]
        );
        assert!(exp2.read_slices[0].fresh);

        // 3. Misplaced edits[0].verify lifts to top-level verify and still validates scope
        let mut edit_v = call_args(json!({
            "edits": [{ "path": "src/a.rs", "target": "a", "replacement": "b", "verify": "full" }]
        }));
        validate_and_prepare_mcp_args("olem_apply", &mut edit_v).expect("edit verify lift ok");
        let ap: ApplyRequest = serde_json::from_value(Value::Object(edit_v)).unwrap();
        assert_eq!(ap.verify, Some(VerifyScope::Full));

        let mut bad_edit_v = call_args(json!({
            "edits": [{ "path": "src/a.rs", "target": "a", "replacement": "b", "verify": "none" }]
        }));
        assert!(
            validate_and_prepare_mcp_args("olem_apply", &mut bad_edit_v)
                .unwrap_err()
                .to_string()
                .contains("[E_INVALID_VERIFY_SCOPE]")
        );

        // 4. Top-level git_args lifts into queries[] git entry, and symbol + rev edits validate cleanly
        let mut git_args_req = call_args(json!({
            "git_args": "status -s"
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut git_args_req).expect("git_args lift ok");
        let exp3: ExploreRequest = serde_json::from_value(Value::Object(git_args_req)).unwrap();
        assert_eq!(exp3.queries.len(), 1);
        assert!(matches!(
            &exp3.queries[0],
            olem_proto::ExploreQuery::Git { args } if args == "status -s"
        ));

        let mut sym_rev = call_args(json!({
            "edits": [{ "path": "src/a.rs", "symbol": "foo", "rev": "a1b2c3", "replacement": "fn foo() {}" }]
        }));
        validate_and_prepare_mcp_args("olem_apply", &mut sym_rev).expect("symbol+rev ok");
        let ap_sym: ApplyRequest = serde_json::from_value(Value::Object(sym_rev)).unwrap();
        assert!(matches!(
            &ap_sym.edits[0],
            olem_proto::FileEdit::ReplaceSymbolBody { symbol, rev: Some(r), .. } if symbol == "foo" && r == "a1b2c3"
        ));

        // 4b. scope:"all"/"workspace" on olem_verify and verify:"all" on olem_apply normalize to "full"
        let mut v_all = call_args(json!({ "scope": "all" }));
        validate_and_prepare_mcp_args("olem_verify", &mut v_all).expect("scope all ok");
        let vr: VerifyRequest = serde_json::from_value(Value::Object(v_all)).unwrap();
        assert_eq!(vr.scope, VerifyScope::Full);

        let mut ap_all = call_args(json!({
            "edits": [{ "path": "src/a.rs", "target": "a", "replacement": "b" }],
            "verify": "all"
        }));
        validate_and_prepare_mcp_args("olem_apply", &mut ap_all).expect("apply verify all ok");
        let ap_all_req: ApplyRequest = serde_json::from_value(Value::Object(ap_all)).unwrap();
        assert_eq!(ap_all_req.verify, Some(VerifyScope::Full));

        // 5. M8 invariants remain strictly enforced: top-level max_results and missing git.args fail
        let mut unk = call_args(json!({
            "max_results": 10,
            "queries": [{ "kind": "lexical", "pattern": "foo" }]
        }));
        assert!(
            validate_and_prepare_mcp_args("olem_explore", &mut unk)
                .unwrap_err()
                .to_string()
                .contains("[E_UNKNOWN_FIELD]")
        );
        let mut empty_git = call_args(json!({
            "queries": [{ "kind": "git" }]
        }));
        assert!(
            validate_and_prepare_mcp_args("olem_explore", &mut empty_git)
                .unwrap_err()
                .to_string()
                .contains("[E_INVALID_QUERY]")
        );
    }

    #[tokio::test]
    async fn mcp_verify_quoted_node_failure_and_silent_fail_diagnostics() {
        if !std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("fail.cjs"), "process.exit(7);\n");
        write_file(
            root.join("args.cjs"),
            "console.error('ARGV=' + JSON.stringify(process.argv.slice(2))); process.exit(7);\n",
        );
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());

        let quoted_txt = srv
            .expect_tool_error(
                "olem_verify",
                json!({
                    "scope": "full",
                    "commands": [r#"node -e "process.exit(7)""#]
                }),
            )
            .await;
        assert!(quoted_txt.contains("exit=7"), "{quoted_txt}");

        let fail_txt = srv
            .expect_tool_error(
                "olem_verify",
                json!({
                    "scope": "full",
                    "commands": ["node fail.cjs"]
                }),
            )
            .await;
        assert!(fail_txt.contains("exit=7"), "{fail_txt}");
        assert!(
            !fail_txt.contains("diagnostic (FallbackBacktraceSlice)"),
            "silent exit-7 failure must not emit noisy fallback diagnostic: {fail_txt}"
        );

        let argv_txt = srv
            .expect_tool_error(
                "olem_verify",
                json!({
                    "scope": "full",
                    "commands": [r#"node args.cjs "one two" "process.exit(7)""#]
                }),
            )
            .await;
        assert!(
            argv_txt.contains(r#"ARGV=["one two","process.exit(7)"]"#),
            "MCP verify must preserve quoted argv: {argv_txt}"
        );
        assert!(
            !argv_txt.contains("diagnostic (FallbackBacktraceSlice)"),
            "generic empty fallback diagnostic must be omitted: {argv_txt}"
        );
    }

    #[test]
    fn mcp_normalizes_output_budget_host_bleed_and_schema_aliases() {
        // 1. olem_code_mode: large max_output_tokens never inflates the 6 KiB default cap,
        //    tight max_output_tokens narrows max_output_bytes, and script/workdir/host wrappers work.
        let mut cm_tok = call_args(json!({
            "code": "return olem.outline(['src/lib.rs']);",
            "max_output_tokens": 2000,
            "workdir": "/tmp/ws",
            "with_escalated_permissions": false,
            "prefix_rule": ["git"]
        }));
        strip_host_wrapper_fields(&mut cm_tok);
        validate_and_prepare_mcp_args("olem_code_mode", &mut cm_tok).expect("code_mode tokens ok");
        let cm_req: CodeModeRequest = serde_json::from_value(Value::Object(cm_tok)).unwrap();
        assert_eq!(cm_req.max_output_bytes, None);
        assert_eq!(cm_req.worktree_root.as_deref(), Some(Path::new("/tmp/ws")));

        let mut cm_big_tok = call_args(json!({
            "script": "return 1;",
            "max_output_tokens": 20_000
        }));
        validate_and_prepare_mcp_args("olem_code_mode", &mut cm_big_tok)
            .expect("large token budget keeps compact default cap");
        let cm_big_req: CodeModeRequest =
            serde_json::from_value(Value::Object(cm_big_tok)).unwrap();
        assert_eq!(cm_big_req.code, "return 1;");
        assert_eq!(cm_big_req.max_output_bytes, None);

        // Explicit max_output_bytes takes precedence over stray max_output_tokens
        let mut cm_both = call_args(json!({
            "code": "return 1;",
            "max_output_bytes": 12_000,
            "max_output_tokens": 500
        }));
        validate_and_prepare_mcp_args("olem_code_mode", &mut cm_both).unwrap();
        let cm_both_req: CodeModeRequest = serde_json::from_value(Value::Object(cm_both)).unwrap();
        assert_eq!(cm_both_req.max_output_bytes, Some(12_000));

        // Tight max_output_tokens (< 6 KiB) narrows max_output_bytes; null canonical yields to it
        let mut cm_null = call_args(json!({
            "code": "return 1;",
            "max_output_bytes": null,
            "max_output_tokens": 500
        }));
        validate_and_prepare_mcp_args("olem_code_mode", &mut cm_null).unwrap();
        assert_eq!(
            cm_null.get("max_output_bytes").and_then(Value::as_u64),
            Some(2_000)
        );

        let mut cm_chars = call_args(json!({ "code": "return 1;", "max_output_chars": 4096 }));
        validate_and_prepare_mcp_args("olem_code_mode", &mut cm_chars).unwrap();
        assert_eq!(
            cm_chars.get("max_output_bytes").and_then(Value::as_u64),
            Some(4096)
        );

        // Invalid token type and conflicting byte aliases still fail fast
        let mut cm_bad_tok = call_args(json!({ "code": "return 1;", "max_output_tokens": -1 }));
        assert!(
            validate_and_prepare_mcp_args("olem_code_mode", &mut cm_bad_tok)
                .unwrap_err()
                .to_string()
                .contains("[E_INVALID_ARGS]")
        );
        let mut cm_conflict = call_args(json!({
            "code": "return 1;",
            "max_output_bytes": 4096,
            "max_bytes": 2048
        }));
        assert!(
            validate_and_prepare_mcp_args("olem_code_mode", &mut cm_conflict)
                .unwrap_err()
                .to_string()
                .contains("[E_UNKNOWN_FIELD]")
        );

        // 2. olem_explore: tight aliases preserve economic_budget; large token/byte bleed never
        //    inflates budget or disables economic_budget; external economic_budget stays rejected.
        let mut exp_args = call_args(json!({
            "max_output_tokens": 1500,
            "queries": [
                { "kind": "lexical", "pattern": "foo", "limit": 5, "file": "src/lib.rs" },
                { "kind": "ast", "pattern": "fn $N()", "language": "rust", "limit": 10 },
                { "kind": "git", "cmd": "status -s", "max_output_tokens": 1000 },
                { "kind": "outline", "paths": "src/lib.rs", "limit": 1 },
                { "kind": "spill", "id": "spill-1", "pattern": "err" }
            ],
            "read_slices": [
                { "file": "src/lib.rs", "start": 1, "end": 20 }
            ]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut exp_args).expect("explore aliases ok");
        let exp: ExploreRequest = serde_json::from_value(Value::Object(exp_args)).unwrap();
        assert_eq!(exp.max_inline_bytes, Some(6_000));
        assert!(
            exp.economic_budget,
            "alias budget must keep economic_budget enabled"
        );
        assert_eq!(exp.queries.len(), 5);
        assert_eq!(exp.read_slices.len(), 1);
        assert_eq!(
            (
                exp.read_slices[0].path.as_str(),
                exp.read_slices[0].start_line,
                exp.read_slices[0].end_line
            ),
            ("src/lib.rs", Some(1), Some(20))
        );

        let mut exp_big_tok = call_args(json!({
            "max_output_tokens": 10_000,
            "queries": [{ "kind": "lexical", "pattern": "foo" }]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut exp_big_tok).unwrap();
        let exp_big: ExploreRequest = serde_json::from_value(Value::Object(exp_big_tok)).unwrap();
        assert_eq!(exp_big.max_inline_bytes, None);

        let mut exp_big_bytes = call_args(json!({
            "max_output_bytes": 200_000,
            "queries": [{ "kind": "lexical", "pattern": "foo" }]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut exp_big_bytes).unwrap();
        let exp_big_b: ExploreRequest =
            serde_json::from_value(Value::Object(exp_big_bytes)).unwrap();
        assert_eq!(exp_big_b.max_inline_bytes, None);

        let mut exp_small_bytes = call_args(json!({
            "max_output_bytes": 9_000,
            "queries": [{ "kind": "lexical", "pattern": "foo" }]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut exp_small_bytes).unwrap();
        let exp_small_b: ExploreRequest =
            serde_json::from_value(Value::Object(exp_small_bytes)).unwrap();
        assert_eq!(exp_small_b.max_inline_bytes, Some(9_000));
        assert!(exp_small_b.economic_budget);

        let mut exp_direct_econ = call_args(json!({
            "economic_budget": true,
            "queries": [{ "kind": "lexical", "pattern": "foo" }]
        }));
        assert!(
            validate_and_prepare_mcp_args("olem_explore", &mut exp_direct_econ)
                .unwrap_err()
                .to_string()
                .contains("[E_UNKNOWN_FIELD]")
        );
        // 3. olem_apply: old_string/new_string/old_text/new_text/revision/hash/file + token bleed
        let mut ap_args = call_args(json!({
            "max_output_tokens": 2000,
            "edits": [
                { "file": "src/a.rs", "old_string": "foo", "new_string": "bar" },
                { "path": "src/b.rs", "start_line": 1, "end_line": 2, "revision": "a1b2c3", "new_text": "ok\n" },
                { "path": "src/c.rs", "hash": "d4e5f6", "blocks": [{ "start_line": 3, "end_line": 4, "new_string": "hi\n" }] }
            ]
        }));
        validate_and_prepare_mcp_args("olem_apply", &mut ap_args).expect("apply aliases ok");
        let ap: ApplyRequest = serde_json::from_value(Value::Object(ap_args)).unwrap();
        assert_eq!(ap.edits.len(), 3);

        let mut ap_conflict = call_args(json!({
            "edits": [{ "path": "src/a.rs", "target": "a", "old_string": "b", "replacement": "c" }]
        }));
        assert!(
            validate_and_prepare_mcp_args("olem_apply", &mut ap_conflict)
                .unwrap_err()
                .to_string()
                .contains("[E_UNKNOWN_FIELD]")
        );

        // 4. olem_impact & olem_verify: singular/plural aliases + token bleed
        let mut imp_args = call_args(json!({
            "max_output_tokens": 2000,
            "symbol": "my_fn",
            "file": "src/lib.rs",
            "line": 10,
            "variable": "total"
        }));
        validate_and_prepare_mcp_args("olem_impact", &mut imp_args).expect("impact aliases ok");
        let imp: ImpactRequest = serde_json::from_value(Value::Object(imp_args)).unwrap();
        assert_eq!(imp.symbols, vec!["my_fn"]);
        assert_eq!(imp.paths, vec!["src/lib.rs"]);
        assert_eq!(imp.var.as_deref(), Some("total"));

        let mut ver_args = call_args(json!({
            "max_output_tokens": 2000,
            "files": ["src/lib.rs"],
            "command": "cargo test"
        }));
        validate_and_prepare_mcp_args("olem_verify", &mut ver_args).expect("verify aliases ok");
        let ver: VerifyRequest = serde_json::from_value(Value::Object(ver_args)).unwrap();
        assert_eq!(ver.changed_files, vec!["src/lib.rs"]);
        assert_eq!(ver.commands, vec!["cargo test"]);

        // 5. Zero-value token/byte aliases do not wipe output; null canonical + singular alias preserves value
        let mut cm_zero = call_args(json!({ "code": "return 1;", "max_output_tokens": 0 }));
        validate_and_prepare_mcp_args("olem_code_mode", &mut cm_zero).unwrap();
        assert_eq!(cm_zero.get("max_output_bytes"), None);

        let mut exp_zero = call_args(json!({
            "max_output_tokens": 0,
            "max_output_bytes": 0,
            "queries": [{ "kind": "outline", "paths": null, "path": "src/lib.rs" }]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut exp_zero).unwrap();
        let exp_z: ExploreRequest = serde_json::from_value(Value::Object(exp_zero)).unwrap();
        assert_eq!(exp_z.max_inline_bytes, None);
        assert!(matches!(
            &exp_z.queries[0],
            olem_proto::ExploreQuery::Outline { paths } if paths == &["src/lib.rs"]
        ));

        let mut exp_null = call_args(json!({
            "queries": null,
            "read_files": null,
            "outline_paths": null,
            "read_slices": null
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut exp_null).unwrap();
        let exp_n: ExploreRequest = serde_json::from_value(Value::Object(exp_null)).unwrap();
        assert!(exp_n.queries.is_empty() && exp_n.read_files.is_empty());

        let mut imp_null = call_args(json!({
            "symbols": null,
            "symbol": "my_fn",
            "paths": null,
            "path": "src/lib.rs"
        }));
        validate_and_prepare_mcp_args("olem_impact", &mut imp_null).unwrap();
        let imp_n: ImpactRequest = serde_json::from_value(Value::Object(imp_null)).unwrap();
        assert_eq!(imp_n.symbols, vec!["my_fn"]);
        assert_eq!(imp_n.paths, vec!["src/lib.rs"]);
    }

    #[test]
    fn parse_and_normalize_read_file_full_and_fresh_flags() {
        let s1 = olem_proto::query_args::parse_read_file_spec("src/a.ts?full");
        assert_eq!(s1.path, "src/a.ts");
        assert!(!s1.fresh && s1.full);

        let s2 = olem_proto::query_args::parse_read_file_spec("src/a.ts?full&fresh");
        assert_eq!(s2.path, "src/a.ts");
        assert!(s2.fresh && s2.full);

        let s3 = olem_proto::query_args::parse_read_file_spec("src/a.ts?fresh&full");
        assert_eq!(s3.path, "src/a.ts");
        assert!(s3.fresh && s3.full);

        let s4 = olem_proto::query_args::parse_read_file_spec("src/a.ts?unknown");
        assert_eq!(s4.path, "src/a.ts?unknown");
        assert!(!s4.fresh && !s4.full);

        // Top-level fresh + existing ?full merges with &fresh (idempotently)
        let mut args = call_args(json!({
            "read_files": ["src/a.ts?full", "src/b.ts?fresh"],
            "fresh": true,
            "full": true
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut args).unwrap();
        let req: ExploreRequest = serde_json::from_value(Value::Object(args)).unwrap();
        assert_eq!(
            req.read_files,
            vec!["src/a.ts?full&fresh", "src/b.ts?fresh&full"]
        );

        // Lifted query read_file preserves both fresh and full flags
        let mut lifted = call_args(json!({
            "queries": [{ "kind": "read_file", "path": "src/c.ts", "fresh": true, "full": true }]
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut lifted).unwrap();
        let lifted_req: ExploreRequest = serde_json::from_value(Value::Object(lifted)).unwrap();
        assert_eq!(lifted_req.read_files, vec!["src/c.ts?fresh&full"]);
    }

    #[tokio::test]
    async fn adaptive_batch_soft_budget_dynamic_hints_and_full_flag_work_across_hosts() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"adaptive-budget-demo","version":"1.0.0"}"#,
        )
        .unwrap();

        // Three medium TS files (~10 KB each, total ~30 KB)
        for name in ["alpha", "beta", "gamma"] {
            let mut body = String::new();
            for i in 1..=140 {
                body.push_str(&format!(
                    "export function {name}_fn_{i}(v: number): number {{ return v + {i}; }} // pad\n"
                ));
            }
            std::fs::write(root.join(format!("src/{name}.ts")), body).unwrap();
        }
        // One long TS file (~31 KB: > 24 KB solo soft cap, <= 46 KB Claude inline cap)
        let mut long_body = String::new();
        for i in 1..=420 {
            long_body.push_str(&format!(
                "export function long_fn_{i}(v: number): number {{ return v * {i}; }} // padding\n"
            ));
        }
        std::fs::write(root.join("src/long.ts"), &long_body).unwrap();

        // One huge TS file (~66 KB: exceeds Claude 46 KB inline cap)
        let mut huge_body = String::new();
        for i in 1..=900 {
            huge_body.push_str(&format!(
                "export function huge_fn_{i}(v: number): number {{ return v + {i}; }} // padding\n"
            ));
        }
        std::fs::write(root.join("src/huge.ts"), &huge_body).unwrap();

        // 1. Claude pure 3-file batch read returns all 3 full slices in 1 call (no outline downgrade)
        let claude = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Full,
            HostKind::Claude,
        );
        let batch_resp = claude
            .expect_ok(
                "olem_explore",
                json!({
                    "read_files": ["src/alpha.ts", "src/beta.ts", "src/gamma.ts"]
                }),
            )
            .await;
        assert!(batch_resp.len() <= olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES);
        assert!(
            !batch_resp.contains("outline shown instead"),
            "3 medium files (~30 KB) must fit in one Claude pure batch call: {}",
            &batch_resp[..batch_resp.len().min(600)]
        );
        assert!(
            batch_resp.contains("alpha_fn_140")
                && batch_resp.contains("beta_fn_140")
                && batch_resp.contains("gamma_fn_140")
        );

        // 2. Mixed discovery + read (queries + read_files) still enforces tight 8 KB / 16 KB soft cap
        let claude_mixed = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Full,
            HostKind::Claude,
        );
        let mixed_resp = claude_mixed
            .expect_ok(
                "olem_explore",
                json!({
                    "queries": [{ "kind": "lexical", "pattern": "alpha_fn_1" }],
                    "read_files": ["src/alpha.ts", "src/beta.ts", "src/gamma.ts"]
                }),
            )
            .await;
        assert!(
            mixed_resp.contains("outline shown instead"),
            "mixed discovery+read should still fold >8 KB bare files to outlines"
        );

        // 3. Long solo file (~31 KB) bare read returns outline with single-call 1-420 & ?full hint
        let long_outline = claude
            .expect_ok("olem_explore", json!({ "read_files": ["src/long.ts"] }))
            .await;
        assert!(long_outline.contains("=== Outline src/long.ts"));
        assert!(
            long_outline.contains("src/long.ts:1-420") && long_outline.contains("src/long.ts?full"),
            "expected single-followup hint for soft-capped file, got: {long_outline}"
        );
        assert!(
            !long_outline.contains("src/long.ts:1-80"),
            "must not emit hardcoded 1-80 hint"
        );

        // 4. Same long file with ?full bypasses outline conversion and returns full source in 1 call
        let long_full = claude
            .expect_ok(
                "olem_explore",
                json!({ "read_files": ["src/long.ts?full"] }),
            )
            .await;
        assert!(long_full.len() <= olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES);
        assert!(!long_full.contains("=== Outline src/long.ts"));
        assert!(long_full.contains("long_fn_1(") && long_full.contains("long_fn_420("));

        // 5. Huge file (~66 KB > 46 KB Claude cap) with ?full uses shortcut head-prefix trim (no outline)
        let huge_full = claude
            .expect_ok(
                "olem_explore",
                json!({ "read_files": ["src/huge.ts?full"] }),
            )
            .await;
        assert!(huge_full.len() <= olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES);
        assert!(!huge_full.contains("=== Outline src/huge.ts"));
        assert!(huge_full.contains("huge_fn_1("));
        assert!(huge_full.contains("continue with read_files="));

        // 6. Small-window host (Antigravity 9.5 KB) stays strictly <= 9.5 KB with dynamic pagination hint
        let agy = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Full,
            HostKind::Agy,
        );
        let agy_resp = agy
            .expect_ok("olem_explore", json!({ "read_files": ["src/long.ts"] }))
            .await;
        assert!(agy_resp.len() <= olem_proto::AGY_TOTAL_INLINE_CAP_BYTES);
        assert!(agy_resp.contains("=== Outline src/long.ts"));
        assert!(
            agy_resp.contains("inline budget") && !agy_resp.contains("src/long.ts:1-80"),
            "AGY outline hint should scale dynamically (> 80 lines), got: {agy_resp}"
        );
    }

    #[tokio::test]
    async fn mcp_impact_covers_same_file_2hop_rust_callers_and_withholds_exhaustive_claim_on_macro_residual()
     {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"mcp_impact_repro\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod flow;\npub mod other;\n",
        );
        write_file(
            root.join("src/a.rs"),
            concat!(
                "pub struct A;\n",
                "impl A {\n",
                "    pub fn calc(&self) -> i32 { 1 }\n",
                "    pub fn get(&self) -> i32 { 2 }\n",
                "}\n",
                "pub fn wrap(a: &A) -> i32 {\n",
                "    a.calc()\n",
                "}\n",
            ),
        );
        write_file(
            root.join("src/flow.rs"),
            "pub fn mainflow() -> i32 {\n    crate::a::wrap(&crate::a::A)\n}\n",
        );
        write_file(
            root.join("src/other.rs"),
            "use crate::a::A;\npub fn other_call() -> i32 {\n    A.calc()\n}\n",
        );

        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let clean_out = srv
            .expect_ok(
                "olem_impact",
                json!({
                    "symbols": ["A::calc"],
                    "paths": ["src/a.rs"]
                }),
            )
            .await;
        assert!(
            clean_out.contains("wrap")
                && clean_out.contains("mainflow")
                && clean_out.contains("other_call"),
            "must discover wrap, 2-hop mainflow, and other_call:\n{clean_out}"
        );
        assert!(
            clean_out.contains(
                "all discovered 1-hop & 2-hop sites shown; dynamic references may be missing"
            ) && !clean_out.contains("have 0 references"),
            "zero residuals do not establish exhaustive coverage:\n{clean_out}"
        );

        // High-frequency short method name `A::get` skips lexical scan and withholds 0-reference claim
        let hf_out = srv
            .expect_ok(
                "olem_impact",
                json!({
                    "symbols": ["A::get"],
                    "paths": ["src/a.rs"]
                }),
            )
            .await;
        assert!(
            !hf_out.contains("unshown lines/files have 0 references"),
            "high-frequency method tail must not claim 0 unshown references:\n{hf_out}"
        );

        // A standard formatting macro yields an inferred call. An opaque user
        // macro on the next line must still surface as a lexical candidate.
        write_file(
            root.join("src/lib.rs"),
            "macro_rules! custom_log { ($value:expr) => { let _ = $value; } }\npub mod a;\npub mod flow;\npub mod other;\npub mod macro_hidden;\n",
        );
        write_file(
            root.join("src/macro_hidden.rs"),
            "fn opaque() -> crate::a::A { crate::a::A }\npub fn log_val() {\n    println!(\"{}\", opaque().calc());\n    custom_log!(opaque().calc());\n}\n",
        );

        let srv2 = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let residual_out = srv2
            .expect_ok(
                "olem_impact",
                json!({
                    "symbols": ["A::calc"],
                    "paths": ["src/a.rs"]
                }),
            )
            .await;
        assert!(
            !residual_out.contains("unshown lines/files have 0 references"),
            "must withhold 0-reference claim when unresolved macro call exists:\n{residual_out}"
        );
        assert!(
            residual_out
                .lines()
                .any(|line| line.contains("src/macro_hidden.rs:3 (log_val")
                    && line.contains("-> src/a.rs:3 (A::calc)")),
            "println! must contribute a call edge:\n{residual_out}"
        );
        assert!(
            residual_out.contains("=== Unresolved Lexical Candidates (1) ===")
                && residual_out.contains("src/macro_hidden.rs:L4:"),
            "must surface macro-hidden call site in Unresolved Lexical Candidates:\n{residual_out}"
        );
    }

    #[test]
    fn fail_fast_api_validation_catches_common_misuse_and_respects_schema_budget() {
        // 1. mode: "replace_blocks" with line-range blocks must expand cleanly to replace_lines.
        let mut edit = call_args(json!({
            "edits": [{
                "path": "src/lib.rs",
                "mode": "replace_blocks",
                "rev": "abc123",
                "blocks": [{"start_line": 1, "end_line": 2, "replacement": "fn x() {}"}]
            }]
        }));
        validate_and_prepare_mcp_args("olem_apply", &mut edit).unwrap();
        let req: ApplyRequest = serde_json::from_value(Value::Object(edit)).unwrap();
        assert_eq!(req.edits.len(), 1);

        // 2. git array args gives explicit space-separated string guidance.
        let mut git_arr = call_args(json!({
            "queries": [{"kind": "git", "args": ["diff", "--stat"]}]
        }));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut git_arr)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("E_INVALID_TYPE") && err.contains("space-separated"),
            "{err}"
        );

        // 3. internal_peek is rejected from external MCP callers.
        let mut peek = call_args(json!({
            "read_files": ["src/lib.rs"],
            "internal_peek": true
        }));
        let err = validate_and_prepare_mcp_args("olem_explore", &mut peek)
            .unwrap_err()
            .to_string();
        assert!(err.contains("E_UNKNOWN_FIELD"), "{err}");

        // 4. tools/list schema stays within the byte budget.
        let defs = tool_definitions_with_options(OlemMode::Full, false, false);
        let schema_bytes = serde_json::to_vec(&defs).unwrap().len();
        assert!(
            schema_bytes <= MAX_TOOL_SCHEMA_BYTES,
            "tools/list schema bytes {schema_bytes} exceeded {MAX_TOOL_SCHEMA_BYTES}"
        );
    }
}
