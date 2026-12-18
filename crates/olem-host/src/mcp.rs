use anyhow::Result;
use olem_firewall::{order_u_shaped, redact_secrets, redact_secrets_keep_lines};
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeRequest, CodeModeStatus, DEFAULT_TOTAL_INLINE_CAP_BYTES,
    DaemonRequest, DaemonResponse, EditStatus, ExploreRequest, ExploreResponse, ExploreResultItem,
    FileSliceResult, HostKind, ImpactRequest, ImpactResponse, Lock, MAX_EXPLORE_OUTLINES,
    MAX_EXPLORE_QUERIES, MAX_EXPLORE_SLICES, OlemMode, ReadContext, SliceRequest, VerifyRequest,
    VerifyResponse, VerifyScope, VerifyStatus,
};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::daemon::{DaemonClient, DaemonSessionClient, PendingExploreAck};
use crate::engine::{OlemEngine, PendingSliceCommit};
use crate::followup::{
    AUTO_ATTACH_SLICE_BUDGET_CAP_BYTES, apply_failure_slice_requests, attachable_slices,
    impact_followup_slice_requests, verify_failure_slice_requests,
};
use crate::jsonrpc::{McpCallOutcome, McpToolDef, serve_stdio_jsonrpc};
use crate::session::{ReadTracker, Session, ToolContext, host_session_id};

type JsonObject = Map<String, Value>;

const MAX_NOT_SHOWN_PATHS: usize = 6;
const MAX_WORKSPACE_RUNTIMES: usize = 8;
const WORKSPACE_RUNTIME_IDLE: Duration = Duration::from_secs(300);
const WORKSPACE_CHECK_CACHE_TTL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FollowupRpcBatchStats {
    pub batch1_calls: u64,
    pub batch1_micros: u64,
    pub batch2_calls: u64,
    pub batch2_micros: u64,
}

static FOLLOWUP_BATCH1_CALLS: AtomicU64 = AtomicU64::new(0);
static FOLLOWUP_BATCH1_MICROS: AtomicU64 = AtomicU64::new(0);
static FOLLOWUP_BATCH2_CALLS: AtomicU64 = AtomicU64::new(0);
static FOLLOWUP_BATCH2_MICROS: AtomicU64 = AtomicU64::new(0);

pub fn followup_rpc_batch_stats() -> FollowupRpcBatchStats {
    FollowupRpcBatchStats {
        batch1_calls: FOLLOWUP_BATCH1_CALLS.load(Ordering::Relaxed),
        batch1_micros: FOLLOWUP_BATCH1_MICROS.load(Ordering::Relaxed),
        batch2_calls: FOLLOWUP_BATCH2_CALLS.load(Ordering::Relaxed),
        batch2_micros: FOLLOWUP_BATCH2_MICROS.load(Ordering::Relaxed),
    }
}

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

fn fail_fast_err(code: &str, problem: &str, example: &str) -> anyhow::Error {
    anyhow::anyhow!("[{code}] {problem}\nFix: pass valid schema fields.\nExample: {example}")
}

fn check_keys(obj: &JsonObject, allowed: &[&str], ctx: &str, example: &str) -> Result<()> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(fail_fast_err(
                "E_UNKNOWN_FIELD",
                &format!(
                    "unknown field '{k}' in {ctx} (allowed: {})",
                    allowed.join(", ")
                ),
                example,
            ));
        }
    }
    Ok(())
}

fn take_alias(obj: &mut JsonObject, canonical: &str, alias: &str) {
    let Some(v) = obj.get(alias) else { return };
    match obj.get(canonical) {
        None => {
            let v = v.clone();
            obj.remove(alias);
            obj.insert(canonical.into(), v);
        }
        Some(c) if c == v => {
            obj.remove(alias);
        }
        Some(_) => {}
    }
}

fn normalize_explore_query(obj: &mut JsonObject, kind: &str) -> String {
    match kind {
        "lexical" | "regex" | "ast" | "files" => {
            take_alias(obj, "pattern", "query");
            take_alias(obj, "pattern", "args");
            take_alias(obj, "max_results", "limit");
            take_alias(obj, "path", "file");
            take_alias(obj, "path", "dir");
            if kind == "ast" {
                take_alias(obj, "lang", "language");
            }
            if obj.contains_key("pattern") {
                obj.remove("args");
            }
            if kind == "files" && !obj.contains_key("pattern") {
                obj.insert("pattern".into(), Value::String("*".into()));
            }
            if !obj.contains_key("path") {
                let single = match obj.get("paths") {
                    Some(Value::Array(a)) if a.len() == 1 => a[0].as_str().map(str::to_string),
                    _ => None,
                };
                if let Some(p) = single {
                    obj.remove("paths");
                    obj.insert("path".into(), Value::String(p));
                }
            }
            if kind == "ast"
                && obj
                    .get("pattern")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty())
                && let Some(p) = obj
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            {
                obj.clear();
                obj.insert("kind".into(), Value::String("outline".into()));
                obj.insert("paths".into(), json!([p]));
                return "outline".to_string();
            }
        }
        "git" => {
            take_alias(obj, "args", "query");
            take_alias(obj, "args", "pattern");
            take_alias(obj, "args", "cmd");
            take_alias(obj, "args", "command");
            obj.remove("max_results");
            obj.remove("max_bytes");
            for key in ["limit", "max_output_bytes", "max_output_tokens", "max_tokens"] {
                if obj
                    .get(key)
                    .is_some_and(|v| v.is_null() || v.as_u64().is_some())
                {
                    obj.remove(key);
                }
            }
        }
        "outline" => {
            if obj.get("paths").is_some_and(Value::is_null) {
                obj.remove("paths");
            }
            if let Some(Value::String(p)) = obj.get("paths").cloned() {
                obj.insert("paths".into(), json!([p]));
            }
            if obj.get("files").is_some_and(Value::is_array) {
                take_alias(obj, "paths", "files");
            }
            for key in ["path", "file"] {
                if obj.get(key).is_some_and(Value::is_string)
                    && let Some(Value::String(p)) = obj.remove(key)
                    && let Value::Array(a) = obj
                        .entry("paths")
                        .or_insert_with(|| Value::Array(Vec::new()))
                    && !a.iter().any(|x| x.as_str() == Some(p.as_str()))
                {
                    a.push(Value::String(p));
                }
            }
            obj.remove("max_results");
            if obj
                .get("limit")
                .is_some_and(|v| v.is_null() || v.as_u64().is_some())
            {
                obj.remove("limit");
            }
        }
        "spill" => {
            take_alias(obj, "spill_id", "id");
            take_alias(obj, "query", "pattern");
            take_alias(obj, "limit", "max_results");
        }
        _ => {}
    }
    kind.to_string()
}

const BYTES_PER_TOKEN_ESTIMATE: u64 = 4;

struct OutputBudgetSpec<'a> {
    canonical: Option<&'a str>,
    byte_aliases: &'a [&'a str],
    token_aliases: &'a [&'a str],
    byte_narrow_ceiling: Option<usize>,
    token_narrow_ceiling: Option<usize>,
}

/// Normalizes output-budget aliases without inflating default caps:
/// - `byte_aliases` map to `canonical` (when `byte_narrow_ceiling` is set, values `>= ceiling` are
///   dropped so stray large aliases never widen default limits).
/// - `token_aliases` (`tokens * 4`) only narrow: values `< token_narrow_ceiling` set `canonical`
///   when absent; larger values are dropped so Codex/API default `max_output_tokens` (e.g. 10k-20k)
///   never inflate `olem_code_mode` above 6 KiB or disable `olem_explore` economic budgeting.
/// Returns `true` when `canonical` was populated from an alias rather than passed explicitly.
fn normalize_output_budget_aliases(
    args: &mut JsonObject,
    spec: OutputBudgetSpec<'_>,
    ctx: &str,
    example: &str,
) -> Result<bool> {
    match spec.canonical {
        Some(canon) => {
            if args.get(canon).is_some_and(Value::is_null) {
                args.remove(canon);
            }
            let had_explicit_canon = args.contains_key(canon);
            for &alias in spec.byte_aliases {
                if args.get(alias).is_some_and(Value::is_null) {
                    args.remove(alias);
                    continue;
                }
                if let Some(ceiling) = spec.byte_narrow_ceiling
                    && !args.contains_key(canon)
                    && args
                        .get(alias)
                        .and_then(Value::as_u64)
                        .is_some_and(|b| b == 0 || b >= ceiling as u64)
                {
                    args.remove(alias);
                    continue;
                }
                take_alias(args, canon, alias);
            }
            for &alias in spec.token_aliases {
                let Some(val) = args.remove(alias) else {
                    continue;
                };
                if val.is_null() {
                    continue;
                }
                let Some(tokens) = val.as_u64() else {
                    return Err(fail_fast_err(
                        "E_INVALID_ARGS",
                        &format!("'{alias}' in {ctx} must be a non-negative integer"),
                        example,
                    ));
                };
                if tokens == 0 {
                    continue;
                }
                if !args.contains_key(canon) {
                    let bytes = tokens.saturating_mul(BYTES_PER_TOKEN_ESTIMATE);
                    if spec
                        .token_narrow_ceiling
                        .is_none_or(|ceiling| bytes < ceiling as u64)
                    {
                        args.insert(canon.into(), Value::Number(bytes.into()));
                    }
                }
            }
            Ok(!had_explicit_canon && args.contains_key(canon))
        }
        None => {
            for &alias in spec.byte_aliases.iter().chain(spec.token_aliases.iter()) {
                if args
                    .get(alias)
                    .is_some_and(|v| v.is_null() || v.as_u64().is_some())
                {
                    args.remove(alias);
                }
            }
            Ok(false)
        }
    }
}

fn normalize_string_list_aliases(
    args: &mut JsonObject,
    canonical: &str,
    singular_aliases: &[&str],
    array_aliases: &[&str],
) {
    if args.get(canonical).is_some_and(Value::is_null) {
        args.remove(canonical);
    }
    if let Some(Value::String(s)) = args.get(canonical).cloned() {
        args.insert(canonical.into(), json!([s]));
    }
    for &alias in array_aliases {
        if args.get(alias).is_some_and(Value::is_null) {
            args.remove(alias);
        } else if args.get(alias).is_some_and(Value::is_array) {
            take_alias(args, canonical, alias);
        } else if args.get(alias).is_some_and(Value::is_string)
            && !args.contains_key(canonical)
            && let Some(Value::String(s)) = args.remove(alias)
        {
            args.insert(canonical.into(), json!([s]));
        }
    }
    for &alias in singular_aliases {
        if args.get(alias).is_some_and(Value::is_null) {
            args.remove(alias);
        } else if args.get(alias).is_some_and(Value::is_string)
            && args.get(canonical).is_none_or(Value::is_array)
        {
            let Some(Value::String(s)) = args.remove(alias) else {
                continue;
            };
            if let Value::Array(arr) = args
                .entry(canonical)
                .or_insert_with(|| Value::Array(Vec::new()))
                && !arr.iter().any(|x| x.as_str() == Some(s.as_str()))
            {
                arr.push(Value::String(s));
            }
        } else if args.get(alias).is_some_and(Value::is_array) {
            take_alias(args, canonical, alias);
        }
    }
}

fn normalize_worktree_root_aliases(args: &mut JsonObject) {
    let is_blank = |v: &Value| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty());
    if args.get("worktree_root").is_some_and(is_blank) {
        args.remove("worktree_root");
    }
    for alias in [
        "cwd",
        "root",
        "workspace_root",
        "repo_root",
        "workdir",
        "working_dir",
        "working_directory",
        "project_root",
    ] {
        if args.get(alias).is_some_and(is_blank) {
            args.remove(alias);
            continue;
        }
        take_alias(args, "worktree_root", alias);
    }
}

fn expand_rev_guarded_line_blocks(edits: &mut Vec<Value>) {
    let mut out: Vec<Value> = Vec::with_capacity(edits.len());
    for edit in edits.drain(..) {
        let Some(obj) = edit.as_object() else {
            out.push(edit);
            continue;
        };
        let Some(path) = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            out.push(edit);
            continue;
        };
        let only_block_outer_keys = obj
            .keys()
            .all(|k| matches!(k.as_str(), "mode" | "path" | "blocks" | "rev"));
        let outer_rev_invalid = obj
            .get("rev")
            .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| s.trim().is_empty()));
        let Some(blocks_arr) = obj
            .get("blocks")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty() && only_block_outer_keys && !outer_rev_invalid)
        else {
            out.push(edit);
            continue;
        };
        let outer_rev = obj
            .get("rev")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut line_edits: Vec<Value> = Vec::new();
        let mut target_blocks: Vec<Value> = Vec::new();
        let mut can_expand = true;
        for bval in blocks_arr {
            let Some(bobj) = bval.as_object() else {
                can_expand = false;
                break;
            };
            let has_any_target_key = ["target", "old_string", "old_text"]
                .iter()
                .any(|k| bobj.get(*k).is_some_and(|v| !v.is_null()));
            if has_any_target_key {
                target_blocks.push(bval.clone());
                continue;
            }
            let valid_keys = bobj.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "start_line"
                        | "end_line"
                        | "replacement"
                        | "new_string"
                        | "new_text"
                        | "rev"
                        | "revision"
                        | "hash"
                )
            });
            let (Some(s), Some(e)) = (
                bobj.get("start_line").and_then(Value::as_u64),
                bobj.get("end_line").and_then(Value::as_u64),
            ) else {
                can_expand = false;
                break;
            };
            let rep_opt = bobj
                .get("replacement")
                .or_else(|| bobj.get("new_string"))
                .or_else(|| bobj.get("new_text"))
                .and_then(Value::as_str);
            let blk_rev_opt = match bobj
                .get("rev")
                .or_else(|| bobj.get("revision"))
                .or_else(|| bobj.get("hash"))
            {
                None => outer_rev,
                Some(v) if v.is_null() => outer_rev,
                Some(v) => v.as_str().map(str::trim).filter(|r| !r.is_empty()),
            };
            let (true, Some(rep), Some(eff_rev)) = (valid_keys, rep_opt, blk_rev_opt) else {
                can_expand = false;
                break;
            };
            let mut le = JsonObject::new();
            if let Some(m) = obj.get("mode") {
                le.insert("mode".into(), m.clone());
            }
            le.insert("path".into(), Value::String(path.to_string()));
            le.insert("start_line".into(), Value::Number(s.into()));
            le.insert("end_line".into(), Value::Number(e.into()));
            le.insert("replacement".into(), Value::String(rep.to_string()));
            le.insert("rev".into(), Value::String(eff_rev.to_string()));
            line_edits.push(Value::Object(le));
        }

        if can_expand && !line_edits.is_empty() {
            out.extend(line_edits);
            if !target_blocks.is_empty() {
                let mut be = JsonObject::new();
                if let Some(m) = obj.get("mode") {
                    be.insert("mode".into(), m.clone());
                }
                be.insert("path".into(), Value::String(path.to_string()));
                be.insert("blocks".into(), Value::Array(target_blocks));
                if let Some(r) = outer_rev {
                    be.insert("rev".into(), Value::String(r.to_string()));
                }
                out.push(Value::Object(be));
            }
        } else {
            out.push(edit);
        }
    }
    *edits = out;
}

fn validate_and_prepare_mcp_args(tool: &str, args: &mut JsonObject) -> Result<()> {
    if matches!(
        tool,
        "olem_explore" | "olem_apply" | "olem_verify" | "olem_impact" | "olem_code_mode"
    ) {
        normalize_worktree_root_aliases(args);
    }
    match tool {
        "olem_explore" => {
            const EX: &str = r#"{"queries":[{"kind":"lexical","pattern":"my_fn","path":"src","max_results":10}],"read_files":["src/lib.rs:1-40"]}"#;
            if let Some(raw_path) = args.get("path").cloned() {
                match raw_path {
                    Value::Null => {
                        args.remove("path");
                    }
                    Value::String(ref s) if s.trim().is_empty() => {
                        args.remove("path");
                    }
                    Value::String(top_path) => {
                        let mut applied = false;
                        if let Some(Value::Array(queries)) = args.get_mut("queries")
                            && !queries.is_empty()
                        {
                            let prefix_slash = format!("{}/", top_path.trim_end_matches('/'));
                            for q in queries.iter_mut() {
                                let Some(qobj) = q.as_object_mut() else {
                                    continue;
                                };
                                let qkind = qobj
                                    .get("kind")
                                    .and_then(Value::as_str)
                                    .unwrap_or("lexical");
                                match qkind {
                                    "lexical" | "regex" | "ast" => {
                                        if !qobj.contains_key("path") && !qobj.contains_key("paths")
                                        {
                                            qobj.insert(
                                                "path".into(),
                                                Value::String(top_path.clone()),
                                            );
                                        }
                                        applied = true;
                                    }
                                    "files" => {
                                        let pat_scoped = qobj
                                            .get("pattern")
                                            .and_then(Value::as_str)
                                            .is_some_and(|p| {
                                                p == top_path || p.starts_with(&prefix_slash)
                                            });
                                        if !qobj.contains_key("path")
                                            && !qobj.contains_key("paths")
                                            && !pat_scoped
                                        {
                                            qobj.insert(
                                                "path".into(),
                                                Value::String(top_path.clone()),
                                            );
                                        }
                                        applied = true;
                                    }
                                    "outline"
                                        if !qobj.contains_key("paths")
                                            && !qobj.contains_key("path") =>
                                    {
                                        qobj.insert("paths".into(), json!([top_path.clone()]));
                                        applied = true;
                                    }
                                    _ => {}
                                }
                            }
                        } else {
                            let no_targets = ["read_files", "read_slices", "outline_paths"]
                                .iter()
                                .all(|k| {
                                    args.get(*k)
                                        .and_then(Value::as_array)
                                        .is_none_or(Vec::is_empty)
                                });
                            if no_targets {
                                args.insert("read_files".into(), json!([top_path]));
                                applied = true;
                            }
                        }
                        if applied {
                            args.remove("path");
                        }
                    }
                    _ => {}
                }
            }
            if let Some(Value::Array(queries)) = args.get_mut("queries") {
                let mut lifted_files: Vec<Value> = Vec::new();
                let mut lifted_slices: Vec<Value> = Vec::new();
                let mut kept_queries: Vec<Value> = Vec::with_capacity(queries.len());
                let orig_queries_len = queries.len();
                for (i, mut q) in queries.drain(..).enumerate() {
                    if let Some(obj) = q.as_object_mut() {
                        let k = obj.get("kind").and_then(Value::as_str);
                        let is_text_kind = k.is_none_or(|s| matches!(s, "lexical" | "regex"));
                        let empty_pat = obj
                            .get("pattern")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.trim().is_empty());
                        let non_root_path = obj
                            .get("path")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|p| !matches!(*p, "" | "." | "./" | r".\"))
                            .map(str::to_string);
                        let valid_max = obj.get("max_results").and_then(Value::as_u64) != Some(0);
                        let keys_ok = obj.keys().all(|key| {
                            matches!(
                                key.as_str(),
                                "kind"
                                    | "pattern"
                                    | "path"
                                    | "glob"
                                    | "case_sensitive"
                                    | "word"
                                    | "output_mode"
                                    | "max_results"
                            )
                        });
                        if is_text_kind && empty_pat && valid_max && keys_ok
                            && let Some(p) = non_root_path
                        {
                            let leaf = p.rsplit(['/', '\\']).next().unwrap_or(&p);
                            if leaf.contains('.') && !p.contains(['*', '?', '{', '[']) {
                                let end = obj
                                    .get("max_results")
                                    .and_then(Value::as_u64)
                                    .filter(|&n| n >= 1)
                                    .map_or(45, |n| (n * 20).clamp(45, 80));
                                lifted_files.push(Value::String(format!("{p}:1-{end}")));
                                continue;
                            } else if orig_queries_len >= 2 {
                                obj.insert("kind".into(), Value::String("files".into()));
                                obj.insert("pattern".into(), Value::String("*".into()));
                            }
                        }
                    }
                    let is_read_kind = q.as_object().and_then(|o| o.get("kind")).and_then(Value::as_str).is_some_and(|k| {
                        matches!(
                            k,
                            "read_files" | "read_file" | "file" | "read" | "slice" | "read_slices"
                        )
                    });
                    if !is_read_kind {
                        kept_queries.push(q);
                        continue;
                    }
                    let obj = q.as_object_mut().expect("checked above");
                    take_alias(obj, "path", "file");
                    take_alias(obj, "start_line", "start");
                    take_alias(obj, "end_line", "end");
                    fn append_read_file_flag(spec: &mut String, flag: &str) {
                        if let Some((_, query)) = spec.rsplit_once('?')
                            && !query.is_empty()
                            && query.split('&').all(|t| matches!(t, "fresh" | "full"))
                        {
                            if !query.split('&').any(|t| t == flag) {
                                spec.push('&');
                                spec.push_str(flag);
                            }
                            return;
                        }
                        spec.push('?');
                        spec.push_str(flag);
                    }
                    check_keys(
                        obj,
                        &[
                            "kind",
                            "path",
                            "paths",
                            "files",
                            "read_files",
                            "start_line",
                            "end_line",
                            "symbol",
                            "fresh",
                            "full",
                        ],
                        &format!("queries[{i}]"),
                        EX,
                    )?;
                    let fresh_flag = obj.get("fresh").and_then(Value::as_bool).unwrap_or(false);
                    let full_flag = obj.get("full").and_then(Value::as_bool).unwrap_or(false);
                    let has_slice_opts = obj.contains_key("start_line")
                        || obj.contains_key("end_line")
                        || obj.contains_key("symbol");
                    let has_multi_paths = ["paths", "files", "read_files"]
                        .iter()
                        .any(|k| obj.get(*k).is_some_and(Value::is_array));
                    if has_slice_opts && !has_multi_paths {
                        let mut sobj = JsonObject::new();
                        for k in ["path", "start_line", "end_line", "symbol", "fresh", "full"] {
                            if let Some(v) = obj.get(k) {
                                sobj.insert(k.into(), v.clone());
                            }
                        }
                        lifted_slices.push(Value::Object(sobj));
                    } else {
                        let mut push_spec = |raw: &str| {
                            let s = raw.trim();
                            if s.is_empty() {
                                return;
                            }
                            let mut spec = s.to_string();
                            if fresh_flag {
                                append_read_file_flag(&mut spec, "fresh");
                            }
                            if full_flag {
                                append_read_file_flag(&mut spec, "full");
                            }
                            lifted_files.push(Value::String(spec));
                        };
                        if let Some(p) = obj.get("path").and_then(Value::as_str) {
                            push_spec(p);
                        }
                        for key in ["paths", "files", "read_files"] {
                            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                                for item in arr {
                                    if let Some(p) = item.as_str() {
                                        push_spec(p);
                                    }
                                }
                            }
                        }
                    }
                }
                *queries = kept_queries;
                let queries_empty = queries.is_empty();
                if !lifted_files.is_empty() {
                    if let Value::Array(rf) = args
                        .entry("read_files")
                        .or_insert_with(|| Value::Array(Vec::new()))
                    {
                        rf.extend(lifted_files);
                    }
                }
                if !lifted_slices.is_empty() {
                    if let Value::Array(rs) = args
                        .entry("read_slices")
                        .or_insert_with(|| Value::Array(Vec::new()))
                    {
                        rs.extend(lifted_slices);
                    }
                }
                if queries_empty {
                    args.remove("queries");
                }
            }
            for flag in ["fresh", "full"] {
                if let Some(top_flag) = args.remove(flag) {
                    match top_flag {
                        Value::Null | Value::Bool(false) => {}
                        Value::Bool(true) => {
                            if let Some(Value::Array(rf)) = args.get_mut("read_files") {
                                for item in rf.iter_mut() {
                                    if let Value::String(s) = item {
                                        if let Some((_, query)) = s.rsplit_once('?')
                                            && !query.is_empty()
                                            && query.split('&').all(|t| matches!(t, "fresh" | "full"))
                                        {
                                            if !query.split('&').any(|t| t == flag) {
                                                s.push('&');
                                                s.push_str(flag);
                                            }
                                        } else {
                                            s.push('?');
                                            s.push_str(flag);
                                        }
                                    }
                                }
                            }
                            if let Some(Value::Array(rs)) = args.get_mut("read_slices") {
                                for item in rs.iter_mut() {
                                    if let Some(sobj) = item.as_object_mut() {
                                        sobj.entry(flag).or_insert(Value::Bool(true));
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err(fail_fast_err(
                                "E_INVALID_ARGS",
                                &format!("top-level '{flag}' in olem_explore must be a boolean"),
                                EX,
                            ));
                        }
                    }
                }
            }
            if let Some(top_git_args) = args.remove("git_args") {
                match top_git_args {
                    Value::Null => {}
                    Value::String(ref s) if s.trim().is_empty() => {}
                    Value::String(ga) => {
                        let q_entry = args
                            .entry("queries")
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if let Value::Array(queries) = q_entry {
                            queries.push(json!({ "kind": "git", "args": ga }));
                        } else {
                            return Err(fail_fast_err(
                                "E_INVALID_ARGS",
                                "'queries' in olem_explore must be an array",
                                EX,
                            ));
                        }
                    }
                    _ => {
                        return Err(fail_fast_err(
                            "E_INVALID_ARGS",
                            "top-level 'git_args' in olem_explore must be a string",
                            EX,
                        ));
                    }
                }
            }
            let budget_from_alias = normalize_output_budget_aliases(
                args,
                OutputBudgetSpec {
                    canonical: Some("max_inline_bytes"),
                    byte_aliases: &[
                        "max_output_bytes",
                        "max_bytes",
                        "max_chars",
                        "max_output_chars",
                    ],
                    token_aliases: &["max_output_tokens", "max_tokens", "max_inline_tokens"],
                    byte_narrow_ceiling: Some(DEFAULT_TOTAL_INLINE_CAP_BYTES),
                    token_narrow_ceiling: Some(olem_proto::DSH_TOTAL_INLINE_CAP_BYTES),
                },
                "olem_explore",
                EX,
            )?;
            check_keys(
                args,
                &[
                    "queries",
                    "outline_paths",
                    "read_slices",
                    "read_files",
                    "max_inline_bytes",
                    "worktree_root",
                    "warp_grep",
                    "internal_peek",
                ],
                "olem_explore",
                EX,
            )?;
            if budget_from_alias {
                args.insert("economic_budget".into(), Value::Bool(true));
            }
            let query_count = args
                .get("queries")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            anyhow::ensure!(
                query_count <= MAX_EXPLORE_QUERIES,
                "[E_TOO_MANY_QUERIES] queries has {query_count} items; max supported per request is {MAX_EXPLORE_QUERIES}"
            );
            let slice_count = args
                .get("read_slices")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
                + args
                    .get("read_files")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
            anyhow::ensure!(
                slice_count <= MAX_EXPLORE_SLICES,
                "[E_TOO_MANY_SLICES] read_slices/read_files has {slice_count} items; max supported per request is {MAX_EXPLORE_SLICES}"
            );
            let mut outline_count = args
                .get("outline_paths")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if let Some(paths) = args.get("outline_paths").and_then(Value::as_array) {
                for (i, path) in paths.iter().enumerate() {
                    anyhow::ensure!(
                        path.as_str().is_some_and(|s| !s.trim().is_empty()),
                        "[E_BLANK_OUTLINE_PATH] outline_paths[{i}] must be a non-empty relative path"
                    );
                }
            }
            anyhow::ensure!(
                outline_count <= MAX_EXPLORE_OUTLINES,
                "[E_TOO_MANY_OUTLINES] outline paths has {outline_count} items; max supported per request is {MAX_EXPLORE_OUTLINES}"
            );
            if let Some(Value::Array(queries)) = args.get_mut("queries") {
                for (i, q) in queries.iter_mut().enumerate() {
                    let obj = q.as_object_mut().ok_or_else(|| {
                        fail_fast_err(
                            "E_INVALID_QUERY",
                            &format!("queries[{i}] must be a JSON object"),
                            r#"{"kind":"lexical","pattern":"target"}"#,
                        )
                    })?;
                    if !obj.contains_key("kind") {
                        let has_pat = obj.get("pattern").is_some_and(Value::is_string)
                            || obj.get("query").is_some_and(Value::is_string);
                        let has_other = ["args", "spill_id", "paths", "lang"]
                            .iter()
                            .any(|k| obj.contains_key(*k));
                        if has_pat && !has_other {
                            obj.insert("kind".into(), Value::String("lexical".into()));
                        } else {
                            return Err(fail_fast_err(
                                "E_MISSING_QUERY_KIND",
                                &format!(
                                    "queries[{i}] requires explicit \"kind\" (lexical|regex|ast|files|git|outline|spill)"
                                ),
                                r#"{"kind":"lexical","pattern":"foo"} or {"kind":"git","args":"status --short"}"#,
                            ));
                        }
                    }
                    let raw_kind = obj
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let kind = normalize_explore_query(obj, raw_kind.as_str());
                    let kind = kind.as_str();
                    let (allowed, ex): (&[&str], &str) = match kind {
                        "lexical" | "regex" => (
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
                            r#"{"kind":"lexical","pattern":"foo","path":"src"}"#,
                        ),
                        "ast" => (
                            &["kind", "pattern", "lang", "path", "glob", "max_results"],
                            r#"{"kind":"ast","pattern":"fn $N()","lang":"rust"}"#,
                        ),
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
                            r#"{"kind":"spill","spill_id":"spill-...","pattern":"error"}"#,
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
                    let example = match kind {
                        "lexical" | "regex"
                            if obj.contains_key("start_line") || obj.contains_key("end_line") =>
                        {
                            r#"Use read_files for line ranges: {"queries":[{"kind":"regex","pattern":"foo","path":"src"}],"read_files":["src/lib.rs:1-40"]}"#
                        }
                        "outline" if obj.contains_key("pattern") => {
                            r#"Separate the outline and search: {"queries":[{"kind":"outline","paths":["src/lib.rs"]},{"kind":"lexical","pattern":"foo","path":"src/lib.rs"}]}"#
                        }
                        _ => ex,
                    };
                    check_keys(obj, allowed, &format!("queries[{i}] ({kind})"), example)?;
                    if matches!(kind, "lexical" | "regex" | "ast")
                        && obj
                            .get("pattern")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.trim().is_empty())
                    {
                        return Err(fail_fast_err(
                            "E_EMPTY_PATTERN",
                            &format!(
                                "queries[{i}].pattern is empty; an empty {kind} pattern matches every line"
                            ),
                            ex,
                        ));
                    }
                    if matches!(kind, "lexical" | "regex" | "ast" | "files")
                        && obj.get("max_results").and_then(Value::as_u64) == Some(0)
                    {
                        return Err(fail_fast_err(
                            "E_INVALID_MAX_RESULTS",
                            &format!(
                                "queries[{i}].max_results must be >= 1; omit it for the default"
                            ),
                            ex,
                        ));
                    }
                    if kind == "outline" {
                        let paths =
                            obj.get("paths").and_then(Value::as_array).ok_or_else(|| {
                                fail_fast_err(
                                    "E_INVALID_OUTLINE_PATHS",
                                    &format!(
                                        "queries[{i}] (outline) requires non-empty 'paths' array"
                                    ),
                                    r#"{"kind":"outline","paths":["src/lib.rs"]}"#,
                                )
                            })?;
                        anyhow::ensure!(
                            !paths.is_empty(),
                            "[E_INVALID_OUTLINE_PATHS] queries[{i}] (outline) requires a non-empty 'paths' array"
                        );
                        for (j, path) in paths.iter().enumerate() {
                            anyhow::ensure!(
                                path.as_str().is_some_and(|s| !s.trim().is_empty()),
                                "[E_BLANK_OUTLINE_PATH] queries[{i}].paths[{j}] must be a non-empty relative path"
                            );
                        }
                        outline_count = outline_count.saturating_add(paths.len());
                    }
                    if kind == "git" && !obj.contains_key("args") {
                        return Err(fail_fast_err(
                            "E_INVALID_QUERY",
                            &format!(
                                "queries[{i}] (git) requires 'args' starting with a read-only subcommand"
                            ),
                            ex,
                        ));
                    }
                }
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
                    take_alias(obj, "path", "file");
                    take_alias(obj, "start_line", "start");
                    take_alias(obj, "end_line", "end");
                    check_keys(
                        obj,
                        &["path", "start_line", "end_line", "symbol", "fresh"],
                        &format!("read_slices[{i}]"),
                        r#"{"path":"src/lib.rs","start_line":1,"end_line":40}"#,
                    )?;
                }
            }
            Ok(())
        }
        "olem_apply" => {
            const EX: &str = r#"{"edits":[{"path":"src/lib.rs","start_line":10,"end_line":20,"rev":"a1b2c3","replacement":"new"}],"verify":"affected"}"#;
            normalize_output_budget_aliases(
                args,
                OutputBudgetSpec {
                    canonical: None,
                    byte_aliases: &["max_output_bytes", "max_inline_bytes"],
                    token_aliases: &["max_output_tokens", "max_tokens"],
                    byte_narrow_ceiling: None,
                    token_narrow_ceiling: None,
                },
                "olem_apply",
                EX,
            )?;
            check_keys(
                args,
                &["edits", "best_effort", "verify", "op_id", "worktree_root"],
                "olem_apply",
                EX,
            )?;
            let mut lifted_verify: Option<Value> = None;
            if let Some(Value::Array(edits_arr)) = args.get_mut("edits") {
                for edit in edits_arr.iter_mut() {
                    if let Some(obj) = edit.as_object_mut()
                        && let Some(ev) = obj.remove("verify")
                        && !ev.is_null()
                    {
                        match &lifted_verify {
                            None => lifted_verify = Some(ev),
                            Some(prev) if prev == &ev => {}
                            Some(_) => {
                                return Err(fail_fast_err(
                                    "E_INVALID_VERIFY_SCOPE",
                                    "conflicting 'verify' values across edits[]; pass 'verify' once at top level of olem_apply",
                                    EX,
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(lv) = lifted_verify {
                match args.get("verify") {
                    None | Some(Value::Null) => {
                        args.insert("verify".into(), lv);
                    }
                    Some(existing) if existing == &lv => {}
                    Some(_) => {
                        return Err(fail_fast_err(
                            "E_INVALID_VERIFY_SCOPE",
                            "conflicting 'verify' values between top level and edits[]; pass 'verify' once at top level of olem_apply",
                            EX,
                        ));
                    }
                }
            }
            if let Some(v) = args.get("verify").cloned() {
                match v {
                    Value::Null => {
                        args.remove("verify");
                    }
                    Value::String(ref s) if matches!(s.as_str(), "affected" | "full") => {}
                    Value::String(ref s)
                        if matches!(
                            s.trim().to_ascii_lowercase().as_str(),
                            "all" | "workspace" | "suite" | "whole"
                        ) =>
                    {
                        args.insert("verify".into(), Value::String("full".into()));
                    }
                    Value::String(s) => {
                        return Err(fail_fast_err(
                            "E_INVALID_VERIFY_SCOPE",
                            &format!(
                                "unsupported verify={s:?}; omit the 'verify' field when inline verification is not needed, or pass \"affected\" | \"full\""
                            ),
                            r#"{"edits":[{"path":"src/lib.rs","target":"old","replacement":"new"}]}"#,
                        ));
                    }
                    _ => {
                        return Err(fail_fast_err(
                            "E_INVALID_VERIFY_SCOPE",
                            "invalid 'verify' value; omit the 'verify' field when inline verification is not needed, or pass \"affected\" | \"full\"",
                            r#"{"edits":[{"path":"src/lib.rs","target":"old","replacement":"new"}]}"#,
                        ));
                    }
                }
            }
            let edits = args
                .get_mut("edits")
                .and_then(Value::as_array_mut)
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    fail_fast_err(
                        "E_EMPTY_EDITS",
                        "olem_apply requires a non-empty 'edits' array",
                        EX,
                    )
                })?;
            for edit in edits.iter_mut() {
                if let Some(obj) = edit.as_object_mut() {
                    take_alias(obj, "path", "file");
                    take_alias(obj, "target", "old_string");
                    take_alias(obj, "target", "old_text");
                    take_alias(obj, "replacement", "new_string");
                    take_alias(obj, "replacement", "new_text");
                    take_alias(obj, "rev", "revision");
                    take_alias(obj, "rev", "hash");
                }
            }
            expand_rev_guarded_line_blocks(edits);
            for (i, edit) in edits.iter_mut().enumerate() {
                let obj = edit.as_object_mut().ok_or_else(|| {
                    fail_fast_err(
                        "E_INVALID_EDIT",
                        &format!("edits[{i}] must be a JSON object"),
                        EX,
                    )
                })?;
                if obj.get("overwrite").and_then(Value::as_bool) == Some(true)
                    && !obj.contains_key("create")
                    && obj.get("replacement").is_some_and(Value::is_string)
                    && ![
                        "target",
                        "blocks",
                        "symbol",
                        "start_line",
                        "end_line",
                        "insert",
                        "insert_before",
                        "insert_after",
                        "draft",
                    ]
                    .iter()
                    .any(|k| obj.contains_key(*k))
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
                if ![
                    "replacement",
                    "target",
                    "blocks",
                    "insert",
                    "insert_before",
                    "insert_after",
                    "create",
                    "draft",
                ]
                .iter()
                .any(|k| obj.contains_key(*k))
                {
                    let path = obj.get("path").and_then(Value::as_str).unwrap_or("?");
                    let keys = obj
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let example = if obj.contains_key("overwrite") {
                        r#"{"path":"a.rs","create":"<full file text>","overwrite":true}"#
                    } else {
                        EX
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
                    EX,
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
                        EX,
                    ));
                }
                if obj.contains_key("create")
                    && ["start_line", "end_line", "target", "symbol", "blocks"]
                        .iter()
                        .any(|k| obj.contains_key(*k))
                {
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
                if let Some(blocks_val) = obj.get("blocks") {
                    let blocks_arr = blocks_val.as_array().filter(|a| !a.is_empty()).ok_or_else(|| {
                        fail_fast_err(
                            "E_EMPTY_BLOCKS",
                            &format!("edits[{i}].blocks must be a non-empty array of {{target, replacement}} objects"),
                            r#"{"path":"src/lib.rs","blocks":[{"target":"old","replacement":"new"}]}"#,
                        )
                    })?;
                    for (j, bval) in blocks_arr.iter().enumerate() {
                        let bobj = bval.as_object().ok_or_else(|| {
                            fail_fast_err(
                                "E_INVALID_BLOCK",
                                &format!("edits[{i}].blocks[{j}] must be a JSON object"),
                                r#"{"target":"old","replacement":"new"}"#,
                            )
                        })?;
                        let has_target = ["target", "old_string", "old_text"].iter().any(|k| {
                            bobj.get(*k)
                                .and_then(Value::as_str)
                                .is_some_and(|s| !s.is_empty())
                        });
                        if !has_target {
                            let hint = if bobj.contains_key("start_line")
                                || bobj.contains_key("end_line")
                            {
                                "; for line-range edits without 'target', include 'rev' from === Slice … rev=xxxxxx === (or pass top-level {\"path\":\"...\",\"start_line\":1,\"end_line\":5,\"rev\":\"...\",\"replacement\":\"...\"})"
                            } else {
                                ""
                            };
                            return Err(fail_fast_err(
                                "E_MISSING_BLOCK_TARGET",
                                &format!(
                                    "edits[{i}].blocks[{j}] is missing required non-empty field 'target'{hint}"
                                ),
                                r#"{"path":"src/lib.rs","blocks":[{"target":"old text","replacement":"new text"}]}"#,
                            ));
                        }
                        let has_rep = ["replacement", "new_string", "new_text"]
                            .iter()
                            .any(|k| bobj.get(*k).is_some_and(Value::is_string));
                        if !has_rep {
                            return Err(fail_fast_err(
                                "E_MISSING_BLOCK_REPLACEMENT",
                                &format!(
                                    "edits[{i}].blocks[{j}] is missing required string field 'replacement'"
                                ),
                                r#"{"path":"src/lib.rs","blocks":[{"target":"old text","replacement":"new text"}]}"#,
                            ));
                        }
                    }
                }
            }
            Ok(())
        }
        "olem_verify" => {
            const EX: &str = r#"{"scope":"affected","changed_files":["src/lib.rs"]}"#;
            args.remove("run_checks");
            normalize_output_budget_aliases(
                args,
                OutputBudgetSpec {
                    canonical: None,
                    byte_aliases: &["max_output_bytes", "max_inline_bytes"],
                    token_aliases: &["max_output_tokens", "max_tokens"],
                    byte_narrow_ceiling: None,
                    token_narrow_ceiling: None,
                },
                "olem_verify",
                EX,
            )?;
            normalize_string_list_aliases(
                args,
                "changed_files",
                &["file", "path"],
                &["files", "paths"],
            );
            normalize_string_list_aliases(args, "commands", &["command", "cmd"], &[]);
            if let Some(Value::String(s)) = args.get("scope").cloned()
                && matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "all" | "workspace" | "suite" | "whole"
                )
            {
                args.insert("scope".into(), Value::String("full".into()));
            }
            check_keys(
                args,
                &[
                    "scope",
                    "changed_files",
                    "commands",
                    "mutate",
                    "worktree_root",
                    "allow_network",
                ],
                "olem_verify",
                EX,
            )?;
            if let Some(v) = args.get("allow_network") {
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
        "olem_impact" => {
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
            normalize_output_budget_aliases(
                args,
                OutputBudgetSpec {
                    canonical: None,
                    byte_aliases: &["max_output_bytes", "max_inline_bytes"],
                    token_aliases: &["max_output_tokens", "max_tokens"],
                    byte_narrow_ceiling: None,
                    token_narrow_ceiling: None,
                },
                "olem_impact",
                EX,
            )?;
            normalize_string_list_aliases(args, "symbols", &["symbol", "sym"], &[]);
            normalize_string_list_aliases(args, "paths", &["path", "file"], &["files"]);
            if args.get("variable").is_some_and(Value::is_null) {
                args.remove("variable");
            } else {
                take_alias(args, "var", "variable");
            }
            check_keys(
                args,
                &[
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
            let syms_len = args
                .get("symbols")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let paths_len = args
                .get("paths")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let has_hint = args
                .get("error_hint")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if syms_len == 0 && paths_len == 0 && !has_hint {
                return Err(fail_fast_err(
                    "E_EMPTY_IMPACT_TARGET",
                    "olem_impact requires at least one of 'symbols', 'paths', or 'error_hint'",
                    EX,
                ));
            }
            if (args.contains_key("line") || args.contains_key("var")) && paths_len != 1 {
                return Err(fail_fast_err(
                    "E_SLICE_REQUIRES_SINGLE_PATH",
                    "'line' and 'var' backward slicing require 'paths' with exactly 1 file path",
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
        "olem_code_mode" => {
            const EX: &str = r#"{"code":"return olem.outline(['src/lib.rs']);"}"#;
            for alias in ["script", "ts", "js"] {
                take_alias(args, "code", alias);
            }
            normalize_output_budget_aliases(
                args,
                OutputBudgetSpec {
                    canonical: Some("max_output_bytes"),
                    byte_aliases: &[
                        "max_bytes",
                        "max_chars",
                        "max_output_chars",
                        "max_inline_bytes",
                    ],
                    token_aliases: &["max_output_tokens", "max_tokens"],
                    byte_narrow_ceiling: None,
                    token_narrow_ceiling: Some(olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES),
                },
                "olem_code_mode",
                EX,
            )?;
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
        other => Err(fail_fast_err(
            "E_UNKNOWN_TOOL",
            &format!("unknown MCP tool '{other}'"),
            "olem_explore | olem_apply | olem_verify | olem_impact | olem_code_mode",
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
    let mut explore_props = serde_json::Map::from_iter([
        (
            "queries".into(),
            json!({
                "type": "array",
                "description": "Search: pattern,path; git: args; outline: paths",
                "items": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["lexical", "regex", "ast", "files", "git", "outline", "spill"] },
                        "pattern": { "type": "string" },
                        "path": { "type": "string" },
                        "glob": { "type": "string" },
                        "args": { "type": "string" },
                        "paths": { "type": "array", "items": { "type": "string" } },
                        "spill_id": { "type": "string" },
                        "max_results": { "type": "integer" }
                    }
                }
            }),
        ),
        (
            "outline_paths".into(),
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        (
            "read_files".into(),
            json!({ "type": "array", "description": "path[:s-e|#Sym][?fresh|full]", "items": { "type": "string" } }),
        ),
    ]);
    if sidecar_active {
        explore_props.insert("warp_grep".into(), json!({ "type": "boolean" }));
    }
    if dynamic_root {
        explore_props.insert("cwd".into(), json!({ "type": "string" }));
    }

    let mut edit_props = serde_json::Map::from_iter([
        ("path".into(), json!({ "type": "string" })),
        ("target".into(), json!({ "type": "string" })),
        ("replacement".into(), json!({ "type": "string" })),
        ("symbol".into(), json!({ "type": "string" })),
        ("start_line".into(), json!({ "type": "integer" })),
        ("end_line".into(), json!({ "type": "integer" })),
        ("rev".into(), json!({ "type": "string" })),
        ("create".into(), json!({ "type": "string" })),
        ("overwrite".into(), json!({ "type": "boolean" })),
        (
            "blocks".into(),
            json!({
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["target", "replacement"],
                    "properties": {
                        "target": { "type": "string" },
                        "replacement": { "type": "string" },
                        "start_line": { "type": "integer" },
                        "end_line": { "type": "integer" },
                        "replace_all": { "type": "boolean" }
                    }
                }
            }),
        ),
    ]);
    if sidecar_active {
        edit_props.insert("draft".into(), json!({ "type": "string" }));
    }

    let mut apply_props = serde_json::Map::from_iter([
        (
            "edits".into(),
            json!({ "type": "array", "items": { "type": "object", "required": ["path"], "properties": edit_props } }),
        ),
        ("best_effort".into(), json!({ "type": "boolean" })),
        ("op_id".into(), json!({ "type": "string" })),
        (
            "verify".into(),
            json!({ "type": "string", "enum": ["affected", "full"] }),
        ),
    ]);
    let mut verify_props = serde_json::Map::from_iter([
        (
            "scope".into(),
            json!({ "type": "string", "enum": ["affected", "full"] }),
        ),
        (
            "changed_files".into(),
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        (
            "commands".into(),
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        ("mutate".into(), json!({ "type": "boolean" })),
    ]);
    if dynamic_root {
        apply_props.insert("cwd".into(), json!({ "type": "string" }));
        verify_props.insert("cwd".into(), json!({ "type": "string" }));
    }

    let mut tools = vec![
        McpToolDef::new(
            "olem_explore",
            "Search/outlines/slices.",
            json!({ "type": "object", "properties": explore_props }),
        )
        .read_only(),
        McpToolDef::new(
            "olem_apply",
            "AST-gated edits: line+rev, target, or blocks.",
            json!({
                "type": "object",
                "required": ["edits"],
                "properties": apply_props
            }),
        ),
        McpToolDef::new(
            "olem_verify",
            "Snapshot test/check.",
            json!({
                "type": "object",
                "properties": verify_props
            }),
        ),
    ];

    if mode != OlemMode::Lite {
        let mut impact_props = serde_json::Map::from_iter([
            (
                "symbols".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            ),
            (
                "paths".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            ),
            ("line".into(), json!({ "type": "integer" })),
            ("var".into(), json!({ "type": "string" })),
            ("error_hint".into(), json!({ "type": "string" })),
            ("run_checks".into(), json!({ "type": "boolean" })),
        ]);
        let mut cm_props = serde_json::Map::from_iter([
            ("code".into(), json!({ "type": "string" })),
            ("max_output_bytes".into(), json!({ "type": "integer" })),
        ]);
        if dynamic_root {
            impact_props.insert("cwd".into(), json!({ "type": "string" }));
            cm_props.insert("cwd".into(), json!({ "type": "string" }));
        }
        tools.push(McpToolDef::new(
            "olem_impact",
            "Callers, co-changes, slice.",
            json!({
                "type": "object",
                "properties": impact_props
            }),
        ));
        tools.push(McpToolDef::new(
            "olem_code_mode",
            "Sync TS (no await): olem.explore/search, olem.outline, callers/slice/ast.",
            json!({
                "type": "object",
                "required": ["code"],
                "properties": cm_props
            }),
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
            v.uncovered_scope.join(", ")
        };
        lines.push(format!(
            "[E_ZERO_TESTS_MATCHED] verify: ZERO tests executed for {cmds} (tests=0, uncovered: {uncov}) — run automatic scope=\"full\" or a filter matching >=1 test"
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
            format!("uncovered=[{}]", v.uncovered_scope.join(", "))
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
        let cleaned = strip_zero_test_cargo_blocks(strip_verify_internal_banners(&v.output));
        let focused = if !cleaned.trim().is_empty() {
            let f = olem_firewall::focus_failure_windows(cleaned.trim(), 3_000);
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
        if let Some(ref sid) = v.spill_id {
            lines.push(format!("spill_id={sid}"));
        }
    }

    for sc in v.shell_checks.iter().filter(|sc| !sc.valid) {
        let err = sc.error.as_deref().unwrap_or("invalid shell syntax");
        lines.push(format!("shell_check invalid `{}`: {err}", sc.command));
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

pub fn render_apply_mcp_text(resp: &ApplyResponse) -> String {
    render_apply_mcp_text_bounded(resp, None)
}

fn truncate_utf8_bytes_clean(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn render_apply_mcp_text_bounded(resp: &ApplyResponse, max_bytes: Option<usize>) -> String {
    let status_word = match resp.edit_status {
        EditStatus::Committed => "committed",
        EditStatus::PartiallyCommitted => "partially_committed",
        EditStatus::AbortedAst => "aborted_ast",
        EditStatus::AbortedConflict => "aborted_conflict",
    };
    let disk_tag = match resp.edit_status {
        EditStatus::Committed => "saved",
        EditStatus::PartiallyCommitted => "partial",
        EditStatus::AbortedAst | EditStatus::AbortedConflict => "not_written",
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

    let verify_failed = matches!(
        resp.verify_status,
        VerifyStatus::Failed
            | VerifyStatus::UncoveredZeroTests
            | VerifyStatus::TaintedByConcurrentEdit
            | VerifyStatus::InfraError
    );
    let had_failure = resp.edit_status != EditStatus::Committed
        || !resp.failed_files.is_empty()
        || !resp.ast_diagnostics.is_empty()
        || resp.error.is_some()
        || verify_failed;

    if resp.edit_status == EditStatus::Committed && verify_failed {
        lines.push(
            "disk_state: edits ARE already committed on disk (do NOT re-submit the same olem_apply); fix the failing code/test or run olem_verify".into(),
        );
    } else if matches!(
        resp.edit_status,
        EditStatus::AbortedAst | EditStatus::AbortedConflict
    ) {
        lines.push(
            "disk_state: 0 files modified on disk; fix the rejected edit(s) and re-apply".into(),
        );
    } else if resp.edit_status == EditStatus::PartiallyCommitted {
        lines.push(
            "disk_state: committed files are saved on disk; only re-apply failed_files".into(),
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

    let details_line = had_failure
        .then(|| {
            resp.op_id
                .as_deref()
                .map(|id| format!("details: olem status --op {id}"))
        })
        .flatten();

    if let Some(cap) = max_bytes {
        let base_so_far: usize = lines.iter().map(|l| l.len() + 1).sum();
        let details_reserve = details_line.as_ref().map_or(0, |d| d.len() + 1) + 256;
        let max_verify_bytes = cap.saturating_sub(base_so_far + details_reserve).max(320);
        if verify_line.len() > max_verify_bytes {
            let cut = truncate_utf8_bytes_clean(&verify_line, max_verify_bytes.saturating_sub(48));
            verify_line = format!("{cut}\n… [verify log truncated to fit budget]");
            if let Some(sid) = resp
                .verify_report
                .as_ref()
                .and_then(|v| v.spill_id.as_deref())
                && !verify_line.contains(sid)
            {
                verify_line.push_str(&format!("\nspill_id={sid}"));
            }
        }
    }
    lines.push(verify_line);
    if let Some(det) = details_line {
        lines.push(det);
    }

    let format_ast_snippet = |snippet: &str| -> String {
        if max_bytes.is_some() && snippet.len() > 420 {
            format!("{}…", truncate_utf8_bytes_clean(snippet, 420))
        } else {
            snippet.to_string()
        }
    };

    let mut failed_entries: Vec<String> = Vec::new();
    for ff in &resp.failed_files {
        let mut entry = format!("FAILED {}: {}", ff.path, ff.error);
        if let Some(ref ad) = ff.ast_diagnostic {
            entry.push_str(&format!(
                "\n  ast {}:{}:{} {} (+{} err)\n{}",
                ad.path,
                ad.line,
                ad.column,
                ad.kind,
                ad.new_errors,
                format_ast_snippet(&ad.context_snippet)
            ));
        }
        failed_entries.push(entry);
    }
    for ad in &resp.ast_diagnostics {
        let shown = resp.failed_files.iter().any(|ff| {
            ff.ast_diagnostic
                .as_ref()
                .is_some_and(|d| d.path == ad.path && d.line == ad.line && d.column == ad.column)
        });
        if !shown {
            failed_entries.push(format!(
                "ast {}:{}:{} {} (+{} err)\n{}",
                ad.path,
                ad.line,
                ad.column,
                ad.kind,
                ad.new_errors,
                format_ast_snippet(&ad.context_snippet)
            ));
        }
    }
    if let Some(ref err) = resp.error
        && !resp.failed_files.iter().any(|ff| &ff.error == err)
    {
        failed_entries.push(format!("error: {err}"));
    }

    // Format committed file entries, budgeting within remaining `max_bytes` when set.
    let mut file_entries: Vec<String> = Vec::with_capacity(resp.files.len());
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
        file_entries.push(entry);
    }

    if let Some(cap) = max_bytes {
        let mut out = lines.join("\n");
        let op_hint = resp.op_id.as_deref().map_or_else(String::new, |id| {
            format!("; run `olem status --op {id}` for full receipt")
        });

        if !failed_entries.is_empty() {
            let committed_reserve = if file_entries.is_empty() {
                0
            } else {
                format!(
                    "\n  ... (+{} more committed file(s) omitted to fit {cap} B budget{op_hint})",
                    file_entries.len()
                )
                .len()
            };
            let fail_cap = cap.saturating_sub(committed_reserve);
            let total_failed_bytes: usize = failed_entries.iter().map(|e| 1 + e.len()).sum();
            if out.len() + total_failed_bytes <= fail_cap {
                for e in &failed_entries {
                    out.push('\n');
                    out.push_str(e);
                }
            } else {
                let mut shown_failed = 0usize;
                for (idx, e) in failed_entries.iter().enumerate() {
                    let rem_count = failed_entries.len() - (idx + 1);
                    let footer_len = if rem_count > 0 {
                        format!(
                            "\n  ... (+{rem_count} more failure diagnostic(s) omitted to fit {cap} B budget{op_hint})"
                        )
                        .len()
                    } else {
                        0
                    };
                    if out.len() + 1 + e.len() + footer_len <= fail_cap {
                        out.push('\n');
                        out.push_str(e);
                        shown_failed += 1;
                    } else {
                        break;
                    }
                }
                let omitted_failed = failed_entries.len().saturating_sub(shown_failed);
                if omitted_failed > 0 {
                    let footer = format!(
                        "\n  ... (+{omitted_failed} more failure diagnostic(s) omitted to fit {cap} B budget{op_hint})"
                    );
                    if out.len() + footer.len() <= cap {
                        out.push_str(&footer);
                    }
                }
            }
        }

        let total_files_bytes: usize = file_entries.iter().map(|e| 1 + e.len()).sum();
        if out.len() + total_files_bytes <= cap {
            for e in file_entries {
                out.push('\n');
                out.push_str(&e);
            }
            if out.len() <= cap {
                return out;
            }
        } else {
            let mut shown = 0usize;
            for (idx, e) in file_entries.iter().enumerate() {
                let rem_count = file_entries.len() - (idx + 1);
                let footer_len = if rem_count > 0 {
                    format!(
                        "\n  ... (+{rem_count} more committed file(s) omitted to fit {cap} B budget{op_hint})"
                    )
                    .len()
                } else {
                    0
                };
                if out.len() + 1 + e.len() + footer_len <= cap {
                    out.push('\n');
                    out.push_str(e);
                    shown += 1;
                } else {
                    break;
                }
            }
            let omitted = file_entries.len().saturating_sub(shown);
            if omitted > 0 {
                let footer = format!(
                    "\n  ... (+{omitted} more committed file(s) omitted to fit {cap} B budget{op_hint})"
                );
                if out.len() + footer.len() <= cap {
                    out.push_str(&footer);
                }
            }
        }
        if out.len() > cap {
            let trimmed = truncate_utf8_bytes_clean(&out, cap.saturating_sub(4));
            return format!("{trimmed}...");
        }
        out
    } else {
        lines.extend(failed_entries);
        lines.extend(file_entries);
        lines.join("\n")
    }
}

fn strip_verify_internal_banners(mut rest: &str) -> &str {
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
        for item in items.iter().filter(|i| !is_aux(i)) {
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
struct TextByteCount(usize);

impl fmt::Write for TextByteCount {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

pub(crate) fn explore_item_text_len(item: &ExploreResultItem) -> usize {
    let mut c = TextByteCount::default();
    let _ = write_explore_item_text(&mut c, item);
    c.0
}

pub(crate) fn slice_section_len(s: &olem_proto::FileSliceResult) -> usize {
    let mut c = TextByteCount::default();
    let _ = write_slice_section(&mut c, s);
    c.0
}

pub(crate) fn outline_text_len(o: &olem_proto::FileOutline) -> usize {
    let mut c = TextByteCount::default();
    let _ = write_outline_section(&mut c, o, &mut false);
    c.0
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
            let _ = write_outline_section(&mut total, outline, &mut tip_emitted);
            total.0 += 2;
        }
    }
    total.0
}

pub(crate) fn render_explore_item_text(item: &ExploreResultItem) -> Option<String> {
    let mut out = String::new();
    write_explore_item_text(&mut out, item).ok()?.then_some(out)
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
                append_archive_capped_lines(out, files, |f| f.as_str(), |o, f| write!(o, "\n{f}"))?;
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
        } => write!(out, "=== Git [q#{query_index} git {args}] ===\n{output}")?,
        ExploreResultItem::Outlines { outlines } => {
            if outlines.is_empty() {
                return Ok(false);
            }
            let mut tip_emitted = false;
            for (i, o) in outlines.iter().enumerate() {
                if i > 0 {
                    out.write_str("\n\n")?;
                }
                write_outline_section(out, o, &mut tip_emitted)?;
            }
        }
        ExploreResultItem::Slices { slices } => {
            if slices.is_empty() {
                return Ok(false);
            }
            for (i, s) in slices.iter().enumerate() {
                if i > 0 {
                    out.write_str("\n\n")?;
                }
                write_slice_section(out, s)?;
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
) -> Vec<(String, usize, usize)> {
    let mut delivered = Vec::new();
    for s in slices {
        let extra = redact_secrets_keep_lines(&render_slice_section(s)).0;
        if text.len() + 2 + extra.len() <= cap {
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
    if s.cache_hit {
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
        let is_full = s.total_lines > 0
            && s.start_line == 1
            && s.end_line >= s.total_lines
            && !s.content.contains("… [");
        let cov_tag = if is_full { "full" } else { "partial" };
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
            "\n  [Tip: read spans via read_files \"{}#Symbol\", \"{}:1-{}\", or \"{}?full\"]",
            o.path,
            o.path,
            o.total_lines.clamp(1, 200),
            o.path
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

fn json_escaped_char_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

fn json_escaped_str_len(s: &str) -> usize {
    s.chars().map(json_escaped_char_len).sum()
}

fn truncate_str_by_json_escaped_bytes(s: &str, max_escaped_bytes: usize) -> (&str, bool) {
    let mut used = 0usize;
    for (byte_idx, ch) in s.char_indices() {
        let w = json_escaped_char_len(ch);
        if used + w > max_escaped_bytes {
            return (&s[..byte_idx], true);
        }
        used += w;
    }
    (s, false)
}

/// Minimum serialized JSON envelope budget when `host_cap` bounds the full `CodeModeResponse` packet.
pub(crate) const MIN_CODE_MODE_ENVELOPE_BYTES: usize = 192;

/// Serializes `CodeModeResponse` while cleanly separating:
/// - `user_output_max_bytes`: caps script `resp.output` content (JSON-escaped bytes, defaulting to
///   `DEFAULT_MAX_OUTPUT_BYTES` = 6,144 B), preserving small content budgets (e.g. 64 B, 200 B)
///   without wiping `output` against fixed JSON envelope fields;
/// - `host_envelope_cap`: caps the total serialized JSON packet length to fit host inline limits
///   (e.g. 7,700 B on DSH, 9,500 B on Antigravity, 46,000 B on Claude).
pub(crate) fn serialize_code_mode_bounded(
    mut resp: olem_proto::CodeModeResponse,
    user_output_max_bytes: Option<usize>,
    host_envelope_cap: Option<usize>,
) -> Result<(String, bool)> {
    let is_err = resp.status != CodeModeStatus::Ok;
    resp.output = redact_secrets(&resp.output).0;
    if let Some(err) = resp.error.take() {
        resp.error = Some(redact_secrets(&err).0);
    }

    // 1. Apply script output content cap (`max_output_bytes`, in JSON-escaped bytes).
    let content_cap = user_output_max_bytes.unwrap_or(olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES);
    let (bounded_out, out_trimmed) = truncate_str_by_json_escaped_bytes(&resp.output, content_cap);
    if out_trimmed {
        resp.output = bounded_out.to_string();
        resp.truncated = true;
    }

    // 2. Apply host whole-packet serialized JSON cap (`host_envelope_cap`).
    let mut serialized = serde_json::to_string(&resp)?;
    if let Some(raw_cap) = host_envelope_cap {
        let cap = raw_cap.max(MIN_CODE_MODE_ENVELOPE_BYTES);
        if serialized.len() > cap {
            resp.truncated = true;
            let full_output = std::mem::take(&mut resp.output);
            let mut base_without_output = serde_json::to_string(&resp)?.len();

            if base_without_output > cap
                && let Some(full_err) = resp.error.take()
            {
                let empty_both_len = serde_json::to_string(&resp)?.len() + "\"error\":\"\",".len();
                let err_budget = cap.saturating_sub(empty_both_len);
                let (short_err, _) = truncate_str_by_json_escaped_bytes(&full_err, err_budget);
                resp.error = Some(short_err.to_string());
                base_without_output = serde_json::to_string(&resp)?.len();
            }

            let output_escaped_budget = cap.saturating_sub(base_without_output);
            let (short_out, _) =
                truncate_str_by_json_escaped_bytes(&full_output, output_escaped_budget);
            resp.output = short_out.to_string();
            serialized = serde_json::to_string(&resp)?;

            if serialized.len() > cap && !resp.output.is_empty() {
                let deficit = serialized.len() - cap;
                let cur_esc = json_escaped_str_len(&resp.output);
                let (trimmed, _) = truncate_str_by_json_escaped_bytes(
                    &resp.output,
                    cur_esc.saturating_sub(deficit),
                );
                resp.output = trimmed.to_string();
                serialized = serde_json::to_string(&resp)?;
            }
            if serialized.len() > cap
                && let Some(err_s) = resp.error.take()
                && !err_s.is_empty()
            {
                let deficit = serialized.len() - cap;
                let cur_esc = json_escaped_str_len(&err_s);
                let (trimmed, _) =
                    truncate_str_by_json_escaped_bytes(&err_s, cur_esc.saturating_sub(deficit));
                resp.error = Some(trimmed.to_string());
                serialized = serde_json::to_string(&resp)?;
            }
        }
        anyhow::ensure!(
            serialized.len() <= cap,
            "code_mode serialized envelope ({} B) exceeds effective cap ({cap} B)",
            serialized.len()
        );
    }

    Ok((serialized, is_err))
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
    if olem_proto::strip_prefix_platform(&canon, &canon_root).is_none() {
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

fn parse_nul_git_paths(bytes: &[u8]) -> HashSet<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .map(|s| s.replace('\\', "/").trim_start_matches("./").to_string())
        .collect()
}

/// Queries Git index, `HEAD`, and `.gitignore` (`--no-index`) in at most 3 batched Git calls
/// across all redacted dotenv files (0 Git calls when `root` is not inside a Git repository).
fn batch_git_dotenv_statuses(root: &Path, rels: &[String]) -> HashMap<String, String> {
    if rels.is_empty() || !olem_proto::discover_repo_fast(root).is_git_repo {
        return HashMap::new();
    }
    let norm_rels: Vec<String> = rels
        .iter()
        .map(|r| r.replace('\\', "/").trim_start_matches("./").to_string())
        .filter(|r| !r.is_empty())
        .collect();
    if norm_rels.is_empty() {
        return HashMap::new();
    }
    let spawn_git = |prefix_args: &[&str], with_stdin: bool| -> Option<std::process::Child> {
        let mut cmd = std::process::Command::new("git");
        cmd.args(prefix_args)
            .current_dir(root)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        olem_proto::configure_no_window_std(&mut cmd, false);
        if with_stdin {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.arg("--")
                .args(&norm_rels)
                .stdin(std::process::Stdio::null());
        }
        cmd.spawn().ok()
    };

    let mut nul_stdin = Vec::new();
    for r in &norm_rels {
        nul_stdin.extend_from_slice(r.as_bytes());
        nul_stdin.push(0);
    }

    // Spawn all 3 Git queries concurrently and collect outputs after parallel execution.
    let index_child = spawn_git(&["ls-files", "-z"], false);
    let head_child = spawn_git(&["ls-tree", "-r", "--name-only", "-z", "HEAD"], false);
    let mut ignore_child = spawn_git(&["check-ignore", "--no-index", "-z", "--stdin"], true);
    if let Some(ref mut child) = ignore_child
        && let Some(mut sin) = child.stdin.take()
    {
        use std::io::Write as _;
        let _ = sin.write_all(&nul_stdin);
    }

    let wait_git = |c: Option<std::process::Child>| -> Option<(Option<i32>, Vec<u8>)> {
        c?.wait_with_output()
            .ok()
            .map(|o| (o.status.code(), o.stdout))
    };

    let in_index_set = wait_git(index_child)
        .filter(|(c, _)| *c == Some(0))
        .map(|(_, out)| parse_nul_git_paths(&out))
        .unwrap_or_default();
    let in_head_set = wait_git(head_child)
        .filter(|(c, _)| *c == Some(0))
        .map(|(_, out)| parse_nul_git_paths(&out))
        .unwrap_or_default();
    let (ignore_checked, ignored_set) = match wait_git(ignore_child) {
        Some((Some(0), out)) => (true, parse_nul_git_paths(&out)),
        Some((Some(1), _)) => (true, HashSet::new()),
        _ => (false, HashSet::new()),
    };

    let mut out = HashMap::with_capacity(rels.len());
    for (orig, norm) in rels.iter().zip(norm_rels.iter()) {
        let on_disk = root.join(norm).is_file();
        let disk_tag = if on_disk {
            "present on disk"
        } else {
            "not on disk"
        };
        let in_index = in_index_set.contains(norm);
        let in_head = in_head_set.contains(norm);
        let ignore_tag = if !ignore_checked {
            ""
        } else if ignored_set.contains(norm) {
            "git-ignored"
        } else {
            "not in .gitignore"
        };
        let track_tag = match (in_index, in_head) {
            (true, true) => "git-tracked in index & HEAD",
            (true, false) => "git-tracked in index",
            (false, true) => "committed in HEAD (removed from index)",
            (false, false) => {
                if !ignore_checked {
                    continue;
                }
                "untracked"
            }
        };
        let status = if !ignore_tag.is_empty() {
            format!("{disk_tag}; {track_tag}, {ignore_tag}")
        } else {
            format!("{disk_tag}; {track_tag}")
        };
        out.insert(orig.clone(), status);
    }
    out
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
    let dotenv_entries: Vec<(String, Option<Vec<String>>)> = redacted_paths
        .iter()
        .map(|rp| {
            (
                rp.clone(),
                root.and_then(|r| extract_safe_dotenv_keys(r, rp)),
            )
        })
        .collect();
    let status_targets: Vec<String> = dotenv_entries
        .iter()
        .filter(|(_, keys)| keys.is_some())
        .map(|(rp, _)| rp.clone())
        .take(16)
        .collect();
    let statuses = root
        .map(|r| batch_git_dotenv_statuses(r, &status_targets))
        .unwrap_or_default();

    let formatted: Vec<String> = dotenv_entries
        .into_iter()
        .map(|(rp, keys_opt)| match keys_opt {
            Some(keys) => {
                let status = statuses
                    .get(&rp)
                    .map_or_else(String::new, |s| format!("{s}; "));
                let tpl_note = root
                    .map(|r| sibling_dotenv_template_note(r, &rp, &keys, redacted_paths))
                    .unwrap_or_default();
                format!(
                    "{rp} ({status}omitted from files/git listings & values withheld; keys: {}{tpl_note})",
                    keys.join(", ")
                )
            }
            None => rp,
        })
        .collect();
    Some(format!(
        "[Redacted sensitive paths: {}]",
        formatted.join(", ")
    ))
}

pub fn render_explore_mcp_text_for_root(resp: &ExploreResponse, root: Option<&Path>) -> String {
    let mut parts = Vec::new();
    if let Some(ref sid) = resp.spill_id {
        parts.push(format!(
            "[Spill spill_id={sid}]\n{}",
            resp.summary.as_deref().unwrap_or("")
        ));
    } else if let Some(ref body) = resp.summary {
        parts.push(body.clone());
    }
    parts.extend(resp.results.iter().filter_map(render_explore_item_text));
    parts.extend(
        resp.redacted_section
            .clone()
            .or_else(|| format_redacted_paths_section(&resp.redacted_paths, root)),
    );
    if parts.is_empty() {
        "[No explore results]".into()
    } else {
        parts.join("\n\n")
    }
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
        is_hop2: bool,
    },
}

fn edge_tag(prefix: &str, source: olem_proto::EdgeSource) -> String {
    if prefix == "inferred" && source == olem_proto::EdgeSource::SyntaxInferred {
        String::new()
    } else {
        format!("[{prefix}:{source:?}] ")
    }
}

fn is_hop2_detail(detail: &str) -> bool {
    detail == "hop2" || detail.starts_with("hop2|")
}

fn format_grouped_semantic_edges<'a>(
    prefix: &str,
    edges: impl Iterator<Item = &'a olem_proto::SemanticEdge>,
    hop2_targets: Option<&HashSet<(&'a str, &'a str)>>,
) -> Vec<String> {
    let mut groups: Vec<GroupedImpactEdge<'a>> = Vec::new();
    let mut mod_idx: HashMap<(olem_proto::EdgeSource, &'a str, &'a str), usize> = HashMap::new();
    let mut call_idx: HashMap<
        (
            olem_proto::EdgeSource,
            &'a str,
            &'a str,
            &'a str,
            usize,
            &'a str,
        ),
        usize,
    > = HashMap::new();

    for e in edges {
        if e.from_symbol == "<module>" {
            let key = (e.source, e.from_file.as_str(), e.to_file.as_str());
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
                    from_file: &e.from_file,
                    first_from_line: e.from_line,
                    to_file: &e.to_file,
                    first_to_line: e.to_line,
                    symbols: vec![&e.to_symbol],
                });
            }
        } else {
            let edge_hop2 = is_hop2_detail(&e.detail);
            let key = (
                e.source,
                e.from_file.as_str(),
                e.from_symbol.as_str(),
                e.to_file.as_str(),
                e.to_line,
                e.to_symbol.as_str(),
            );
            if let Some(&idx) = call_idx.get(&key) {
                if let GroupedImpactEdge::Call {
                    from_lines,
                    is_hop2,
                    ..
                } = &mut groups[idx]
                {
                    if !from_lines.contains(&e.from_line) {
                        from_lines.push(e.from_line);
                    }
                    *is_hop2 &= edge_hop2;
                }
            } else {
                call_idx.insert(key, groups.len());
                groups.push(GroupedImpactEdge::Call {
                    source: e.source,
                    from_file: &e.from_file,
                    from_lines: vec![e.from_line],
                    from_symbol: &e.from_symbol,
                    to_file: &e.to_file,
                    to_line: e.to_line,
                    to_symbol: &e.to_symbol,
                    is_hop2: edge_hop2,
                });
            }
        }
    }

    let covered: Vec<(&str, &str, &str)> = groups
        .iter()
        .filter_map(|g| match g {
            GroupedImpactEdge::Call {
                from_file,
                to_file,
                to_symbol,
                ..
            } => Some((*from_file, *to_file, *to_symbol)),
            _ => None,
        })
        .collect();

    groups
        .into_iter()
        .filter_map(|g| match g {
            GroupedImpactEdge::Module { source, from_file, first_from_line, to_file, first_to_line, symbols } => {
                let uncovered: Vec<&str> = symbols
                    .into_iter()
                    .filter(|sym| {
                        !covered.iter().any(|(cf, tf, csym)| {
                            *cf == from_file
                                && *tf == to_file
                                && (*csym == *sym || csym.strip_prefix(*sym).is_some_and(|r| r.starts_with("::")))
                        })
                    })
                    .collect();
                if uncovered.is_empty() {
                    return None;
                }
                if uncovered.len() == 1 {
                    let target = if to_file == from_file { format!("L{first_to_line}") } else { format!("{to_file}:{first_to_line}") };
                    Some(format!("  {}{from_file}:{first_from_line} (<module>) -> {target} ({})", edge_tag(prefix, source), uncovered[0]))
                } else {
                    let sym_str = if uncovered.len() <= 6 {
                        uncovered.join(", ")
                    } else {
                        format!("{}, +{} more", uncovered[..6].join(", "), uncovered.len() - 6)
                    };
                    Some(format!("  {}{from_file}:{first_from_line} (<module>) -> {to_file} ({sym_str})", edge_tag(prefix, source)))
                }
            }
            GroupedImpactEdge::Call { source, from_file, mut from_lines, from_symbol, to_file, to_line, to_symbol, is_hop2 } => {
                from_lines.sort_unstable();
                let line_str = if from_lines.len() <= 4 {
                    from_lines.iter().map(usize::to_string).collect::<Vec<_>>().join(",")
                } else {
                    format!("{},+{}", from_lines[..4].iter().map(usize::to_string).collect::<Vec<_>>().join(","), from_lines.len() - 4)
                };
                let target = if to_file == from_file { format!("L{to_line}") } else { format!("{to_file}:{to_line}") };
                let hop_note = if is_hop2 {
                    " [2-hop]"
                } else if let Some(h2) = hop2_targets
                    && from_file != to_file
                    && !from_symbol.starts_with("tests::")
                    && !from_file.starts_with("tests/")
                    && !from_file.contains("/tests/")
                {
                    let tail = from_symbol.rsplit("::").next().unwrap_or(from_symbol);
                    if !h2.contains(&(from_file, from_symbol)) && !h2.contains(&(from_file, tail)) {
                        " [0 downstream callers]"
                    } else {
                        ""
                    }
                } else {
                    ""
                };
                Some(format!("  {}{from_file}:{line_str} ({from_symbol}{hop_note}) -> {target} ({to_symbol})", edge_tag(prefix, source)))
            }
        })
        .collect()
}

pub fn render_impact_u_shaped(resp: &ImpactResponse) -> String {
    let (mut top, mut middle, mut bottom) = (Vec::new(), Vec::new(), Vec::new());
    let has_cochange_slice = resp
        .co_changes
        .iter()
        .any(|c| resp.caller_slices.iter().any(|s| s.path == c.co_file));
    let mut hop2_targets: HashSet<(&str, &str)> = HashSet::new();
    for e in resp
        .exact_edges
        .iter()
        .chain(resp.inferred_edges.iter())
        .chain(resp.dynamic_candidates.iter())
    {
        if e.source != olem_proto::EdgeSource::GitCoChange && is_hop2_detail(&e.detail) {
            hop2_targets.insert((e.to_file.as_str(), e.to_symbol.as_str()));
            let tail = e.to_symbol.rsplit("::").next().unwrap_or(&e.to_symbol);
            hop2_targets.insert((e.to_file.as_str(), tail));
        }
    }

    if !resp.signature_changes.is_empty() {
        top.push(format!(
            "=== Signature Changes ({}) ===\n{}",
            resp.signature_changes.len(),
            resp.signature_changes.join("\n")
        ));
    }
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
                        entry.push_str(&format!("\n      e.g. {} {}", ex.commit, ex.subject));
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
        top.push(format!(
            "=== Git Co-Changes ({}) — historically modified together across {} target commits; verify schema/type coupling before co-editing (skip git log/show) ===\n{}",
            lines.len(),
            scanned,
            lines.join("\n")
        ));
    }
    if !resp.exact_edges.is_empty() {
        let lines =
            format_grouped_semantic_edges("exact", resp.exact_edges.iter(), Some(&hop2_targets));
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
        let rev_suffix = sl
            .rev
            .as_deref()
            .map_or_else(String::new, |r| format!(", rev={r}"));
        let tot_suffix = sl
            .total_lines
            .map_or_else(String::new, |t| format!(", {t}L"));
        top.push(format!(
            "=== Backward Slice {}:L{} ({}{tot_suffix}{rev_suffix}) ===\n{}",
            sl.path,
            sl.target_line,
            sl.enclosing_symbol.as_deref().unwrap_or("<top>"),
            sl_lines.join("\n")
        ));
    }
    if !resp.caller_slices.is_empty() {
        let mut rendered_slices = Vec::with_capacity(resp.caller_slices.len());
        let mut descriptors: Vec<String> = Vec::new();
        let mut full_files: HashSet<&str> = HashSet::new();
        for s in &resp.caller_slices {
            rendered_slices.push(render_slice_section(s));
            let is_full = s.total_lines > 0
                && s.start_line == 1
                && s.end_line >= s.total_lines
                && !s.content.contains("… [");
            if is_full {
                full_files.insert(s.path.as_str());
            }
            let cov = if is_full { "full" } else { "partial" };
            let rev_s = s
                .rev
                .as_deref()
                .map_or_else(String::new, |r| format!(", rev={r}"));
            descriptors.push(format!(
                "{} ({cov} L{}-{}/{}{rev_s})",
                s.path, s.start_line, s.end_line, s.total_lines
            ));
        }
        let has_non_cochange_edges = resp
            .exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .chain(resp.dynamic_candidates.iter())
            .any(|e| e.source != olem_proto::EdgeSource::GitCoChange);
        let span_covers = |file: &str, line: usize| -> bool {
            full_files.contains(file)
                || (line > 0
                    && resp.caller_slices.iter().any(|s| {
                        !s.content.contains("… [")
                            && s.path == file
                            && s.start_line <= line
                            && line <= s.end_line
                    }))
        };
        let all_callers_covered = has_non_cochange_edges
            && resp
                .exact_edges
                .iter()
                .chain(resp.inferred_edges.iter())
                .chain(resp.dynamic_candidates.iter())
                .filter(|e| e.source != olem_proto::EdgeSource::GitCoChange)
                .all(|e| {
                    span_covers(e.from_file.as_str(), e.from_line)
                        && span_covers(e.to_file.as_str(), e.to_line)
                });
        let graph_exhaustive =
            resp.unresolved_lexical_hits.is_empty() && !resp.lexical_audit_incomplete;
        let guidance = if all_callers_covered && graph_exhaustive {
            "exhaustive 1-hop & 2-hop workspace callers covered (unshown lines/files have 0 references); edit attached slices directly via olem_apply without follow-up olem_explore".to_string()
        } else if all_callers_covered && !resp.unresolved_lexical_hits.is_empty() {
            format!(
                "all discovered static callers sliced below, plus {} unverified lexical candidate(s) listed below — inspect those before cross-module signature edits",
                resp.unresolved_lexical_hits.len()
            )
        } else if all_callers_covered {
            "all discovered static callers sliced below (syntax-inferred; high-frequency symbol skipped exhaustive 0-reference proof — verify via olem_apply)".to_string()
        } else {
            "edit full slices directly via olem_apply without re-reading; query only uncovered callers".to_string()
        };
        middle.push(rendered_slices.join("\n\n"));
        top.insert(
            0,
            format!(
                "[Source slices attached below with rev for: {} — {guidance}]",
                descriptors.join(", ")
            ),
        );
    }
    if !resp.inferred_edges.is_empty() {
        let lines = format_grouped_semantic_edges(
            "inferred",
            resp.inferred_edges.iter().filter(|e| {
                resp.co_changes.is_empty() || e.source != olem_proto::EdgeSource::GitCoChange
            }),
            Some(&hop2_targets),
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
    if !resp.unresolved_lexical_hits.is_empty() {
        let lines: Vec<String> = resp
            .unresolved_lexical_hits
            .iter()
            .map(|h| format!("  [lexical?] {h}"))
            .collect();
        middle.push(format!(
            "=== Unresolved Lexical Candidates ({}) ===\n{}",
            lines.len(),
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
        let filter_non_runnable = !resp.caller_slices.is_empty() && !has_cochange_slice;
        let compact_reasons = !resp.caller_slices.is_empty();
        let lines: Vec<String> = resp
            .suggested_checks
            .iter()
            .filter(|c| {
                !filter_non_runnable || c.command.as_deref().is_some_and(|cmd| !cmd.is_empty())
            })
            .map(|c| match c.command.as_deref() {
                Some(cmd) if !cmd.is_empty() && compact_reasons => {
                    format!("  [{}] {}: `{}`", c.kind, c.target, cmd)
                }
                Some(cmd) if !cmd.is_empty() => {
                    format!("  [{}] {}: `{}` ({})", c.kind, c.target, cmd, c.reason)
                }
                _ => format!("  [{}] {} ({})", c.kind, c.target, c.reason),
            })
            .collect();
        if !lines.is_empty() {
            bottom.push(format!(
                "=== Suggested Checks ({}) ===\n{}",
                lines.len(),
                lines.join("\n")
            ));
        }
    }
    if let Some(ref vr) = resp.verify_report {
        bottom.push(render_verify_mcp_text(vr));
    }

    let rendered = order_u_shaped(top, middle, bottom);
    let warnings: Vec<String> = resp
        .warnings
        .iter()
        .map(|w| format!("[Warning] {w}"))
        .collect();
    if rendered.trim().is_empty() {
        if warnings.is_empty() {
            "[No callers, co-changes, or affected tests found]".into()
        } else {
            warnings.join("\n")
        }
    } else if warnings.is_empty() {
        rendered
    } else {
        format!("{}\n{rendered}", warnings.join("\n"))
    }
}

const IMPACT_SACRIFICE_ORDER: [&str; 8] = [
    "=== Slice ",
    "=== Unresolved Lexical Candidates",
    "=== Inferred Edges",
    "=== Dynamic Candidates",
    "=== Exact Callers",
    "=== Git Co-Changes",
    "=== Associated Tests",
    "=== Suggested Checks",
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

fn extract_delivered_slice_spans_from_prefix(prefix: &str) -> Vec<(String, usize, usize)> {
    let mut out: Vec<(String, usize, usize)> = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut first_l: Option<usize> = None;
    let mut last_l: Option<usize> = None;

    let flush_cur = |out: &mut Vec<(String, usize, usize)>,
                     cur_path: &mut Option<String>,
                     first_l: &mut Option<usize>,
                     last_l: &mut Option<usize>| {
        if let (Some(p), Some(s), Some(e)) = (cur_path.take(), first_l.take(), last_l.take()) {
            out.push((p, s, e));
        } else {
            *cur_path = None;
            *first_l = None;
            *last_l = None;
        }
    };

    for line in prefix.split('\n') {
        if let Some(rest) = line.strip_prefix("=== Slice ") {
            flush_cur(&mut out, &mut cur_path, &mut first_l, &mut last_l);
            if !line.contains("cache_hit=true") {
                let path = rest
                    .split(":L")
                    .next()
                    .unwrap_or_else(|| rest.split(':').next().unwrap_or(""))
                    .trim();
                if !path.is_empty() {
                    cur_path = Some(path.to_string());
                }
            }
        } else if line.starts_with("=== ") {
            flush_cur(&mut out, &mut cur_path, &mut first_l, &mut last_l);
        } else if cur_path.is_some()
            && let Some(lineno) = parse_numbered_slice_line(line)
        {
            first_l.get_or_insert(lineno);
            last_l = Some(lineno);
        }
    }
    flush_cur(&mut out, &mut cur_path, &mut first_l, &mut last_l);
    out
}

pub fn render_impact_u_shaped_capped(resp: &ImpactResponse, cap: usize) -> String {
    render_impact_u_shaped_capped_with_delivered(resp, cap).0
}

fn render_impact_u_shaped_capped_with_delivered(
    resp: &ImpactResponse,
    cap: usize,
) -> (String, Vec<(String, usize, usize)>) {
    let rendered = render_impact_u_shaped(resp);
    if rendered.len() <= cap {
        let all_delivered = resp
            .caller_slices
            .iter()
            .filter(|s| !s.content.is_empty() && !s.cache_hit)
            .map(|s| (s.path.clone(), s.start_line, s.end_line))
            .collect();
        return (rendered, all_delivered);
    }
    let mut prelude: Vec<&str> = Vec::new();
    let mut sections: Vec<(String, Vec<String>, usize)> = Vec::new();
    for line in rendered.split('\n') {
        if line.starts_with("=== ") {
            sections.push((line.to_string(), Vec::new(), 0));
        } else if let Some((_, body, blanks)) = sections.last_mut() {
            if line.is_empty() {
                *blanks += 1;
            } else {
                body.extend(std::iter::repeat_n(String::new(), *blanks));
                *blanks = 0;
                body.push(line.to_string());
            }
        } else {
            prelude.push(line);
        }
    }
    let mut notes: Vec<Option<usize>> = vec![None; sections.len()];
    let mut order: Vec<usize> = Vec::new();
    for p in IMPACT_SACRIFICE_ORDER {
        order.extend((0..sections.len()).filter(|&i| sections[i].0.starts_with(p)));
    }
    order.extend((0..sections.len()).filter(|&i| {
        !IMPACT_SACRIFICE_ORDER
            .iter()
            .any(|p| sections[i].0.starts_with(p))
    }));
    // Reserve small slack for `(full ...)` -> `(partial Lx-Ly/NL)` header & prelude rewrites.
    let mut total = rendered.len();
    for &i in &order {
        if total <= cap || sections[i].1.is_empty() {
            continue;
        }
        let rewrite_slack = if sections[i].0.starts_with("=== Slice ") {
            24
        } else {
            0
        };
        let note_cost = impact_more_lines_note(sections[i].1.len()).len() + 1 + rewrite_slack;
        let mut dropped = 0usize;
        while total + note_cost * usize::from(dropped == 0) > cap && !sections[i].1.is_empty() {
            total = total.saturating_sub(sections[i].1.pop().unwrap_or_default().len() + 1);
            dropped += 1;
            if dropped == 1 {
                total += note_cost;
            }
        }
        if dropped > 0 {
            notes[i] = Some(dropped);
        }
    }
    let mut delivered_slice_descs: Vec<String> = Vec::new();
    let mut delivered_spans: Vec<(String, usize, usize)> = Vec::new();
    for ((header, body, _), note) in sections.iter_mut().zip(notes.iter()) {
        if let Some(rest) = header.strip_prefix("=== Slice ") {
            if header.contains("cache_hit=true") {
                continue;
            }
            let path = rest
                .split(":L")
                .next()
                .unwrap_or_else(|| rest.split(':').next().unwrap_or(""))
                .trim()
                .to_string();
            let rev_opt = header
                .split("rev=")
                .nth(1)
                .and_then(|s| s.split([',', ')']).next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let total_l = header
                .rsplit_once('/')
                .and_then(|(_, rhs)| rhs.split('L').next())
                .and_then(|s| s.trim().parse::<usize>().ok());
            let first_l = body.iter().find_map(|l| parse_numbered_slice_line(l));
            let last_l = body.iter().rev().find_map(|l| parse_numbered_slice_line(l));
            if let (Some(s_l), Some(e_l), Some(tot_l)) = (first_l, last_l, total_l) {
                let is_full = note.is_none() && s_l == 1 && e_l >= tot_l;
                let cov = if is_full { "full" } else { "partial" };
                let rev_s = rev_opt
                    .as_deref()
                    .map_or_else(String::new, |r| format!(", rev={r}"));
                if note.is_some() {
                    *header = format!(
                        "=== Slice {path}:L{s_l}-L{e_l} ({cov} {s_l}-{e_l}/{tot_l}L{rev_s}) ==="
                    );
                }
                delivered_slice_descs.push(format!("{path} ({cov} L{s_l}-{e_l}/{tot_l}{rev_s})"));
                delivered_spans.push((path, s_l, e_l));
            } else if body.is_empty()
                && let Some(tot_l) = total_l
            {
                let rev_s = rev_opt
                    .as_deref()
                    .map_or_else(String::new, |r| format!(", rev={r}"));
                *header = format!("=== Slice {path}:L0-L0 (partial 0/{tot_l}L{rev_s}) ===");
            }
        }
    }
    let any_slice_truncated = notes.iter().any(Option::is_some);
    let mut lines: Vec<String> = prelude
        .into_iter()
        .filter_map(|l| {
            if l.starts_with("[Source slices attached below with rev for:") {
                if delivered_slice_descs.is_empty() {
                    None
                } else {
                    let guidance = if !any_slice_truncated {
                        l.split_once(" — ")
                            .and_then(|(_, rhs)| rhs.strip_suffix(']'))
                            .unwrap_or(
                                "edit full slices directly via olem_apply without re-reading; query only uncovered callers",
                            )
                    } else {
                        "edit full slices directly via olem_apply without re-reading; query only uncovered callers"
                    };
                    Some(format!(
                        "[Source slices attached below with rev for: {} — {guidance}]",
                        delivered_slice_descs.join(", ")
                    ))
                }
            } else {
                Some(l.to_string())
            }
        })
        .collect();
    for ((header, body, blanks), note) in sections.into_iter().zip(notes) {
        lines.push(header);
        lines.extend(body);
        if let Some(n) = note {
            lines.push(impact_more_lines_note(n));
        }
        lines.extend(std::iter::repeat_n(String::new(), blanks));
    }
    let mut out = lines.join("\n");
    if out.len() > cap {
        const SUFFIX: &str = "\n… [truncated (budget)]";
        if cap <= SUFFIX.len() {
            out = truncate_utf8_bytes_clean(&out, cap).to_string();
            delivered_spans.clear();
        } else {
            let mut cut = (cap - SUFFIX.len()).min(out.len());
            while cut > 0 && !out.is_char_boundary(cut) {
                cut -= 1;
            }
            if let Some(nl) = out[..cut].rfind('\n')
                && nl > 0
            {
                cut = nl;
            }
            delivered_spans = extract_delivered_slice_spans_from_prefix(&out[..cut]);
            out.truncate(cut);
            out.push_str(SUFFIX);
        }
    }
    (out, delivered_spans)
}

#[derive(Default)]
struct RouterState {
    runtimes: HashMap<PathBuf, Arc<WorkspaceRuntime>>,
    workspace_locks: HashMap<PathBuf, std::sync::Weak<tokio::sync::Mutex<()>>>,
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

#[derive(Default)]
struct RootsSyncState {
    roots: Option<Vec<PathBuf>>,
    pending_gen: u64,
    settled_gen: u64,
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
    roots_sync: Arc<Lock<RootsSyncState>>,
    roots_settled: Arc<tokio::sync::Notify>,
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

enum WorkspaceBackend {
    Direct(OlemEngine),
    Managed(DaemonSessionClient),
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
        let mut request = request.clone();
        self.router
            .execute(self.root.clone(), move |runtime| async move {
                if let WorkspaceBackend::Managed(client) = &runtime.backend {
                    match &mut request {
                        DaemonRequest::ExploreSession { session_id, .. } => {
                            session_id.clone_from(&client.session_id);
                        }
                        DaemonRequest::ClearSessionReads {
                            session_id: Some(session_id),
                            drop_spans,
                            ..
                        } if !drop_spans.is_empty() => {
                            session_id.clone_from(&client.session_id);
                        }
                        _ => {}
                    }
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
            roots_sync: Arc::new(Lock::new(RootsSyncState::default())),
            roots_settled: Arc::new(tokio::sync::Notify::new()),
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

    fn with_in_flight(mut self, in_flight: Arc<AtomicUsize>) -> Self {
        self.in_flight = in_flight;
        self
    }

    pub(crate) fn begin_roots_refresh(&self) -> u64 {
        let mut s = self.roots_sync.lock();
        s.pending_gen += 1;
        s.pending_gen
    }

    pub(crate) fn complete_roots_refresh(&self, generation: u64, new_roots: Option<Vec<PathBuf>>) {
        {
            let mut s = self.roots_sync.lock();
            if new_roots.is_some() && generation >= s.settled_gen {
                s.roots = new_roots;
            }
            if generation > s.settled_gen {
                s.settled_gen = generation;
            }
        }
        self.roots_settled.notify_waiters();
    }

    pub(crate) fn abort_pending_roots_refresh(&self) {
        {
            let mut s = self.roots_sync.lock();
            s.settled_gen = s.pending_gen;
        }
        self.roots_settled.notify_waiters();
    }

    async fn wait_for_roots_if_pending(&self, max_wait: Duration) {
        {
            let s = self.roots_sync.lock();
            if s.settled_gen >= s.pending_gen {
                return;
            }
        }
        let _ = tokio::time::timeout(max_wait, async {
            loop {
                let notified = self.roots_settled.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let roots_ready = {
                    let s = self.roots_sync.lock();
                    s.settled_gen >= s.pending_gen
                };
                if roots_ready {
                    break;
                }
                notified.await;
            }
        })
        .await;
    }

    pub fn resolve_worktree(
        &self,
        explicit_wt: Option<&Path>,
        hint_path: Option<&Path>,
    ) -> PathBuf {
        if let Some(wt) = explicit_wt {
            return olem_proto::discover_repo_fast(if wt.is_file() {
                wt.parent().unwrap_or(wt)
            } else {
                wt
            })
            .worktree_root;
        }
        if let Some(hp) = hint_path.filter(|p| p.is_absolute())
            && let Some(base) = existing_path_hint_dir(hp)
        {
            return olem_proto::discover_repo_fast(base).worktree_root;
        }
        if let Some(roots) = self.roots_sync.lock().roots.clone() {
            let mut candidate_wts: Vec<PathBuf> = Vec::new();
            for r in roots {
                if r.exists() {
                    let wt = olem_proto::discover_repo_fast(&r).worktree_root;
                    if !candidate_wts.contains(&wt) {
                        candidate_wts.push(wt);
                    }
                }
            }
            if candidate_wts.len() == 1 {
                return candidate_wts.remove(0);
            }
        }
        if self.home_override.is_none() {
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
        }
        olem_proto::discover_repo_fast(&self.default_root).worktree_root
    }

    fn try_resolve_worktree(
        &self,
        explicit_wt: Option<&Path>,
        args: &JsonObject,
    ) -> Result<PathBuf> {
        if let Some(wt) = explicit_wt {
            return Ok(olem_proto::discover_repo_fast(if wt.is_file() {
                wt.parent().unwrap_or(wt)
            } else {
                wt
            })
            .worktree_root);
        }
        if let Some(hp) = first_absolute_path_hint(args)
            && let Some(base) = existing_path_hint_dir(&hp)
        {
            return Ok(olem_proto::discover_repo_fast(base).worktree_root);
        }
        if let Some(roots) = self.roots_sync.lock().roots.clone()
            && !roots.is_empty()
        {
            let mut candidate_wts: Vec<PathBuf> = Vec::new();
            for r in roots {
                if r.exists() {
                    let wt = olem_proto::discover_repo_fast(&r).worktree_root;
                    if !candidate_wts.contains(&wt) {
                        candidate_wts.push(wt);
                    }
                }
            }
            if candidate_wts.len() == 1 {
                return Ok(candidate_wts.remove(0));
            }
            if candidate_wts.len() > 1 {
                if let Some(rel) = first_relative_path_hint(args) {
                    let mut matches: Vec<PathBuf> = candidate_wts
                        .iter()
                        .filter(|wt| wt.join(&rel).exists())
                        .cloned()
                        .collect();
                    if matches.len() == 1 {
                        return Ok(matches.remove(0));
                    }
                }
                let list = candidate_wts
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::bail!(
                    "[E_WORKSPACE_ROOT_REQUIRED] Multiple workspace roots are active ({list}); retry with \"cwd\": \"<workspace_root>\" to select the target repository or git worktree."
                );
            }
        }
        if self.home_override.is_none() {
            for env_key in [
                "ANTIGRAVITY_WORKSPACE_ROOT",
                "CLAUDE_PROJECT_DIR",
                "CODEX_WORKSPACE_ROOT",
            ] {
                if let Ok(val) = std::env::var(env_key) {
                    let p = Path::new(val.trim());
                    if !val.trim().is_empty() && p.exists() {
                        return Ok(olem_proto::discover_repo_fast(p).worktree_root);
                    }
                }
            }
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
        F: FnOnce(Arc<WorkspaceRuntime>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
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
            requests.tasks.push(tokio::spawn(async move {
                let (_in_flight, _guard) = (in_flight_guard, guard);
                let res = match router.runtime_for(&root).await {
                    Ok(lease) => operation(lease.0.clone()).await,
                    Err(err) => Err(err),
                };
                let _ = tx.send(res);
            }));
        }
        rx.await
            .map_err(|_| anyhow::anyhow!("workspace request task failed"))?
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
            let endpoint = repo.socket_path();
            DaemonClient::ensure_running(bin, &canon, &endpoint).await?;
            match DaemonClient::send(&endpoint, &DaemonRequest::Ping).await? {
                DaemonResponse::Pong { repo_id, .. } if repo_id == repo.repo_id => {}
                _ => anyhow::bail!("daemon endpoint does not match workspace repository identity"),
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
            WorkspaceBackend::Managed(client)
        } else {
            let engine = open_direct_engine(canon.clone()).await?;
            WorkspaceBackend::Direct(engine)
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

fn is_line_range_tail(s: &str) -> bool {
    let mut parts = s.split('-');
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    parts.next().is_some_and(digits)
        && match (parts.next(), parts.next()) {
            (None, _) => true,
            (Some(b), None) => digits(b),
            _ => false,
        }
}

fn strip_read_file_spec_decorations(raw: &str) -> &str {
    let no_frag = raw
        .split('?')
        .next()
        .unwrap_or(raw)
        .split('#')
        .next()
        .unwrap_or(raw);
    if let Some((prefix, tail)) = no_frag.rsplit_once(':')
        && prefix.len() > 1
        && is_line_range_tail(tail)
    {
        return prefix;
    }
    no_frag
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

fn find_path_hint<F>(args: &JsonObject, mut check: F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<PathBuf>,
{
    for key in ["read_files", "outline_paths", "changed_files", "paths"] {
        if let Some(Value::Array(items)) = args.get(key)
            && let Some(p) = items.iter().filter_map(Value::as_str).find_map(&mut check)
        {
            return Some(p);
        }
    }
    for key in ["read_slices", "edits", "queries"] {
        if let Some(Value::Array(items)) = args.get(key) {
            for obj in items.iter().filter_map(Value::as_object) {
                if let Some(p) = obj.get("path").and_then(Value::as_str).and_then(&mut check) {
                    return Some(p);
                }
                if let Some(Value::Array(sub)) = obj.get("paths")
                    && let Some(p) = sub.iter().filter_map(Value::as_str).find_map(&mut check)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn first_absolute_path_hint(args: &JsonObject) -> Option<PathBuf> {
    find_path_hint(args, |s| {
        let p = Path::new(strip_read_file_spec_decorations(s.trim()));
        p.is_absolute().then(|| p.to_path_buf())
    })
}

fn first_relative_path_hint(args: &JsonObject) -> Option<PathBuf> {
    find_path_hint(args, |s| {
        let clean = strip_read_file_spec_decorations(s.trim());
        if clean.is_empty() || clean == "." || clean.contains(['*', '?', '[', '{']) {
            return None;
        }
        let p = Path::new(clean);
        (!p.is_absolute()).then(|| p.to_path_buf())
    })
}

fn normalize_existing_or_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = olem_proto::try_normalize_canon_path(path) {
        return Some(canon);
    }
    let mut tail = Vec::new();
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.exists()
            && let Ok(mut base) = olem_proto::try_normalize_canon_path(parent)
        {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return Some(base);
        }
        cur = parent;
    }
    None
}

fn relativize_path_string_to_root(
    raw: &str,
    root: &Path,
    root_canon: Option<&Path>,
) -> Option<String> {
    let trimmed = raw.trim();
    let clean = strip_read_file_spec_decorations(trimmed);
    let suffix = &trimmed[clean.len()..];
    let p = Path::new(clean);
    if !p.is_absolute() {
        return None;
    }
    let fmt_rel = |rel: &Path| {
        let s = rel.to_string_lossy().replace('\\', "/");
        format!("{}{suffix}", if s.is_empty() { "." } else { &s })
    };
    if let Ok(rel) = p.strip_prefix(root) {
        return Some(fmt_rel(rel));
    }
    let rc = root_canon?;
    p.strip_prefix(rc).ok().map(fmt_rel).or_else(|| {
        normalize_existing_or_ancestor(p)?
            .strip_prefix(rc)
            .ok()
            .map(fmt_rel)
    })
}

fn relativize_arg_paths_to_root(args: &mut JsonObject, root: &Path) {
    let root_canon = olem_proto::try_normalize_canon_path(root).ok();
    let rc = root_canon.as_deref();
    let mut rewrite = |v: &mut Value| {
        if let Some(s) = v.as_str()
            && let Some(rel) = relativize_path_string_to_root(s, root, rc)
        {
            *v = Value::String(rel);
        }
    };
    for key in ["read_files", "outline_paths", "changed_files", "paths"] {
        if let Some(Value::Array(items)) = args.get_mut(key) {
            items.iter_mut().for_each(&mut rewrite);
        }
    }
    for key in ["read_slices", "edits", "queries"] {
        if let Some(Value::Array(items)) = args.get_mut(key) {
            for obj in items.iter_mut().filter_map(Value::as_object_mut) {
                if let Some(v) = obj.get_mut("path") {
                    rewrite(v);
                }
                if let Some(Value::Array(sub)) = obj.get_mut("paths") {
                    sub.iter_mut().for_each(&mut rewrite);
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

enum PendingAttachment {
    Direct(OlemEngine, PendingSliceCommit),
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

#[derive(Clone)]
pub struct OlemMcpServer {
    backend: ExecutionBackend,
    session_id: String,
    mode: OlemMode,
    host: HostKind,
    tools: Vec<McpToolDef>,
    in_flight: Arc<AtomicUsize>,
    host_id: Option<String>,
    read_tracker: Arc<Lock<ReadTracker>>,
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
        let sidecar = olem_edit::sidecar::is_sidecar_active(engine.worktree_root());
        Self {
            backend: ExecutionBackend::Direct(engine),
            session_id: next_mcp_session_id(),
            mode,
            host,
            tools: tool_definitions_with_sidecar(mode, sidecar),
            in_flight: Arc::new(AtomicUsize::new(0)),
            host_id: None,
            read_tracker: Arc::default(),
            started_at_secs: now_unix_secs(),
            l0_checked_roots: Arc::new(Lock::new(HashSet::new())),
            followup_batch1_calls: Arc::new(AtomicU64::new(0)),
            followup_batch2_calls: Arc::new(AtomicU64::new(0)),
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
        let sidecar = olem_edit::sidecar::is_sidecar_active(&root);
        let client =
            DaemonSessionClient::new(root, socket_path, olem_bin, session_id.clone(), client_pid);
        Self {
            backend: ExecutionBackend::Daemon(client),
            host_id: None,
            read_tracker: Arc::default(),
            session_id,
            mode,
            host,
            tools: tool_definitions_with_sidecar(mode, sidecar),
            in_flight: Arc::new(AtomicUsize::new(0)),
            started_at_secs: now_unix_secs(),
            l0_checked_roots: Arc::new(Lock::new(HashSet::new())),
            followup_batch1_calls: Arc::new(AtomicU64::new(0)),
            followup_batch2_calls: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn via_dynamic_daemon(
        default_root: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        mode: OlemMode,
        host: HostKind,
    ) -> Self {
        let sidecar = olem_edit::sidecar::is_sidecar_active(&default_root);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let router =
            DynamicDaemonRouter::new(default_root, olem_bin, session_id.clone(), client_pid)
                .with_in_flight(Arc::clone(&in_flight));
        Self {
            backend: ExecutionBackend::DynamicDaemon(router),
            host_id: None,
            read_tracker: Arc::default(),
            session_id,
            mode,
            host,
            tools: tool_definitions_with_options(mode, sidecar, true),
            in_flight,
            started_at_secs: now_unix_secs(),
            l0_checked_roots: Arc::new(Lock::new(HashSet::new())),
            followup_batch1_calls: Arc::new(AtomicU64::new(0)),
            followup_batch2_calls: Arc::new(AtomicU64::new(0)),
        }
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

    pub(crate) fn begin_roots_refresh(&self) -> Option<u64> {
        match &self.backend {
            ExecutionBackend::DynamicDaemon(router) => Some(router.begin_roots_refresh()),
            _ => None,
        }
    }

    pub(crate) fn complete_roots_refresh(&self, generation: u64, roots: Option<Vec<PathBuf>>) {
        if let ExecutionBackend::DynamicDaemon(router) = &self.backend {
            router.complete_roots_refresh(generation, roots);
        }
    }

    pub(crate) fn abort_pending_roots_refresh(&self) {
        if let ExecutionBackend::DynamicDaemon(router) = &self.backend {
            router.abort_pending_roots_refresh();
        }
    }

    async fn wait_for_client_roots_if_needed(&self, args: &JsonObject) {
        let ExecutionBackend::DynamicDaemon(router) = &self.backend else {
            return;
        };
        let has_explicit = args
            .get("worktree_root")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !has_explicit && first_absolute_path_hint(args).is_none() {
            router
                .wait_for_roots_if_pending(Duration::from_millis(400))
                .await;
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
        let raw_wt_str = match args.remove("worktree_root") {
            Some(v) if !v.is_null() => Some(
                v.as_str()
                    .ok_or_else(|| anyhow::anyhow!("worktree_root must be a string when provided"))?
                    .trim()
                    .to_string(),
            )
            .filter(|s| !s.is_empty()),
            _ => None,
        };
        let resolved_root = match &self.backend {
            ExecutionBackend::DynamicDaemon(router) => {
                let explicit = match raw_wt_str {
                    Some(s) => {
                        let p = PathBuf::from(&s);
                        anyhow::ensure!(p.exists(), "worktree_root '{s}' does not exist");
                        Some(p)
                    }
                    None => None,
                };
                router.try_resolve_worktree(explicit.as_deref(), &args)?
            }
            ExecutionBackend::Daemon(_) | ExecutionBackend::Direct(_) => {
                if let Some(s) = raw_wt_str {
                    let bound_canon = olem_proto::normalize_canon_path(self.bound_root());
                    let arg_canon =
                        olem_proto::try_normalize_canon_path(Path::new(&s)).map_err(|_| {
                            anyhow::anyhow!(
                                "worktree_root '{s}' is outside bound workspace '{}'",
                                self.bound_root().display()
                            )
                        })?;
                    anyhow::ensure!(
                        arg_canon == bound_canon,
                        "worktree_root '{s}' is outside bound workspace '{}'",
                        self.bound_root().display()
                    );
                }
                self.bound_root().to_path_buf()
            }
        };
        relativize_arg_paths_to_root(&mut args, &resolved_root);
        Ok((resolved_root, Value::Object(args)))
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

    fn uses_direct(&self) -> bool {
        match &self.backend {
            ExecutionBackend::Direct(_) => true,
            ExecutionBackend::DynamicDaemon(router) => router.olem_bin.is_none(),
            ExecutionBackend::Daemon(_) => false,
        }
    }

    async fn send_daemon_request(
        &self,
        effective_root: PathBuf,
        request: DaemonRequest,
    ) -> Result<DaemonResponse> {
        match &self.backend {
            ExecutionBackend::Daemon(client) => client.send(&request).await,
            ExecutionBackend::DynamicDaemon(router) => {
                router
                    .client_for(&effective_root)
                    .await?
                    .send(&request)
                    .await
            }
            ExecutionBackend::Direct(_) => anyhow::bail!("direct backend cannot send daemon RPC"),
        }
    }

    async fn run_direct<T, F, Fut>(&self, effective_root: PathBuf, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(OlemEngine) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        match &self.backend {
            ExecutionBackend::Direct(engine) => f(engine.clone()).await,
            ExecutionBackend::DynamicDaemon(router) if router.olem_bin.is_none() => {
                router
                    .execute(effective_root, move |runtime| async move {
                        let WorkspaceBackend::Direct(engine) = &runtime.backend else {
                            anyhow::bail!("expected direct workspace runtime");
                        };
                        f(engine.clone()).await
                    })
                    .await
            }
            _ => anyhow::bail!("expected direct backend"),
        }
    }

    async fn rpc_or_direct<T, F, Fut>(
        &self,
        root: PathBuf,
        direct_fn: F,
        daemon_req: impl FnOnce() -> DaemonRequest,
        unwrap_resp: impl FnOnce(DaemonResponse) -> Result<T>,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(OlemEngine) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        if self.uses_direct() {
            return self.run_direct(root, direct_fn).await;
        }
        match self.send_daemon_request(root, daemon_req()).await? {
            DaemonResponse::Error { message } => anyhow::bail!("{message}"),
            resp => unwrap_resp(resp),
        }
    }

    async fn explore_session(&self, root: PathBuf, req: ExploreRequest) -> Result<ExploreResponse> {
        let sid = self.session_id.clone();
        self.rpc_or_direct(
            root,
            {
                let (req_d, sid_d) = (req.clone(), sid.clone());
                move |e| async move { e.explore_with_session(req_d, Some(&sid_d)).await }
            },
            move || DaemonRequest::ExploreSession {
                session_id: sid,
                request: req,
            },
            |r| match r {
                DaemonResponse::Explore(v) => Ok(v),
                o => anyhow::bail!("unexpected daemon response: {o:?}"),
            },
        )
        .await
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
        if self.uses_direct() {
            let sid = self.session_id.clone();
            return self
                .run_direct(root.to_path_buf(), move |engine| async move {
                    let (response, pending) = engine.prepare_explore(req, Some(&sid), None).await?;
                    Ok((
                        response,
                        pending.map(|p| PendingAttachment::Direct(engine, p)),
                    ))
                })
                .await;
        }
        async fn receive(
            client: &DaemonSessionClient,
            request: ExploreRequest,
        ) -> Result<(ExploreResponse, Option<PendingAttachment>)> {
            let req = DaemonRequest::ExploreSession {
                session_id: client.session_id.clone(),
                request,
            };
            match client.receive(&req).await? {
                (DaemonResponse::Explore(response), ack) => {
                    Ok((response, ack.map(PendingAttachment::Daemon)))
                }
                (DaemonResponse::Error { message }, _) => anyhow::bail!("{message}"),
                (other, _) => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }
        match &self.backend {
            ExecutionBackend::Daemon(client) => receive(client, req).await,
            ExecutionBackend::DynamicDaemon(router) => {
                router
                    .execute(root.to_path_buf(), move |runtime| async move {
                        let WorkspaceBackend::Managed(client) = &runtime.backend else {
                            unreachable!()
                        };
                        receive(client, req).await
                    })
                    .await
            }
            ExecutionBackend::Direct(_) => unreachable!(),
        }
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
        if requests.is_empty() || budget < 600 {
            return FollowupSlices::default();
        }
        let batches = Self::partition_followup_slice_batches(requests);
        let mut left = budget.min(AUTO_ATTACH_SLICE_BUDGET_CAP_BYTES);
        let mut out = FollowupSlices::default();
        for (batch_idx, batch) in batches.into_iter().enumerate() {
            if batch.is_empty() || left < 600 {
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
            let t0 = Instant::now();
            let result = self.prepare_followup_batch(root, req).await;
            let elapsed_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
            if batch_idx == 0 {
                self.followup_batch1_calls.fetch_add(1, Ordering::Relaxed);
                FOLLOWUP_BATCH1_CALLS.fetch_add(1, Ordering::Relaxed);
                FOLLOWUP_BATCH1_MICROS.fetch_add(elapsed_us, Ordering::Relaxed);
            } else {
                self.followup_batch2_calls.fetch_add(1, Ordering::Relaxed);
                FOLLOWUP_BATCH2_CALLS.fetch_add(1, Ordering::Relaxed);
                FOLLOWUP_BATCH2_MICROS.fetch_add(elapsed_us, Ordering::Relaxed);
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
                left = left.saturating_sub(render_slice_section(s).len() + 2);
            }
            out.slices.extend(slices);
            out.pending.extend(pending);
        }
        out
    }

    async fn dispatch_apply(
        &self,
        effective_root: PathBuf,
        mut req: ApplyRequest,
    ) -> Result<ApplyResponse> {
        req.worktree_root = Some(effective_root.clone());
        if self.uses_direct() {
            return self
                .run_direct(effective_root, move |e| async move { e.apply(req).await })
                .await;
        }
        match &self.backend {
            ExecutionBackend::Daemon(client) => client.apply_two_phase(req).await,
            ExecutionBackend::DynamicDaemon(router) => {
                router
                    .client_for(&effective_root)
                    .await?
                    .apply_two_phase(req)
                    .await
            }
            ExecutionBackend::Direct(_) => unreachable!(),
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
        let redact_err = |e: anyhow::Error| anyhow::anyhow!(redact_secrets(&e.to_string()).0);
        validate_and_prepare_mcp_args(name, &mut args_obj).map_err(redact_err)?;
        self.wait_for_client_roots_if_needed(&args_obj).await;
        let (effective_root, args_val) =
            self.sanitize_mcp_arguments(args_obj).map_err(redact_err)?;
        self.dispatch_tool_text(
            name,
            effective_root,
            args_val,
            &self.call_identity(&Value::Null),
        )
        .await
        .map(|(t, _)| t)
        .map_err(redact_err)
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
        effective_root: PathBuf,
        args_val: Value,
        identity: &CallIdentity,
    ) -> Result<(String, bool)> {
        let host_cap = self.host.total_inline_cap_bytes();
        let context = self.tool_context(&effective_root, identity, name).await;
        match name {
            "olem_explore" => {
                let mut req: ExploreRequest = serde_json::from_value(args_val).map_err(|e| {
                    anyhow::anyhow!("[E_INVALID_ARGS] invalid olem_explore arguments: {e}")
                })?;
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
                req.worktree_root = Some(effective_root.clone());
                req.read_context = context.reads;
                req.max_inline_bytes = effective_explore_budget(req.max_inline_bytes, self.host);
                let resp = self.explore_session(effective_root.clone(), req).await?;
                let is_err = !resp.results.is_empty()
                    && resp.results.iter().all(|it| match it {
                        ExploreResultItem::Error { .. } => true,
                        ExploreResultItem::Slices { slices } => {
                            !slices.is_empty()
                                && slices.iter().all(|s| s.content.starts_with("[Error]"))
                        }
                        _ => false,
                    });
                let rendered = render_explore_mcp_text_for_root(&resp, Some(&effective_root));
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
                let req: ApplyRequest = serde_json::from_value(args_val).map_err(|e| {
                    anyhow::anyhow!("[E_INVALID_ARGS] invalid olem_apply arguments: {e}")
                })?;
                let req_f = req.clone();
                let resp = self.dispatch_apply(effective_root.clone(), req).await?;
                if matches!(
                    resp.edit_status,
                    EditStatus::Committed | EditStatus::PartiallyCommitted
                ) && let Some(target) = context.progress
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
                let requests = apply_failure_slice_requests(&effective_root, &req_f, &resp);
                if !requests.is_empty() {
                    let rem = cap.saturating_sub(text.len() + 4);
                    let slices = self
                        .read_followup_slice_requests(&effective_root, requests, rem, context.reads)
                        .await;
                    let delivered = append_slices_within_cap(&mut text, &slices.slices, cap);
                    slices.confirm(&delivered).await;
                }
                let verify_failed = matches!(
                    resp.verify_status,
                    VerifyStatus::Failed
                        | VerifyStatus::UncoveredZeroTests
                        | VerifyStatus::TaintedByConcurrentEdit
                        | VerifyStatus::InfraError
                );
                Ok((
                    text,
                    resp.edit_status != EditStatus::Committed || verify_failed,
                ))
            }
            "olem_verify" => {
                let mut req: VerifyRequest = serde_json::from_value(args_val).map_err(|e| {
                    anyhow::anyhow!("[E_INVALID_ARGS] invalid olem_verify arguments: {e}")
                })?;
                req.allow_network = false;
                req.worktree_root = Some(effective_root.clone());
                req.mode.get_or_insert(self.mode);
                if req.client_env.is_empty() {
                    req.client_env = olem_proto::capture_client_toolchain_env();
                }
                let req_d = req.clone();
                let mut resp = self
                    .rpc_or_direct(
                        effective_root.clone(),
                        move |e| async move { e.verify(req_d).await },
                        move || DaemonRequest::Verify(req),
                        |r| match r {
                            DaemonResponse::Verify(v) => Ok(v),
                            o => anyhow::bail!("unexpected daemon response: {o:?}"),
                        },
                    )
                    .await?;
                if let Some(target) = context.progress
                    && let Err(e) = target.record_verify(&resp).await
                {
                    eprintln!("[olem] verification completed but progress not saved: {e:#}");
                }
                let mut text = redact_secrets_keep_lines(&render_verify_mcp_text(&resp)).0;
                if !resp.passed {
                    let cap = host_cap.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                    let rem = cap.saturating_sub(text.len() + 4);
                    let slices = self
                        .read_followup_slice_requests(
                            &effective_root,
                            verify_failure_slice_requests(&effective_root, &resp),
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
                    }
                    let delivered = append_slices_within_cap(&mut text, &slices.slices, cap);
                    slices.confirm(&delivered).await;
                }
                Ok((text, !resp.passed))
            }
            "olem_impact" => {
                let mut req: ImpactRequest = serde_json::from_value(args_val).map_err(|e| {
                    anyhow::anyhow!("[E_INVALID_ARGS] invalid olem_impact arguments: {e}")
                })?;
                req.worktree_root = Some(effective_root.clone());
                let (req_d, req_f) = (req.clone(), req.clone());
                let mut resp = self
                    .rpc_or_direct(
                        effective_root.clone(),
                        move |e| async move { e.impact(req_d).await },
                        move || DaemonRequest::Impact(req),
                        |r| match r {
                            DaemonResponse::Impact(v) => Ok(*v),
                            o => anyhow::bail!("unexpected daemon response: {o:?}"),
                        },
                    )
                    .await?;
                let cap = host_cap.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
                let base_len = render_impact_u_shaped_capped(&resp, cap).len();
                let rem = cap.saturating_sub(base_len + 480);
                let requests = impact_followup_slice_requests(&effective_root, &req_f, &resp);
                let fetched = self
                    .read_followup_slice_requests(&effective_root, requests, rem, context.reads)
                    .await;
                let mut used = 0usize;
                for sl in &fetched.slices {
                    used += render_slice_section(sl).len() + 2;
                    if used > rem {
                        break;
                    }
                    resp.caller_slices.push(sl.clone());
                }
                let (rendered_impact, delivered) =
                    render_impact_u_shaped_capped_with_delivered(&resp, cap);
                fetched.confirm(&delivered).await;
                Ok((redact_secrets_keep_lines(&rendered_impact).0, false))
            }
            "olem_code_mode" => {
                let mut req: CodeModeRequest = serde_json::from_value(args_val).map_err(|e| {
                    anyhow::anyhow!("[E_INVALID_ARGS] invalid olem_code_mode arguments: {e}")
                })?;
                let user_max_bytes = req.max_output_bytes;
                if user_max_bytes.is_none_or(|u| u <= olem_sandbox::worker::MAX_OUTPUT_BYTES) {
                    let base_gen = user_max_bytes.unwrap_or(olem_sandbox::DEFAULT_MAX_OUTPUT_BYTES);
                    req.max_output_bytes = Some(match host_cap {
                        Some(h) => base_gen.min(h),
                        None => base_gen,
                    });
                }
                req.worktree_root = Some(effective_root.clone());
                let req_d = req.clone();
                let resp = self
                    .rpc_or_direct(
                        effective_root,
                        move |e| async move { e.code_mode(req_d, None).await },
                        move || DaemonRequest::CodeMode(req),
                        |r| match r {
                            DaemonResponse::CodeMode { result } => Ok(result),
                            o => anyhow::bail!("unexpected daemon response: {o:?}"),
                        },
                    )
                    .await?;
                serialize_code_mode_bounded(resp, user_max_bytes, host_cap)
            }
            other => anyhow::bail!("[E_UNKNOWN_TOOL] unknown tool '{other}'"),
        }
    }

    pub fn base_instructions(&self) -> &'static str {
        match self.mode {
            OlemMode::Lite => {
                "Olem (lite): olem_explore, olem_apply (AST-gated edit+verify), olem_verify."
            }
            OlemMode::Full | OlemMode::Ultra => {
                "Olem: olem_explore, olem_apply (AST-gated edit+verify), olem_verify, olem_impact, olem_code_mode (sync TS)."
            }
        }
    }

    pub fn build_instructions(&self) -> String {
        let mut instructions = self.base_instructions().to_owned();
        if self.host == HostKind::Dsh {
            match crate::installer::effective_installation(self.bound_root(), "dsh") {
                Ok(Some((state, global))) if state.policy.rules != crate::RulePolicy::Off => {
                    instructions.push('\n');
                    instructions.push_str(&crate::installer::workflow(
                        "dsh",
                        self.mode,
                        state.policy.rules,
                        global,
                    ));
                }
                Err(e) => eprintln!("[olem] cannot read DSH policy: {e:#}"),
                _ => {}
            }
        }
        let base = instructions.as_str();
        let l0_cap =
            matches!(self.host, HostKind::Dsh).then_some(olem_graph::map::DEFAULT_L0_MAX_BYTES);
        if let Some(max_bytes) = l0_cap {
            let repo = olem_proto::discover_repo_fast(self.bound_root());
            let allow_l0 = !self.is_dynamic()
                || repo.is_git_repo
                || olem_proto::has_any_vcs_marker(&repo.worktree_root)
                || !olem_proto::discover_container_topology(&repo.worktree_root)
                    .subrepos
                    .is_empty();
            if allow_l0 {
                let l0 = olem_graph::build_l0_map_fast(&repo.worktree_root, max_bytes, 6);
                if l0.total_files > 0 && !l0.rendered.trim().is_empty() {
                    let mut out = format!("{base}\n\n{}", l0.rendered);
                    if let Some(red) =
                        format_redacted_paths_section(&l0.redacted_paths, Some(&repo.worktree_root))
                    {
                        out.push('\n');
                        out.push_str(&red);
                    }
                    return out;
                }
            }
        }
        base.to_string()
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
        self.handle_tool_call_with_meta(name, raw_args_obj, &Value::Null)
            .await
    }

    pub(crate) async fn handle_tool_call_with_meta(
        &self,
        name: &str,
        mut raw_args_obj: JsonObject,
        meta: &Value,
    ) -> McpCallOutcome {
        let _guard = self.acquire_in_flight();
        if self.mode == OlemMode::Lite && matches!(name, "olem_impact" | "olem_code_mode") {
            return McpCallOutcome::InvalidParams(format!(
                "tool '{name}' is disabled in lite mode; enable full or ultra mode"
            ));
        }
        if !matches!(
            name,
            "olem_explore" | "olem_apply" | "olem_verify" | "olem_impact" | "olem_code_mode"
        ) {
            return McpCallOutcome::InvalidParams(format!("unknown tool '{name}'"));
        }
        strip_host_wrapper_fields(&mut raw_args_obj);
        if let Err(err) = validate_and_prepare_mcp_args(name, &mut raw_args_obj) {
            return McpCallOutcome::ToolError(redact_secrets(&err.to_string()).0);
        }
        self.wait_for_client_roots_if_needed(&raw_args_obj).await;
        let (effective_root, args_val) = match self.sanitize_mcp_arguments(raw_args_obj) {
            Ok(v) => v,
            Err(err) => return McpCallOutcome::ToolError(redact_secrets(&err.to_string()).0),
        };
        let l0_root = effective_root.clone();
        let identity = self.call_identity(meta);
        match self
            .dispatch_tool_text(name, effective_root, args_val, &identity)
            .await
        {
            Ok((mut text, is_err)) => {
                let can_attach_l0 = !is_err || name == "olem_verify";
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
                        let key = (l0_root.clone(), identity.clone());
                        let mut seen = self.l0_checked_roots.lock();
                        if seen.len() >= 64 && !seen.contains(&key) {
                            seen.clear();
                        }
                        seen.insert(key)
                    }
                    && let Some(l0) = self.pending_l0(l0_root, compact_l0, identity.id).await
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
            Err(err) => McpCallOutcome::ToolError(redact_secrets(&err.to_string()).0),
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

pub async fn run_stdio_mcp(root: &Path, direct: bool, olem_bin: Option<&Path>) -> Result<()> {
    run_stdio_mcp_with_options(root, direct, olem_bin, OlemMode::Full, HostKind::Auto).await
}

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

    if !direct
        && let Some(ref bin) = exe_watch
        && DaemonClient::ensure_running(bin, &repo.worktree_root, &repo.socket_path())
            .await
            .is_ok()
    {
        let session_id = next_mcp_session_id();
        let client_pid = Some(std::process::id());
        let _ = DaemonClient::send(
            &repo.socket_path(),
            &DaemonRequest::AttachSession {
                session_id: session_id.clone(),
                worktree_root: repo.worktree_root.clone(),
                client_pid,
            },
        )
        .await;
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
        let _ = DaemonClient::send(
            &repo.socket_path(),
            &DaemonRequest::DetachSession { session_id },
        )
        .await;
        return res;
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

pub async fn run_stdio_mcp_global(
    default_root: &Path,
    direct: bool,
    olem_bin: Option<&Path>,
    mode: OlemMode,
    host: HostKind,
) -> Result<()> {
    run_stdio_mcp_global_with_options(default_root, false, direct, olem_bin, mode, host).await
}

pub async fn run_stdio_mcp_global_with_options(
    default_root: &Path,
    explicit_default_root: bool,
    direct: bool,
    olem_bin: Option<&Path>,
    mode: OlemMode,
    host: HostKind,
) -> Result<()> {
    let exe_watch = olem_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok());
    let daemon_bin = (!direct).then(|| exe_watch.clone()).flatten();
    // Only warm up a local worker when this MCP process executes Code Mode in-process;
    // daemon-backed global routers delegate execution (and warmup) to per-workspace daemons.
    if daemon_bin.is_none() && mode != OlemMode::Lite {
        olem_sandbox::spawn_worker_warmup_background();
    }
    let srv = Arc::new(
        OlemMcpServer::via_dynamic_daemon(
            default_root.to_path_buf(),
            daemon_bin,
            next_mcp_session_id(),
            Some(std::process::id()),
            mode,
            host,
        )
        .with_explicit_default_root(explicit_default_root),
    );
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
    fn schemas_are_complete_nested_and_under_2700_bytes() {
        for (sidecar, dynamic_root) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let tools = tool_definitions_with_options(OlemMode::Full, sidecar, dynamic_root);
            assert_eq!(tools.len(), 5);
            let serialized = serde_json::to_string(&tools).unwrap();
            assert!(
                serialized.len() <= 2700,
                "5-tool schema (sidecar={sidecar}, dynamic={dynamic_root}) must be <= 2700 bytes, got {}",
                serialized.len()
            );
            assert!(!serialized.contains("\"query\"") && !serialized.contains("read_slices"));
            for t in &tools {
                assert_eq!(
                    t.annotations,
                    (t.name == "olem_explore").then(|| json!({"readOnlyHint": true}))
                );
                assert_arrays_have_items(&t.input_schema, &t.name);
                let has_cwd = t.input_schema["properties"].get("cwd").is_some();
                assert_eq!(has_cwd, dynamic_root, "tool {} cwd schema mismatch", t.name);
            }
            let cm = tools.iter().find(|t| t.name == "olem_code_mode").unwrap();
            assert!(
                cm.description.contains("olem.explore")
                    && cm.description.contains("search")
                    && cm.description.contains("olem.outline")
            );
        }
    }

    fn prep_explore(v: Value) -> Result<olem_proto::ExploreRequest> {
        let Value::Object(mut args) = json!({ "queries": [v] }) else {
            unreachable!()
        };
        validate_and_prepare_mcp_args("olem_explore", &mut args)?;
        Ok(serde_json::from_value(Value::Object(args))?)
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
        assert!(matches!(
            one(json!({"kind":"git","args":"log --oneline","max_results":20})),
            Q::Git { .. }
        ));
        assert!(
            matches!(one(json!({"kind":"git","query":"status"})), Q::Git { args } if args == "status")
        );
        assert!(matches!(
            one(json!({"kind":"git","args":"status","max_bytes":8000})),
            Q::Git { .. }
        ));
        assert!(
            matches!(one(json!({"kind":"outline","path":"a.rs","max_results":1})), Q::Outline { paths } if paths == ["a.rs"])
        );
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
            json!({"kind":"lexical","pattern":"a","bogus":1}),
        ] {
            let err = prep_explore(bad).unwrap_err().to_string();
            assert!(err.contains("E_UNKNOWN_FIELD"), "{err}");
        }
        let Value::Object(mut v) = json!({"run_checks":true,"scope":"affected"}) else {
            unreachable!()
        };
        validate_and_prepare_mcp_args("olem_verify", &mut v).unwrap();
        let Value::Object(mut a) =
            json!({"edits":[{"path":"a.rs","overwrite":true,"rev":"abc123"}]})
        else {
            unreachable!()
        };
        let err = validate_and_prepare_mcp_args("olem_apply", &mut a)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("E_EDIT_WITHOUT_CONTENT") && err.contains("\"create\""),
            "{err}"
        );

        // Top-level `path` in olem_explore propagates into unscoped queries without double-prefixing `files`
        let Value::Object(mut ep) = json!({
            "queries": [
                {"kind": "lexical", "pattern": "settlement"},
                {"kind": "files", "pattern": "docs/*"}
            ],
            "path": "docs"
        }) else {
            unreachable!()
        };
        validate_and_prepare_mcp_args("olem_explore", &mut ep).unwrap();
        let ereq: olem_proto::ExploreRequest = serde_json::from_value(Value::Object(ep)).unwrap();
        assert!(
            matches!(&ereq.queries[0], Q::Lexical { path, .. } if path.as_deref() == Some("docs"))
        );
        assert!(
            matches!(&ereq.queries[1], Q::Files { path, pattern, .. } if path.is_none() && pattern == "docs/*")
        );

        // Top-level `path` alone in olem_explore becomes `read_files`
        let Value::Object(mut ep_solo) = json!({"path": "src/lib.rs:1-20"}) else {
            unreachable!()
        };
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
        let Value::Object(mut ao) = json!({
            "edit_op_note": "full rewrite",
            "edits": [{"path": "src/main.rs", "overwrite": true, "replacement": "fn main() {}\n"}]
        }) else {
            unreachable!()
        };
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

    fn write_calc_fixture(root: &Path) {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod calc;\npub fn entry(v: i32) -> i32 {\n    calc::compute(v)\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/calc.rs"),
            "pub fn compute(v: i32) -> i32 {\n    let doubled = v * 2;\n    doubled + 1\n}\n",
        )
        .unwrap();
    }

    fn call_args(v: Value) -> JsonObject {
        let Value::Object(m) = v else { unreachable!() };
        m
    }

    #[tokio::test]
    async fn impact_attaches_session_registered_slices_with_rev() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_calc_fixture(root);
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let McpCallOutcome::Ok(txt) = srv
            .handle_tool_call(
                "olem_impact",
                call_args(json!({ "symbols": ["compute"], "paths": ["src/calc.rs"] })),
            )
            .await
        else {
            panic!("expected Ok impact");
        };
        assert!(
            txt.contains("=== Slice src/calc.rs:")
                && txt.contains("rev=")
                && txt.contains("[Source slices attached below"),
            "{txt}"
        );
        let McpCallOutcome::Ok(again) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({ "read_files": ["src/calc.rs"] })),
            )
            .await
        else {
            panic!("expected Ok explore");
        };
        assert!(again.contains("[Cache Hit]"), "{again}");
    }

    #[tokio::test]
    async fn impact_followup_keeps_edit_target_under_tight_dsh_cap() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod calc;\npub mod a;\npub mod b;\npub mod c;\n",
        )
        .unwrap();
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
        let McpCallOutcome::Ok(txt) = srv
            .handle_tool_call(
                "olem_impact",
                call_args(json!({ "symbols": ["compute"], "paths": ["src/calc.rs"] })),
            )
            .await
        else {
            panic!("expected Ok impact");
        };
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
        let out = srv
            .handle_tool_call(
                "olem_verify",
                call_args(json!({ "commands": [format!("{TEST_PY_BIN} -c \"import sys; print('thread \\x27t\\x27 panicked at src/lib.rs:2:5:'); sys.exit(1)\"")] })),
            )
            .await;
        let McpCallOutcome::ToolError(txt) = out else {
            panic!("expected ToolError, got {out:?}")
        };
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
        let out = srv
            .handle_tool_call("olem_apply", call_args(json!({ "edits": [{ "path": "a.rs", "target": "NO_SUCH_TEXT", "replacement": "x" }] })))
            .await;
        let McpCallOutcome::ToolError(txt) = out else {
            panic!("expected ToolError, got {out:?}")
        };
        assert!(
            txt.contains("=== Slice a.rs:") && txt.contains("rev="),
            "{txt}"
        );
    }

    fn l0_fixture() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/alpha.rs"),
            "pub fn alpha_marker() -> i32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/beta.rs"),
            "pub fn beta_marker() -> i32 { 2 }\n",
        )
        .unwrap();
        dir
    }

    async fn first_explore_text(srv: &OlemMcpServer) -> String {
        let McpCallOutcome::Ok(t) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({ "queries": [{ "pattern": "alpha_marker" }] })),
            )
            .await
        else {
            panic!("expected Ok explore");
        };
        t
    }

    #[tokio::test]
    async fn codex_first_tool_call_carries_l0_map_once() {
        let dir = l0_fixture();
        let srv = OlemMcpServer::direct_with_options(
            OlemEngine::open(dir.path()).unwrap(),
            OlemMode::Full,
            HostKind::Codex,
        );
        assert_eq!(srv.build_instructions(), srv.base_instructions());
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
        let McpCallOutcome::ToolError(v_err) = codex_verify_srv
            .handle_tool_call("olem_verify", call_args(json!({ "commands": ["exit 1"] })))
            .await
        else {
            panic!("expected ToolError on failing verify");
        };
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
        let McpCallOutcome::Ok(resp1) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "read_files": [
                        "src/f1.rs:1-400",
                        "src/f2.rs:1-400",
                        "src/f3.rs:1-400"
                    ]
                })),
            )
            .await
        else {
            panic!("expected Ok on first codex explore");
        };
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

        let McpCallOutcome::Ok(resp2) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "read_files": ["src/f3.rs:350-400"]
                })),
            )
            .await
        else {
            panic!("expected Ok on deferred followup codex explore");
        };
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
    async fn step1_fail_fast_validation_and_is_error_semantics() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("a.rs"),
            "pub fn check(a: bool, b: bool) -> bool { a || b }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("only_a.rs"),
            "pub fn just_a(a: bool) -> bool { a }\n",
        )
        .unwrap();
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());

        let McpCallOutcome::Ok(exp_txt) = srv
            .handle_tool_call(
                "olem_explore",
                serde_json::from_value(json!({ "queries": [{ "pattern": "a || b" }] })).unwrap(),
            )
            .await
        else {
            panic!("expected Ok literal search");
        };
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
        let McpCallOutcome::Ok(missing_outline) = srv
            .handle_tool_call(
                "olem_explore",
                serde_json::from_value(json!({ "outline_paths": ["no/such.rs"] })).unwrap(),
            )
            .await
        else {
            panic!("expected Ok outline response");
        };
        assert!(
            missing_outline.contains("not found or unreadable"),
            "{missing_outline}"
        );
        let McpCallOutcome::Ok(missing_path) = srv
            .handle_tool_call(
                "olem_impact",
                serde_json::from_value(json!({ "paths": ["no/such.rs"] })).unwrap(),
            )
            .await
        else {
            panic!("expected Ok impact response");
        };
        assert!(
            missing_path.starts_with("[Warning] path 'no/such.rs' not found"),
            "{missing_path}"
        );
        let McpCallOutcome::Ok(far_line) = srv
            .handle_tool_call(
                "olem_impact",
                serde_json::from_value(json!({ "paths": ["a.rs"], "line": 9999 })).unwrap(),
            )
            .await
        else {
            panic!("expected Ok impact response");
        };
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
    fn impact_warnings_render_at_the_top_and_survive_the_cap() {
        let edge = |i: usize| olem_proto::SemanticEdge {
            from_file: format!("src/caller_{i}.rs"),
            from_symbol: format!("caller_{i}"),
            from_line: i + 1,
            to_file: "src/lib.rs".into(),
            to_symbol: "target".into(),
            to_line: 1,
            kind: olem_proto::EdgeKind::Calls,
            source: olem_proto::EdgeSource::SyntaxInferred,
            detail: String::new(),
        };
        let resp = |edges: usize| ImpactResponse {
            exact_edges: (0..edges).map(edge).collect(),
            inferred_edges: Vec::new(),
            dynamic_candidates: Vec::new(),
            co_changes: Vec::new(),
            signature_changes: Vec::new(),
            slice: None,
            caller_slices: Vec::new(),
            affected_tests: Vec::new(),
            suggested_checks: Vec::new(),
            historical_hints: Vec::new(),
            verify_report: None,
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
    async fn global_router_supports_cwd_aliases_rejects_unbound_home_and_isolates_worktrees() {
        // 1. All 4 workspace aliases normalize cleanly to `worktree_root` on all 5 tools.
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

        let unbound = srv
            .handle_tool_call(
                "olem_explore",
                call_args(
                    json!({ "queries": [{ "kind": "lexical", "pattern": "home_secret_noise" }] }),
                ),
            )
            .await;
        let McpCallOutcome::ToolError(err_msg) = unbound else {
            panic!("expected ToolError for unbound HOME, got {unbound:?}");
        };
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
        let McpCallOutcome::Ok(parent_txt) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "cwd": parent_ws.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "pre_entrust_import" }]
                })),
            )
            .await
        else {
            panic!("expected Ok explore on non-git parent workspace");
        };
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

        let McpCallOutcome::Ok(exp_a1) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "cwd": wt_a.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "shared_fn" }]
                })),
            )
            .await
        else {
            panic!("expected Ok explore on wt_a");
        };
        assert!(
            exp_a1.contains("[olem L0 map]"),
            "first call on wt_a should carry L0 map: {exp_a1}"
        );
        let McpCallOutcome::Ok(exp_a2) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "cwd": wt_a.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "shared_fn" }]
                })),
            )
            .await
        else {
            panic!("expected Ok second explore on wt_a");
        };
        assert!(
            !exp_a2.contains("[olem L0 map]"),
            "second call on wt_a must not repeat L0 map"
        );

        let McpCallOutcome::Ok(exp_b1) = srv
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "cwd": wt_b.to_string_lossy(),
                    "queries": [{ "kind": "lexical", "pattern": "shared_fn" }]
                })),
            )
            .await
        else {
            panic!("expected Ok explore on wt_b");
        };
        assert!(
            exp_b1.contains("[olem L0 map]"),
            "first call on sibling wt_b should also carry L0 map: {exp_b1}"
        );

        let McpCallOutcome::Ok(apply_a) = srv
            .handle_tool_call(
                "olem_apply",
                call_args(json!({
                    "cwd": wt_a.to_string_lossy(),
                    "edits": [{
                        "path": "src/lib.rs",
                        "target": "pub fn shared_fn() -> i32 { 1 }",
                        "replacement": "pub fn shared_fn() -> i32 { 101 }"
                    }]
                })),
            )
            .await
        else {
            panic!("expected Ok apply on wt_a");
        };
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
    fn mcp_arg_validation_covers_blocks_target_outer_bounds_impact_queries_and_verify_none_and_schema_budget()
     {
        let schema_bytes = serde_json::to_string(&tool_definitions_for_mode(OlemMode::Full))
            .unwrap()
            .len();
        assert!(
            schema_bytes <= 2700,
            "5-tool schema must stay <= 2700 bytes, got {schema_bytes}"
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
    fn code_mode_post_serialization_enforces_host_and_user_budgets_with_valid_json() {
        let mk_resp = |output: String, error: Option<String>| olem_proto::CodeModeResponse {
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
            exact_edges: vec![],
            inferred_edges: vec![],
            dynamic_candidates: vec![],
            co_changes: vec![olem_proto::CoChangeMatch {
                target_file: "src/settlement.rs".into(),
                co_file: "web/dto.ts".into(),
                support: 4,
                total_target_commits: 4,
                confidence: 1.0,
                examples: vec![],
            }],
            signature_changes: vec![],
            slice: None,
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
            affected_tests: vec![],
            suggested_checks: vec![],
            historical_hints: vec![],
            verify_report: None,
            warnings: Vec::new(),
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
    fn impact_2hop_closure_verify_compaction_and_files_audit() {
        // 1. 1-hop external caller without hop2 callers reports `[0 downstream callers]` & exhaustive banner.
        let resp = ImpactResponse {
            exact_edges: vec![],
            inferred_edges: vec![olem_proto::SemanticEdge {
                from_file: "crates/api/src/handlers.rs".into(),
                from_symbol: "handle_single".into(),
                from_line: 5,
                to_file: "crates/core/src/settlement.rs".into(),
                to_symbol: "build_record".into(),
                to_line: 18,
                kind: olem_proto::EdgeKind::Calls,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: "hop1".into(),
            }],
            dynamic_candidates: vec![],
            co_changes: vec![olem_proto::CoChangeMatch {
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
            signature_changes: vec![],
            slice: None,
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
            affected_tests: vec![],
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
            historical_hints: vec![],
            verify_report: None,
            warnings: Vec::new(),
            duration_ms: 1,
            ..Default::default()
        };
        let rendered = render_impact_u_shaped(&resp);
        assert!(
            rendered.contains("handle_single [0 downstream callers]"),
            "{rendered}"
        );
        assert!(
            rendered.contains("exhaustive 1-hop & 2-hop workspace callers covered"),
            "{rendered}"
        );
        // 1b. Large target file attached via partial slices covering all edge lines still qualifies as exhaustive.
        let mut partial_target = resp.clone();
        partial_target.caller_slices[0].end_line = 64;
        partial_target.caller_slices[0].total_lines = 400;
        let partial_rendered = render_impact_u_shaped(&partial_target);
        assert!(
            partial_rendered.contains("exhaustive 1-hop & 2-hop workspace callers covered (unshown lines/files have 0 references)"),
            "partial target slice covering edge line 18 must still report exhaustive coverage: {partial_rendered}"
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
        std::fs::write(root.join(".gitignore"), ".env\n").unwrap();
        std::fs::write(
            root.join(".env"),
            "APP_TIMEOUT=30s\nSTRIPE_SECRET_KEY=sk_live_secret123456789\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("crates/olem-sandbox/src")).unwrap();
        std::fs::write(
            root.join("crates/olem-sandbox/src/worker.rs"),
            "pub const DEFAULT_COOP_TIMEOUT_MS: u64 = 500;\n",
        )
        .unwrap();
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
        let outcome = srv
            .handle_tool_call(
                "olem_apply",
                call_args(json!({ "edits": edits, "verify": "full" })),
            )
            .await;
        let McpCallOutcome::ToolError(text) = outcome else {
            panic!("inline verify failure must set MCP isError=true, got {outcome:?}");
        };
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

        let aborted = srv
            .handle_tool_call(
                "olem_apply",
                call_args(json!({
                    "edits": [{ "path": "test_fail.py", "target": "NONEXISTENT_TOKEN", "replacement": "20" }],
                    "verify": "full"
                })),
            )
            .await;
        let McpCallOutcome::ToolError(aborted_txt) = aborted else {
            panic!("expected ToolError on aborted apply");
        };
        assert!(aborted_txt.starts_with(
            "aborted_conflict 0 file(s) [disk=not_written, verify=skipped_edit_aborted]"
        ));
        assert!(aborted_txt.contains("disk_state: 0 files modified on disk"));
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

        let McpCallOutcome::Ok(ok_explicit) = srv
            .handle_tool_call(
                "olem_verify",
                call_args(
                    json!({ "scope": "full", "commands": [format!("{TEST_PY_BIN} -c \"print('compile ok')\"")] }),
                ),
            )
            .await
        else {
            panic!("explicit check command should succeed");
        };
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

        let zero_out = srv
            .handle_tool_call(
                "olem_verify",
                call_args(json!({ "scope": "full", "commands": [format!("{TEST_PY_BIN} -m unittest -k no_such_case_xyz")] })),
            )
            .await;
        let McpCallOutcome::ToolError(zero_txt) = zero_out else {
            panic!("0-test explicit test command must return ToolError, got {zero_out:?}");
        };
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

        for mode in [OlemMode::Lite, OlemMode::Full, OlemMode::Ultra] {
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
                    (OlemMode::Full | OlemMode::Ultra, false) => 1_320,
                    (OlemMode::Full | OlemMode::Ultra, true) => 1_470,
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
            let McpCallOutcome::Ok(txt) = srv
                .handle_tool_call(
                    "olem_impact",
                    call_args(json!({ "symbols": ["target_calc"], "paths": ["src/lib.rs"] })),
                )
                .await
            else {
                panic!("expected Ok impact for {total_lines} lines");
            };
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
                let McpCallOutcome::Ok(mid_read) = srv
                    .handle_tool_call(
                        "olem_explore",
                        call_args(json!({ "read_files": ["src/lib.rs:35-50"] })),
                    )
                    .await
                else {
                    panic!("expected Ok explore on uncovered middle lines");
                };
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
            edges.push(olem_proto::SemanticEdge {
                from_file: format!("src/caller_{i}.rs"),
                from_symbol: format!("c_{i}"),
                from_line: 1,
                to_file: "src/target.rs".into(),
                to_symbol: "core_api".into(),
                to_line: 1,
                kind: olem_proto::EdgeKind::Calls,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
            });
        }
        for i in 3..6 {
            edges.push(olem_proto::SemanticEdge {
                from_file: format!("src/caller_{i}.rs"),
                from_symbol: "<module>".into(),
                from_line: 1,
                to_file: "src/target.rs".into(),
                to_symbol: "core_api".into(),
                to_line: 1,
                kind: olem_proto::EdgeKind::Imports,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
            });
        }
        let imp_req = ImpactRequest {
            symbols: vec!["core_api".into()],
            paths: vec!["src/target.rs".into()],
            ..Default::default()
        };
        let imp_resp = ImpactResponse {
            exact_edges: edges,
            inferred_edges: vec![],
            dynamic_candidates: vec![],
            co_changes: vec![],
            signature_changes: vec![],
            slice: None,
            caller_slices: vec![],
            affected_tests: vec!["tests/core_it.rs".into()],
            suggested_checks: vec![],
            historical_hints: vec![],
            verify_report: None,
            warnings: Vec::new(),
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

        let McpCallOutcome::Ok(ok_txt) = srv
            .handle_tool_call(
                "olem_apply",
                call_args(json!({
                    "edits": [{
                        "path": "a.rs",
                        "rev": rev,
                        "blocks": [
                            { "start_line": 1, "end_line": 3, "replacement": "pub fn alpha() -> i32 {\n    10\n    + 5\n}" },
                            { "start_line": 5, "end_line": 7, "replacement": "pub fn beta() -> i32 {\n    20\n}" },
                            { "target": "// Schema rev 6", "replacement": "// Schema rev 7" }
                        ]
                    }]
                })),
            )
            .await
        else {
            panic!("expected Ok mixed rev-guarded blocks apply");
        };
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
    fn impact_u_shaped_hard_truncate_clamps_delivered_spans_to_surviving_complete_lines() {
        let mut slice_lines = Vec::new();
        for i in 1..=30 {
            slice_lines.push(format!("{i}|pub fn line_fn_{i}() -> usize {{ {i} }}"));
        }
        let resp = ImpactResponse {
            exact_edges: (0..25)
                .map(|i| olem_proto::SemanticEdge {
                    from_symbol: format!("very_long_caller_symbol_name_{i}"),
                    from_file: format!("crates/module_{i}/src/handler.rs"),
                    from_line: i + 1,
                    to_symbol: "core_target".into(),
                    to_file: "crates/core/src/lib.rs".into(),
                    to_line: 1,
                    kind: olem_proto::EdgeKind::Calls,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                })
                .collect(),
            inferred_edges: vec![],
            dynamic_candidates: vec![],
            co_changes: vec![],
            signature_changes: vec![],
            slice: None,
            affected_tests: vec![],
            suggested_checks: vec![],
            historical_hints: vec![],
            verify_report: None,
            warnings: vec![],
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
                text.contains("details: olem status --op op-partial-budget-99"),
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
        assert_eq!((exp.read_slices[0].start_line, exp.read_slices[0].end_line), (Some(5), Some(15)));

        // 2. Top-level fresh: true propagates to read_files and read_slices
        let mut top_fresh = call_args(json!({
            "read_files": ["src/a.rs:1-10", "src/b.rs?fresh"],
            "read_slices": [{ "path": "src/c.rs", "start_line": 1, "end_line": 5 }],
            "fresh": true
        }));
        validate_and_prepare_mcp_args("olem_explore", &mut top_fresh).expect("top fresh ok");
        let exp2: ExploreRequest = serde_json::from_value(Value::Object(top_fresh)).unwrap();
        assert_eq!(exp2.read_files, vec!["src/a.rs:1-10?fresh", "src/b.rs?fresh"]);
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
        validate_and_prepare_mcp_args("olem_explore", &mut git_args_req)
            .expect("git_args lift ok");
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
        std::fs::write(root.join("fail.cjs"), "process.exit(7);\n").unwrap();
        std::fs::write(
            root.join("args.cjs"),
            "console.error('ARGV=' + JSON.stringify(process.argv.slice(2))); process.exit(7);\n",
        )
        .unwrap();
        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());

        let McpCallOutcome::ToolError(quoted_txt) = srv
            .handle_tool_call(
                "olem_verify",
                call_args(json!({
                    "scope": "full",
                    "commands": [r#"node -e "process.exit(7)""#]
                })),
            )
            .await
        else {
            panic!("quoted node exit(7) must fail as ToolError");
        };
        assert!(quoted_txt.contains("exit=7"), "{quoted_txt}");

        let McpCallOutcome::ToolError(fail_txt) = srv
            .handle_tool_call(
                "olem_verify",
                call_args(json!({
                    "scope": "full",
                    "commands": ["node fail.cjs"]
                })),
            )
            .await
        else {
            panic!("node fail.cjs must fail as ToolError");
        };
        assert!(fail_txt.contains("exit=7"), "{fail_txt}");
        assert!(
            !fail_txt.contains("diagnostic (FallbackBacktraceSlice)"),
            "silent exit-7 failure must not emit noisy fallback diagnostic: {fail_txt}"
        );

        let McpCallOutcome::ToolError(argv_txt) = srv
            .handle_tool_call(
                "olem_verify",
                call_args(json!({
                    "scope": "full",
                    "commands": [r#"node args.cjs "one two" "process.exit(7)""#]
                })),
            )
            .await
        else {
            panic!("node args.cjs must fail as ToolError");
        };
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
        assert_eq!(
            cm_req.worktree_root.as_deref(),
            Some(Path::new("/tmp/ws"))
        );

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
        assert_eq!(cm_chars.get("max_output_bytes").and_then(Value::as_u64), Some(4096));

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
        assert!(exp.economic_budget, "alias budget must keep economic_budget enabled");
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
        let s1 = crate::engine::parse_read_file_spec("src/a.ts?full");
        assert_eq!(s1.path, "src/a.ts");
        assert!(!s1.fresh && s1.full);

        let s2 = crate::engine::parse_read_file_spec("src/a.ts?full&fresh");
        assert_eq!(s2.path, "src/a.ts");
        assert!(s2.fresh && s2.full);

        let s3 = crate::engine::parse_read_file_spec("src/a.ts?fresh&full");
        assert_eq!(s3.path, "src/a.ts");
        assert!(s3.fresh && s3.full);

        let s4 = crate::engine::parse_read_file_spec("src/a.ts?unknown");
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
        let McpCallOutcome::Ok(batch_resp) = claude
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "read_files": ["src/alpha.ts", "src/beta.ts", "src/gamma.ts"]
                })),
            )
            .await
        else {
            panic!("expected Ok for Claude 3-file batch read");
        };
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
        let McpCallOutcome::Ok(mixed_resp) = claude_mixed
            .handle_tool_call(
                "olem_explore",
                call_args(json!({
                    "queries": [{ "kind": "lexical", "pattern": "alpha_fn_1" }],
                    "read_files": ["src/alpha.ts", "src/beta.ts", "src/gamma.ts"]
                })),
            )
            .await
        else {
            panic!("expected Ok for Claude mixed explore");
        };
        assert!(
            mixed_resp.contains("outline shown instead"),
            "mixed discovery+read should still fold >8 KB bare files to outlines"
        );

        // 3. Long solo file (~31 KB) bare read returns outline with single-call 1-420 & ?full hint
        let McpCallOutcome::Ok(long_outline) = claude
            .handle_tool_call(
                "olem_explore",
                call_args(json!({ "read_files": ["src/long.ts"] })),
            )
            .await
        else {
            panic!("expected Ok for long bare read");
        };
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
        let McpCallOutcome::Ok(long_full) = claude
            .handle_tool_call(
                "olem_explore",
                call_args(json!({ "read_files": ["src/long.ts?full"] })),
            )
            .await
        else {
            panic!("expected Ok for long ?full read");
        };
        assert!(long_full.len() <= olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES);
        assert!(!long_full.contains("=== Outline src/long.ts"));
        assert!(long_full.contains("long_fn_1(") && long_full.contains("long_fn_420("));

        // 5. Huge file (~66 KB > 46 KB Claude cap) with ?full uses shortcut head-prefix trim (no outline)
        let McpCallOutcome::Ok(huge_full) = claude
            .handle_tool_call(
                "olem_explore",
                call_args(json!({ "read_files": ["src/huge.ts?full"] })),
            )
            .await
        else {
            panic!("expected Ok for huge ?full read");
        };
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
        let McpCallOutcome::Ok(agy_resp) = agy
            .handle_tool_call(
                "olem_explore",
                call_args(json!({ "read_files": ["src/long.ts"] })),
            )
            .await
        else {
            panic!("expected Ok for AGY long bare read");
        };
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
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"mcp_impact_repro\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod flow;\npub mod other;\n",
        )
        .unwrap();
        std::fs::write(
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
        )
        .unwrap();
        std::fs::write(
            root.join("src/flow.rs"),
            "pub fn mainflow() -> i32 {\n    crate::a::wrap(&crate::a::A)\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/other.rs"),
            "use crate::a::A;\npub fn other_call() -> i32 {\n    A.calc()\n}\n",
        )
        .unwrap();

        let srv = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let McpCallOutcome::Ok(clean_out) = srv
            .handle_tool_call(
                "olem_impact",
                call_args(json!({
                    "symbols": ["A::calc"],
                    "paths": ["src/a.rs"]
                })),
            )
            .await
        else {
            panic!("expected Ok from olem_impact");
        };
        assert!(
            clean_out.contains("wrap") && clean_out.contains("mainflow") && clean_out.contains("other_call"),
            "must discover wrap, 2-hop mainflow, and other_call:\n{clean_out}"
        );
        assert!(
            clean_out.contains("exhaustive 1-hop & 2-hop workspace callers covered (unshown lines/files have 0 references)"),
            "zero-residual workspace should confirm exhaustive 0-reference coverage:\n{clean_out}"
        );

        // High-frequency short method name `A::get` skips lexical scan and withholds 0-reference claim
        let McpCallOutcome::Ok(hf_out) = srv
            .handle_tool_call(
                "olem_impact",
                call_args(json!({
                    "symbols": ["A::get"],
                    "paths": ["src/a.rs"]
                })),
            )
            .await
        else {
            panic!("expected Ok for A::get");
        };
        assert!(
            !hf_out.contains("unshown lines/files have 0 references"),
            "high-frequency method tail must not claim 0 unshown references:\n{hf_out}"
        );

        // Add a macro-hidden call (`println!("{}", opaque().calc())`) that Tree-sitter cannot parse as call_expression
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod flow;\npub mod other;\npub mod macro_hidden;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/macro_hidden.rs"),
            "fn opaque() -> crate::a::A { crate::a::A }\npub fn log_val() {\n    println!(\"{}\", opaque().calc());\n}\n",
        )
        .unwrap();

        let srv2 = OlemMcpServer::direct(OlemEngine::open(root).unwrap());
        let McpCallOutcome::Ok(residual_out) = srv2
            .handle_tool_call(
                "olem_impact",
                call_args(json!({
                    "symbols": ["A::calc"],
                    "paths": ["src/a.rs"]
                })),
            )
            .await
        else {
            panic!("expected Ok from olem_impact with macro residual");
        };
        assert!(
            !residual_out.contains("unshown lines/files have 0 references"),
            "must withhold 0-reference claim when unresolved macro call exists:\n{residual_out}"
        );
        assert!(
            residual_out.contains("=== Unresolved Lexical Candidates (1) ===")
                && residual_out.contains("src/macro_hidden.rs:L3:"),
            "must surface macro-hidden call site in Unresolved Lexical Candidates:\n{residual_out}"
        );
    }
}
