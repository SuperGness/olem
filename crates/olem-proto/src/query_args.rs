//! Shared spellings of search arguments accepted by MCP and the sandbox SDK.
use crate::{
    ExploreQuery, ExploreRequest, MAX_EXPLORE_OUTLINES, MAX_EXPLORE_QUERIES, MAX_EXPLORE_SLICES,
    SliceRequest,
};
use anyhow::Result;
use serde_json::{Map, Value, json};

type Object = Map<String, Value>;

pub fn fail_fast_err(code: &str, problem: &str, example: &str) -> anyhow::Error {
    anyhow::anyhow!("[{code}] {problem}\nFix: pass valid schema fields.\nExample: {example}")
}

pub fn check_keys(obj: &Object, allowed: &[&str], ctx: &str, example: &str) -> Result<()> {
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

/// Leave conflicting aliases visible to the caller's unknown-field check.
pub fn take_alias(obj: &mut Object, canonical: &str, alias: &str) {
    if let Some(value) = obj.get(alias)
        && obj.get(canonical).is_none_or(|current| current == value)
    {
        let value = obj.remove(alias).unwrap();
        obj.entry(canonical).or_insert(value);
    }
}

const READ_QUERY_FIELDS: &[&str] = &[
    "kind",
    "paths",
    "files",
    "read_files",
    "path",
    "start_line",
    "end_line",
    "symbol",
    "fresh",
    "full",
];
// A standalone slice omits the query tag and the three path-list aliases.
pub const SLICE_FIELDS: &[&str] = READ_QUERY_FIELDS.split_at(4).1;

pub fn normalize_slice_aliases(obj: &mut Object) {
    take_alias(obj, "path", "file");
    take_alias(obj, "start_line", "start");
    take_alias(obj, "end_line", "end");
}

// Only top-level MCP tools also accept arrays under singular keys and vice versa.
fn normalize_list(obj: &mut Object, key: &str, singular: &[&str], arrays: &[&str], mixed: bool) {
    match obj.get_mut(key) {
        Some(Value::Null) => {
            obj.remove(key);
        }
        Some(value @ Value::String(_)) => *value = Value::Array(vec![value.take()]),
        _ => {}
    }
    for &alias in arrays.iter().chain(singular) {
        let single = singular.contains(&alias);
        match obj.get(alias) {
            Some(Value::Null) if mixed => {
                obj.remove(alias);
            }
            Some(Value::Array(_)) if mixed || !single => take_alias(obj, key, alias),
            Some(Value::String(_))
                if (single && obj.get(key).is_none_or(Value::is_array))
                    || (mixed && !obj.contains_key(key)) =>
            {
                let value = obj.remove(alias).unwrap();
                if let Value::Array(values) =
                    obj.entry(key).or_insert_with(|| Value::Array(Vec::new()))
                    && !values.contains(&value)
                {
                    values.push(value);
                }
            }
            _ => {}
        }
    }
}

pub fn normalize_impact_args(obj: &mut Object, source: QuerySource) {
    let mixed = source == QuerySource::Mcp;
    normalize_list(obj, "symbols", &["symbol", "sym"], &[], mixed);
    normalize_list(obj, "paths", &["path", "file"], &["files"], mixed);
    if mixed && obj.get("variable").is_some_and(Value::is_null) {
        obj.remove("variable");
    } else {
        take_alias(obj, "var", "variable");
    }
}

pub fn normalize_verify_lists(obj: &mut Object) {
    normalize_list(
        obj,
        "changed_files",
        &["file", "path"],
        &["files", "paths"],
        true,
    );
    normalize_list(obj, "commands", &["command", "cmd"], &[], true);
}

pub const ROOT_ALIASES: [&str; 8] = [
    "cwd",
    "root",
    "workspace_root",
    "repo_root",
    "workdir",
    "working_dir",
    "working_directory",
    "project_root",
];

/// A path by itself is a read. In a search batch it supplies the default scope.
pub fn apply_outer_path(args: &mut Object) {
    let Some(Value::String(path)) = args.get("path") else {
        return;
    };
    if path.trim().is_empty() {
        args.remove("path");
        return;
    }
    let path = path.clone();
    if let Some(Value::Array(queries)) = args.get_mut("queries")
        && !queries.is_empty()
    {
        let prefix = format!("{}/", path.trim_end_matches('/'));
        let mut applied = false;
        for obj in queries.iter_mut().filter_map(Value::as_object_mut) {
            let scoped = obj.contains_key("path") || obj.contains_key("paths");
            let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("lexical");
            match kind {
                "lexical" | "regex" | "ast" | "files" => {
                    let prefixed = kind == "files"
                        && obj
                            .get("pattern")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p == path || p.starts_with(&prefix));
                    if !scoped && !prefixed {
                        obj.insert("path".into(), Value::String(path.clone()));
                    }
                }
                "outline" if !scoped => {
                    obj.insert("paths".into(), json!([path]));
                }
                _ => continue,
            }
            applied = true;
        }
        if !applied {
            return;
        }
    } else if ["read_files", "read_slices", "outline_paths"]
        .iter()
        .all(|k| {
            args.get(*k)
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        })
    {
        args.insert("read_files".into(), json!([path]));
    } else {
        return;
    }
    args.remove("path");
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuerySource {
    Mcp,
    Sdk,
}

pub fn normalize_query(obj: &mut Object, source: QuerySource) {
    let sdk = source == QuerySource::Sdk;
    if !obj.contains_key("kind") {
        let pattern = ["pattern", "query"]
            .iter()
            .any(|key| obj.get(*key).is_some_and(Value::is_string));
        let git = ["args", "cmd", "command"]
            .iter()
            .any(|key| obj.get(*key).is_some_and(Value::is_string));
        let kind = if !sdk {
            let other = ["args", "spill_id", "paths", "lang"]
                .iter()
                .any(|key| obj.contains_key(*key));
            if !pattern || other {
                return;
            }
            "lexical"
        } else if obj.contains_key("spill_id") {
            "spill"
        } else if pattern && (obj.contains_key("lang") || obj.contains_key("language")) {
            "ast"
        } else if pattern && !git {
            "lexical"
        } else if git && !pattern {
            "git"
        } else if obj.contains_key("paths") && !pattern {
            "outline"
        } else {
            return;
        };
        obj.insert("kind".into(), Value::String(kind.into()));
    }
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "lexical" | "regex" | "ast" | "files" => {
            let (ast, files) = (kind == "ast", kind == "files");
            take_alias(obj, "pattern", "query");
            if sdk {
                take_alias(obj, "pattern", "args");
            }
            take_alias(obj, "max_results", "limit");
            take_alias(obj, "path", "file");
            take_alias(obj, "path", "dir");
            if ast {
                take_alias(obj, "lang", "language");
            }
            // The SDK accepts an args hint for every search. MCP only permits it for AST.
            if (ast || sdk) && obj.contains_key("pattern") {
                obj.remove("args");
            }
            if files && !obj.contains_key("pattern") {
                obj.insert("pattern".into(), Value::String("*".into()));
            }
            if !obj.contains_key("path")
                && let Some(Value::Array(paths)) = obj.get("paths")
                && let [Value::String(path)] = paths.as_slice()
            {
                let path = path.clone();
                obj.remove("paths");
                obj.insert("path".into(), Value::String(path));
            }
            if ast
                && obj
                    .get("pattern")
                    .is_none_or(|v| v.is_null() || v.as_str().map_or(sdk, |p| p.trim().is_empty()))
                && (sdk
                    || obj.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "kind" | "pattern" | "path" | "lang" | "max_results"
                        )
                    }))
                && let Some(path) = obj
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let paths = json!([path]);
                obj.clear();
                obj.insert("kind".into(), Value::String("outline".into()));
                obj.insert("paths".into(), paths);
            }
        }
        "git" | "svn" | "outline" => {
            if matches!(kind, "git" | "svn") {
                for alias in ["query", "pattern", "cmd", "command"] {
                    take_alias(obj, "args", alias);
                }
                if sdk {
                    obj.remove("max_bytes");
                }
                for key in ["max_output_bytes", "max_output_tokens", "max_tokens"] {
                    if obj
                        .get(key)
                        .is_some_and(|v| v.is_null() || v.as_u64().is_some())
                    {
                        obj.remove(key);
                    }
                }
            } else {
                normalize_list(obj, "paths", &["path", "file"], &["files"], false);
            }
            if sdk {
                obj.remove("max_results");
            }
            if sdk
                || obj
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
}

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

pub const TEXT_SEARCH_FIELDS: &[&str] = &[
    "kind",
    "pattern",
    "path",
    "glob",
    "case_sensitive",
    "word",
    "output_mode",
    "max_results",
];

fn empty_search_preview(obj: &mut Object, query_count: usize) -> Option<String> {
    if !obj
        .get("pattern")
        .and_then(Value::as_str)
        .is_some_and(|p| p.trim().is_empty())
        || obj
            .get("kind")
            .is_some_and(|k| !matches!(k.as_str(), Some("lexical" | "regex")))
        || obj
            .get("max_results")
            .is_some_and(|v| !v.is_null() && v.as_u64().is_none_or(|n| n == 0))
        || !obj
            .keys()
            .all(|key| TEXT_SEARCH_FIELDS.contains(&key.as_str()))
    {
        return None;
    }
    let path = obj.get("path")?.as_str()?.trim();
    if matches!(path, "" | "." | "./" | r".\") {
        return None;
    }
    if path.rsplit(['/', '\\']).next()?.contains('.') && !path.contains(['*', '?', '{', '[']) {
        let end = obj
            .get("max_results")
            .and_then(Value::as_u64)
            .map_or(45, |n| n.saturating_mul(20).clamp(45, 80));
        return Some(format!("{path}:1-{end}"));
    }
    if query_count >= 2 {
        obj.insert("kind".into(), Value::String("files".into()));
        obj.insert("pattern".into(), Value::String("*".into()));
    }
    None
}

pub const EXPLORE_EXAMPLE: &str = r#"{"queries":[{"kind":"lexical","pattern":"my_fn","path":"src","max_results":10}],"read_files":["src/lib.rs:1-40"]}"#;

pub fn append_git_args(args: &mut Object) -> Result<()> {
    let Some(value) = args.remove("git_args").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let Value::String(command) = value else {
        return Err(fail_fast_err(
            "E_INVALID_ARGS",
            "top-level 'git_args' in olem_explore must be a string",
            EXPLORE_EXAMPLE,
        ));
    };
    if !command.trim().is_empty() {
        let queries = args
            .entry("queries")
            .or_insert_with(|| Value::Array(Vec::new()));
        let Value::Array(queries) = queries else {
            return Err(fail_fast_err(
                "E_INVALID_ARGS",
                "'queries' in olem_explore must be an array",
                EXPLORE_EXAMPLE,
            ));
        };
        queries.push(json!({ "kind": "git", "args": command }));
    }
    Ok(())
}

/// Visit searches at their original indices and move embedded file reads to the top level.
pub fn prepare_queries(
    args: &mut Object,
    source: QuerySource,
    mut prepare_search: impl FnMut(usize, &mut Value) -> Result<()>,
) -> Result<()> {
    if let Some(Value::Array(queries)) = args.get_mut("queries") {
        let (mut lifted_files, mut lifted_slices) = (Vec::new(), Vec::new());
        let count = queries.len();
        let mut kept = 0;
        for i in 0..count {
            let q = &mut queries[i];
            if let Some(obj) = q.as_object()
                && let (Some(pattern), Some(query)) = (obj.get("pattern"), obj.get("query"))
                && pattern != query
            {
                return Err(fail_fast_err(
                    "E_UNKNOWN_FIELD",
                    &format!(
                        "conflicting fields 'pattern' and 'query' in queries[{i}]. Use one spelling or give both the same value"
                    ),
                    EXPLORE_EXAMPLE,
                ));
            }
            if source == QuerySource::Mcp
                && let Some(file) = q
                    .as_object_mut()
                    .and_then(|obj| empty_search_preview(obj, count))
            {
                lifted_files.push(Value::String(file));
                continue;
            }
            let Some(obj) = q.as_object_mut().filter(|obj| {
                matches!(
                    obj.get("kind").and_then(Value::as_str),
                    Some("read_files" | "read_file" | "file" | "read" | "slice" | "read_slices")
                )
            }) else {
                prepare_search(i, q)?;
                if kept != i {
                    queries.swap(kept, i);
                }
                kept += 1;
                continue;
            };
            normalize_slice_aliases(obj);
            if source == QuerySource::Mcp {
                check_keys(
                    obj,
                    READ_QUERY_FIELDS,
                    &format!("queries[{i}]"),
                    EXPLORE_EXAMPLE,
                )?;
            }
            for flag in ["fresh", "full"] {
                anyhow::ensure!(
                    obj.get(flag).is_none_or(Value::is_boolean),
                    "[E_INVALID_SLICE] queries[{i}].{flag} must be a boolean"
                );
            }
            if ["start_line", "end_line", "symbol"]
                .iter()
                .any(|key| obj.contains_key(*key))
            {
                anyhow::ensure!(
                    obj.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                        && !["paths", "files", "read_files"]
                            .iter()
                            .any(|k| obj.contains_key(*k)),
                    "[E_INVALID_SLICE] queries[{i}] needs a single 'path' for line or symbol selection. Use read_files with one range per file"
                );
                obj.remove("kind");
                lifted_slices.push(q.take());
                continue;
            }
            let mut files = 0;
            let mut add_file = |value: &Value| -> Result<()> {
                let path = value.as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                    anyhow::anyhow!("[E_INVALID_SLICE] queries[{i}] file at index {files} must be a nonempty path")
                })?;
                let mut spec = path.to_owned();
                for flag in ["fresh", "full"] {
                    if obj.get(flag).and_then(Value::as_bool) == Some(true) {
                        append_read_file_flag(&mut spec, flag);
                    }
                }
                lifted_files.push(Value::String(spec));
                files += 1;
                Ok(())
            };
            if let Some(path) = obj.get("path") {
                add_file(path)?;
            }
            for key in ["paths", "files", "read_files"] {
                if let Some(value) = obj.get(key) {
                    let list = value.as_array().ok_or_else(|| {
                        anyhow::anyhow!(
                            "[E_INVALID_SLICE] queries[{i}].{key} must be an array of file paths"
                        )
                    })?;
                    for path in list {
                        add_file(path)?;
                    }
                }
            }
            anyhow::ensure!(
                files != 0,
                "[E_INVALID_SLICE] queries[{i}] needs 'path' or a nonempty 'paths' array"
            );
        }
        queries.truncate(kept);
        for (key, lifted) in [("read_files", lifted_files), ("read_slices", lifted_slices)] {
            if !lifted.is_empty() {
                let values = args.entry(key).or_insert_with(|| Value::Array(Vec::new()));
                values
                    .as_array_mut()
                    .ok_or_else(|| anyhow::anyhow!("[E_INVALID_SLICE] {key} must be an array"))?
                    .extend(lifted);
            }
        }
        if kept == 0 {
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
                                append_read_file_flag(s, flag);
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
                        EXPLORE_EXAMPLE,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn strip_copied_range_affixes(mut cur: &str) -> &str {
    for prefix in ["start-", "lines-", "line-", "s-"] {
        if let Some((head, rest)) = cur.split_at_checked(prefix.len())
            && head.eq_ignore_ascii_case(prefix)
            && rest.contains('-')
        {
            cur = rest;
            break;
        }
    }
    for suffix in ["-end", "-e"] {
        if let Some((rest, tail)) = cur.split_at_checked(cur.len().saturating_sub(suffix.len()))
            && tail.eq_ignore_ascii_case(suffix)
            && rest.contains('-')
        {
            cur = rest;
            break;
        }
    }
    cur
}

fn parse_range_side(side: &str, placeholders: &[&str], default: usize) -> Option<usize> {
    let lower = side.to_ascii_lowercase();
    if lower.is_empty() || placeholders.contains(&lower.as_str()) {
        return Some(default);
    }
    let num = side.strip_prefix(['L', 'l']).unwrap_or(side);
    match num.parse::<usize>() {
        Ok(n) => Some(n),
        Err(_) if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) => Some(usize::MAX),
        Err(_) => None,
    }
}

fn parse_line_range_token(token: &str) -> Option<(usize, usize)> {
    let normalized = strip_copied_range_affixes(token);
    if let Some((s, e)) = normalized.split_once('-') {
        if s.is_empty() && e.is_empty() {
            return None;
        }
        return Some((
            parse_range_side(s, &["s", "start"], 1)?,
            parse_range_side(e, &["e", "end", "$"], usize::MAX)?,
        ));
    }
    if normalized.is_empty() {
        return None;
    }
    let line = parse_range_side(normalized, &[], usize::MAX)?;
    Some((line, line))
}

fn strip_read_file_query_flags(spec: &str) -> (&str, bool, bool) {
    let Some((base, query)) = spec.rsplit_once('?') else {
        return (spec, false, false);
    };
    if base.is_empty() || query.is_empty() {
        return (spec, false, false);
    }
    let (mut fresh, mut full) = (false, false);
    for token in query.split('&') {
        match token {
            "fresh" => fresh = true,
            "full" => full = true,
            _ => return (spec, false, false),
        }
    }
    (base, fresh, full)
}

/// A name may contain a literal '#'. The parser uses the last '#' for a range or symbol.
pub fn read_range(path: &str, start: usize, end: usize) -> String {
    let separator = if path.contains('#') { '#' } else { ':' };
    format!("{path}{separator}{start}-{end}")
}

pub fn read_request(commit: Option<&str>, ranges: &[String]) -> String {
    match commit {
        Some(id) if id.starts_with('r') => json!({"svn_rev":id, "read_files":ranges}).to_string(),
        Some(id) => json!({"git_ref":id, "read_files":ranges}).to_string(),
        None => format!("read_files={}", serde_json::to_string(ranges).unwrap()),
    }
}

pub fn parse_read_file_spec(spec: &str) -> SliceRequest {
    let (spec, fresh, full) = strip_read_file_query_flags(spec);
    let mut slice = SliceRequest {
        fresh,
        full,
        ..Default::default()
    };
    let mut path = spec;
    let range = if let Some((base, fragment)) = spec.rsplit_once('#')
        && !base.is_empty()
        && !fragment.is_empty()
    {
        path = base;
        let range = parse_line_range_token(fragment);
        if range.is_none() {
            slice.symbol = Some(fragment.to_owned());
        }
        range
    } else if let Some((base, token)) = spec.rsplit_once(':')
        && let Some(range) = parse_line_range_token(token)
    {
        path = base;
        Some(range)
    } else {
        None
    };
    slice.path = path.to_owned();
    if let Some((start, end)) = range {
        slice.start_line = Some(start);
        slice.end_line = Some(end);
    }
    slice
}

fn validate_slice(sr: &SliceRequest, field: &str, index: usize) -> Result<()> {
    anyhow::ensure!(
        !sr.path.trim().is_empty(),
        "[E_INVALID_SLICE] {field}[{index}] requires a nonempty file path"
    );
    if let Some(symbol) = &sr.symbol {
        anyhow::ensure!(
            !symbol.trim().is_empty() && sr.start_line.is_none() && sr.end_line.is_none(),
            "[E_INVALID_SLICE] {field}[{index}] must specify either a nonempty symbol or a line range, e.g. src/lib.rs#run or src/lib.rs:1-20"
        );
    }
    let start = sr.start_line.unwrap_or(1);
    anyhow::ensure!(
        start >= 1 && start <= sr.end_line.unwrap_or(usize::MAX),
        "[E_INVALID_SLICE] {field}[{index}] requires 1 <= start_line <= end_line, e.g. src/lib.rs:1-20"
    );
    Ok(())
}

impl SliceRequest {
    pub fn check_start_line(&self, total_lines: usize) -> Result<()> {
        if let Some(start) = self.start_line
            && start > total_lines
        {
            anyhow::bail!(
                "[E_INVALID_SLICE] {} has {total_lines} lines, start_line={start} is past EOF",
                self.path
            );
        }
        Ok(())
    }
}

impl ExploreRequest {
    /// Validate the batch before expanding any paths or cloning the queries.
    pub fn checked_outline_paths(&self) -> Result<impl Iterator<Item = &String>> {
        anyhow::ensure!(
            self.queries.len() <= MAX_EXPLORE_QUERIES,
            "too many queries ({}): max supported per request is {MAX_EXPLORE_QUERIES}",
            self.queries.len()
        );
        anyhow::ensure!(
            self.git_ref.is_none() || self.svn_rev.is_none(),
            "git_ref and svn_rev are mutually exclusive"
        );
        if self.git_ref.is_some() || self.svn_rev.is_some() {
            anyhow::ensure!(
                !self.queries.iter().any(|q| matches!(
                    q,
                    ExploreQuery::Git { .. }
                        | ExploreQuery::Svn { .. }
                        | ExploreQuery::Spill { .. }
                )),
                "git_ref and svn_rev select source files only. Run git, svn or spill queries in a separate request without git_ref or svn_rev"
            );
        }
        let nested = self.queries.iter().filter_map(|q| match q {
            ExploreQuery::Outline { paths } => Some(paths),
            _ => None,
        });
        let count = self.outline_paths.len() + nested.clone().map(Vec::len).sum::<usize>();
        anyhow::ensure!(
            count <= MAX_EXPLORE_OUTLINES,
            "too many outline paths ({count}): max supported per request is {MAX_EXPLORE_OUTLINES}"
        );
        Ok(self.outline_paths.iter().chain(nested.flatten()))
    }

    pub fn checked_slices(&self) -> Result<Vec<SliceRequest>> {
        let count = self.read_slices.len() + self.read_files.len();
        anyhow::ensure!(
            count <= MAX_EXPLORE_SLICES,
            "too many read_slices/read_files ({count}): max supported per request is {MAX_EXPLORE_SLICES}"
        );
        let mut slices = Vec::with_capacity(count);
        for (index, slice) in self.read_slices.iter().enumerate() {
            validate_slice(slice, "read_slices", index)?;
            slices.push(slice.clone());
        }
        for (index, spec) in self.read_files.iter().enumerate() {
            let slice = parse_read_file_spec(spec);
            validate_slice(&slice, "read_files", index)?;
            slices.push(slice);
        }
        Ok(slices)
    }
}
