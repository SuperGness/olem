use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    SemanticParsedFileCache, StampLookupMode, dedup_edges, dedup_exports, first_line_header,
    get_or_compute_lang_stamps, load_or_parse_sources, make_export_sig,
};

pub const GDSCRIPT_SEMANTIC_ANALYZER_VERSION: &str = "gd-sem-v2";

pub(crate) fn is_gdscript_source(rel: &str) -> bool {
    rel.ends_with(".gd") || rel.ends_with(".tscn")
}

pub(crate) fn is_gdscript_config(rel: &str) -> bool {
    rel == "project.godot" || rel.ends_with("/project.godot")
}

pub fn compute_gdscript_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            GDSCRIPT_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_gdscript_source,
            is_gdscript_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone)]
struct GdPreload {
    alias: Option<String>,
    raw_path: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct GdDef {
    file: String,
    symbol: String,
    bare_name: String,
    owner_class: Option<String>,
    kind: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
struct GdClassInfo {
    file: String,
    name: String,
    line: usize,
    extends_ref: Option<String>,
}

#[derive(Debug, Clone)]
struct GdCallSite {
    from_symbol: String,
    enclosing_class: Option<String>,
    line: usize,
    receiver: Option<String>,
    method: String,
    local_type: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedGdScript {
    rel: String,
    is_test: bool,
    global_class_name: Option<(String, usize)>,
    file_extends: Option<(String, usize)>,
    preloads: Vec<GdPreload>,
    defs: Vec<GdDef>,
    classes: Vec<GdClassInfo>,
    calls: Vec<GdCallSite>,
}

#[derive(Debug, Clone)]
struct TscnScriptRef {
    raw_path: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct TscnSignalConn {
    signal: String,
    to_script_raw: Option<String>,
    method: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct ParsedTscnScene {
    rel: String,
    scripts: Vec<TscnScriptRef>,
    connections: Vec<TscnSignalConn>,
}

#[derive(Debug, Clone)]
enum ParsedGdAsset {
    Script(ParsedGdScript),
    Scene(ParsedTscnScene),
}

fn is_gd_test_rel(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);
    low.starts_with("tests/")
        || low.starts_with("test/")
        || low.contains("/tests/")
        || low.contains("/test/")
        || base.starts_with("test_")
        || base.ends_with("_test.gd")
}

fn unquote_gd_string(raw: &str) -> Option<String> {
    let t = raw.trim();
    let inner = t
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| {
            t.strip_prefix("'''")
                .and_then(|s| s.strip_suffix("'''"))
        })
        .or_else(|| t.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
    (!inner.is_empty()).then(|| inner.to_string())
}

fn extract_node_ident(node: Node<'_>, source: &str) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let s = source[n.byte_range()].trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if matches!(ch.kind(), "name" | "identifier") {
            let s = source[ch.byte_range()].trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn extract_preload_path_from_expr(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "call" {
        let callee = node
            .child_by_field_name("function")
            .or_else(|| node.named_child(0))?;
        let fn_name = source[callee.byte_range()].trim();
        if matches!(fn_name, "preload" | "load")
            && let Some(args) = node
                .child_by_field_name("arguments")
                .or_else(|| {
                    let mut c = node.walk();
                    node.named_children(&mut c).find(|n| n.kind() == "arguments")
                })
            && let Some(first_arg) = args.named_child(0)
        {
            return unquote_gd_string(&source[first_arg.byte_range()]);
        }
    }
    if node.kind() == "attribute"
        && let Some(base) = node.named_child(0)
    {
        return extract_preload_path_from_expr(base, source);
    }
    None
}

fn extract_inferred_expr_type(node: Node<'_>, source: &str) -> Option<String> {
    if let Some(path) = extract_preload_path_from_expr(node, source) {
        return Some(path);
    }
    // `Weapon.new(...)` -> `attribute` with base `identifier("Weapon")` and `attribute_call("new")`
    if node.kind() == "attribute" && node.named_child_count() == 2 {
        let base = node.named_child(0)?;
        let tail = node.named_child(1)?;
        if base.kind() == "identifier" && tail.kind() == "attribute_call" {
            let base_name = source[base.byte_range()].trim();
            let call_name = extract_node_ident(tail, source)?;
            if matches!(call_name.as_str(), "new" | "instantiate") && !base_name.is_empty() {
                return Some(base_name.to_string());
            }
        }
    }
    None
}

fn extract_explicit_or_inferred_type(node: Node<'_>, source: &str) -> Option<String> {
    if let Some(ty) = node.child_by_field_name("type") {
        let raw = source[ty.byte_range()].trim();
        let base = raw.split('[').next().unwrap_or(raw).trim();
        if !base.is_empty()
            && !matches!(
                base,
                "int"
                    | "float"
                    | "bool"
                    | "String"
                    | "StringName"
                    | "NodePath"
                    | "void"
                    | "Variant"
                    | "Array"
                    | "Dictionary"
                    | "Vector2"
                    | "Vector2i"
                    | "Vector3"
                    | "Vector3i"
                    | "Color"
                    | "Callable"
                    | "Signal"
            )
        {
            return Some(base.to_string());
        }
    }
    node.child_by_field_name("value")
        .and_then(|v| extract_inferred_expr_type(v, source))
}

fn gd_decl_header(node: Node<'_>, source: &str) -> String {
    let decl_start = node
        .named_child(0)
        .filter(|c| c.kind() == "annotations")
        .and_then(|ann| {
            let after = source.get(ann.end_byte()..node.end_byte())?;
            after.starts_with(['\r', '\n']).then(|| {
                let trimmed = after.trim_start_matches(['\r', '\n']);
                node.end_byte() - trimmed.len()
            })
        })
        .unwrap_or_else(|| node.start_byte());
    let slice = &source[decl_start..node.end_byte()];
    let first = slice.lines().next().unwrap_or("").trim();
    if first.is_empty() {
        first_line_header(node, source)
    } else {
        first.trim_end_matches(':').trim().to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_gd_body_calls(
    node: Node<'_>,
    source: &str,
    from_symbol: &str,
    enclosing_class: Option<&str>,
    local_types: &mut HashMap<String, String>,
    member_types: &HashMap<String, String>,
    preloads: &mut Vec<GdPreload>,
    calls: &mut Vec<GdCallSite>,
) {
    match node.kind() {
        "function_definition" | "constructor_definition" | "class_definition" => return,
        "variable_statement" | "const_statement" => {
            if let Some(name) = extract_node_ident(node, source) {
                if let Some(val) = node.child_by_field_name("value")
                    && let Some(raw_path) = extract_preload_path_from_expr(val, source)
                {
                    preloads.push(GdPreload {
                        alias: Some(name.clone()),
                        raw_path: raw_path.clone(),
                        line: node.start_position().row + 1,
                    });
                    local_types.insert(name, raw_path);
                } else if let Some(ty) = extract_explicit_or_inferred_type(node, source) {
                    local_types.insert(name, ty);
                }
            }
        }
        "call" => {
            if let Some(callee) = node
                .child_by_field_name("function")
                .or_else(|| node.named_child(0))
            {
                let callee_text = source[callee.byte_range()].trim();
                if matches!(callee_text, "preload" | "load") {
                    if let Some(raw_path) = extract_preload_path_from_expr(node, source) {
                        preloads.push(GdPreload {
                            alias: None,
                            raw_path,
                            line: node.start_position().row + 1,
                        });
                    }
                } else if matches!(callee.kind(), "identifier" | "name")
                    && !callee_text.is_empty()
                {
                    calls.push(GdCallSite {
                        from_symbol: from_symbol.to_string(),
                        enclosing_class: enclosing_class.map(str::to_string),
                        line: node.start_position().row + 1,
                        receiver: None,
                        method: callee_text.to_string(),
                        local_type: None,
                    });
                }
            }
        }
        "attribute" => {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut c).collect();
            for idx in 1..children.len() {
                if children[idx].kind() == "attribute_call"
                    && let Some(method) = extract_node_ident(children[idx], source)
                {
                    let recv = if idx == 1
                        && (children[0].kind() == "identifier"
                            || matches!(source[children[0].byte_range()].trim(), "self" | "super"))
                    {
                        Some(source[children[0].byte_range()].trim().to_string())
                    } else if idx == 2
                        && source[children[0].byte_range()].trim() == "self"
                        && children[1].kind() == "identifier"
                    {
                        Some(source[children[1].byte_range()].trim().to_string())
                    } else {
                        None
                    };
                    if let Some(r) = recv.filter(|s| !s.is_empty()) {
                        let local_ty = local_types
                            .get(&r)
                            .or_else(|| member_types.get(&r))
                            .cloned();
                        calls.push(GdCallSite {
                            from_symbol: from_symbol.to_string(),
                            enclosing_class: enclosing_class.map(str::to_string),
                            line: children[idx].start_position().row + 1,
                            receiver: Some(r),
                            method,
                            local_type: local_ty,
                        });
                    }
                }
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_gd_body_calls(
            ch,
            source,
            from_symbol,
            enclosing_class,
            local_types,
            member_types,
            preloads,
            calls,
        );
    }
}

fn collect_param_types(func_node: Node<'_>, source: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(params) = func_node.child_by_field_name("parameters") else {
        return out;
    };
    let mut c = params.walk();
    for ch in params.named_children(&mut c) {
        if matches!(ch.kind(), "typed_parameter" | "typed_default_parameter")
            && let Some(name) = extract_node_ident(ch, source)
            && let Some(ty) = extract_explicit_or_inferred_type(ch, source)
        {
            out.insert(name, ty);
        }
    }
    out
}

fn extract_extends_target(node: Node<'_>, source: &str) -> Option<String> {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if ch.kind() == "string" {
            if let Some(p) = unquote_gd_string(&source[ch.byte_range()]) {
                return Some(p);
            }
        } else {
            let s = source[ch.byte_range()].trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    let rest = source[node.byte_range()]
        .trim()
        .strip_prefix("extends")?
        .trim();
    unquote_gd_string(rest).or_else(|| (!rest.is_empty()).then(|| rest.to_string()))
}

fn walk_gd_class_items(
    container: Node<'_>,
    rel: &str,
    source: &str,
    owner_class: Option<&str>,
    file_class_label: &str,
    parsed: &mut ParsedGdScript,
    member_types: &mut HashMap<String, String>,
) {
    let mut c = container.walk();
    let children: Vec<Node<'_>> = container.named_children(&mut c).collect();

    // Pass 1: collect member types and preloads first so methods in the same class see them.
    for &ch in &children {
        let line = ch.start_position().row + 1;
        match ch.kind() {
            "class_name_statement" if owner_class.is_none() => {
                if let Some(name) = extract_node_ident(ch, source) {
                    parsed.global_class_name = Some((name.clone(), line));
                    parsed.defs.push(GdDef {
                        file: rel.to_string(),
                        symbol: name.clone(),
                        bare_name: name,
                        owner_class: None,
                        kind: "class_name".into(),
                        line,
                        signature: gd_decl_header(ch, source),
                    });
                }
            }
            "extends_statement" if owner_class.is_none() => {
                if let Some(target) = extract_extends_target(ch, source) {
                    parsed.file_extends = Some((target, line));
                }
            }
            "const_statement" | "variable_statement" => {
                if let Some(name) = extract_node_ident(ch, source) {
                    if let Some(val) = ch.child_by_field_name("value")
                        && let Some(raw_path) = extract_preload_path_from_expr(val, source)
                    {
                        parsed.preloads.push(GdPreload {
                            alias: Some(name.clone()),
                            raw_path: raw_path.clone(),
                            line,
                        });
                        member_types.insert(name.clone(), raw_path);
                    } else if let Some(ty) = extract_explicit_or_inferred_type(ch, source) {
                        member_types.insert(name.clone(), ty);
                    }
                    let sym = match owner_class {
                        Some(cls) => format!("{cls}::{name}"),
                        None => name.clone(),
                    };
                    let kind = if ch.kind() == "const_statement" {
                        "const"
                    } else {
                        "var"
                    };
                    parsed.defs.push(GdDef {
                        file: rel.to_string(),
                        symbol: sym,
                        bare_name: name,
                        owner_class: owner_class.map(str::to_string),
                        kind: kind.into(),
                        line,
                        signature: gd_decl_header(ch, source),
                    });
                }
            }
            "signal_statement" | "enum_definition" => {
                if let Some(name) = extract_node_ident(ch, source) {
                    let sym = match owner_class {
                        Some(cls) => format!("{cls}::{name}"),
                        None => name.clone(),
                    };
                    let kind = if ch.kind() == "signal_statement" {
                        "signal"
                    } else {
                        "enum"
                    };
                    parsed.defs.push(GdDef {
                        file: rel.to_string(),
                        symbol: sym,
                        bare_name: name,
                        owner_class: owner_class.map(str::to_string),
                        kind: kind.into(),
                        line,
                        signature: gd_decl_header(ch, source),
                    });
                }
            }
            _ => {}
        }
    }

    let effective_owner: Option<String> = owner_class.map(str::to_string).or_else(|| {
        parsed
            .global_class_name
            .as_ref()
            .map(|(n, _)| n.clone())
            .or_else(|| Some(file_class_label.to_string()))
    });

    // Pass 2: functions, constructors, and nested classes.
    for ch in children {
        let line = ch.start_position().row + 1;
        match ch.kind() {
            "function_definition" | "constructor_definition" => {
                let bare = if ch.kind() == "constructor_definition" {
                    "_init".to_string()
                } else {
                    let Some(n) = extract_node_ident(ch, source) else {
                        continue;
                    };
                    n
                };
                let sym = match owner_class {
                    Some(cls) => format!("{cls}::{bare}"),
                    None => bare.clone(),
                };
                parsed.defs.push(GdDef {
                    file: rel.to_string(),
                    symbol: sym.clone(),
                    bare_name: bare,
                    owner_class: effective_owner.clone(),
                    kind: "func".into(),
                    line,
                    signature: gd_decl_header(ch, source),
                });
                let mut local_types = collect_param_types(ch, source);
                if let Some(body) = ch.child_by_field_name("body") {
                    collect_gd_body_calls(
                        body,
                        source,
                        &sym,
                        effective_owner.as_deref(),
                        &mut local_types,
                        member_types,
                        &mut parsed.preloads,
                        &mut parsed.calls,
                    );
                }
            }
            "class_definition" => {
                let Some(inner_name) = extract_node_ident(ch, source) else {
                    continue;
                };
                let qualified_cls = match owner_class {
                    Some(cls) => format!("{cls}::{inner_name}"),
                    None => inner_name.clone(),
                };
                parsed.defs.push(GdDef {
                    file: rel.to_string(),
                    symbol: qualified_cls.clone(),
                    bare_name: inner_name,
                    owner_class: owner_class.map(str::to_string),
                    kind: "class".into(),
                    line,
                    signature: gd_decl_header(ch, source),
                });
                let mut inner_extends = None;
                let mut inner_body = ch.child_by_field_name("body");
                let mut ic = ch.walk();
                for sub in ch.named_children(&mut ic) {
                    if sub.kind() == "extends_statement" {
                        inner_extends = extract_extends_target(sub, source);
                    } else if matches!(sub.kind(), "body" | "class_body") && inner_body.is_none() {
                        inner_body = Some(sub);
                    }
                }
                let mut inner_members = HashMap::new();
                if let Some(b) = inner_body {
                    walk_gd_class_items(
                        b,
                        rel,
                        source,
                        Some(&qualified_cls),
                        file_class_label,
                        parsed,
                        &mut inner_members,
                    );
                }
                parsed.classes.push(GdClassInfo {
                    file: rel.to_string(),
                    name: qualified_cls,
                    line,
                    extends_ref: inner_extends,
                });
            }
            _ => {}
        }
    }
}

fn parse_gd_script(rel: &str, source: &str) -> ParsedGdScript {
    let file_stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel);
    let mut parsed = ParsedGdScript {
        rel: rel.to_string(),
        is_test: is_gd_test_rel(rel),
        global_class_name: None,
        file_extends: None,
        preloads: Vec::new(),
        defs: Vec::new(),
        classes: Vec::new(),
        calls: Vec::new(),
    };
    let Some(tree) = parse_tree(GrammarId::Gdscript, source) else {
        return parsed;
    };
    let mut top_members = HashMap::new();
    walk_gd_class_items(
        tree.root_node(),
        rel,
        source,
        None,
        file_stem,
        &mut parsed,
        &mut top_members,
    );
    let (cls_name, cls_line) = parsed
        .global_class_name
        .clone()
        .unwrap_or_else(|| (file_stem.to_string(), 1));
    let ext_ref = parsed.file_extends.as_ref().map(|(e, _)| e.clone());
    let ext_line = parsed
        .file_extends
        .as_ref()
        .map(|(_, l)| *l)
        .unwrap_or(cls_line);
    parsed.classes.push(GdClassInfo {
        file: rel.to_string(),
        name: cls_name,
        line: ext_line,
        extends_ref: ext_ref,
    });
    parsed
}

fn extract_tscn_attr<'a>(header: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=\"");
    let start = header.find(&needle)? + needle.len();
    let end = header[start..].find('"')? + start;
    Some(&header[start..end])
}

fn extract_ext_resource_id(rhs: &str) -> Option<&str> {
    let trimmed = rhs.trim();
    let inner = trimmed
        .strip_prefix("ExtResource(")?
        .strip_suffix(')')?
        .trim();
    Some(inner.trim_matches('"').trim_matches('\''))
}

fn parse_tscn_scene(rel: &str, source: &str) -> ParsedTscnScene {
    let mut ext_scripts: HashMap<String, String> = HashMap::new();
    let mut scripts = Vec::new();
    let mut node_scripts: HashMap<String, String> = HashMap::new();
    let mut current_node_path: Option<String> = None;
    let mut pending_connections: Vec<(String, String, String, usize)> = Vec::new();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with("[ext_resource ") && line.ends_with(']') {
            current_node_path = None;
            if let Some(path) = extract_tscn_attr(line, "path")
                && path.ends_with(".gd")
            {
                if let Some(id) = extract_tscn_attr(line, "id") {
                    ext_scripts.insert(id.to_string(), path.to_string());
                }
                scripts.push(TscnScriptRef {
                    raw_path: path.to_string(),
                    line: line_no,
                });
            }
        } else if line.starts_with("[node ") && line.ends_with(']') {
            let name = extract_tscn_attr(line, "name").unwrap_or("");
            current_node_path = match extract_tscn_attr(line, "parent") {
                None => Some(".".to_string()),
                Some(".") => Some(name.to_string()),
                Some(p) => Some(format!("{p}/{name}")),
            };
        } else if line.starts_with("[connection ") && line.ends_with(']') {
            current_node_path = None;
            if let (Some(sig), Some(to), Some(method)) = (
                extract_tscn_attr(line, "signal"),
                extract_tscn_attr(line, "to"),
                extract_tscn_attr(line, "method"),
            ) {
                pending_connections.push((
                    sig.to_string(),
                    to.to_string(),
                    method.to_string(),
                    line_no,
                ));
            }
        } else if line.starts_with('[') {
            current_node_path = None;
        } else if let Some(ref node_path) = current_node_path
            && let Some(rhs) = line.strip_prefix("script")
        {
            let rhs = rhs.trim_start();
            if let Some(val) = rhs.strip_prefix('=')
                && let Some(ext_id) = extract_ext_resource_id(val)
                && let Some(script_path) = ext_scripts.get(ext_id)
            {
                node_scripts.insert(node_path.clone(), script_path.clone());
            }
        }
    }

    let root_script = node_scripts
        .get(".")
        .cloned()
        .or_else(|| (scripts.len() == 1).then(|| scripts[0].raw_path.clone()));
    let connections = pending_connections
        .into_iter()
        .map(|(signal, to_node, method, line)| {
            let to_script_raw = node_scripts
                .get(&to_node)
                .cloned()
                .or_else(|| (to_node == ".").then(|| root_script.clone()).flatten());
            TscnSignalConn {
                signal,
                to_script_raw,
                method,
                line,
            }
        })
        .collect();

    ParsedTscnScene {
        rel: rel.to_string(),
        scripts,
        connections,
    }
}

fn parse_gd_asset(rel: &str, source: &str) -> ParsedGdAsset {
    if rel.ends_with(".tscn") {
        ParsedGdAsset::Scene(parse_tscn_scene(rel, source))
    } else {
        ParsedGdAsset::Script(parse_gd_script(rel, source))
    }
}

fn parse_project_godot_autoloads(content: &str) -> Vec<(String, String)> {
    let mut in_autoload = false;
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_autoload = line[1..line.len() - 1].trim() == "autoload";
            continue;
        }
        if in_autoload
            && let Some((k, v)) = line.split_once('=')
        {
            let name = k.trim();
            if let Some(unquoted) = unquote_gd_string(v.trim()) {
                let clean_path = unquoted.strip_prefix('*').unwrap_or(&unquoted);
                if !name.is_empty() && !clean_path.is_empty() {
                    out.push((name.to_string(), clean_path.to_string()));
                }
            }
        }
    }
    out
}

fn nearest_project_dir<'a>(rel: &str, project_dirs: &'a [String]) -> &'a str {
    for dir in project_dirs {
        if dir.is_empty() {
            return "";
        }
        if rel.starts_with(dir) && rel.as_bytes().get(dir.len()) == Some(&b'/') {
            return dir.as_str();
        }
    }
    ""
}

fn resolve_godot_path(
    from_rel: &str,
    raw_path: &str,
    project_dirs: &[String],
    known_files: &HashSet<String>,
) -> Option<String> {
    let cand = if let Some(sub) = raw_path.strip_prefix("res://") {
        let proj_dir = nearest_project_dir(from_rel, project_dirs);
        if proj_dir.is_empty() {
            sub.trim_start_matches('/').to_string()
        } else {
            format!("{proj_dir}/{}", sub.trim_start_matches('/'))
        }
    } else {
        let parent = Path::new(from_rel)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let joined = if parent.is_empty() {
            raw_path.to_string()
        } else {
            format!("{parent}/{raw_path}")
        };
        let mut parts = Vec::new();
        for seg in joined.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        parts.join("/")
    };
    known_files.contains(&cand).then_some(cand)
}

pub fn index_gdscript_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_gdscript_worktree_inner(root, worktree_id))
}

fn gd_parsed_file_cache() -> &'static SemanticParsedFileCache<ParsedGdAsset> {
    static CACHE: OnceLock<SemanticParsedFileCache<ParsedGdAsset>> = OnceLock::new();
    CACHE.get_or_init(SemanticParsedFileCache::default)
}

fn index_gdscript_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        GDSCRIPT_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_gdscript_source,
        is_gdscript_config,
    );
    let parsed_assets = load_or_parse_sources(
        gd_parsed_file_cache(),
        &canon_root,
        &walked,
        is_gdscript_source,
        parse_gd_asset,
    );
    if parsed_assets.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: "gdscript".into(),
            config_hash,
            tree_stamp,
            edges: vec![],
            exports: vec![],
        });
    }

    let mut project_dirs: Vec<String> = walked
        .iter()
        .filter_map(|e| {
            let r = e.rel_path.replace('\\', "/");
            if r == "project.godot" {
                Some(String::new())
            } else {
                r.strip_suffix("/project.godot").map(str::to_string)
            }
        })
        .collect();
    // Longest prefix first so nested Godot subprojects bind to their nearest `project.godot`.
    project_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    project_dirs.dedup();

    let mut known_files: HashSet<String> = walked
        .iter()
        .map(|e| e.rel_path.replace('\\', "/"))
        .collect();
    for a in &parsed_assets {
        match a.as_ref() {
            ParsedGdAsset::Script(s) => {
                known_files.insert(s.rel.clone());
            }
            ParsedGdAsset::Scene(sc) => {
                known_files.insert(sc.rel.clone());
            }
        }
    }

    // Autoload singletons from `project.godot`: `(proj_dir, singleton_name) -> target_gd_rel`.
    let mut autoloads: HashMap<(String, String), String> = HashMap::new();
    for dir in &project_dirs {
        let cfg_rel = if dir.is_empty() {
            "project.godot".to_string()
        } else {
            format!("{dir}/project.godot")
        };
        if let Ok(text) = fs::read_to_string(canon_root.join(&cfg_rel)) {
            for (name, raw_target) in parse_project_godot_autoloads(&text) {
                if let Some(target_rel) =
                    resolve_godot_path(&cfg_rel, &raw_target, &project_dirs, &known_files)
                {
                    autoloads.insert((dir.clone(), name), target_rel);
                }
            }
        }
    }

    let mut global_classes: HashMap<String, (String, String, usize)> = HashMap::new();
    let mut file_primary_class: HashMap<String, (String, usize)> = HashMap::new();
    let mut file_defs: HashMap<(String, String), &GdDef> = HashMap::new();
    let mut class_methods: HashMap<(String, String), Vec<&GdDef>> = HashMap::new();
    let mut scripts: Vec<&ParsedGdScript> = Vec::new();
    let mut scenes: Vec<&ParsedTscnScene> = Vec::new();
    let mut exports = Vec::new();

    for asset in &parsed_assets {
        match asset.as_ref() {
            ParsedGdAsset::Script(s) => {
                scripts.push(s);
                let stem = Path::new(&s.rel)
                    .file_stem()
                    .and_then(|st| st.to_str())
                    .unwrap_or(&s.rel)
                    .to_string();
                if let Some((ref cname, cline)) = s.global_class_name {
                    global_classes
                        .insert(cname.clone(), (s.rel.clone(), cname.clone(), cline));
                    file_primary_class.insert(s.rel.clone(), (cname.clone(), cline));
                } else {
                    file_primary_class.insert(s.rel.clone(), (stem, 1));
                }
                for d in &s.defs {
                    file_defs.insert((s.rel.clone(), d.symbol.clone()), d);
                    if d.kind == "func"
                        && let Some(ref owner) = d.owner_class
                    {
                        class_methods
                            .entry((s.rel.clone(), owner.clone()))
                            .or_default()
                            .push(d);
                    }
                    if !s.is_test {
                        exports.push(make_export_sig(
                            &d.file,
                            &d.symbol,
                            &d.kind,
                            d.signature.clone(),
                            d.line,
                        ));
                    }
                }
            }
            ParsedGdAsset::Scene(sc) => scenes.push(sc),
        }
    }

    let resolve_type_or_path = |from_rel: &str,
                                raw_ref: &str,
                                local_preloads: &HashMap<String, String>|
     -> Option<(String, String, usize)> {
        if raw_ref.contains('/') || raw_ref.ends_with(".gd") || raw_ref.ends_with(".tscn") {
            let tf = resolve_godot_path(from_rel, raw_ref, &project_dirs, &known_files)?;
            let (sym, line) = file_primary_class
                .get(&tf)
                .cloned()
                .unwrap_or_else(|| (tf.clone(), 1));
            return Some((tf, sym, line));
        }
        if let Some(tf) = local_preloads.get(raw_ref) {
            let (sym, line) = file_primary_class
                .get(tf)
                .cloned()
                .unwrap_or_else(|| (tf.clone(), 1));
            return Some((tf.clone(), sym, line));
        }
        if let Some(hit) = global_classes.get(raw_ref) {
            return Some(hit.clone());
        }
        let proj_dir = nearest_project_dir(from_rel, &project_dirs).to_string();
        if let Some(tf) = autoloads.get(&(proj_dir, raw_ref.to_string())) {
            let (sym, line) = file_primary_class
                .get(tf)
                .cloned()
                .unwrap_or_else(|| (raw_ref.to_string(), 1));
            return Some((tf.clone(), sym, line));
        }
        None
    };

    let lookup_method_in_file = |target_file: &str,
                                 target_class: &str,
                                 method: &str|
     -> Option<&GdDef> {
        file_defs
            .get(&(target_file.to_string(), format!("{target_class}::{method}")))
            .copied()
            .filter(|d| d.kind == "func")
            .or_else(|| {
                file_defs
                    .get(&(target_file.to_string(), method.to_string()))
                    .copied()
                    .filter(|d| d.kind == "func")
            })
    };

    let lookup_class_own_method = |target_file: &str,
                                   target_class: &str,
                                   file_cls_name: &str,
                                   method: &str|
     -> Option<&GdDef> {
        file_defs
            .get(&(target_file.to_string(), format!("{target_class}::{method}")))
            .copied()
            .filter(|d| d.kind == "func")
            .or_else(|| {
                (target_class == file_cls_name)
                    .then(|| {
                        file_defs
                            .get(&(target_file.to_string(), method.to_string()))
                            .copied()
                            .filter(|d| d.kind == "func")
                    })
                    .flatten()
            })
    };

    let mut edges: Vec<SemanticEdge> = Vec::new();
    let mut push_edge = |from_file: &str,
                         from_symbol: &str,
                         from_line: usize,
                         to_file: &str,
                         to_symbol: &str,
                         to_line: usize,
                         kind: EdgeKind,
                         source: EdgeSource,
                         detail: String| {
        if from_file == to_file && from_symbol == to_symbol {
            return;
        }
        edges.push(SemanticEdge {
            from_file: from_file.to_string(),
            from_symbol: from_symbol.to_string(),
            from_line,
            to_file: to_file.to_string(),
            to_symbol: to_symbol.to_string(),
            to_line,
            kind,
            source,
            detail,
        });
    };

    let mut local_preloads_by_file: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut all_resolved_bases: HashMap<(String, String), (String, String, usize)> = HashMap::new();

    // Pass 1: resolve preloads, base classes, and overrides across all scripts before call resolution.
    for s in &scripts {
        let (file_cls, _) = file_primary_class
            .get(&s.rel)
            .cloned()
            .unwrap_or_else(|| (s.rel.clone(), 1));
        let mut local_preloads: HashMap<String, String> = HashMap::new();
        for p in &s.preloads {
            if let Some(tf) = resolve_godot_path(&s.rel, &p.raw_path, &project_dirs, &known_files) {
                if let Some(ref alias) = p.alias {
                    local_preloads.insert(alias.clone(), tf.clone());
                }
                let (tsym, tline) = file_primary_class
                    .get(&tf)
                    .cloned()
                    .unwrap_or_else(|| (tf.clone(), 1));
                push_edge(
                    &s.rel,
                    p.alias.as_deref().unwrap_or(&file_cls),
                    p.line,
                    &tf,
                    &tsym,
                    tline,
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("gd_preload:{}", p.raw_path),
                );
            }
        }

        for ci in &s.classes {
            let Some(ref ext_raw) = ci.extends_ref else {
                continue;
            };
            let resolved_base = file_defs
                .get(&(s.rel.clone(), ext_raw.clone()))
                .copied()
                .filter(|d| d.kind == "class" && d.symbol != ci.name)
                .map(|d| (d.file.clone(), d.symbol.clone(), d.line))
                .or_else(|| resolve_type_or_path(&s.rel, ext_raw, &local_preloads));
            let Some((bf, bs, bl)) = resolved_base else {
                continue;
            };
            all_resolved_bases.insert(
                (ci.file.clone(), ci.name.clone()),
                (bf.clone(), bs.clone(), bl),
            );
            push_edge(
                &ci.file,
                &ci.name,
                ci.line,
                &bf,
                &bs,
                bl,
                EdgeKind::ImplementsTrait,
                EdgeSource::DynamicCandidate,
                format!("gd_extends:{}->{bs}", ci.name),
            );
            if let (Some(sub_ms), Some(base_ms)) = (
                class_methods.get(&(ci.file.clone(), ci.name.clone())),
                class_methods.get(&(bf.clone(), bs.clone())),
            ) {
                for sm in sub_ms {
                    if let Some(bm) = base_ms.iter().find(|bm| bm.bare_name == sm.bare_name) {
                        push_edge(
                            &sm.file,
                            &sm.symbol,
                            sm.line,
                            &bm.file,
                            &bm.symbol,
                            bm.line,
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!("gd_override:{}->{}", sm.symbol, bm.symbol),
                        );
                    }
                }
            }
        }

        local_preloads_by_file.insert(s.rel.clone(), local_preloads);
    }

    let lookup_inherited_method =
        |start_file: &str, start_class: &str, method: &str| -> Option<(String, &GdDef)> {
            let mut cur_file = start_file.to_string();
            let mut cur_class = start_class.to_string();
            for _ in 0..8 {
                let (bf, bs, _) = all_resolved_bases.get(&(cur_file, cur_class))?;
                let base_file_cls = file_primary_class
                    .get(bf)
                    .map(|(c, _)| c.as_str())
                    .unwrap_or(bf.as_str());
                if let Some(md) = lookup_class_own_method(bf, bs, base_file_cls, method)
                    .or_else(|| lookup_method_in_file(bf, bs, method))
                {
                    return Some((bs.clone(), md));
                }
                cur_file = bf.clone();
                cur_class = bs.clone();
            }
            None
        };

    // Pass 2: resolve method/function calls using both same-script defs and cross-script inheritance.
    let empty_preloads: HashMap<String, String> = HashMap::new();
    for s in &scripts {
        let (file_cls, _) = file_primary_class
            .get(&s.rel)
            .cloned()
            .unwrap_or_else(|| (s.rel.clone(), 1));
        let local_preloads = local_preloads_by_file
            .get(&s.rel)
            .unwrap_or(&empty_preloads);

        for call in &s.calls {
            match call.receiver.as_deref() {
                Some("super") => {
                    if let Some(ref enc) = call.enclosing_class
                        && let Some((bs, md)) = lookup_inherited_method(&s.rel, enc, &call.method)
                    {
                        push_edge(
                            &s.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("gd_super_call:{bs}.{}", call.method),
                        );
                    }
                }
                None | Some("self") => {
                    // Resolve current class / script local method first, then inherited base methods,
                    // then (for unqualified calls inside inner classes) outer script top-level funcs.
                    let local_md = match call.enclosing_class.as_deref() {
                        Some(enc) => lookup_class_own_method(&s.rel, enc, &file_cls, &call.method),
                        None => file_defs
                            .get(&(s.rel.clone(), call.method.clone()))
                            .copied()
                            .filter(|d| d.kind == "func"),
                    };
                    if let Some(md) = local_md {
                        push_edge(
                            &s.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("gd_local_call:{}", md.symbol),
                        );
                    } else if let Some(ref enc) = call.enclosing_class
                        && let Some((bs, md)) = lookup_inherited_method(&s.rel, enc, &call.method)
                    {
                        push_edge(
                            &s.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("gd_inherited_call:{bs}.{}", call.method),
                        );
                    } else if call.receiver.is_none()
                        && let Some(md) = file_defs
                            .get(&(s.rel.clone(), call.method.clone()))
                            .copied()
                            .filter(|d| d.kind == "func")
                    {
                        push_edge(
                            &s.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("gd_local_call:{}", md.symbol),
                        );
                    }
                }
                Some(recv) => {
                    let target_cls = call
                        .local_type
                        .as_deref()
                        .and_then(|ty| resolve_type_or_path(&s.rel, ty, local_preloads))
                        .or_else(|| resolve_type_or_path(&s.rel, recv, local_preloads));
                    if let Some((tf, tcls, tline)) = target_cls {
                        if let Some(md) = lookup_method_in_file(&tf, &tcls, &call.method) {
                            push_edge(
                                &s.rel,
                                &call.from_symbol,
                                call.line,
                                &md.file,
                                &md.symbol,
                                md.line,
                                EdgeKind::Calls,
                                EdgeSource::SyntaxInferred,
                                format!("gd_method_call:{tcls}.{}", call.method),
                            );
                        } else if let Some((bs, md)) =
                            lookup_inherited_method(&tf, &tcls, &call.method)
                        {
                            push_edge(
                                &s.rel,
                                &call.from_symbol,
                                call.line,
                                &md.file,
                                &md.symbol,
                                md.line,
                                EdgeKind::Calls,
                                EdgeSource::SyntaxInferred,
                                format!("gd_method_call:{bs}.{}", call.method),
                            );
                        } else if matches!(call.method.as_str(), "new" | "instantiate") {
                            push_edge(
                                &s.rel,
                                &call.from_symbol,
                                call.line,
                                &tf,
                                &tcls,
                                tline,
                                EdgeKind::Calls,
                                EdgeSource::SyntaxInferred,
                                format!("gd_instantiate:{tcls}.{}", call.method),
                            );
                        }
                    }
                }
            }
        }
    }

    for sc in &scenes {
        let scene_sym = Path::new(&sc.rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&sc.rel);
        for sr in &sc.scripts {
            if let Some(tf) = resolve_godot_path(&sc.rel, &sr.raw_path, &project_dirs, &known_files)
            {
                let (tsym, tline) = file_primary_class
                    .get(&tf)
                    .cloned()
                    .unwrap_or_else(|| (tf.clone(), 1));
                push_edge(
                    &sc.rel,
                    scene_sym,
                    sr.line,
                    &tf,
                    &tsym,
                    tline,
                    EdgeKind::References,
                    EdgeSource::SyntaxInferred,
                    format!("tscn_script:{}", sr.raw_path),
                );
            }
        }
        for conn in &sc.connections {
            let Some(ref raw_script) = conn.to_script_raw else {
                continue;
            };
            let Some(tf) = resolve_godot_path(&sc.rel, raw_script, &project_dirs, &known_files)
            else {
                continue;
            };
            let (tcls, tline) = file_primary_class
                .get(&tf)
                .cloned()
                .unwrap_or_else(|| (tf.clone(), 1));
            if let Some(md) = lookup_method_in_file(&tf, &tcls, &conn.method) {
                push_edge(
                    &sc.rel,
                    scene_sym,
                    conn.line,
                    &md.file,
                    &md.symbol,
                    md.line,
                    EdgeKind::Calls,
                    EdgeSource::DynamicCandidate,
                    format!("tscn_signal:{}->{}", conn.signal, conn.method),
                );
            } else {
                push_edge(
                    &sc.rel,
                    scene_sym,
                    conn.line,
                    &tf,
                    &conn.method,
                    tline,
                    EdgeKind::Calls,
                    EdgeSource::DynamicCandidate,
                    format!("tscn_signal:{}->{}", conn.signal, conn.method),
                );
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "gdscript".into(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::impact::{ImpactInput, analyze_impact};
    use crate::search::execute_explore;
    use crate::slice::backward_slice;
    use olem_proto::{ExploreQuery, ExploreRequest, ExploreResultItem};

    #[test]
    fn gdscript_semantic_graph_autoload_extends_preload_and_tscn_signals_work() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        fs::write(
            root.join("project.godot"),
            "[application]\nconfig/name=\"Demo\"\n\n[autoload]\nEvents=\"*res://autoload/events.gd\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("autoload")).unwrap();
        fs::create_dir_all(root.join("actors")).unwrap();
        fs::create_dir_all(root.join("items")).unwrap();
        fs::create_dir_all(root.join("ui")).unwrap();
        fs::create_dir_all(root.join("test")).unwrap();
        fs::create_dir_all(root.join("addons/gut")).unwrap();
        fs::write(root.join("addons/gut/gut_cmdln.gd"), "extends SceneTree\n").unwrap();

        fs::write(
            root.join("autoload/events.gd"),
            "extends Node\n\nfunc emit_score(points: int) -> void:\n\tpass\n",
        )
        .unwrap();
        fs::write(
            root.join("items/weapon.gd"),
            "class_name Weapon\nextends RefCounted\n\nfunc fire(power: int) -> int:\n\treturn power * 2\n",
        )
        .unwrap();
        fs::write(
            root.join("actors/base_actor.gd"),
            "class_name BaseActor\nextends Node2D\n\nfunc take_damage(amount: int) -> void:\n\tpass\n\nfunc heal(amount: int) -> void:\n\tpass\n",
        )
        .unwrap();
        fs::write(
            root.join("actors/player.gd"),
            r#"class_name Player
extends BaseActor

const WeaponScript = preload("res://items/weapon.gd")
@export var weapon: Weapon

func take_damage(amount: int) -> void:
	super.take_damage(amount)
	heal(1)
	var shots := weapon.fire(amount)
	var extra := WeaponScript.new()
	Events.emit_score(shots)
"#,
        )
        .unwrap();
        fs::write(
            root.join("ui/menu.gd"),
            "extends Control\n\nfunc _on_start_pressed() -> void:\n\tEvents.emit_score(1)\n",
        )
        .unwrap();
        fs::write(
            root.join("ui/menu.tscn"),
            r#"[gd_scene load_steps=2 format=3]

[ext_resource type="Script" path="res://ui/menu.gd" id="1_menu"]

[node name="Menu" type="Control"]
script = ExtResource("1_menu")

[node name="StartBtn" type="Button" parent="."]

[connection signal="pressed" from="StartBtn" to="." method="_on_start_pressed"]
"#,
        )
        .unwrap();
        fs::write(
            root.join("test/test_player.gd"),
            "extends Node\n\nfunc test_fire() -> void:\n\tvar w := Weapon.new()\n\tw.fire(5)\n",
        )
        .unwrap();

        let snap = index_gdscript_worktree(root, "wt-gd").unwrap();
        assert_eq!(snap.lang, "gdscript");

        // 1. Autoload singleton call: player.gd & menu.gd -> autoload/events.gd::emit_score
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "actors/player.gd"
                    && e.to_file == "autoload/events.gd"
                    && e.to_symbol == "emit_score"
                    && e.kind == EdgeKind::Calls
            }),
            "missing autoload call edge: {:?}",
            snap.edges
        );

        // 2. Class inheritance + override + super call + inherited method call
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "actors/player.gd"
                && e.to_file == "actors/base_actor.gd"
                && e.to_symbol == "BaseActor"
                && e.kind == EdgeKind::ImplementsTrait
        }));
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "actors/player.gd"
                && e.from_symbol == "take_damage"
                && e.to_file == "actors/base_actor.gd"
                && e.to_symbol == "take_damage"
                && e.detail.starts_with("gd_super_call:")
        }));
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "actors/player.gd"
                && e.from_symbol == "take_damage"
                && e.to_file == "actors/base_actor.gd"
                && e.to_symbol == "heal"
        }));

        // 3. Typed member call (`weapon.fire`) & preload edge
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "actors/player.gd"
                && e.to_file == "items/weapon.gd"
                && e.to_symbol == "fire"
                && e.kind == EdgeKind::Calls
        }));
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "actors/player.gd"
                && e.to_file == "items/weapon.gd"
                && e.kind == EdgeKind::Imports
        }));

        // 4. `.tscn` scene script reference & signal callback connection edge
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "ui/menu.tscn"
                && e.to_file == "ui/menu.gd"
                && e.to_symbol == "_on_start_pressed"
                && e.kind == EdgeKind::Calls
        }));

        // 5. Full `analyze_impact` integration including GUT test suggestion & project.godot check
        let syms = vec!["fire".to_string()];
        let paths = vec!["items/weapon.gd".to_string()];
        let impact = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: std::slice::from_ref(&snap),
            prev_exports: &[],
            symbols: &syms,
            paths: &paths,
            line: None,
            var: None,
        })
        .unwrap();
        assert!(
            impact.affected_tests.contains(&"test/test_player.gd".to_string()),
            "expected GUT test in affected_tests, got {:?}",
            impact.affected_tests
        );
        assert!(
            impact.suggested_checks.iter().any(|c| {
                c.target == "project.godot"
                    && c.command.as_deref() == Some("godot --headless --quit")
            }),
            "expected project.godot headless check, got {:?}",
            impact.suggested_checks
        );
        assert!(
            impact.suggested_checks.iter().any(|c| {
                c.target == "test/test_player.gd"
                    && c.command
                        .as_deref()
                        .is_some_and(|cmd| cmd.contains("addons/gut/gut_cmdln.gd"))
            }),
            "expected GUT test runner command, got {:?}",
            impact.suggested_checks
        );

        // 6. End-to-end AST search (`ExploreQuery::Ast`) & outline on `.gd` files
        let explore_resp = execute_explore(
            root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Ast {
                    pattern: "weapon.fire($AMT)".into(),
                    lang: Some("gdscript".into()),
                    path: None,
                    glob: None,
                    max_results: Some(20),
                }],
                outline_paths: vec!["actors/player.gd".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let has_match = explore_resp.results.iter().any(|item| {
            matches!(
                item,
                ExploreResultItem::Matches {
                    total_matches: 1,
                    ..
                }
            )
        });
        assert!(has_match, "expected AST match in {:?}", explore_resp.results);
    }

    #[test]
    fn gdscript_backward_slice_traces_indentation_blocks_and_attributes() {
        let src = r#"extends Node

func compute_damage(base_dmg: int = 10) -> int:
	var bonus := 5
	var unrelated := 999
	var total := base_dmg + bonus
	if total > 12:
		total += 3
	return total
"#;
        let sl = backward_slice("combat.gd", GrammarId::Gdscript, src, 9, Some("total")).unwrap();
        let kept_lines: Vec<usize> = sl.lines.iter().map(|l| l.line).collect();
        assert!(kept_lines.contains(&3), "should include function signature: {kept_lines:?}");
        assert!(kept_lines.contains(&4), "should include `var bonus := 5`: {kept_lines:?}");
        assert!(
            !kept_lines.contains(&5),
            "must exclude `var unrelated := 999`: {kept_lines:?}"
        );
        assert!(kept_lines.contains(&6), "should include `var total`: {kept_lines:?}");
        assert!(kept_lines.contains(&7), "should include `if total > 12`: {kept_lines:?}");
        assert!(kept_lines.contains(&8), "should include `total += 3`: {kept_lines:?}");
        assert!(kept_lines.contains(&9), "should include target `return total`: {kept_lines:?}");
    }

    #[test]
    fn gdscript_same_script_and_self_calls_populate_semantic_impact_chain() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("project.godot"), "[application]\nconfig/name=\"LocalCalls\"\n")
            .unwrap();
        fs::write(
            root.join("combat.gd"),
            r#"class_name Combat
extends Node

func entry() -> int:
	return caller()

func caller() -> int:
	return helper() + self.self_helper()

func helper() -> int:
	return 1

func self_helper() -> int:
	return 2

class Inner:
	func run() -> int:
		return local_step() + helper()

	func local_step() -> int:
		return 3
"#,
        )
        .unwrap();

        let snap = index_gdscript_worktree(root, "wt-gd-local").unwrap();

        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "combat.gd"
                    && e.from_symbol == "caller"
                    && e.to_file == "combat.gd"
                    && e.to_symbol == "helper"
                    && e.kind == EdgeKind::Calls
            }),
            "missing same-script call edge caller -> helper: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "combat.gd"
                    && e.from_symbol == "entry"
                    && e.to_file == "combat.gd"
                    && e.to_symbol == "caller"
                    && e.kind == EdgeKind::Calls
            }),
            "missing same-script call edge entry -> caller: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "combat.gd"
                    && e.from_symbol == "caller"
                    && e.to_file == "combat.gd"
                    && e.to_symbol == "self_helper"
                    && e.kind == EdgeKind::Calls
            }),
            "missing self.self_helper() call edge: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "combat.gd"
                    && e.from_symbol == "Inner::run"
                    && e.to_file == "combat.gd"
                    && e.to_symbol == "Inner::local_step"
                    && e.kind == EdgeKind::Calls
            }),
            "missing inner-class local call edge Inner::run -> Inner::local_step: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "combat.gd"
                    && e.from_symbol == "Inner::run"
                    && e.to_file == "combat.gd"
                    && e.to_symbol == "helper"
                    && e.kind == EdgeKind::Calls
            }),
            "missing inner-class call to outer top-level helper(): {:?}",
            snap.edges
        );

        let syms = vec!["helper".to_string()];
        let paths = vec!["combat.gd".to_string()];
        let impact = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: std::slice::from_ref(&snap),
            prev_exports: &[],
            symbols: &syms,
            paths: &paths,
            line: None,
            var: None,
        })
        .unwrap();
        let all_sem_edges: Vec<&SemanticEdge> = impact
            .exact_edges
            .iter()
            .chain(impact.inferred_edges.iter())
            .collect();
        assert!(
            all_sem_edges
                .iter()
                .any(|e| e.from_symbol == "caller" && e.to_symbol == "helper" && e.from_file == "combat.gd"),
            "expected semantic 1-hop caller edge caller -> helper, got edges={all_sem_edges:?}"
        );
        assert!(
            all_sem_edges
                .iter()
                .any(|e| e.from_symbol == "entry" && e.to_symbol == "caller" && e.from_file == "combat.gd"),
            "expected semantic 2-hop upstream edge entry -> caller, got edges={all_sem_edges:?}"
        );
        assert!(
            !impact
                .unresolved_lexical_hits
                .iter()
                .any(|h| h.contains("caller")),
            "same-script caller should resolve semantically, not only lexically: {:?}",
            impact.unresolved_lexical_hits
        );
    }
}
