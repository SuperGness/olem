use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::CandidateSources;
use crate::outline::{declaration_line, gdscript_symbol_kind, gdscript_symbol_name};
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    ResolutionScope, SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, cached_lookup,
    first_line_header, join_source_path, read_config, recover_tree, relative_source_path,
    walk_method_body,
};

pub const GDSCRIPT_SEMANTIC_ANALYZER_VERSION: &str = "gd-sem-v4";

pub(crate) fn is_gdscript_source(rel: &str) -> bool {
    rel.ends_with(".gd") || rel.ends_with(".tscn")
}

pub(crate) fn is_gdscript_config(rel: &str) -> bool {
    rel == "project.godot" || rel.ends_with("/project.godot")
}

pub(crate) const LANGUAGE: SyntaxLanguage = SyntaxLanguage {
    name: "gdscript",
    version: GDSCRIPT_SEMANTIC_ANALYZER_VERSION,
    is_source: is_gdscript_source,
    is_config: is_gdscript_config,
};

pub fn compute_gdscript_stamps(root: &Path) -> (String, String) {
    LANGUAGE.stamps(root)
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
    parse_issue: Option<String>,
    rel: String,
    is_test: bool,
    global_class_name: Option<(String, usize)>,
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
        .or_else(|| t.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")))
        .or_else(|| t.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
    (!inner.is_empty()).then(|| inner.to_string())
}

fn extract_preload_path_from_expr(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "call" {
        let callee = node
            .child_by_field_name("function")
            .or_else(|| node.named_child(0))?;
        let fn_name = source[callee.byte_range()].trim();
        if matches!(fn_name, "preload" | "load")
            && let Some(args) = node.child_by_field_name("arguments").or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|n| n.kind() == "arguments")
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
            let call_name = gdscript_symbol_name(tail, source)?;
            if matches!(call_name, "new" | "instantiate") && !base_name.is_empty() {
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

fn declared_type(
    node: Node<'_>,
    source: &str,
    name: &str,
    preloads: &mut Vec<GdPreload>,
) -> Option<String> {
    if let Some(value) = node.child_by_field_name("value")
        && let Some(path) = extract_preload_path_from_expr(value, source)
    {
        preloads.push(GdPreload {
            alias: Some(name.into()),
            raw_path: path.clone(),
            line: node.start_position().row + 1,
        });
        return Some(path);
    }
    extract_explicit_or_inferred_type(node, source)
}

fn collect_gd_body_calls(
    function: Node<'_>,
    source: &str,
    def: &GdDef,
    members: &HashMap<String, String>,
    parsed: &mut ParsedGdScript,
) {
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    let mut params = HashMap::new();
    if let Some(list) = function.child_by_field_name("parameters") {
        for param in list.named_children(&mut list.walk()) {
            if matches!(param.kind(), "typed_parameter" | "typed_default_parameter")
                && let Some(name) = gdscript_symbol_name(param, source)
                && let Some(ty) = extract_explicit_or_inferred_type(param, source)
            {
                params.insert(name.into(), ty);
            }
        }
    }
    walk_method_body(body, members, params, |node, types| {
        let (site, receiver, method, local_type) = match node.kind() {
            "variable_statement" | "const_statement" => {
                if let Some(name) = gdscript_symbol_name(node, source)
                    && let Some(ty) = declared_type(node, source, name, &mut parsed.preloads)
                {
                    types.locals().insert(name.into(), ty);
                }
                return;
            }
            "call" => {
                let Some(callee) = node
                    .child_by_field_name("function")
                    .or_else(|| node.named_child(0))
                else {
                    return;
                };
                let name = source[callee.byte_range()].trim();
                if matches!(name, "preload" | "load") {
                    if let Some(raw_path) = extract_preload_path_from_expr(node, source) {
                        parsed.preloads.push(GdPreload {
                            alias: None,
                            raw_path,
                            line: node.start_position().row + 1,
                        });
                    }
                    return;
                }
                if !matches!(callee.kind(), "identifier" | "name") || name.is_empty() {
                    return;
                }
                (node, None, name, None)
            }
            "attribute" => {
                let mut cursor = node.walk();
                let mut parts = node.named_children(&mut cursor);
                let (Some(base), Some(second)) = (parts.next(), parts.next()) else {
                    return;
                };
                let raw = source[base.byte_range()].trim();
                let (site, name, ty) = if raw == "self" && second.kind() == "identifier" {
                    let Some(site) = parts.next() else { return };
                    let field = source[second.byte_range()].trim();
                    (site, field, members.get(field).cloned())
                } else if base.kind() == "identifier" || matches!(raw, "self" | "super") {
                    (second, raw, types.receiver_type(raw))
                } else {
                    return;
                };
                if site.kind() != "attribute_call" || name.is_empty() {
                    return;
                }
                let Some(method) = gdscript_symbol_name(site, source) else {
                    return;
                };
                (site, Some(name.into()), method, ty)
            }
            _ => return,
        };
        parsed.calls.push(GdCallSite {
            from_symbol: def.symbol.clone(),
            enclosing_class: def.owner_class.clone(),
            line: site.start_position().row + 1,
            receiver,
            method: method.into(),
            local_type,
        });
    });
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
    source: &str,
    owner: Option<&str>,
    parsed: &mut ParsedGdScript,
) {
    let mut members = HashMap::new();
    let mut bodies = Vec::new();
    let mut extends = None;
    for node in container.named_children(&mut container.walk()) {
        let line = node.start_position().row + 1;
        if node.kind() == "extends_statement" && owner.is_none() {
            extends = extract_extends_target(node, source).map(|name| (name, line));
            continue;
        }
        let Some(kind) = gdscript_symbol_kind(node) else {
            continue;
        };
        let Some(name) = gdscript_symbol_name(node, source) else {
            continue;
        };
        match kind {
            "class_name" if owner.is_some() => continue,
            "class_name" => parsed.global_class_name = Some((name.into(), line)),
            "const" | "var" => {
                if let Some(ty) = declared_type(node, source, name, &mut parsed.preloads) {
                    members.insert(name.into(), ty);
                }
            }
            _ => {}
        }
        let header = declaration_line(source, node);
        let def = GdDef {
            file: parsed.rel.clone(),
            symbol: owner.map_or_else(|| name.into(), |cls| format!("{cls}::{name}")),
            bare_name: name.into(),
            owner_class: owner.map(str::to_owned),
            kind: kind.into(),
            line,
            signature: if header.is_empty() {
                first_line_header(node, source)
            } else {
                header.trim_end_matches(':').trim().into()
            },
        };
        if matches!(kind, "func" | "class") {
            bodies.push((node, def));
        } else {
            parsed.defs.push(def);
        }
    }

    // Methods can refer to fields declared below them.
    let (label, class_line) = parsed.global_class_name.clone().unwrap_or_else(|| {
        let stem = Path::new(&parsed.rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&parsed.rel);
        (stem.into(), 1)
    });
    for (node, mut def) in bodies {
        if def.kind == "func" {
            if def.owner_class.is_none() {
                def.owner_class = Some(label.clone());
            }
            collect_gd_body_calls(node, source, &def, &members, parsed);
            parsed.defs.push(def);
            continue;
        }
        let mut class = GdClassInfo {
            file: parsed.rel.clone(),
            name: def.symbol.clone(),
            line: def.line,
            extends_ref: None,
        };
        parsed.defs.push(def);
        let mut body = node.child_by_field_name("body");
        for child in node.named_children(&mut node.walk()) {
            match child.kind() {
                "extends_statement" => class.extends_ref = extract_extends_target(child, source),
                "body" | "class_body" if body.is_none() => body = Some(child),
                _ => {}
            }
        }
        if let Some(body) = body {
            walk_gd_class_items(body, source, Some(&class.name), parsed);
        }
        parsed.classes.push(class);
    }
    if owner.is_none() {
        parsed.classes.push(GdClassInfo {
            file: parsed.rel.clone(),
            name: label,
            line: extends.as_ref().map_or(class_line, |(_, line)| *line),
            extends_ref: extends.map(|(base, _)| base),
        });
    }
}

fn parse_gd_script(rel: &str, source: &str) -> ParsedGdScript {
    let mut parsed = ParsedGdScript {
        parse_issue: None,
        rel: rel.to_string(),
        is_test: is_gd_test_rel(rel),
        global_class_name: None,
        preloads: Vec::new(),
        defs: Vec::new(),
        classes: Vec::new(),
        calls: Vec::new(),
    };
    if let Some(tree) = recover_tree(rel, GrammarId::Gdscript, source, &mut parsed.parse_issue) {
        walk_gd_class_items(tree.root_node(), source, None, &mut parsed);
    }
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
        if in_autoload && let Some((k, v)) = line.split_once('=') {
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

fn nearest_project_dir<'a>(mut rel: &'a str, projects: &HashSet<&str>) -> &'a str {
    while let Some((parent, _)) = rel.rsplit_once('/') {
        if projects.contains(parent) {
            return parent;
        }
        rel = parent;
    }
    ""
}

fn resolve_godot_path<'a>(
    from_rel: &str,
    raw_path: &str,
    project_dirs: &HashSet<&str>,
    known_files: &HashSet<&'a str>,
) -> Option<&'a str> {
    let cand = if let Some(sub) = raw_path.strip_prefix("res://") {
        join_source_path(
            nearest_project_dir(from_rel, project_dirs),
            sub.trim_start_matches('/'),
        )?
    } else {
        relative_source_path(from_rel, raw_path)?
    };
    known_files.get(cand.as_str()).copied()
}

pub fn index_gdscript_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedGdAsset>> =
        LazyLock::new(SemanticParsedFileCache::default);
    LANGUAGE.index(root, worktree_id, &CACHE, parse_gd_asset, resolve)
}

impl GdDef {
    fn site(&self) -> (&str, &str, usize) {
        (&self.file, &self.symbol, self.line)
    }
}

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
) -> Result<Vec<olem_proto::SemanticEdge>> {
    input.syntax(Some("project.godot"), parse_gd_asset, resolve)
}

fn resolve<'a>(
    canon_root: &Path,
    walked: &'a [WalkedFileEntry],
    parsed_assets: &'a [Arc<ParsedGdAsset>],
    scope: ResolutionScope,
) -> Result<SyntaxGraph> {
    type Site<'s> = (&'s str, &'s str, usize);
    let mut graph = SyntaxGraph::new(scope);
    let files: HashSet<_> = walked.iter().map(|e| e.rel_path.as_str()).collect();
    let projects: HashSet<_> = files
        .iter()
        .filter_map(|path| {
            if *path == "project.godot" {
                Some("")
            } else {
                path.strip_suffix("/project.godot")
            }
        })
        .collect();
    let path_for = |from: &str, raw: &str| resolve_godot_path(from, raw, &projects, &files);
    let mut autoloads = HashMap::new();
    for &dir in &projects {
        let config = if dir.is_empty() {
            "project.godot".to_owned()
        } else {
            format!("{dir}/project.godot")
        };
        let text = read_config(&canon_root.join(&config))?;
        let entries: HashMap<_, _> = parse_project_godot_autoloads(&text)
            .into_iter()
            .filter_map(|(name, raw)| Some((name, path_for(&config, &raw)?)))
            .collect();
        autoloads.insert(dir, entries);
    }

    let mut scripts = Vec::new();
    let mut scenes = Vec::new();
    let mut primary = HashMap::new();
    let mut globals = HashMap::new();
    let mut file_defs = HashMap::new();
    let mut methods: HashMap<_, HashMap<_, &GdDef>> = HashMap::new();
    for asset in parsed_assets {
        let script = match asset.as_ref() {
            ParsedGdAsset::Script(s) => s,
            ParsedGdAsset::Scene(scene) => {
                scenes.push(scene);
                continue;
            }
        };
        if graph.parse_issue.is_none() {
            graph.parse_issue.clone_from(&script.parse_issue);
        }
        let file = script.rel.as_str();
        scripts.push(script);
        let class = if let Some((name, line)) = &script.global_class_name {
            globals.insert(name.as_str(), (file, name.as_str(), *line));
            (name.as_str(), *line)
        } else {
            (
                Path::new(file)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(file),
                1,
            )
        };
        primary.insert(file, class);
        for d in &script.defs {
            file_defs.insert((file, d.symbol.as_str()), d);
            if d.kind == "func"
                && let Some(owner) = d.owner_class.as_deref()
            {
                methods
                    .entry((file, owner))
                    .or_default()
                    .insert(d.bare_name.as_str(), d);
            }
            if !script.is_test {
                graph.export(file, &d.symbol, &d.kind, &d.signature, d.line);
            }
        }
    }

    let file_site = |file: &'a str, fallback: &'a str| {
        let (symbol, line) = primary.get(file).copied().unwrap_or((fallback, 1));
        (file, symbol, line)
    };
    let resolve_type =
        |from: &str, raw: &'a str, aliases: &HashMap<&str, &'a str>| -> Option<Site<'a>> {
            if raw.contains('/') || raw.ends_with(".gd") || raw.ends_with(".tscn") {
                let file = path_for(from, raw)?;
                return Some(file_site(file, file));
            }
            if let Some(&file) = aliases.get(raw) {
                return Some(file_site(file, file));
            }
            if let Some(&site) = globals.get(raw) {
                return Some(site);
            }
            let project = nearest_project_dir(from, &projects);
            let file = autoloads.get(project)?.get(raw)?;
            Some(file_site(file, raw))
        };

    // Resolve imports and inheritance before any calls, including forward references.
    let mut bases = HashMap::new();
    let mut script_aliases = Vec::with_capacity(scripts.len());
    for script in &scripts {
        let file = script.rel.as_str();
        let mut aliases = HashMap::new();
        for p in &script.preloads {
            let Some(target) = path_for(file, &p.raw_path) else {
                continue;
            };
            if let Some(alias) = p.alias.as_deref() {
                aliases.insert(alias, target);
            }
            graph.link(
                (file, p.alias.as_deref().unwrap_or(primary[file].0), p.line),
                file_site(target, target),
                EdgeKind::Imports,
                EdgeSource::SyntaxInferred,
                format!("gd_preload:{}", p.raw_path),
            );
        }
        for class in &script.classes {
            let Some(raw) = class.extends_ref.as_deref() else {
                continue;
            };
            let base = file_defs
                .get(&(file, raw))
                .filter(|d| d.kind == "class" && d.symbol != class.name)
                .map(|d| d.site())
                .or_else(|| resolve_type(file, raw, &aliases));
            let Some((parent_file, parent, line)) = base else {
                continue;
            };
            let key = (file, class.name.as_str());
            bases.insert(key, (parent_file, parent));
            graph.link(
                (&class.file, &class.name, class.line),
                (parent_file, parent, line),
                EdgeKind::ImplementsTrait,
                EdgeSource::DynamicCandidate,
                format!("gd_extends:{}->{parent}", class.name),
            );
            if let (Some(children), Some(parents)) =
                (methods.get(&key), methods.get(&(parent_file, parent)))
            {
                for (name, child) in children {
                    if let Some(overridden) = parents.get(name) {
                        graph.link(
                            child.site(),
                            overridden.site(),
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!("gd_override:{}->{}", child.symbol, overridden.symbol),
                        );
                    }
                }
            }
        }
        script_aliases.push(aliases);
    }

    let top_level = |file: &str, name: &str| {
        file_defs
            .get(&(file, name))
            .copied()
            .filter(|d| d.kind == "func")
    };
    let own_method =
        |file: &str, class: &str, name: &str| methods.get(&(file, class))?.get(name).copied();
    let method_in_file = |file: &str, class: &str, name: &str| {
        own_method(file, class, name).or_else(|| top_level(file, name))
    };
    let sites = scripts.iter().map(|script| script.calls.len()).sum();
    let mut inherited = cached_lookup(sites, |(file, class, name)| {
        let mut next = bases.get(&(file, class));
        let mut seen = HashSet::new();
        while let Some(&(path, owner)) = next {
            if !seen.insert((path, owner)) {
                break;
            }
            if let Some(method) = method_in_file(path, owner, name) {
                return Some((owner, method));
            }
            next = bases.get(&(path, owner));
        }
        None
    });
    for (script, aliases) in scripts.into_iter().zip(script_aliases) {
        let file = script.rel.as_str();
        for call in &script.calls {
            let name = call.method.as_str();
            let class = call.enclosing_class.as_deref().unwrap_or(primary[file].0);
            let resolved = match call.receiver.as_deref() {
                Some("super") => inherited((file, class, name)).map(|(owner, method)| {
                    (method.site(), format!("gd_super_call:{owner}.{name}"))
                }),
                None | Some("self") => {
                    let local = |d: &GdDef| format!("gd_local_call:{}", d.symbol);
                    if let Some(d) = own_method(file, class, name) {
                        Some((d.site(), local(d)))
                    } else if let Some((owner, d)) = inherited((file, class, name)) {
                        Some((d.site(), format!("gd_inherited_call:{owner}.{name}")))
                    } else if call.receiver.is_none() {
                        top_level(file, name).map(|d| (d.site(), local(d)))
                    } else {
                        None
                    }
                }
                Some(receiver) => {
                    let target = call
                        .local_type
                        .as_deref()
                        .and_then(|ty| resolve_type(file, ty, &aliases))
                        .or_else(|| resolve_type(file, receiver, &aliases));
                    let Some((path, ty, line)) = target else {
                        continue;
                    };
                    if let Some((owner, method)) = method_in_file(path, ty, name)
                        .map(|m| (ty, m))
                        .or_else(|| inherited((path, ty, name)))
                    {
                        Some((method.site(), format!("gd_method_call:{owner}.{name}")))
                    } else if matches!(name, "new" | "instantiate") {
                        Some(((path, ty, line), format!("gd_instantiate:{ty}.{name}")))
                    } else {
                        None
                    }
                }
            };
            if let Some((target, detail)) = resolved {
                graph.link(
                    (file, &call.from_symbol, call.line),
                    target,
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    detail,
                );
            }
        }
    }
    for scene in scenes {
        let scene_sym = Path::new(&scene.rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&scene.rel);
        for script in &scene.scripts {
            if let Some(file) = path_for(&scene.rel, &script.raw_path) {
                graph.link(
                    (&scene.rel, scene_sym, script.line),
                    file_site(file, file),
                    EdgeKind::References,
                    EdgeSource::SyntaxInferred,
                    format!("tscn_script:{}", script.raw_path),
                );
            }
        }
        for conn in &scene.connections {
            let Some(file) = conn
                .to_script_raw
                .as_deref()
                .and_then(|raw| path_for(&scene.rel, raw))
            else {
                continue;
            };
            let (_, class, line) = file_site(file, file);
            let target = method_in_file(file, class, &conn.method)
                .map_or((file, conn.method.as_str(), line), GdDef::site);
            graph.link(
                (&scene.rel, scene_sym, conn.line),
                target,
                EdgeKind::Calls,
                EdgeSource::DynamicCandidate,
                format!("tscn_signal:{}->{}", conn.signal, conn.method),
            );
        }
    }

    graph
        .edges
        .retain(|e| e.from_file != e.to_file || e.from_symbol != e.to_symbol);
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::impact::{ImpactInput, analyze_impact};
    use crate::search::execute_explore;
    use crate::slice::backward_slice;
    use crate::test_project::write_file;
    use olem_proto::{ExploreQuery, ExploreRequest, ExploreResultItem, SemanticEdge};
    use std::fs;

    #[test]
    fn inherited_calls_cross_long_chains_without_following_cycles_forever() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("base.gd"), "class_name Root\nfunc ping(): pass\n").unwrap();
        let mut owner = String::from("Root");
        for i in 0..10 {
            let code = format!("extends {owner}\nclass_name Level{i}\n");
            fs::write(root.join(format!("level{i}.gd")), code).unwrap();
            owner = format!("Level{i}");
        }
        write_file(
            root.join("caller.gd"),
            "extends Level9\nfunc start():\n    super.ping()\n",
        );
        write_file(
            root.join("left.gd"),
            "extends Right\nclass_name Left\nfunc broken():\n    absent()\n",
        );
        write_file(root.join("right.gd"), "extends Left\nclass_name Right\n");
        let index = index_gdscript_worktree(root, "deep").unwrap();
        let calls: Vec<_> = index
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Calls)
            .map(|edge| {
                (
                    edge.from_file.as_str(),
                    edge.to_file.as_str(),
                    edge.to_symbol.as_str(),
                )
            })
            .collect();
        assert_eq!(calls, [("caller.gd", "base.gd", "ping")]);
    }

    #[test]
    fn gdscript_semantic_graph_autoload_extends_preload_and_tscn_signals_work() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write_file(
            root.join("project.godot"),
            "[application]\nconfig/name=\"Demo\"\n\n[autoload]\nEvents=\"*res://autoload/events.gd\"\n",
        );
        write_file(root.join("addons/gut/gut_cmdln.gd"), "extends SceneTree\n");
        write_file(
            root.join("autoload/events.gd"),
            "extends Node\n\nfunc emit_score(points: int) -> void:\n\tpass\n",
        );
        write_file(
            root.join("items/weapon.gd"),
            "class_name Weapon\nextends RefCounted\n\nfunc fire(power: int) -> int:\n\treturn power * 2\n",
        );
        write_file(
            root.join("actors/base_actor.gd"),
            "class_name BaseActor\nextends Node2D\n\nfunc take_damage(amount: int) -> void:\n\tpass\n\nfunc heal(amount: int) -> void:\n\tpass\n",
        );
        write_file(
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
        );
        write_file(
            root.join("ui/menu.gd"),
            "extends Control\n\nfunc _on_start_pressed() -> void:\n\tEvents.emit_score(1)\n",
        );
        write_file(
            root.join("ui/menu.tscn"),
            r#"[gd_scene load_steps=2 format=3]

[ext_resource type="Script" path="res://ui/menu.gd" id="1_menu"]

[node name="Menu" type="Control"]
script = ExtResource("1_menu")

[node name="StartBtn" type="Button" parent="."]

[connection signal="pressed" from="StartBtn" to="." method="_on_start_pressed"]
"#,
        );
        write_file(
            root.join("test/test_player.gd"),
            "extends Node\n\nfunc test_fire() -> void:\n\tvar w := Weapon.new()\n\tw.fire(5)\n",
        );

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
            impact
                .affected_tests
                .contains(&"test/test_player.gd".to_string()),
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
        assert!(
            has_match,
            "expected AST match in {:?}",
            explore_resp.results
        );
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
        assert!(
            kept_lines.contains(&3),
            "should include function signature: {kept_lines:?}"
        );
        assert!(
            kept_lines.contains(&4),
            "should include `var bonus := 5`: {kept_lines:?}"
        );
        assert!(
            !kept_lines.contains(&5),
            "must exclude `var unrelated := 999`: {kept_lines:?}"
        );
        assert!(
            kept_lines.contains(&6),
            "should include `var total`: {kept_lines:?}"
        );
        assert!(
            kept_lines.contains(&7),
            "should include `if total > 12`: {kept_lines:?}"
        );
        assert!(
            kept_lines.contains(&8),
            "should include `total += 3`: {kept_lines:?}"
        );
        assert!(
            kept_lines.contains(&9),
            "should include target `return total`: {kept_lines:?}"
        );
    }

    #[test]
    fn gdscript_same_script_and_self_calls_populate_semantic_impact_chain() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("project.godot"),
            "[application]\nconfig/name=\"LocalCalls\"\n",
        );
        write_file(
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
        );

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
            all_sem_edges.iter().any(|e| e.from_symbol == "caller"
                && e.to_symbol == "helper"
                && e.from_file == "combat.gd"),
            "expected semantic 1-hop caller edge caller -> helper, got edges={all_sem_edges:?}"
        );
        assert!(
            all_sem_edges.iter().any(|e| e.from_symbol == "entry"
                && e.to_symbol == "caller"
                && e.from_file == "combat.gd"),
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
