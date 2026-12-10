use anyhow::Result;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge, SemanticIndexSnapshot,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::outline::extract_go_receiver_type;
use crate::semantic_common::{
    StampLookupMode, dedup_edges, dedup_exports, first_line_header, get_or_compute_lang_stamps,
    load_matching_sources, make_export_sig,
};

pub const GO_SEMANTIC_ANALYZER_VERSION: &str = "go-sem-v1";
const MAX_DYNAMIC_IMPLS_PER_IFACE: usize = 32;

fn is_go_source(rel: &str) -> bool {
    rel.ends_with(".go")
}

fn is_go_config(rel: &str) -> bool {
    rel == "go.mod"
        || rel.ends_with("/go.mod")
        || rel == "go.work"
        || rel.ends_with("/go.work")
}

pub fn compute_go_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            GO_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_go_source,
            is_go_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone)]
struct GoImport {
    alias: Option<String>, // Some(".") for dot import, Some("_") for blank, None for default
    path: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct GoDecl {
    file: String,
    symbol: String, // `Func` or `Recv::Method` or `TypeName`
    bare_name: String,
    receiver: Option<String>,
    kind: String, // "func" | "method" | "struct" | "interface" | "type"
    line: usize,
    signature: String,
    /// Return type hint `(pkg_alias, type_name)` for constructor/factory inference (`NewServer() *Server`).
    return_type: Option<(String, String)>,
}

#[derive(Debug, Clone)]
struct GoCallSite {
    from_symbol: String,
    line: usize,
    /// Segmented call target: `["helper"]`, `["pkg", "Func"]`, `["s", "repo", "Save"]`.
    segments: Vec<String>,
    /// Local typed bindings visible in the enclosing function: var_name -> `(pkg_alias_or_empty, type_name)`.
    local_types: HashMap<String, (String, String)>,
    /// Local factory-call initializers: var_name -> `(pkg_alias_or_empty, fn_name)`.
    local_ctors: HashMap<String, (String, String)>,
}

#[derive(Debug, Clone)]
struct ParsedGoFile {
    rel: String,
    pkg_dir: String,
    pkg_name: String,
    is_test: bool,
    imports: Vec<GoImport>,
    decls: Vec<GoDecl>,
    struct_fields: HashMap<String, HashMap<String, (String, String)>>,
    interfaces: HashMap<String, (usize, HashSet<String>)>,
    calls: Vec<GoCallSite>,
}

fn rel_parent_dir(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn unquote_go_string(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn extract_go_type_ref(node: Node<'_>, source: &str) -> Option<(String, String)> {
    match node.kind() {
        "type_identifier" => {
            let t = source[node.byte_range()].trim();
            (!t.is_empty()).then(|| (String::new(), t.to_string()))
        }
        "qualified_type" => {
            let pkg = node
                .child_by_field_name("package")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            let name = node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            (!name.is_empty()).then_some((pkg, name))
        }
        "pointer_type" | "slice_type" | "array_type" | "parenthesized_type" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .find_map(|ch| extract_go_type_ref(ch, source))
        }
        "generic_type" => node
            .child_by_field_name("type")
            .and_then(|t| extract_go_type_ref(t, source)),
        _ => None,
    }
}

fn extract_go_return_type(node: Node<'_>, source: &str) -> Option<(String, String)> {
    let res = node.child_by_field_name("result")?;
    if res.kind() == "parameter_list" {
        let mut c = res.walk();
        for ch in res.named_children(&mut c) {
            if ch.kind() == "parameter_declaration"
                && let Some(ty) = ch.child_by_field_name("type")
                && let Some(tr) = extract_go_type_ref(ty, source)
                && tr.1 != "error"
            {
                return Some(tr);
            }
        }
        None
    } else {
        extract_go_type_ref(res, source).filter(|(_, t)| t != "error")
    }
}

fn collect_go_params_types(
    params_node: Node<'_>,
    source: &str,
    out: &mut HashMap<String, (String, String)>,
) {
    let mut c = params_node.walk();
    for ch in params_node.named_children(&mut c) {
        if !matches!(
            ch.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        ) {
            continue;
        }
        let Some(ty_node) = ch.child_by_field_name("type") else {
            continue;
        };
        let Some(ty_ref) = extract_go_type_ref(ty_node, source) else {
            continue;
        };
        let mut pc = ch.walk();
        for sub in ch.named_children(&mut pc) {
            if sub.kind() == "identifier" {
                let name = source[sub.byte_range()].trim();
                if !name.is_empty() && name != "_" {
                    out.insert(name.to_string(), ty_ref.clone());
                }
            }
        }
    }
}

fn split_selector_chain(node: Node<'_>, source: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = node;
    for _ in 0..6 {
        match cur.kind() {
            "identifier" | "field_identifier" | "package_identifier" => {
                let s = source[cur.byte_range()].trim();
                if !s.is_empty() {
                    parts.push(s.to_string());
                }
                break;
            }
            "selector_expression" => {
                if let Some(field) = cur.child_by_field_name("field") {
                    let s = source[field.byte_range()].trim();
                    if !s.is_empty() {
                        parts.push(s.to_string());
                    }
                }
                if let Some(operand) = cur.child_by_field_name("operand") {
                    cur = operand;
                } else {
                    break;
                }
            }
            "parenthesized_expression" => {
                if let Some(inner) = cur.named_child(0) {
                    cur = inner;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    parts.reverse();
    parts
}

type GoTypeOrCtor = (Option<(String, String)>, Option<(String, String)>);

fn infer_rhs_type_or_ctor(rhs: Node<'_>, source: &str) -> GoTypeOrCtor {
    match rhs.kind() {
        "unary_expression" => {
            if let Some(op) = rhs.child_by_field_name("operand") {
                return infer_rhs_type_or_ctor(op, source);
            }
            (None, None)
        }
        "composite_literal" => {
            let ty = rhs
                .child_by_field_name("type")
                .and_then(|t| extract_go_type_ref(t, source));
            (ty, None)
        }
        "call_expression" => {
            if let Some(func) = rhs.child_by_field_name("function") {
                let segs = split_selector_chain(func, source);
                if segs.len() == 1 {
                    if segs[0] == "new"
                        && let Some(args) = rhs.child_by_field_name("arguments")
                        && let Some(arg0) = args.named_child(0)
                    {
                        return (extract_go_type_ref(arg0, source), None);
                    }
                    return (None, Some((String::new(), segs[0].clone())));
                } else if segs.len() == 2 {
                    return (None, Some((segs[0].clone(), segs[1].clone())));
                }
            }
            (None, None)
        }
        _ => (None, None),
    }
}

fn walk_go_body_calls(
    node: Node<'_>,
    source: &str,
    from_symbol: &str,
    local_types: &mut HashMap<String, (String, String)>,
    local_ctors: &mut HashMap<String, (String, String)>,
    calls: &mut Vec<GoCallSite>,
) {
    match node.kind() {
        "short_var_declaration" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let mut lc = left.walk();
                let lhs_names: Vec<String> = left
                    .named_children(&mut lc)
                    .filter(|n| n.kind() == "identifier")
                    .map(|n| source[n.byte_range()].trim().to_string())
                    .collect();
                let mut rc = right.walk();
                let rhs_nodes: Vec<Node<'_>> = right.named_children(&mut rc).collect();
                if rhs_nodes.len() == 1 && !lhs_names.is_empty() {
                    let (ty_opt, ctor_opt) = infer_rhs_type_or_ctor(rhs_nodes[0], source);
                    let first = &lhs_names[0];
                    if first != "_" {
                        if let Some(ty) = ty_opt {
                            local_types.insert(first.clone(), ty);
                        } else if let Some(ctor) = ctor_opt {
                            local_ctors.insert(first.clone(), ctor);
                        }
                    }
                } else {
                    for (name, rnode) in lhs_names.iter().zip(rhs_nodes.iter()) {
                        if name == "_" {
                            continue;
                        }
                        let (ty_opt, ctor_opt) = infer_rhs_type_or_ctor(*rnode, source);
                        if let Some(ty) = ty_opt {
                            local_types.insert(name.clone(), ty);
                        } else if let Some(ctor) = ctor_opt {
                            local_ctors.insert(name.clone(), ctor);
                        }
                    }
                }
            }
        }
        "var_spec" => {
            if let Some(ty_node) = node.child_by_field_name("type")
                && let Some(ty_ref) = extract_go_type_ref(ty_node, source)
            {
                let mut vc = node.walk();
                for ch in node.named_children(&mut vc) {
                    if ch.kind() == "identifier" {
                        let name = source[ch.byte_range()].trim();
                        if !name.is_empty() && name != "_" {
                            local_types.insert(name.to_string(), ty_ref.clone());
                        }
                    }
                }
            } else if let Some(val_node) = node.child_by_field_name("value") {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim().to_string())
                    .unwrap_or_default();
                if !name.is_empty() && name != "_" {
                    let rhs = if val_node.kind() == "expression_list" {
                        val_node.named_child(0)
                    } else {
                        Some(val_node)
                    };
                    if let Some(r) = rhs {
                        let (ty_opt, ctor_opt) = infer_rhs_type_or_ctor(r, source);
                        if let Some(ty) = ty_opt {
                            local_types.insert(name, ty);
                        } else if let Some(ctor) = ctor_opt {
                            local_ctors.insert(name, ctor);
                        }
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let segs = split_selector_chain(func, source);
                if !segs.is_empty() {
                    calls.push(GoCallSite {
                        from_symbol: from_symbol.to_string(),
                        line: node.start_position().row + 1,
                        segments: segs,
                        local_types: local_types.clone(),
                        local_ctors: local_ctors.clone(),
                    });
                }
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_go_body_calls(ch, source, from_symbol, local_types, local_ctors, calls);
    }
}

fn parse_go_file(rel: &str, source: &str) -> ParsedGoFile {
    let mut parsed = ParsedGoFile {
        rel: rel.to_string(),
        pkg_dir: rel_parent_dir(rel),
        pkg_name: String::new(),
        is_test: rel.ends_with("_test.go"),
        imports: Vec::new(),
        decls: Vec::new(),
        struct_fields: HashMap::new(),
        interfaces: HashMap::new(),
        calls: Vec::new(),
    };

    let Some(tree) = parse_tree(GrammarId::Go, source) else {
        return parsed;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();

    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "package_clause" => {
                let mut pc = child.walk();
                for sub in child.named_children(&mut pc) {
                    if sub.kind() == "package_identifier" {
                        parsed.pkg_name = source[sub.byte_range()].trim().to_string();
                        break;
                    }
                }
            }
            "import_declaration" => {
                let mut stack = vec![child];
                while let Some(n) = stack.pop() {
                    if n.kind() == "import_spec" {
                        let path = n
                            .child_by_field_name("path")
                            .map(|p| unquote_go_string(&source[p.byte_range()]))
                            .unwrap_or_default();
                        if !path.is_empty() {
                            let alias = n
                                .child_by_field_name("name")
                                .map(|a| source[a.byte_range()].trim().to_string())
                                .filter(|s| !s.is_empty());
                            parsed.imports.push(GoImport {
                                alias,
                                path,
                                line: n.start_position().row + 1,
                            });
                        }
                    } else {
                        let mut ic = n.walk();
                        for ch in n.named_children(&mut ic) {
                            stack.push(ch);
                        }
                    }
                }
            }
            "type_declaration" => {
                let mut tc = child.walk();
                for spec in child.named_children(&mut tc) {
                    if spec.kind() != "type_spec" {
                        continue;
                    }
                    let Some(name_n) = spec.child_by_field_name("name") else {
                        continue;
                    };
                    let name = source[name_n.byte_range()].trim().to_string();
                    if name.is_empty() {
                        continue;
                    }
                    let line = spec.start_position().row + 1;
                    let sig = first_line_header(spec, source);
                    let mut kind = "type".to_string();

                    if let Some(ty_n) = spec.child_by_field_name("type") {
                        match ty_n.kind() {
                            "struct_type" => {
                                kind = "struct".to_string();
                                let mut fields = HashMap::new();
                                let mut stack = vec![ty_n];
                                while let Some(sn) = stack.pop() {
                                    if sn.kind() == "field_declaration" {
                                        if let Some(ft) = sn.child_by_field_name("type")
                                            && let Some(ty_ref) = extract_go_type_ref(ft, source)
                                        {
                                            let mut found_name = false;
                                            let mut fc = sn.walk();
                                            for sub in sn.named_children(&mut fc) {
                                                if sub.kind() == "field_identifier" {
                                                    let fname = source[sub.byte_range()].trim();
                                                    if !fname.is_empty() {
                                                        fields
                                                            .insert(fname.to_string(), ty_ref.clone());
                                                        found_name = true;
                                                    }
                                                }
                                            }
                                            if !found_name {
                                                // Embedded struct field: `Server` is accessible as `.Server`
                                                fields.insert(ty_ref.1.clone(), ty_ref);
                                            }
                                        }
                                    } else {
                                        let mut sc = sn.walk();
                                        for ch in sn.named_children(&mut sc) {
                                            stack.push(ch);
                                        }
                                    }
                                }
                                parsed.struct_fields.insert(name.clone(), fields);
                            }
                            "interface_type" => {
                                kind = "interface".to_string();
                                let mut methods = HashSet::new();
                                let mut stack = vec![ty_n];
                                while let Some(in_n) = stack.pop() {
                                    if matches!(in_n.kind(), "method_elem" | "method_spec") {
                                        if let Some(mn) = in_n
                                            .child_by_field_name("name")
                                            .or_else(|| {
                                                let mut mc = in_n.walk();
                                                in_n.named_children(&mut mc)
                                                    .find(|c| c.kind() == "field_identifier")
                                            })
                                        {
                                            let mname = source[mn.byte_range()].trim();
                                            if !mname.is_empty() {
                                                methods.insert(mname.to_string());
                                            }
                                        }
                                    } else {
                                        let mut ic = in_n.walk();
                                        for ch in in_n.named_children(&mut ic) {
                                            stack.push(ch);
                                        }
                                    }
                                }
                                if !methods.is_empty() {
                                    parsed.interfaces.insert(name.clone(), (line, methods));
                                }
                            }
                            _ => {}
                        }
                    }

                    parsed.decls.push(GoDecl {
                        file: rel.to_string(),
                        symbol: name.clone(),
                        bare_name: name,
                        receiver: None,
                        kind,
                        line,
                        signature: sig,
                        return_type: None,
                    });
                }
            }
            "function_declaration" => {
                let Some(name_n) = child.child_by_field_name("name") else {
                    continue;
                };
                let name = source[name_n.byte_range()].trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let ret = extract_go_return_type(child, source);
                parsed.decls.push(GoDecl {
                    file: rel.to_string(),
                    symbol: name.clone(),
                    bare_name: name.clone(),
                    receiver: None,
                    kind: "func".to_string(),
                    line: child.start_position().row + 1,
                    signature: first_line_header(child, source),
                    return_type: ret,
                });
                let mut local_types = HashMap::new();
                let mut local_ctors = HashMap::new();
                if let Some(params) = child.child_by_field_name("parameters") {
                    collect_go_params_types(params, source, &mut local_types);
                }
                if let Some(body) = child.child_by_field_name("body") {
                    walk_go_body_calls(
                        body,
                        source,
                        &name,
                        &mut local_types,
                        &mut local_ctors,
                        &mut parsed.calls,
                    );
                }
            }
            "method_declaration" => {
                let Some(name_n) = child.child_by_field_name("name") else {
                    continue;
                };
                let name = source[name_n.byte_range()].trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let recv = extract_go_receiver_type(child, source);
                let symbol = match &recv {
                    Some(r) => format!("{r}::{name}"),
                    None => name.clone(),
                };
                let ret = extract_go_return_type(child, source);
                parsed.decls.push(GoDecl {
                    file: rel.to_string(),
                    symbol: symbol.clone(),
                    bare_name: name,
                    receiver: recv,
                    kind: "method".to_string(),
                    line: child.start_position().row + 1,
                    signature: first_line_header(child, source),
                    return_type: ret,
                });
                let mut local_types = HashMap::new();
                let mut local_ctors = HashMap::new();
                if let Some(r_node) = child.child_by_field_name("receiver") {
                    collect_go_params_types(r_node, source, &mut local_types);
                }
                if let Some(params) = child.child_by_field_name("parameters") {
                    collect_go_params_types(params, source, &mut local_types);
                }
                if let Some(body) = child.child_by_field_name("body") {
                    walk_go_body_calls(
                        body,
                        source,
                        &symbol,
                        &mut local_types,
                        &mut local_ctors,
                        &mut parsed.calls,
                    );
                }
            }
            _ => {}
        }
    }

    parsed
}

fn parse_go_modules(canon_root: &Path, walked: &[crate::search::WalkedFileEntry]) -> Vec<(String, String)> {
    let mut mods: Vec<(String, String)> = Vec::new();
    for entry in walked {
        let rel = entry.rel_path.replace('\\', "/");
        if rel == "go.mod" || rel.ends_with("/go.mod") {
            let Ok(text) = std::fs::read_to_string(&entry.abs_path) else {
                continue;
            };
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("module ") {
                    let mod_path = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches('"')
                        .to_string();
                    if !mod_path.is_empty() {
                        mods.push((rel_parent_dir(&rel), mod_path));
                    }
                    break;
                }
            }
        }
    }
    // Check root `go.work` for additional local module dirs if not already seen.
    let go_work = canon_root.join("go.work");
    if let Ok(text) = std::fs::read_to_string(&go_work) {
        for line in text.lines() {
            let t = line.trim().trim_start_matches("use ").trim();
            if t.is_empty() || t.starts_with("//") || t == "(" || t == ")" || t.starts_with("go ") {
                continue;
            }
            let dir = t.trim_matches('"').trim_start_matches("./").trim_end_matches('/');
            let mod_file = canon_root.join(dir).join("go.mod");
            if let Ok(mtxt) = std::fs::read_to_string(&mod_file) {
                for ml in mtxt.lines() {
                    if let Some(rest) = ml.trim().strip_prefix("module ") {
                        let mp = rest
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_matches('"')
                            .to_string();
                        if !mp.is_empty() && !mods.iter().any(|(_, m)| m == &mp) {
                            mods.push((dir.to_string(), mp));
                        }
                        break;
                    }
                }
            }
        }
    }
    // Longest module path first for accurate nested module prefix resolution.
    mods.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    mods
}

fn resolve_go_import_dir(import_path: &str, mods: &[(String, String)], pkg_dirs: &HashSet<String>) -> Option<String> {
    for (mod_dir, mod_path) in mods {
        if import_path == mod_path {
            if pkg_dirs.contains(mod_dir) {
                return Some(mod_dir.clone());
            }
        } else if let Some(sub) = import_path.strip_prefix(mod_path)
            && let Some(sub) = sub.strip_prefix('/')
        {
            let target_dir = if mod_dir.is_empty() {
                sub.to_string()
            } else {
                format!("{mod_dir}/{sub}")
            };
            if pkg_dirs.contains(&target_dir) {
                return Some(target_dir);
            }
        }
    }
    None
}

pub fn index_go_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_go_worktree_inner(root, worktree_id))
}

fn index_go_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        GO_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_go_source,
        is_go_config,
    );

    let sources = load_matching_sources(&walked, is_go_source);
    if sources.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.to_string(),
            lang: "go".to_string(),
            config_hash,
            tree_stamp,
            edges: Vec::new(),
            exports: Vec::new(),
        });
    }

    let mods = parse_go_modules(&canon_root, &walked);
    let parsed_files: Vec<ParsedGoFile> = sources
        .par_iter()
        .map(|(rel, src)| parse_go_file(rel, src))
        .collect();

    // Build package directory indexes
    let mut pkg_dirs: HashSet<String> = HashSet::new();
    // pkg_dir -> declared package name (prefer non-test files)
    let mut pkg_dir_name: HashMap<String, String> = HashMap::new();
    // pkg_dir -> representative non-test file (for import edge target)
    let mut pkg_rep_file: HashMap<String, String> = HashMap::new();
    // (pkg_dir, bare_name) -> GoDecl (top-level funcs & types)
    let mut pkg_top_decls: HashMap<(String, String), &GoDecl> = HashMap::new();
    // (pkg_dir, recv_type, method_name) -> GoDecl
    let mut pkg_methods: HashMap<(String, String, String), &GoDecl> = HashMap::new();
    // (pkg_dir, struct_name) -> merged fields map
    let mut pkg_struct_fields: HashMap<(String, String), HashMap<String, (String, String)>> =
        HashMap::new();
    // (pkg_dir, type_name) -> set of method names defined on type
    let mut type_method_sets: HashMap<(String, String), HashMap<String, &GoDecl>> = HashMap::new();
    // (pkg_dir, iface_name) -> (file, line, method_names)
    let mut all_interfaces: Vec<(String, String, String, usize, HashSet<String>)> = Vec::new();
    // (pkg_dir, type_name) -> (file, line)
    let mut type_defs: HashMap<(String, String), (String, usize)> = HashMap::new();

    let mut exports: Vec<ExportedSymbolSig> = Vec::new();

    for pf in &parsed_files {
        pkg_dirs.insert(pf.pkg_dir.clone());
        if !pf.is_test {
            pkg_rep_file
                .entry(pf.pkg_dir.clone())
                .or_insert_with(|| pf.rel.clone());
            if !pf.pkg_name.is_empty() && !pf.pkg_name.ends_with("_test") {
                pkg_dir_name
                    .entry(pf.pkg_dir.clone())
                    .or_insert_with(|| pf.pkg_name.clone());
            }
        }
        for d in &pf.decls {
            if !pf.is_test {
                exports.push(make_export_sig(
                    &d.file,
                    &d.symbol,
                    &d.kind,
                    d.signature.clone(),
                    d.line,
                ));
            }
            if let Some(ref recv) = d.receiver {
                pkg_methods
                    .entry((pf.pkg_dir.clone(), recv.clone(), d.bare_name.clone()))
                    .or_insert(d);
                type_method_sets
                    .entry((pf.pkg_dir.clone(), recv.clone()))
                    .or_default()
                    .insert(d.bare_name.clone(), d);
            } else {
                if !pf.is_test || !pkg_top_decls.contains_key(&(pf.pkg_dir.clone(), d.bare_name.clone())) {
                    pkg_top_decls
                        .entry((pf.pkg_dir.clone(), d.bare_name.clone()))
                        .or_insert(d);
                }
                if matches!(d.kind.as_str(), "struct" | "interface" | "type") {
                    type_defs
                        .entry((pf.pkg_dir.clone(), d.bare_name.clone()))
                        .or_insert_with(|| (d.file.clone(), d.line));
                }
            }
        }
        for (sname, fields) in &pf.struct_fields {
            pkg_struct_fields
                .entry((pf.pkg_dir.clone(), sname.clone()))
                .or_default()
                .extend(fields.clone());
        }
        for (iname, (line, methods)) in &pf.interfaces {
            all_interfaces.push((
                pf.pkg_dir.clone(),
                pf.rel.clone(),
                iname.clone(),
                *line,
                methods.clone(),
            ));
        }
    }

    let mut edges: Vec<SemanticEdge> = Vec::new();

    // 1. Interface structural satisfaction (`DynamicCandidate`)
    for (iface_dir, iface_file, iface_name, iface_line, iface_methods) in &all_interfaces {
        let mut impl_count = 0usize;
        for ((t_dir, t_name), m_map) in &type_method_sets {
            if t_dir == iface_dir && t_name == iface_name {
                continue;
            }
            if !iface_methods.iter().all(|m| m_map.contains_key(m)) {
                continue;
            }
            impl_count += 1;
            if impl_count > MAX_DYNAMIC_IMPLS_PER_IFACE {
                break;
            }
            if let Some((t_file, t_line)) = type_defs.get(&(t_dir.clone(), t_name.clone())) {
                edges.push(SemanticEdge {
                    from_file: t_file.clone(),
                    from_symbol: t_name.clone(),
                    from_line: *t_line,
                    to_file: iface_file.clone(),
                    to_symbol: iface_name.clone(),
                    to_line: *iface_line,
                    kind: EdgeKind::ImplementsTrait,
                    source: EdgeSource::DynamicCandidate,
                    detail: format!("go_iface_impl:{t_name}->{iface_name}"),
                });
            }
            for m in iface_methods {
                if let Some(md) = m_map.get(m) {
                    edges.push(SemanticEdge {
                        from_file: md.file.clone(),
                        from_symbol: md.symbol.clone(),
                        from_line: md.line,
                        to_file: iface_file.clone(),
                        to_symbol: format!("{iface_name}::{m}"),
                        to_line: *iface_line,
                        kind: EdgeKind::ImplementsTrait,
                        source: EdgeSource::DynamicCandidate,
                        detail: format!("go_iface_method:{}->{iface_name}::{m}", md.symbol),
                    });
                }
            }
        }
    }

    // 2. Per-file imports and calls
    for pf in &parsed_files {
        // alias -> target pkg_dir
        let mut import_map: HashMap<String, String> = HashMap::new();
        let mut dot_imports: Vec<String> = Vec::new();

        for imp in &pf.imports {
            let Some(target_dir) = resolve_go_import_dir(&imp.path, &mods, &pkg_dirs) else {
                continue;
            };
            if let Some(rep) = pkg_rep_file.get(&target_dir) {
                edges.push(SemanticEdge {
                    from_file: pf.rel.clone(),
                    from_symbol: "<module>".to_string(),
                    from_line: imp.line,
                    to_file: rep.clone(),
                    to_symbol: "*".to_string(),
                    to_line: 1,
                    kind: EdgeKind::Imports,
                    source: EdgeSource::SyntaxInferred,
                    detail: format!("go_import:{}", imp.path),
                });
            }
            match imp.alias.as_deref() {
                Some("_") => {}
                Some(".") => dot_imports.push(target_dir),
                Some(a) => {
                    import_map.insert(a.to_string(), target_dir);
                }
                None => {
                    let default_alias = pkg_dir_name
                        .get(&target_dir)
                        .cloned()
                        .unwrap_or_else(|| {
                            imp.path
                                .rsplit('/')
                                .next()
                                .unwrap_or(&imp.path)
                                .to_string()
                        });
                    import_map.insert(default_alias, target_dir);
                }
            }
        }

        let resolve_var_type = |var: &str, call: &GoCallSite| -> Option<(String, String)> {
            if let Some((pkg_a, ty_name)) = call.local_types.get(var) {
                let target_dir = if pkg_a.is_empty() {
                    pf.pkg_dir.clone()
                } else {
                    import_map.get(pkg_a).cloned()?
                };
                return Some((target_dir, ty_name.clone()));
            }
            if let Some((pkg_a, fn_name)) = call.local_ctors.get(var) {
                let fn_dir = if pkg_a.is_empty() {
                    pf.pkg_dir.clone()
                } else {
                    import_map.get(pkg_a).cloned()?
                };
                if let Some(fn_decl) = pkg_top_decls.get(&(fn_dir.clone(), fn_name.clone()))
                    && let Some((ret_pkg, ret_ty)) = &fn_decl.return_type
                {
                    let ret_dir = if ret_pkg.is_empty() {
                        fn_dir
                    } else {
                        import_map.get(ret_pkg).cloned().unwrap_or(fn_dir)
                    };
                    return Some((ret_dir, ret_ty.clone()));
                }
            }
            None
        };

        for call in &pf.calls {
            match call.segments.as_slice() {
                [bare] => {
                    // Same-package function call or dot-imported function call
                    let target = pkg_top_decls
                        .get(&(pf.pkg_dir.clone(), bare.clone()))
                        .copied()
                        .or_else(|| {
                            dot_imports
                                .iter()
                                .find_map(|d| pkg_top_decls.get(&(d.clone(), bare.clone())).copied())
                        });
                    if let Some(td) = target
                        && !(td.file == pf.rel && td.symbol == call.from_symbol)
                    {
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: td.file.clone(),
                            to_symbol: td.symbol.clone(),
                            to_line: td.line,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("go_call:{bare}"),
                        });
                    }
                }
                [lhs, rhs] => {
                    // Case A: Package-qualified call `pkg.Func(...)`
                    if let Some(target_dir) = import_map.get(lhs)
                        && let Some(td) = pkg_top_decls.get(&(target_dir.clone(), rhs.clone()))
                    {
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: td.file.clone(),
                            to_symbol: td.symbol.clone(),
                            to_line: td.line,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("go_pkg_call:{lhs}.{rhs}"),
                        });
                        continue;
                    }
                    // Case B: Method call on typed local variable/receiver/param `s.Method(...)`
                    if let Some((ty_dir, ty_name)) = resolve_var_type(lhs, call) {
                        if let Some(md) =
                            pkg_methods.get(&(ty_dir.clone(), ty_name.clone(), rhs.clone()))
                        {
                            if !(md.file == pf.rel && md.symbol == call.from_symbol) {
                                edges.push(SemanticEdge {
                                    from_file: pf.rel.clone(),
                                    from_symbol: call.from_symbol.clone(),
                                    from_line: call.line,
                                    to_file: md.file.clone(),
                                    to_symbol: md.symbol.clone(),
                                    to_line: md.line,
                                    kind: EdgeKind::Calls,
                                    source: EdgeSource::SyntaxInferred,
                                    detail: format!("go_method_call:{ty_name}.{rhs}"),
                                });
                            }
                            continue;
                        }
                        // Interface method call on typed interface variable `repo.Save(...)`
                        if let Some((_, ifile, iname, iline, imethods)) = all_interfaces
                            .iter()
                            .find(|(d, _, n, _, _)| d == &ty_dir && n == &ty_name)
                            && imethods.contains(rhs)
                        {
                            edges.push(SemanticEdge {
                                from_file: pf.rel.clone(),
                                from_symbol: call.from_symbol.clone(),
                                from_line: call.line,
                                to_file: ifile.clone(),
                                to_symbol: format!("{iname}::{rhs}"),
                                to_line: *iline,
                                kind: EdgeKind::Calls,
                                source: EdgeSource::SyntaxInferred,
                                detail: format!("go_iface_call:{iname}.{rhs}"),
                            });
                            continue;
                        }
                    }
                }
                [recv, field, method] => {
                    // `s.repo.Save(...)`: resolve receiver struct -> field type -> method
                    if let Some((ty_dir, ty_name)) = resolve_var_type(recv, call)
                        && let Some(fields) = pkg_struct_fields.get(&(ty_dir.clone(), ty_name))
                        && let Some((f_pkg, f_ty)) = fields.get(field)
                    {
                        let f_dir = if f_pkg.is_empty() {
                            ty_dir
                        } else {
                            import_map
                                .get(f_pkg)
                                .cloned()
                                .unwrap_or_else(|| ty_dir.clone())
                        };
                        if let Some(md) = pkg_methods.get(&(f_dir.clone(), f_ty.clone(), method.clone())) {
                            edges.push(SemanticEdge {
                                from_file: pf.rel.clone(),
                                from_symbol: call.from_symbol.clone(),
                                from_line: call.line,
                                to_file: md.file.clone(),
                                to_symbol: md.symbol.clone(),
                                to_line: md.line,
                                kind: EdgeKind::Calls,
                                source: EdgeSource::SyntaxInferred,
                                detail: format!("go_field_method:{f_ty}.{method}"),
                            });
                        } else if let Some((_, ifile, iname, iline, imethods)) = all_interfaces
                            .iter()
                            .find(|(d, _, n, _, _)| d == &f_dir && n == f_ty)
                            && imethods.contains(method)
                        {
                            edges.push(SemanticEdge {
                                from_file: pf.rel.clone(),
                                from_symbol: call.from_symbol.clone(),
                                from_line: call.line,
                                to_file: ifile.clone(),
                                to_symbol: format!("{iname}::{method}"),
                                to_line: *iline,
                                kind: EdgeKind::Calls,
                                source: EdgeSource::SyntaxInferred,
                                detail: format!("go_field_iface_call:{iname}.{method}"),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "go".to_string(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn indexes_go_cross_package_same_package_receiver_and_interface_edges() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("go.mod"), "module example.com/shop\n\ngo 1.22\n").unwrap();
        fs::create_dir_all(root.join("internal/store")).unwrap();
        fs::create_dir_all(root.join("internal/order")).unwrap();

        fs::write(
            root.join("internal/store/repo.go"),
            r#"package store

type Repo interface {
    Save(id string) error
}

type PgRepo struct{}

func NewPgRepo() *PgRepo { return &PgRepo{} }

func (p *PgRepo) Save(id string) error { return nil }
"#,
        )
        .unwrap();

        fs::write(
            root.join("internal/order/helper.go"),
            r#"package order

func formatID(raw string) string { return "ord-" + raw }
"#,
        )
        .unwrap();

        fs::write(
            root.join("internal/order/service.go"),
            r#"package order

import "example.com/shop/internal/store"

type Service struct {
    repo *store.PgRepo
}

func Create(raw string) error {
    r := store.NewPgRepo()
    id := formatID(raw)
    return r.Save(id)
}

func (s *Service) Handle(raw string) error {
    return s.repo.Save(raw)
}
"#,
        )
        .unwrap();

        let snap = index_go_worktree(root, "wt-go").unwrap();
        assert_eq!(snap.lang, "go");
        // Cross-package constructor call
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "internal/order/service.go"
                && e.from_symbol == "Create"
                && e.to_file == "internal/store/repo.go"
                && e.to_symbol == "NewPgRepo"
                && e.source == EdgeSource::SyntaxInferred
        }), "{:#?}", snap.edges);
        // Same-package cross-file unexported helper call
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "internal/order/service.go"
                && e.to_file == "internal/order/helper.go"
                && e.to_symbol == "formatID"
        }), "{:#?}", snap.edges);
        // Local inferred receiver method call `r.Save(id)`
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "internal/order/service.go"
                && e.from_symbol == "Create"
                && e.to_file == "internal/store/repo.go"
                && e.to_symbol == "PgRepo::Save"
        }), "{:#?}", snap.edges);
        // Struct field receiver call `s.repo.Save(raw)`
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "internal/order/service.go"
                && e.from_symbol == "Service::Handle"
                && e.to_file == "internal/store/repo.go"
                && e.to_symbol == "PgRepo::Save"
        }), "{:#?}", snap.edges);
        // Structural interface satisfaction `PgRepo -> Repo` (`DynamicCandidate`)
        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "PgRepo::Save"
                && e.to_symbol == "Repo::Save"
                && e.kind == EdgeKind::ImplementsTrait
                && e.source == EdgeSource::DynamicCandidate
        }), "{:#?}", snap.edges);
    }
}
