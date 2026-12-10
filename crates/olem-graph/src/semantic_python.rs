use anyhow::Result;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge, SemanticIndexSnapshot,
};
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::Path;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    StampLookupMode, dedup_edges, dedup_exports, first_line_header, get_or_compute_lang_stamps,
    load_matching_sources, make_export_sig,
};

pub const PYTHON_SEMANTIC_ANALYZER_VERSION: &str = "py-sem-v1";

fn is_python_source(rel: &str) -> bool {
    rel.ends_with(".py") || rel.ends_with(".pyi")
}

fn is_python_config(rel: &str) -> bool {
    rel == "pyproject.toml"
        || rel == "setup.cfg"
        || rel == "setup.py"
        || rel.ends_with("/pyproject.toml")
}

pub fn compute_python_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            PYTHON_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_python_source,
            is_python_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone)]
enum PyImport {
    Module {
        module: String,
        alias: String,
        line: usize,
    },
    From {
        dots: usize,
        module: String, // may be empty for `from . import foo`
        imported: String,
        alias: String,
        line: usize,
    },
}

#[derive(Debug, Clone)]
struct PyDef {
    file: String,
    symbol: String, // `foo`, `Cls`, `Cls::method`
    bare_name: String,
    class_name: Option<String>,
    kind: String, // "function" | "class" | "method"
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
struct PyClassInfo {
    file: String,
    name: String,
    line: usize,
    bases: Vec<String>,
    /// `self.attr = Cls()` inferred from `__init__` or class annotations
    self_attr_types: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct PyCallSite {
    from_symbol: String,
    enclosing_class: Option<String>,
    line: usize,
    /// e.g. `["helper"]`, `["mod", "func"]`, `["self", "run"]`, `["self", "svc", "create"]`
    segments: Vec<String>,
    local_types: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct ParsedPyFile {
    rel: String,
    is_init: bool,
    is_test: bool,
    imports: Vec<PyImport>,
    defs: Vec<PyDef>,
    classes: Vec<PyClassInfo>,
    calls: Vec<PyCallSite>,
}

fn split_py_attr_chain(node: Node<'_>, source: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = node;
    for _ in 0..6 {
        match cur.kind() {
            "identifier" => {
                let s = source[cur.byte_range()].trim();
                if !s.is_empty() {
                    parts.push(s.to_string());
                }
                break;
            }
            "attribute" => {
                if let Some(attr) = cur.child_by_field_name("attribute") {
                    let s = source[attr.byte_range()].trim();
                    if !s.is_empty() {
                        parts.push(s.to_string());
                    }
                }
                if let Some(obj) = cur.child_by_field_name("object") {
                    cur = obj;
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

fn strip_py_type_annotation(raw: &str) -> Option<String> {
    let t = raw.trim().trim_matches('"').trim_matches('\'');
    let base = t
        .split('|')
        .map(str::trim)
        .find(|part| *part != "None" && !part.is_empty())
        .unwrap_or(t);
    let no_gen = base.split('[').next().unwrap_or(base).trim();
    if matches!(
        no_gen,
        "" | "str" | "int" | "float" | "bool" | "bytes" | "dict" | "list" | "set" | "tuple" | "Any" | "None"
    ) {
        return None;
    }
    Some(no_gen.to_string())
}

fn extract_py_params_types(params: Node<'_>, source: &str, out: &mut HashMap<String, String>) {
    let mut c = params.walk();
    for ch in params.named_children(&mut c) {
        match ch.kind() {
            "typed_parameter" => {
                let name = ch
                    .named_child(0)
                    .filter(|n| n.kind() == "identifier")
                    .map(|n| source[n.byte_range()].trim().to_string());
                let ty = ch
                    .child_by_field_name("type")
                    .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]));
                if let (Some(n), Some(t)) = (name, ty) {
                    out.insert(n, t);
                }
            }
            "typed_default_parameter" => {
                let name = ch
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim().to_string());
                let ty = ch
                    .child_by_field_name("type")
                    .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]));
                if let (Some(n), Some(t)) = (name, ty) {
                    out.insert(n, t);
                }
            }
            _ => {}
        }
    }
}

fn infer_py_ctor_type(rhs: Node<'_>, source: &str) -> Option<String> {
    if rhs.kind() == "call"
        && let Some(func) = rhs.child_by_field_name("function")
    {
        let segs = split_py_attr_chain(func, source);
        if let Some(last) = segs.last()
            && last.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return Some(segs.join("."));
        }
    }
    None
}

fn walk_py_body(
    node: Node<'_>,
    source: &str,
    from_symbol: &str,
    enclosing_class: Option<&str>,
    local_types: &mut HashMap<String, String>,
    self_attr_types: &mut HashMap<String, String>,
    calls: &mut Vec<PyCallSite>,
) {
    match node.kind() {
        "assignment" => {
            if let Some(left) = node.child_by_field_name("left") {
                let ty_from_annot = node
                    .child_by_field_name("type")
                    .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]));
                let ty_from_rhs = node
                    .child_by_field_name("right")
                    .and_then(|r| infer_py_ctor_type(r, source));
                if let Some(ty) = ty_from_annot.or(ty_from_rhs) {
                    let segs = split_py_attr_chain(left, source);
                    if segs.len() == 1 {
                        local_types.insert(segs[0].clone(), ty);
                    } else if segs.len() == 2 && segs[0] == "self" {
                        self_attr_types.insert(segs[1].clone(), ty);
                    }
                }
            }
        }
        "call" => {
            if let Some(func) = node.child_by_field_name("function") {
                let segs = split_py_attr_chain(func, source);
                if !segs.is_empty() {
                    calls.push(PyCallSite {
                        from_symbol: from_symbol.to_string(),
                        enclosing_class: enclosing_class.map(str::to_string),
                        line: node.start_position().row + 1,
                        segments: segs,
                        local_types: local_types.clone(),
                    });
                }
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if matches!(ch.kind(), "class_definition" | "function_definition") {
            continue;
        }
        walk_py_body(
            ch,
            source,
            from_symbol,
            enclosing_class,
            local_types,
            self_attr_types,
            calls,
        );
    }
}

fn unwrap_py_decorated(node: Node<'_>) -> Node<'_> {
    if node.kind() == "decorated_definition" {
        node.child_by_field_name("definition").unwrap_or(node)
    } else {
        node
    }
}

fn parse_py_file(rel: &str, source: &str) -> ParsedPyFile {
    let base = Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let mut parsed = ParsedPyFile {
        rel: rel.to_string(),
        is_init: base == "__init__.py" || base == "__init__.pyi",
        is_test: base.starts_with("test_")
            || base.ends_with("_test.py")
            || rel.starts_with("tests/")
            || rel.contains("/tests/"),
        imports: Vec::new(),
        defs: Vec::new(),
        classes: Vec::new(),
        calls: Vec::new(),
    };

    let Some(tree) = parse_tree(GrammarId::Python, source) else {
        return parsed;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();

    for raw_child in root.named_children(&mut cursor) {
        let child = unwrap_py_decorated(raw_child);
        match child.kind() {
            "import_statement" => {
                let line = child.start_position().row + 1;
                let mut ic = child.walk();
                for sub in child.named_children(&mut ic) {
                    match sub.kind() {
                        "dotted_name" => {
                            let m = source[sub.byte_range()].trim().to_string();
                            let alias = m.split('.').next().unwrap_or(&m).to_string();
                            if !m.is_empty() {
                                parsed.imports.push(PyImport::Module {
                                    module: m,
                                    alias,
                                    line,
                                });
                            }
                        }
                        "aliased_import" => {
                            let m = sub
                                .child_by_field_name("name")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_default();
                            let alias = sub
                                .child_by_field_name("alias")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_else(|| m.split('.').next().unwrap_or(&m).to_string());
                            if !m.is_empty() && !alias.is_empty() {
                                parsed.imports.push(PyImport::Module {
                                    module: m,
                                    alias,
                                    line,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            "import_from_statement" => {
                let line = child.start_position().row + 1;
                let mut dots = 0usize;
                let mut module = String::new();
                if let Some(mod_n) = child.child_by_field_name("module_name") {
                    if mod_n.kind() == "relative_import" {
                        let mut rc = mod_n.walk();
                        for rsub in mod_n.named_children(&mut rc) {
                            if rsub.kind() == "import_prefix" {
                                dots = source[rsub.byte_range()]
                                    .chars()
                                    .filter(|&c| c == '.')
                                    .count();
                            } else if rsub.kind() == "dotted_name" {
                                module = source[rsub.byte_range()].trim().to_string();
                            }
                        }
                    } else {
                        module = source[mod_n.byte_range()].trim().to_string();
                    }
                }
                let mod_id = child.child_by_field_name("module_name").map(|n| n.id());
                let mut fc = child.walk();
                for sub in child.named_children(&mut fc) {
                    if Some(sub.id()) == mod_id {
                        continue;
                    }
                    match sub.kind() {
                        "dotted_name" | "identifier" => {
                            let imp_name = source[sub.byte_range()].trim().to_string();
                            if !imp_name.is_empty() {
                                parsed.imports.push(PyImport::From {
                                    dots,
                                    module: module.clone(),
                                    imported: imp_name.clone(),
                                    alias: imp_name,
                                    line,
                                });
                            }
                        }
                        "aliased_import" => {
                            let imp_name = sub
                                .child_by_field_name("name")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_default();
                            let alias = sub
                                .child_by_field_name("alias")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_else(|| imp_name.clone());
                            if !imp_name.is_empty() && !alias.is_empty() {
                                parsed.imports.push(PyImport::From {
                                    dots,
                                    module: module.clone(),
                                    imported: imp_name,
                                    alias,
                                    line,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            "function_definition" => {
                if let Some(name_n) = child.child_by_field_name("name") {
                    let fname = source[name_n.byte_range()].trim().to_string();
                    if !fname.is_empty() {
                        parsed.defs.push(PyDef {
                            file: rel.to_string(),
                            symbol: fname.clone(),
                            bare_name: fname.clone(),
                            class_name: None,
                            kind: "function".to_string(),
                            line: child.start_position().row + 1,
                            signature: first_line_header(child, source),
                        });
                        let mut local_types = HashMap::new();
                        let mut dummy_self = HashMap::new();
                        if let Some(params) = child.child_by_field_name("parameters") {
                            extract_py_params_types(params, source, &mut local_types);
                        }
                        if let Some(body) = child.child_by_field_name("body") {
                            walk_py_body(
                                body,
                                source,
                                &fname,
                                None,
                                &mut local_types,
                                &mut dummy_self,
                                &mut parsed.calls,
                            );
                        }
                    }
                }
            }
            "class_definition" => {
                let Some(name_n) = child.child_by_field_name("name") else {
                    continue;
                };
                let cname = source[name_n.byte_range()].trim().to_string();
                if cname.is_empty() {
                    continue;
                }
                let mut bases = Vec::new();
                if let Some(supers) = child.child_by_field_name("superclasses") {
                    let mut sc = supers.walk();
                    for b in supers.named_children(&mut sc) {
                        let segs = split_py_attr_chain(b, source);
                        if !segs.is_empty() {
                            let joined = segs.join(".");
                            if joined != "object" && joined != "ABC" && joined != "Protocol" {
                                bases.push(joined);
                            }
                        }
                    }
                }
                parsed.defs.push(PyDef {
                    file: rel.to_string(),
                    symbol: cname.clone(),
                    bare_name: cname.clone(),
                    class_name: None,
                    kind: "class".to_string(),
                    line: child.start_position().row + 1,
                    signature: first_line_header(child, source),
                });

                let mut self_attr_types = HashMap::new();
                if let Some(body) = child.child_by_field_name("body") {
                    // First pass: class-level type annotations & `__init__` self attributes
                    let mut method_nodes = Vec::new();
                    let mut bc = body.walk();
                    for member_raw in body.named_children(&mut bc) {
                        let member = unwrap_py_decorated(member_raw);
                        if member.kind() == "function_definition"
                            && let Some(mn) = member.child_by_field_name("name")
                        {
                            let mname = source[mn.byte_range()].trim().to_string();
                            if !mname.is_empty() {
                                let qsym = format!("{cname}::{mname}");
                                parsed.defs.push(PyDef {
                                    file: rel.to_string(),
                                    symbol: qsym.clone(),
                                    bare_name: mname.clone(),
                                    class_name: Some(cname.clone()),
                                    kind: "method".to_string(),
                                    line: member.start_position().row + 1,
                                    signature: first_line_header(member, source),
                                });
                                method_nodes.push((mname, qsym, member));
                            }
                        } else if member.kind() == "expression_statement"
                            && let Some(assign) = member.named_child(0)
                            && assign.kind() == "assignment"
                            && let Some(left) = assign.child_by_field_name("left")
                            && left.kind() == "identifier"
                            && let Some(ty) = assign
                                .child_by_field_name("type")
                                .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]))
                        {
                            let attr = source[left.byte_range()].trim();
                            if !attr.is_empty() {
                                self_attr_types.insert(attr.to_string(), ty);
                            }
                        }
                    }
                    // Walk `__init__` first so `self.svc = UserService()` is known to sibling methods
                    method_nodes.sort_by_key(|(mname, _, _)| if mname == "__init__" { 0 } else { 1 });
                    for (_, qsym, mnode) in method_nodes {
                        let mut local_types = HashMap::new();
                        if let Some(params) = mnode.child_by_field_name("parameters") {
                            extract_py_params_types(params, source, &mut local_types);
                        }
                        if let Some(mbody) = mnode.child_by_field_name("body") {
                            walk_py_body(
                                mbody,
                                source,
                                &qsym,
                                Some(&cname),
                                &mut local_types,
                                &mut self_attr_types,
                                &mut parsed.calls,
                            );
                        }
                    }
                }

                parsed.classes.push(PyClassInfo {
                    file: rel.to_string(),
                    name: cname,
                    line: child.start_position().row + 1,
                    bases,
                    self_attr_types,
                });
            }
            _ => {
                // Module-level calls
                let mut local_types = HashMap::new();
                let mut dummy_self = HashMap::new();
                walk_py_body(
                    child,
                    source,
                    "<module>",
                    None,
                    &mut local_types,
                    &mut dummy_self,
                    &mut parsed.calls,
                );
            }
        }
    }

    parsed
}

fn py_module_names_for_rel(rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    let stripped = rel
        .strip_suffix(".pyi")
        .or_else(|| rel.strip_suffix(".py"))
        .unwrap_or(rel);
    let to_mod = |p: &str| -> Option<String> {
        let trimmed = p.strip_suffix("/__init__").unwrap_or(p);
        if trimmed == "__init__" || trimmed.is_empty() {
            return None;
        }
        Some(trimmed.replace('/', "."))
    };
    if let Some(m) = to_mod(stripped) {
        out.push(m);
    }
    if let Some(after_src) = stripped.strip_prefix("src/")
        && let Some(m) = to_mod(after_src)
        && !out.contains(&m)
    {
        out.push(m);
    }
    out
}

fn resolve_py_relative_module(from_rel: &str, dots: usize, module: &str) -> Option<String> {
    let dir_parts: Vec<&str> = match from_rel.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').filter(|s| !s.is_empty()).collect(),
        None => Vec::new(),
    };
    let drop_levels = dots.saturating_sub(1);
    if drop_levels > dir_parts.len() {
        return None;
    }
    let mut base: Vec<&str> = dir_parts[..dir_parts.len() - drop_levels].to_vec();
    if base.first() == Some(&"src") {
        base.remove(0);
    }
    if !module.is_empty() {
        base.extend(module.split('.').filter(|s| !s.is_empty()));
    }
    (!base.is_empty()).then(|| base.join("."))
}

pub fn index_python_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_python_worktree_inner(root, worktree_id))
}

fn index_python_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (_canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        PYTHON_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_python_source,
        is_python_config,
    );

    let sources = load_matching_sources(&walked, is_python_source);
    if sources.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.to_string(),
            lang: "python".to_string(),
            config_hash,
            tree_stamp,
            edges: Vec::new(),
            exports: Vec::new(),
        });
    }

    let parsed_files: Vec<ParsedPyFile> = sources
        .par_iter()
        .map(|(rel, src)| parse_py_file(rel, src))
        .collect();

    // module_name -> rel_path
    let mut mod_to_file: HashMap<String, String> = HashMap::new();
    // (rel, symbol) -> &PyDef
    let mut file_defs: HashMap<(String, String), &PyDef> = HashMap::new();
    // (rel, class_name) -> &PyClassInfo
    let mut file_classes: HashMap<(String, String), &PyClassInfo> = HashMap::new();
    // (rel, class_name) -> Vec<&PyDef> (methods)
    let mut class_methods: HashMap<(String, String), Vec<&PyDef>> = HashMap::new();
    let mut exports: Vec<ExportedSymbolSig> = Vec::new();

    for pf in &parsed_files {
        for m in py_module_names_for_rel(&pf.rel) {
            mod_to_file.entry(m).or_insert_with(|| pf.rel.clone());
        }
        for d in &pf.defs {
            file_defs.insert((pf.rel.clone(), d.symbol.clone()), d);
            if let Some(ref cls) = d.class_name {
                class_methods
                    .entry((pf.rel.clone(), cls.clone()))
                    .or_default()
                    .push(d);
            }
            if !pf.is_test {
                exports.push(make_export_sig(
                    &d.file,
                    &d.symbol,
                    &d.kind,
                    d.signature.clone(),
                    d.line,
                ));
            }
        }
        for ci in &pf.classes {
            file_classes.insert((pf.rel.clone(), ci.name.clone()), ci);
        }
    }

    // Build `__init__.py` re-export map: (init_rel, exported_name) -> (target_rel, target_symbol)
    let mut reexport_map: HashMap<(String, String), (String, String)> = HashMap::new();
    for pf in &parsed_files {
        if !pf.is_init {
            continue;
        }
        for imp in &pf.imports {
            if let PyImport::From {
                dots,
                module,
                imported,
                alias,
                ..
            } = imp
            {
                let target_mod = if *dots > 0 {
                    resolve_py_relative_module(&pf.rel, *dots, module)
                } else {
                    Some(module.clone())
                };
                if let Some(tmod) = target_mod
                    && let Some(tfile) = mod_to_file.get(&tmod)
                {
                    reexport_map.insert(
                        (pf.rel.clone(), alias.clone()),
                        (tfile.clone(), imported.clone()),
                    );
                }
            }
        }
    }

    let resolve_symbol_through_reexports = |file: &str, sym: &str| -> (String, String, usize) {
        let mut cur_file = file.to_string();
        let mut cur_sym = sym.to_string();
        for _ in 0..4 {
            if let Some(d) = file_defs.get(&(cur_file.clone(), cur_sym.clone())) {
                return (d.file.clone(), d.symbol.clone(), d.line);
            }
            if let Some((nf, ns)) = reexport_map.get(&(cur_file.clone(), cur_sym.clone())) {
                cur_file = nf.clone();
                cur_sym = ns.clone();
            } else {
                break;
            }
        }
        let line = file_defs
            .get(&(cur_file.clone(), cur_sym.clone()))
            .map(|d| d.line)
            .unwrap_or(1);
        (cur_file, cur_sym, line)
    };

    let mut edges: Vec<SemanticEdge> = Vec::new();

    for pf in &parsed_files {
        // local_name -> (target_file, target_symbol, target_line)
        let mut sym_bindings: HashMap<String, (String, String, usize)> = HashMap::new();
        // alias -> target_file (for module imports like `import pkg.sub as s`)
        let mut mod_bindings: HashMap<String, String> = HashMap::new();

        for imp in &pf.imports {
            match imp {
                PyImport::Module {
                    module,
                    alias,
                    line,
                } => {
                    if let Some(tfile) = mod_to_file.get(module) {
                        mod_bindings.insert(alias.clone(), tfile.clone());
                        mod_bindings.insert(module.clone(), tfile.clone());
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: "<module>".to_string(),
                            from_line: *line,
                            to_file: tfile.clone(),
                            to_symbol: "*".to_string(),
                            to_line: 1,
                            kind: EdgeKind::Imports,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_import:{module}"),
                        });
                    }
                }
                PyImport::From {
                    dots,
                    module,
                    imported,
                    alias,
                    line,
                } => {
                    let base_mod = if *dots > 0 {
                        resolve_py_relative_module(&pf.rel, *dots, module)
                    } else if !module.is_empty() {
                        Some(module.clone())
                    } else {
                        None
                    };
                    // Submodule import: `from pkg import submod`
                    let sub_mod_candidate = base_mod
                        .as_ref()
                        .map(|b| format!("{b}.{imported}"))
                        .unwrap_or_else(|| imported.clone());
                    if let Some(sub_file) = mod_to_file.get(&sub_mod_candidate) {
                        mod_bindings.insert(alias.clone(), sub_file.clone());
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: if pf.is_init {
                                alias.clone()
                            } else {
                                "<module>".to_string()
                            },
                            from_line: *line,
                            to_file: sub_file.clone(),
                            to_symbol: "*".to_string(),
                            to_line: 1,
                            kind: if pf.is_init {
                                EdgeKind::ReExports
                            } else {
                                EdgeKind::Imports
                            },
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_from_mod:{sub_mod_candidate}"),
                        });
                    } else if let Some(ref bmod) = base_mod
                        && let Some(tfile) = mod_to_file.get(bmod)
                    {
                        let (rf, rs, rl) = resolve_symbol_through_reexports(tfile, imported);
                        sym_bindings.insert(alias.clone(), (rf.clone(), rs.clone(), rl));
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: if pf.is_init {
                                alias.clone()
                            } else {
                                "<module>".to_string()
                            },
                            from_line: *line,
                            to_file: rf,
                            to_symbol: rs,
                            to_line: rl,
                            kind: if pf.is_init {
                                EdgeKind::ReExports
                            } else {
                                EdgeKind::Imports
                            },
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_from:{bmod}.{imported}"),
                        });
                    }
                }
            }
        }

        let resolve_class_ref = |raw: &str| -> Option<(String, String, usize)> {
            if let Some(d) = file_defs.get(&(pf.rel.clone(), raw.to_string()))
                && d.kind == "class"
            {
                return Some((d.file.clone(), d.symbol.clone(), d.line));
            }
            if let Some(hit) = sym_bindings.get(raw) {
                return Some(hit.clone());
            }
            if let Some((m, cname)) = raw.rsplit_once('.')
                && let Some(mfile) = mod_bindings.get(m)
            {
                let (rf, rs, rl) = resolve_symbol_through_reexports(mfile, cname);
                return Some((rf, rs, rl));
            }
            None
        };

        // Inheritance edges (`DynamicCandidate`)
        for ci in &pf.classes {
            for base_raw in &ci.bases {
                let Some((bf, bs, bl)) = resolve_class_ref(base_raw) else {
                    continue;
                };
                edges.push(SemanticEdge {
                    from_file: ci.file.clone(),
                    from_symbol: ci.name.clone(),
                    from_line: ci.line,
                    to_file: bf.clone(),
                    to_symbol: bs.clone(),
                    to_line: bl,
                    kind: EdgeKind::ImplementsTrait,
                    source: EdgeSource::DynamicCandidate,
                    detail: format!("py_inherits:{}->{bs}", ci.name),
                });
                if let (Some(sub_ms), Some(base_ms)) = (
                    class_methods.get(&(ci.file.clone(), ci.name.clone())),
                    class_methods.get(&(bf.clone(), bs.clone())),
                ) {
                    for sm in sub_ms {
                        if let Some(bm) = base_ms.iter().find(|bm| bm.bare_name == sm.bare_name) {
                            edges.push(SemanticEdge {
                                from_file: sm.file.clone(),
                                from_symbol: sm.symbol.clone(),
                                from_line: sm.line,
                                to_file: bm.file.clone(),
                                to_symbol: bm.symbol.clone(),
                                to_line: bm.line,
                                kind: EdgeKind::ImplementsTrait,
                                source: EdgeSource::DynamicCandidate,
                                detail: format!("py_override:{}->{}", sm.symbol, bm.symbol),
                            });
                        }
                    }
                }
            }
        }

        // Call edges
        for call in &pf.calls {
            match call.segments.as_slice() {
                [bare] => {
                    if let Some((tf, ts, tl)) = sym_bindings.get(bare) {
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: tf.clone(),
                            to_symbol: ts.clone(),
                            to_line: *tl,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_call:{bare}"),
                        });
                    } else if let Some(d) = file_defs.get(&(pf.rel.clone(), bare.clone()))
                        && d.symbol != call.from_symbol
                    {
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: d.file.clone(),
                            to_symbol: d.symbol.clone(),
                            to_line: d.line,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_local_call:{bare}"),
                        });
                    }
                }
                [lhs, rhs] => {
                    if (lhs == "self" || lhs == "cls")
                        && let Some(ref cls) = call.enclosing_class
                    {
                        let q = format!("{cls}::{rhs}");
                        if let Some(d) = file_defs.get(&(pf.rel.clone(), q))
                            && d.symbol != call.from_symbol
                        {
                            edges.push(SemanticEdge {
                                from_file: pf.rel.clone(),
                                from_symbol: call.from_symbol.clone(),
                                from_line: call.line,
                                to_file: d.file.clone(),
                                to_symbol: d.symbol.clone(),
                                to_line: d.line,
                                kind: EdgeKind::Calls,
                                source: EdgeSource::SyntaxInferred,
                                detail: format!("py_self_call:{cls}.{rhs}"),
                            });
                        }
                    } else if let Some(mfile) = mod_bindings.get(lhs) {
                        let (rf, rs, rl) = resolve_symbol_through_reexports(mfile, rhs);
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: rf,
                            to_symbol: rs,
                            to_line: rl,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_mod_call:{lhs}.{rhs}"),
                        });
                    } else if let Some(ty_raw) = call.local_types.get(lhs)
                        && let Some((cf, cs, _)) = resolve_class_ref(ty_raw)
                        && let Some(md) = file_defs.get(&(cf.clone(), format!("{cs}::{rhs}")))
                    {
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: md.file.clone(),
                            to_symbol: md.symbol.clone(),
                            to_line: md.line,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_method_call:{cs}.{rhs}"),
                        });
                    } else if let Some((cf, cs, _)) = resolve_class_ref(lhs)
                        && let Some(md) = file_defs.get(&(cf.clone(), format!("{cs}::{rhs}")))
                    {
                        // Class/static method call `Service.create(...)`
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: md.file.clone(),
                            to_symbol: md.symbol.clone(),
                            to_line: md.line,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_cls_call:{cs}.{rhs}"),
                        });
                    }
                }
                [obj, attr, method] if obj == "self" => {
                    if let Some(ref cls) = call.enclosing_class
                        && let Some(ci) = file_classes.get(&(pf.rel.clone(), cls.clone()))
                        && let Some(ty_raw) = ci.self_attr_types.get(attr)
                        && let Some((cf, cs, _)) = resolve_class_ref(ty_raw)
                        && let Some(md) = file_defs.get(&(cf.clone(), format!("{cs}::{method}")))
                    {
                        edges.push(SemanticEdge {
                            from_file: pf.rel.clone(),
                            from_symbol: call.from_symbol.clone(),
                            from_line: call.line,
                            to_file: md.file.clone(),
                            to_symbol: md.symbol.clone(),
                            to_line: md.line,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("py_self_attr_call:{cs}.{method}"),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "python".to_string(),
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
    fn indexes_python_src_layout_reexports_typed_calls_and_inheritance() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/shop/billing")).unwrap();
        fs::write(root.join("pyproject.toml"), "[project]\nname = \"shop\"\n").unwrap();
        fs::write(
            root.join("src/shop/billing/engine.py"),
            r#"class BaseEngine:
    def charge(self, amount: int) -> int:
        return amount

class StripeEngine(BaseEngine):
    def charge(self, amount: int) -> int:
        return amount + 1
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/shop/billing/__init__.py"),
            "from .engine import BaseEngine, StripeEngine\n",
        )
        .unwrap();
        fs::write(
            root.join("src/shop/api.py"),
            r#"from shop.billing import StripeEngine

class CheckoutHandler:
    def __init__(self):
        self.engine = StripeEngine()

    def checkout(self, amount: int) -> int:
        return self.engine.charge(amount)

def quick_charge(eng: StripeEngine, amount: int) -> int:
    return eng.charge(amount)
"#,
        )
        .unwrap();

        let snap = index_python_worktree(root, "wt-py").unwrap();
        assert_eq!(snap.lang, "python");

        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "CheckoutHandler::checkout"
                && e.to_file == "src/shop/billing/engine.py"
                && e.to_symbol == "StripeEngine::charge"
                && e.kind == EdgeKind::Calls
        }), "{:#?}", snap.edges);

        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "quick_charge"
                && e.to_file == "src/shop/billing/engine.py"
                && e.to_symbol == "StripeEngine::charge"
        }), "{:#?}", snap.edges);

        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "StripeEngine::charge"
                && e.to_symbol == "BaseEngine::charge"
                && e.kind == EdgeKind::ImplementsTrait
                && e.source == EdgeSource::DynamicCandidate
        }), "{:#?}", snap.edges);
    }
}
