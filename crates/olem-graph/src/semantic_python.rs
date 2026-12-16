use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    SemanticParsedFileCache, StampLookupMode, dedup_edges, dedup_exports, first_line_header,
    get_or_compute_lang_stamps, load_or_parse_sources, make_export_sig,
};

pub const PYTHON_SEMANTIC_ANALYZER_VERSION: &str = "py-sem-v1";

fn is_python_source(rel: &str) -> bool {
    rel.ends_with(".py") || rel.ends_with(".pyi")
}
fn is_python_config(rel: &str) -> bool {
    matches!(rel, "pyproject.toml" | "setup.cfg" | "setup.py") || rel.ends_with("/pyproject.toml")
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
        module: String,
        imported: String,
        alias: String,
        line: usize,
    },
}

#[derive(Debug, Clone)]
struct PyDef {
    file: String,
    symbol: String,
    bare_name: String,
    class_name: Option<String>,
    kind: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
struct PyClassInfo {
    file: String,
    name: String,
    line: usize,
    bases: Vec<String>,
    self_attr_types: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct PyCallSite {
    from_symbol: String,
    enclosing_class: Option<String>,
    line: usize,
    segments: Vec<String>,
    resolved_first_type: Option<String>,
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

fn split_py_attr_chain(mut cur: Node<'_>, source: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for _ in 0..6 {
        match cur.kind() {
            "identifier" => {
                let s = source[cur.byte_range()].trim();
                if !s.is_empty() {
                    parts.push(s.into());
                }
                break;
            }
            "attribute" => {
                if let Some(a) = cur.child_by_field_name("attribute") {
                    let s = source[a.byte_range()].trim();
                    if !s.is_empty() {
                        parts.push(s.into());
                    }
                }
                let Some(o) = cur.child_by_field_name("object") else {
                    break;
                };
                cur = o;
            }
            _ => break,
        }
    }
    parts.reverse();
    parts
}

fn strip_py_type_annotation(raw: &str) -> Option<String> {
    let t = raw.trim().trim_matches(['"', '\'']);
    let base = t
        .split('|')
        .map(str::trim)
        .find(|p| *p != "None" && !p.is_empty())
        .unwrap_or(t);
    let no_gen = base.split('[').next().unwrap_or(base).trim();
    (!matches!(
        no_gen,
        "" | "str"
            | "int"
            | "float"
            | "bool"
            | "bytes"
            | "dict"
            | "list"
            | "set"
            | "tuple"
            | "Any"
            | "None"
    ))
    .then(|| no_gen.into())
}

fn extract_py_params_types(params: Node<'_>, source: &str, out: &mut HashMap<String, String>) {
    let mut c = params.walk();
    for ch in params.named_children(&mut c) {
        let name = match ch.kind() {
            "typed_parameter" => ch
                .named_child(0)
                .filter(|n| n.kind() == "identifier")
                .map(|n| source[n.byte_range()].trim().to_string()),
            "typed_default_parameter" => ch
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string()),
            _ => None,
        };
        if let (Some(n), Some(t)) = (
            name,
            ch.child_by_field_name("type")
                .and_then(|t| strip_py_type_annotation(&source[t.byte_range()])),
        ) {
            out.insert(n, t);
        }
    }
}

fn infer_py_ctor_type(rhs: Node<'_>, source: &str) -> Option<String> {
    let func = (rhs.kind() == "call")
        .then(|| rhs.child_by_field_name("function"))
        .flatten()?;
    let segs = split_py_attr_chain(func, source);
    segs.last()
        .is_some_and(|l| l.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .then(|| segs.join("."))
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
                let ty = node
                    .child_by_field_name("type")
                    .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]))
                    .or_else(|| {
                        node.child_by_field_name("right")
                            .and_then(|r| infer_py_ctor_type(r, source))
                    });
                if let Some(ty) = ty {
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
                    let resolved = segs.first().and_then(|f| local_types.get(f).cloned());
                    calls.push(PyCallSite {
                        from_symbol: from_symbol.into(),
                        enclosing_class: enclosing_class.map(str::to_string),
                        line: node.start_position().row + 1,
                        segments: segs,
                        resolved_first_type: resolved,
                    });
                }
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if !matches!(ch.kind(), "class_definition" | "function_definition") {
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
        rel: rel.into(),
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
                let (line, mut ic) = (child.start_position().row + 1, child.walk());
                for sub in child.named_children(&mut ic) {
                    let pair = match sub.kind() {
                        "dotted_name" => {
                            let m = source[sub.byte_range()].trim().to_string();
                            let a = m.split('.').next().unwrap_or(&m).into();
                            Some((m, a))
                        }
                        "aliased_import" => {
                            let m = sub
                                .child_by_field_name("name")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_default();
                            let a = sub
                                .child_by_field_name("alias")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_else(|| m.split('.').next().unwrap_or(&m).into());
                            Some((m, a))
                        }
                        _ => None,
                    };
                    if let Some((module, alias)) = pair
                        && !module.is_empty()
                        && !alias.is_empty()
                    {
                        parsed.imports.push(PyImport::Module {
                            module,
                            alias,
                            line,
                        });
                    }
                }
            }
            "import_from_statement" => {
                let (line, mut dots, mut module) =
                    (child.start_position().row + 1, 0usize, String::new());
                if let Some(mod_n) = child.child_by_field_name("module_name") {
                    if mod_n.kind() == "relative_import" {
                        let mut rc = mod_n.walk();
                        for rs in mod_n.named_children(&mut rc) {
                            if rs.kind() == "import_prefix" {
                                dots = source[rs.byte_range()]
                                    .chars()
                                    .filter(|&c| c == '.')
                                    .count();
                            } else if rs.kind() == "dotted_name" {
                                module = source[rs.byte_range()].trim().into();
                            }
                        }
                    } else {
                        module = source[mod_n.byte_range()].trim().into();
                    }
                }
                let mod_id = child.child_by_field_name("module_name").map(|n| n.id());
                let mut fc = child.walk();
                for sub in child
                    .named_children(&mut fc)
                    .filter(|s| Some(s.id()) != mod_id)
                {
                    let pair = match sub.kind() {
                        "dotted_name" | "identifier" => {
                            let n = source[sub.byte_range()].trim().to_string();
                            Some((n.clone(), n))
                        }
                        "aliased_import" => {
                            let imp = sub
                                .child_by_field_name("name")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_default();
                            let a = sub
                                .child_by_field_name("alias")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .unwrap_or_else(|| imp.clone());
                            Some((imp, a))
                        }
                        _ => None,
                    };
                    if let Some((imported, alias)) = pair
                        && !imported.is_empty()
                        && !alias.is_empty()
                    {
                        parsed.imports.push(PyImport::From {
                            dots,
                            module: module.clone(),
                            imported,
                            alias,
                            line,
                        });
                    }
                }
            }
            "function_definition" => {
                if let Some(fname) = child
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    parsed.defs.push(PyDef {
                        file: rel.into(),
                        symbol: fname.clone(),
                        bare_name: fname.clone(),
                        class_name: None,
                        kind: "function".into(),
                        line: child.start_position().row + 1,
                        signature: first_line_header(child, source),
                    });
                    let (mut local_types, mut dummy_self) = (HashMap::new(), HashMap::new());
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
            "class_definition" => {
                let Some(cname) = child
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let bases = child
                    .child_by_field_name("superclasses")
                    .map(|supers| {
                        let mut sc = supers.walk();
                        supers
                            .named_children(&mut sc)
                            .filter_map(|b| {
                                let j = split_py_attr_chain(b, source).join(".");
                                (!j.is_empty()
                                    && !matches!(j.as_str(), "object" | "ABC" | "Protocol"))
                                .then_some(j)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                parsed.defs.push(PyDef {
                    file: rel.into(),
                    symbol: cname.clone(),
                    bare_name: cname.clone(),
                    class_name: None,
                    kind: "class".into(),
                    line: child.start_position().row + 1,
                    signature: first_line_header(child, source),
                });
                let mut self_attr_types = HashMap::new();
                if let Some(body) = child.child_by_field_name("body") {
                    let (mut method_nodes, mut bc) = (Vec::new(), body.walk());
                    for member in body.named_children(&mut bc).map(unwrap_py_decorated) {
                        if member.kind() == "function_definition"
                            && let Some(mname) = member
                                .child_by_field_name("name")
                                .map(|n| source[n.byte_range()].trim().to_string())
                                .filter(|s| !s.is_empty())
                        {
                            let qsym = format!("{cname}::{mname}");
                            parsed.defs.push(PyDef {
                                file: rel.into(),
                                symbol: qsym.clone(),
                                bare_name: mname.clone(),
                                class_name: Some(cname.clone()),
                                kind: "method".into(),
                                line: member.start_position().row + 1,
                                signature: first_line_header(member, source),
                            });
                            method_nodes.push((mname, qsym, member));
                        } else if member.kind() == "expression_statement"
                            && let Some(assign) =
                                member.named_child(0).filter(|a| a.kind() == "assignment")
                            && let Some(left) = assign
                                .child_by_field_name("left")
                                .filter(|l| l.kind() == "identifier")
                            && let Some(ty) = assign
                                .child_by_field_name("type")
                                .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]))
                        {
                            let attr = source[left.byte_range()].trim();
                            if !attr.is_empty() {
                                self_attr_types.insert(attr.into(), ty);
                            }
                        }
                    }
                    method_nodes.sort_by_key(|(mname, _, _)| usize::from(mname != "__init__"));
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
                    file: rel.into(),
                    name: cname,
                    line: child.start_position().row + 1,
                    bases,
                    self_attr_types,
                });
            }
            _ => {
                let (mut lt, mut ds) = (HashMap::new(), HashMap::new());
                walk_py_body(
                    child,
                    source,
                    "<module>",
                    None,
                    &mut lt,
                    &mut ds,
                    &mut parsed.calls,
                );
            }
        }
    }
    parsed
}

fn py_module_names_for_rel(rel: &str) -> Vec<String> {
    let stripped = rel
        .strip_suffix(".pyi")
        .or_else(|| rel.strip_suffix(".py"))
        .unwrap_or(rel);
    let to_mod = |p: &str| {
        let t = p.strip_suffix("/__init__").unwrap_or(p);
        (t != "__init__" && !t.is_empty()).then(|| t.replace('/', "."))
    };
    let mut out = Vec::new();
    if let Some(m) = to_mod(stripped) {
        out.push(m);
    }
    if let Some(m) = stripped.strip_prefix("src/").and_then(to_mod)
        && !out.contains(&m)
    {
        out.push(m);
    }
    out
}

fn resolve_py_relative_module(from_rel: &str, dots: usize, module: &str) -> Option<String> {
    let dir_parts: Vec<&str> = from_rel.rsplit_once('/').map_or(Vec::new(), |(d, _)| {
        d.split('/').filter(|s| !s.is_empty()).collect()
    });
    let drop_levels = dots.saturating_sub(1);
    if drop_levels > dir_parts.len() {
        return None;
    }
    let mut base: Vec<&str> = dir_parts[..dir_parts.len() - drop_levels].to_vec();
    if base.first() == Some(&"src") {
        base.remove(0);
    }
    base.extend(module.split('.').filter(|s| !s.is_empty()));
    (!base.is_empty()).then(|| base.join("."))
}

pub fn index_python_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_python_worktree_inner(root, worktree_id))
}

fn py_parsed_file_cache() -> &'static SemanticParsedFileCache<ParsedPyFile> {
    static CACHE: OnceLock<SemanticParsedFileCache<ParsedPyFile>> = OnceLock::new();
    CACHE.get_or_init(SemanticParsedFileCache::default)
}

fn index_python_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        PYTHON_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_python_source,
        is_python_config,
    );
    let parsed_files = load_or_parse_sources(
        py_parsed_file_cache(),
        &canon_root,
        &walked,
        is_python_source,
        parse_py_file,
    );
    if parsed_files.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: "python".into(),
            config_hash,
            tree_stamp,
            edges: vec![],
            exports: vec![],
        });
    }

    let (mut mod_to_file, mut file_defs, mut file_classes, mut class_methods, mut exports) = (
        HashMap::<String, String>::new(),
        HashMap::<(String, String), &PyDef>::new(),
        HashMap::<(String, String), &PyClassInfo>::new(),
        HashMap::<(String, String), Vec<&PyDef>>::new(),
        Vec::new(),
    );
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

    let mut reexport_map: HashMap<(String, String), (String, String)> = HashMap::new();
    for pf in parsed_files.iter().filter(|p| p.is_init) {
        for imp in &pf.imports {
            if let PyImport::From {
                dots,
                module,
                imported,
                alias,
                ..
            } = imp
            {
                let tmod = if *dots > 0 {
                    resolve_py_relative_module(&pf.rel, *dots, module)
                } else {
                    Some(module.clone())
                };
                if let Some(tfile) = tmod.and_then(|m| mod_to_file.get(&m)) {
                    reexport_map.insert(
                        (pf.rel.clone(), alias.clone()),
                        (tfile.clone(), imported.clone()),
                    );
                }
            }
        }
    }
    let resolve_reexport = |file: &str, sym: &str| -> (String, String, usize) {
        let (mut cf, mut cs) = (file.to_string(), sym.to_string());
        for _ in 0..4 {
            if let Some(d) = file_defs.get(&(cf.clone(), cs.clone())) {
                return (d.file.clone(), d.symbol.clone(), d.line);
            }
            let Some((nf, ns)) = reexport_map.get(&(cf.clone(), cs.clone())) else {
                break;
            };
            cf = nf.clone();
            cs = ns.clone();
        }
        let line = file_defs
            .get(&(cf.clone(), cs.clone()))
            .map_or(1, |d| d.line);
        (cf, cs, line)
    };

    let mut edges = Vec::new();
    let mut push_edge = |ff: &str, fs: &str, fl, tf: &str, ts: &str, tl, kind, source, detail| {
        edges.push(SemanticEdge {
            from_file: ff.into(),
            from_symbol: fs.into(),
            from_line: fl,
            to_file: tf.into(),
            to_symbol: ts.into(),
            to_line: tl,
            kind,
            source,
            detail,
        });
    };
    for pf in &parsed_files {
        let (mut sym_bindings, mut mod_bindings) = (
            HashMap::<String, (String, String, usize)>::new(),
            HashMap::<String, String>::new(),
        );
        for imp in &pf.imports {
            match imp {
                PyImport::Module {
                    module,
                    alias,
                    line,
                } => {
                    if let Some(tf) = mod_to_file.get(module) {
                        mod_bindings.insert(alias.clone(), tf.clone());
                        mod_bindings.insert(module.clone(), tf.clone());
                        push_edge(
                            &pf.rel,
                            "<module>",
                            *line,
                            tf,
                            "*",
                            1,
                            EdgeKind::Imports,
                            EdgeSource::SyntaxInferred,
                            format!("py_import:{module}"),
                        );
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
                    let sub_cand = base_mod
                        .as_ref()
                        .map_or_else(|| imported.clone(), |b| format!("{b}.{imported}"));
                    let (from_sym, kind) = if pf.is_init {
                        (alias.as_str(), EdgeKind::ReExports)
                    } else {
                        ("<module>", EdgeKind::Imports)
                    };
                    if let Some(sf) = mod_to_file.get(&sub_cand) {
                        mod_bindings.insert(alias.clone(), sf.clone());
                        push_edge(
                            &pf.rel,
                            from_sym,
                            *line,
                            sf,
                            "*",
                            1,
                            kind,
                            EdgeSource::SyntaxInferred,
                            format!("py_from_mod:{sub_cand}"),
                        );
                    } else if let Some(ref bmod) = base_mod
                        && let Some(tf) = mod_to_file.get(bmod)
                    {
                        let (rf, rs, rl) = resolve_reexport(tf, imported);
                        sym_bindings.insert(alias.clone(), (rf.clone(), rs.clone(), rl));
                        push_edge(
                            &pf.rel,
                            from_sym,
                            *line,
                            &rf,
                            &rs,
                            rl,
                            kind,
                            EdgeSource::SyntaxInferred,
                            format!("py_from:{bmod}.{imported}"),
                        );
                    }
                }
            }
        }
        let resolve_class_ref = |raw: &str| -> Option<(String, String, usize)> {
            if let Some(d) = file_defs
                .get(&(pf.rel.clone(), raw.into()))
                .filter(|d| d.kind == "class")
            {
                return Some((d.file.clone(), d.symbol.clone(), d.line));
            }
            if let Some(hit) = sym_bindings.get(raw) {
                return Some(hit.clone());
            }
            let (m, cname) = raw.rsplit_once('.')?;
            Some(resolve_reexport(mod_bindings.get(m)?, cname))
        };
        for ci in &pf.classes {
            for base_raw in &ci.bases {
                let Some((bf, bs, bl)) = resolve_class_ref(base_raw) else {
                    continue;
                };
                push_edge(
                    &ci.file,
                    &ci.name,
                    ci.line,
                    &bf,
                    &bs,
                    bl,
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("py_inherits:{}->{bs}", ci.name),
                );
                if let (Some(sub_ms), Some(base_ms)) = (
                    class_methods.get(&(ci.file.clone(), ci.name.clone())),
                    class_methods.get(&(bf, bs)),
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
                                format!("py_override:{}->{}", sm.symbol, bm.symbol),
                            );
                        }
                    }
                }
            }
        }
        for call in &pf.calls {
            match call.segments.as_slice() {
                [bare] => {
                    if let Some((tf, ts, tl)) = sym_bindings.get(bare) {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            tf,
                            ts,
                            *tl,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("py_call:{bare}"),
                        );
                    } else if let Some(d) = file_defs
                        .get(&(pf.rel.clone(), bare.clone()))
                        .filter(|d| d.symbol != call.from_symbol)
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &d.file,
                            &d.symbol,
                            d.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("py_local_call:{bare}"),
                        );
                    }
                }
                [lhs, rhs] => {
                    if (lhs == "self" || lhs == "cls")
                        && let Some(ref cls) = call.enclosing_class
                    {
                        if let Some(d) = file_defs
                            .get(&(pf.rel.clone(), format!("{cls}::{rhs}")))
                            .filter(|d| d.symbol != call.from_symbol)
                        {
                            push_edge(
                                &pf.rel,
                                &call.from_symbol,
                                call.line,
                                &d.file,
                                &d.symbol,
                                d.line,
                                EdgeKind::Calls,
                                EdgeSource::SyntaxInferred,
                                format!("py_self_call:{cls}.{rhs}"),
                            );
                        }
                    } else if let Some(mf) = mod_bindings.get(lhs) {
                        let (rf, rs, rl) = resolve_reexport(mf, rhs);
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &rf,
                            &rs,
                            rl,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("py_mod_call:{lhs}.{rhs}"),
                        );
                    } else if let Some((cf, cs, _)) = call
                        .resolved_first_type
                        .as_deref()
                        .and_then(resolve_class_ref)
                        && let Some(md) = file_defs.get(&(cf, format!("{cs}::{rhs}")))
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("py_method_call:{cs}.{rhs}"),
                        );
                    } else if let Some((cf, cs, _)) = resolve_class_ref(lhs)
                        && let Some(md) = file_defs.get(&(cf, format!("{cs}::{rhs}")))
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("py_cls_call:{cs}.{rhs}"),
                        );
                    }
                }
                [obj, attr, method] if obj == "self" => {
                    if let Some(ty_raw) = call
                        .enclosing_class
                        .as_ref()
                        .and_then(|c| file_classes.get(&(pf.rel.clone(), c.clone())))
                        .and_then(|ci| ci.self_attr_types.get(attr))
                        && let Some((cf, cs, _)) = resolve_class_ref(ty_raw)
                        && let Some(md) = file_defs.get(&(cf, format!("{cs}::{method}")))
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &md.file,
                            &md.symbol,
                            md.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("py_self_attr_call:{cs}.{method}"),
                        );
                    }
                }
                _ => {}
            }
        }
    }
    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "python".into(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}
