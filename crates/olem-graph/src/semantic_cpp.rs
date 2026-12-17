use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    SemanticParsedFileCache, StampLookupMode, dedup_edges, dedup_exports, first_line_header,
    get_or_compute_lang_stamps, load_or_parse_sources, make_export_sig,
};

pub const CPP_SEMANTIC_ANALYZER_VERSION: &str = "cpp-sem-v1";

fn is_cpp_source(rel: &str) -> bool {
    matches!(
        GrammarId::from_path(Path::new(rel)),
        GrammarId::C | GrammarId::Cpp
    )
}

fn is_cpp_config(rel: &str) -> bool {
    matches!(rel, "CMakeLists.txt" | "Makefile" | "compile_commands.json")
        || rel.ends_with("/CMakeLists.txt")
}

pub fn compute_cpp_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            CPP_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_cpp_source,
            is_cpp_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone)]
struct CppInclude {
    raw_path: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct CppDecl {
    file: String,
    symbol: String,
    bare_name: String,
    owner_class: Option<String>,
    kind: String,
    is_definition: bool,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
struct CppClassInfo {
    file: String,
    name: String,
    line: usize,
    bases: Vec<String>,
    fields: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct CppCallSite {
    from_symbol: String,
    enclosing_class: Option<String>,
    line: usize,
    receiver_var: Option<String>,
    resolved_receiver_type: Option<String>,
    callee: String,
}

#[derive(Debug, Clone)]
struct ParsedCppFile {
    rel: String,
    is_test: bool,
    includes: Vec<CppInclude>,
    decls: Vec<CppDecl>,
    classes: Vec<CppClassInfo>,
    calls: Vec<CppCallSite>,
}

fn strip_cpp_type_name(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    for kw in [
        "const ",
        "volatile ",
        "struct ",
        "class ",
        "typename ",
        "static ",
        "inline ",
    ] {
        s = s.strip_prefix(kw).unwrap_or(s).trim();
    }
    s = s.trim_end_matches(['*', '&', ' ']);
    if let Some(idx) = s.find('<') {
        s = s[..idx].trim();
    }
    let tail = s.rsplit("::").next().unwrap_or(s).trim();
    (!matches!(
        tail,
        "" | "void"
            | "bool"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "auto"
            | "size_t"
            | "uint32_t"
            | "uint64_t"
            | "int32_t"
            | "int64_t"
            | "string"
            | "vector"
    ))
    .then(|| tail.to_string())
}

fn extract_cpp_declarator_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut cur = node;
    for _ in 0..8 {
        match cur.kind() {
            "identifier"
            | "field_identifier"
            | "type_identifier"
            | "destructor_name"
            | "qualified_identifier" => {
                let s = source[cur.byte_range()].trim();
                return (!s.is_empty()).then(|| s.to_string());
            }
            _ => {
                cur = cur.child_by_field_name("declarator").or_else(|| {
                    let mut c = cur.walk();
                    cur.named_children(&mut c).find(|n| {
                        matches!(
                            n.kind(),
                            "identifier"
                                | "field_identifier"
                                | "qualified_identifier"
                                | "function_declarator"
                                | "pointer_declarator"
                                | "reference_declarator"
                        )
                    })
                })?
            }
        }
    }
    None
}

fn has_function_declarator(mut cur: Node<'_>) -> bool {
    for _ in 0..6 {
        if cur.kind() == "function_declarator" {
            return true;
        }
        let Some(next) = cur.child_by_field_name("declarator") else {
            break;
        };
        cur = next;
    }
    false
}

fn extract_cpp_params_types(decl_node: Node<'_>, source: &str, out: &mut HashMap<String, String>) {
    let mut stack = vec![decl_node];
    while let Some(n) = stack.pop() {
        if n.kind() == "parameter_list" {
            let mut pc = n.walk();
            for p in n.named_children(&mut pc) {
                if p.kind() == "parameter_declaration"
                    && let Some(ty) = p
                        .child_by_field_name("type")
                        .and_then(|t| strip_cpp_type_name(&source[t.byte_range()]))
                    && let Some(vname) = p
                        .child_by_field_name("declarator")
                        .and_then(|d| extract_cpp_declarator_name(d, source))
                {
                    out.insert(vname, ty);
                }
            }
            return;
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c));
    }
}

fn walk_cpp_body(
    node: Node<'_>,
    source: &str,
    from_symbol: &str,
    enclosing_class: Option<&str>,
    local_types: &mut HashMap<String, String>,
    calls: &mut Vec<CppCallSite>,
) {
    match node.kind() {
        "declaration" => {
            if let Some(ty) = node
                .child_by_field_name("type")
                .and_then(|t| strip_cpp_type_name(&source[t.byte_range()]))
            {
                let mut dc = node.walk();
                for ch in node.named_children(&mut dc) {
                    let vn = if ch.kind() == "init_declarator" {
                        ch.child_by_field_name("declarator")
                            .and_then(|d| extract_cpp_declarator_name(d, source))
                    } else if matches!(
                        ch.kind(),
                        "identifier" | "pointer_declarator" | "reference_declarator"
                    ) {
                        extract_cpp_declarator_name(ch, source)
                    } else {
                        None
                    };
                    if let Some(vname) = vn {
                        local_types.insert(vname, ty.clone());
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let line = node.start_position().row + 1;
                match func.kind() {
                    "identifier" | "qualified_identifier" => {
                        let callee = source[func.byte_range()].trim().to_string();
                        if !callee.is_empty() {
                            calls.push(CppCallSite {
                                from_symbol: from_symbol.into(),
                                enclosing_class: enclosing_class.map(str::to_string),
                                line,
                                receiver_var: None,
                                resolved_receiver_type: None,
                                callee,
                            });
                        }
                    }
                    "field_expression" => {
                        let recv = func
                            .child_by_field_name("argument")
                            .map(|a| source[a.byte_range()].trim().to_string())
                            .filter(|s| !s.is_empty());
                        let field = func
                            .child_by_field_name("field")
                            .map(|f| source[f.byte_range()].trim().to_string())
                            .unwrap_or_default();
                        if !field.is_empty() {
                            let resolved = recv.as_deref().and_then(|r| {
                                local_types
                                    .get(r.trim_start_matches("this->").trim())
                                    .cloned()
                            });
                            calls.push(CppCallSite {
                                from_symbol: from_symbol.into(),
                                enclosing_class: enclosing_class.map(str::to_string),
                                line,
                                receiver_var: recv,
                                resolved_receiver_type: resolved,
                                callee: field,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if !matches!(ch.kind(), "class_specifier" | "struct_specifier") {
            walk_cpp_body(ch, source, from_symbol, enclosing_class, local_types, calls);
        }
    }
}

fn walk_cpp_top(
    node: Node<'_>,
    rel: &str,
    source: &str,
    class_scope: Option<&str>,
    class_fields: &HashMap<String, String>,
    parsed: &mut ParsedCppFile,
) {
    match node.kind() {
        "preproc_include" => {
            if let Some(p) = node.child_by_field_name("path") {
                let raw = source[p.byte_range()]
                    .trim()
                    .trim_matches('"')
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string();
                if !raw.is_empty() {
                    parsed.includes.push(CppInclude {
                        raw_path: raw,
                        line: node.start_position().row + 1,
                    });
                }
            }
            return;
        }
        "class_specifier" | "struct_specifier" => {
            if let (Some(body), Some(name_n)) = (
                node.child_by_field_name("body"),
                node.child_by_field_name("name"),
            ) {
                let cname = source[name_n.byte_range()].trim().to_string();
                if !cname.is_empty() {
                    let (mut bases, mut fields) = (Vec::new(), HashMap::new());
                    let mut nc = node.walk();
                    for ch in node
                        .named_children(&mut nc)
                        .filter(|n| n.kind() == "base_class_clause")
                    {
                        let mut bc = ch.walk();
                        for bsub in ch.named_children(&mut bc) {
                            if matches!(bsub.kind(), "type_identifier" | "qualified_identifier")
                                && let Some(bt) = strip_cpp_type_name(&source[bsub.byte_range()])
                            {
                                bases.push(bt);
                            }
                        }
                    }
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        if member.kind() == "field_declaration"
                            && let Some(dn) = member
                                .child_by_field_name("declarator")
                                .filter(|d| !has_function_declarator(*d))
                            && let Some(ty) = member
                                .child_by_field_name("type")
                                .and_then(|t| strip_cpp_type_name(&source[t.byte_range()]))
                            && let Some(fname) = extract_cpp_declarator_name(dn, source)
                        {
                            fields.insert(fname, ty);
                        }
                    }
                    let line = node.start_position().row + 1;
                    parsed.decls.push(CppDecl {
                        file: rel.into(),
                        symbol: cname.clone(),
                        bare_name: cname.clone(),
                        owner_class: None,
                        kind: if node.kind() == "class_specifier" {
                            "class"
                        } else {
                            "struct"
                        }
                        .into(),
                        is_definition: true,
                        line,
                        signature: first_line_header(node, source),
                    });
                    parsed.classes.push(CppClassInfo {
                        file: rel.into(),
                        name: cname.clone(),
                        line,
                        bases,
                        fields: fields.clone(),
                    });
                    let mut bc2 = body.walk();
                    for member in body.named_children(&mut bc2) {
                        walk_cpp_top(member, rel, source, Some(&cname), &fields, parsed);
                    }
                }
            }
            return;
        }
        "function_definition" => {
            if let Some(decl) = node.child_by_field_name("declarator")
                && let Some(raw_name) = extract_cpp_declarator_name(decl, source)
            {
                let (owner_class, bare_name, symbol) =
                    if let Some((p, t)) = raw_name.rsplit_once("::") {
                        let owner = p.rsplit("::").next().unwrap_or(p).to_string();
                        (Some(owner.clone()), t.into(), format!("{owner}::{t}"))
                    } else if let Some(cls) = class_scope {
                        (
                            Some(cls.into()),
                            raw_name.clone(),
                            format!("{cls}::{raw_name}"),
                        )
                    } else {
                        (None, raw_name.clone(), raw_name)
                    };
                parsed.decls.push(CppDecl {
                    file: rel.into(),
                    symbol: symbol.clone(),
                    bare_name,
                    owner_class: owner_class.clone(),
                    kind: if owner_class.is_some() {
                        "method"
                    } else {
                        "function"
                    }
                    .into(),
                    is_definition: true,
                    line: node.start_position().row + 1,
                    signature: first_line_header(node, source),
                });
                let mut local_types = class_fields.clone();
                extract_cpp_params_types(decl, source, &mut local_types);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_cpp_body(
                        body,
                        source,
                        &symbol,
                        owner_class.as_deref(),
                        &mut local_types,
                        &mut parsed.calls,
                    );
                }
            }
            return;
        }
        "declaration" | "field_declaration" => {
            if let Some(decl) = node
                .child_by_field_name("declarator")
                .filter(|d| has_function_declarator(*d))
                && let Some(raw_name) = extract_cpp_declarator_name(decl, source)
            {
                let (owner_class, symbol) = match class_scope {
                    Some(cls) => (Some(cls.into()), format!("{cls}::{raw_name}")),
                    None => (None, raw_name.clone()),
                };
                parsed.decls.push(CppDecl {
                    file: rel.into(),
                    symbol,
                    bare_name: raw_name,
                    owner_class,
                    kind: if class_scope.is_some() {
                        "method"
                    } else {
                        "function"
                    }
                    .into(),
                    is_definition: false,
                    line: node.start_position().row + 1,
                    signature: first_line_header(node, source),
                });
            }
            return;
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_cpp_top(ch, rel, source, class_scope, class_fields, parsed);
    }
}

fn parse_cpp_file(rel: &str, source: &str) -> ParsedCppFile {
    let lower = rel.to_ascii_lowercase();
    let base = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_test = lower.starts_with("tests/")
        || lower.contains("/tests/")
        || base.starts_with("test_")
        || [
            "_test.c",
            "_test.cc",
            "_test.cpp",
            "_test.cxx",
            "_unittest.cc",
            "_unittest.cpp",
        ]
        .iter()
        .any(|s| base.ends_with(s));
    let mut parsed = ParsedCppFile {
        rel: rel.into(),
        is_test,
        includes: Vec::new(),
        decls: Vec::new(),
        classes: Vec::new(),
        calls: Vec::new(),
    };
    let grammar = if rel.ends_with(".c") {
        GrammarId::C
    } else {
        GrammarId::Cpp
    };
    if let Some(tree) = parse_tree(grammar, source) {
        walk_cpp_top(
            tree.root_node(),
            rel,
            source,
            None,
            &HashMap::new(),
            &mut parsed,
        );
    }
    parsed
}

fn resolve_cpp_include(
    from_rel: &str,
    include_raw: &str,
    known_files: &HashSet<String>,
) -> Option<String> {
    let inc = include_raw.replace('\\', "/");
    let from_dir = from_rel.rsplit_once('/').map_or("", |(d, _)| d);
    let mut cands = Vec::with_capacity(4);
    if !from_dir.is_empty() {
        cands.push(format!("{from_dir}/{inc}"));
    }
    cands.extend([inc.clone(), format!("include/{inc}"), format!("src/{inc}")]);
    if let Some(hit) = cands.iter().find(|c| known_files.contains(*c)) {
        return Some(hit.clone());
    }
    if cfg!(windows)
        && let Some(hit) = cands.iter().find_map(|c| {
            known_files
                .iter()
                .find(|k| k.eq_ignore_ascii_case(c))
                .cloned()
        })
    {
        return Some(hit);
    }
    let suffix = format!("/{inc}");
    let matches: Vec<&String> = known_files
        .iter()
        .filter(|f| {
            f.ends_with(&suffix)
                || (cfg!(windows)
                    && f.len() >= suffix.len()
                    && f[f.len() - suffix.len()..].eq_ignore_ascii_case(&suffix))
        })
        .collect();
    (matches.len() == 1).then(|| matches[0].clone())
}

pub fn index_cpp_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_cpp_worktree_inner(root, worktree_id))
}

fn cpp_parsed_file_cache() -> &'static SemanticParsedFileCache<ParsedCppFile> {
    static CACHE: OnceLock<SemanticParsedFileCache<ParsedCppFile>> = OnceLock::new();
    CACHE.get_or_init(SemanticParsedFileCache::default)
}

fn index_cpp_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        CPP_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_cpp_source,
        is_cpp_config,
    );
    let parsed_files = load_or_parse_sources(
        cpp_parsed_file_cache(),
        &canon_root,
        &walked,
        is_cpp_source,
        parse_cpp_file,
    );
    if parsed_files.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: "cpp".into(),
            config_hash,
            tree_stamp,
            edges: vec![],
            exports: vec![],
        });
    }
    let known_files: HashSet<String> = parsed_files.iter().map(|p| p.rel.clone()).collect();

    let (mut sym_defs, mut header_decls) = (HashMap::<String, &CppDecl>::new(), Vec::new());
    let (mut classes_by_name, mut class_methods) = (
        HashMap::<String, &CppClassInfo>::new(),
        HashMap::<String, Vec<&CppDecl>>::new(),
    );
    let mut exports = Vec::new();
    for pf in &parsed_files {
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
            if d.is_definition {
                sym_defs.insert(d.symbol.clone(), d);
            } else {
                header_decls.push(d);
                sym_defs.entry(d.symbol.clone()).or_insert(d);
            }
            if let Some(ref cls) = d.owner_class {
                class_methods.entry(cls.clone()).or_default().push(d);
            }
        }
        for ci in &pf.classes {
            classes_by_name.entry(ci.name.clone()).or_insert(ci);
        }
    }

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
    for hdecl in &header_decls {
        if let Some(imp) = sym_defs.get(&hdecl.symbol)
            && imp.is_definition
            && imp.file != hdecl.file
        {
            push_edge(
                &imp.file,
                &imp.symbol,
                imp.line,
                &hdecl.file,
                &hdecl.symbol,
                hdecl.line,
                EdgeKind::References,
                EdgeSource::SyntaxInferred,
                format!("cpp_impl_of_decl:{}", hdecl.symbol),
            );
            push_edge(
                &hdecl.file,
                &hdecl.symbol,
                hdecl.line,
                &imp.file,
                &imp.symbol,
                imp.line,
                EdgeKind::ReExports,
                EdgeSource::SyntaxInferred,
                format!("cpp_decl_to_impl:{}", hdecl.symbol),
            );
        }
    }
    for pf in &parsed_files {
        for ci in &pf.classes {
            for base_name in &ci.bases {
                let Some(base_ci) = classes_by_name.get(base_name) else {
                    continue;
                };
                push_edge(
                    &ci.file,
                    &ci.name,
                    ci.line,
                    &base_ci.file,
                    &base_ci.name,
                    base_ci.line,
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("cpp_inherits:{}->{}", ci.name, base_ci.name),
                );
                if let (Some(sub_ms), Some(base_ms)) = (
                    class_methods.get(&ci.name),
                    class_methods.get(&base_ci.name),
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
                                format!("cpp_override:{}->{}", sm.symbol, bm.symbol),
                            );
                        }
                    }
                }
            }
        }
        for inc in &pf.includes {
            if let Some(hdr) = resolve_cpp_include(&pf.rel, &inc.raw_path, &known_files) {
                push_edge(
                    &pf.rel,
                    "<module>",
                    inc.line,
                    &hdr,
                    "*",
                    1,
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("cpp_include:{}", inc.raw_path),
                );
            }
        }
        for call in &pf.calls {
            let target_def: Option<(&CppDecl, String)> = if let Some(ref recv) = call.receiver_var {
                let rc = recv.trim_start_matches("this->").trim();
                let ty = if rc == "this" {
                    call.enclosing_class.clone()
                } else {
                    call.resolved_receiver_type.clone().or_else(|| {
                        call.enclosing_class
                            .as_ref()
                            .and_then(|c| classes_by_name.get(c))
                            .and_then(|ci| ci.fields.get(rc).cloned())
                    })
                };
                ty.and_then(|cls| {
                    let q = format!("{cls}::{}", call.callee);
                    sym_defs
                        .get(&q)
                        .copied()
                        .map(|d| (d, format!("cpp_member_call:{q}")))
                })
            } else {
                let norm = call.callee.rsplit_once("::").map_or_else(
                    || call.callee.clone(),
                    |(p, t)| format!("{}::{t}", p.rsplit("::").next().unwrap_or(p)),
                );
                sym_defs
                    .get(&norm)
                    .copied()
                    .map(|d| (d, format!("cpp_call:{norm}")))
                    .or_else(|| {
                        call.enclosing_class.as_ref().and_then(|cls| {
                            let q = format!("{cls}::{}", call.callee);
                            sym_defs
                                .get(&q)
                                .copied()
                                .map(|d| (d, format!("cpp_this_call:{q}")))
                        })
                    })
                    .or_else(|| {
                        let t = call.callee.rsplit("::").next().unwrap_or(&call.callee);
                        sym_defs
                            .get(t)
                            .copied()
                            .map(|d| (d, format!("cpp_call:{t}")))
                    })
            };
            if let Some((td, detail)) = target_def
                && !(td.file == pf.rel && td.symbol == call.from_symbol)
            {
                push_edge(
                    &pf.rel,
                    &call.from_symbol,
                    call.line,
                    &td.file,
                    &td.symbol,
                    td.line,
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    detail,
                );
            }
        }
    }
    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "cpp".into(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}
