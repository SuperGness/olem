use anyhow::Result;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge, SemanticIndexSnapshot,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    StampLookupMode, dedup_edges, dedup_exports, first_line_header, get_or_compute_lang_stamps,
    load_matching_sources, make_export_sig,
};

pub const CPP_SEMANTIC_ANALYZER_VERSION: &str = "cpp-sem-v1";

fn is_cpp_source(rel: &str) -> bool {
    matches!(
        GrammarId::from_path(Path::new(rel)),
        GrammarId::C | GrammarId::Cpp
    )
}

fn is_cpp_config(rel: &str) -> bool {
    rel == "CMakeLists.txt"
        || rel.ends_with("/CMakeLists.txt")
        || rel == "Makefile"
        || rel == "compile_commands.json"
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
    symbol: String, // `helper`, `Engine`, `Engine::run`
    bare_name: String,
    owner_class: Option<String>,
    kind: String, // "function" | "method" | "class" | "struct"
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
    /// `None` for free/qualified call, `Some(var)` for `var.method()` or `var->method()`.
    receiver_var: Option<String>,
    callee: String, // `helper`, `Engine::run`, `run`
    local_types: HashMap<String, String>,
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
    for kw in ["const ", "volatile ", "struct ", "class ", "typename ", "static ", "inline "] {
        s = s.strip_prefix(kw).unwrap_or(s).trim();
    }
    s = s.trim_end_matches(['*', '&', ' ']);
    if let Some(idx) = s.find('<') {
        s = s[..idx].trim();
    }
    let tail = s.rsplit("::").next().unwrap_or(s).trim();
    if matches!(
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
    ) {
        return None;
    }
    Some(tail.to_string())
}

fn extract_cpp_declarator_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut cur = node;
    for _ in 0..8 {
        match cur.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "destructor_name"
            | "qualified_identifier" => {
                let s = source[cur.byte_range()].trim();
                return (!s.is_empty()).then(|| s.to_string());
            }
            _ => {
                if let Some(next) = cur.child_by_field_name("declarator") {
                    cur = next;
                } else {
                    let mut c = cur.walk();
                    let next = cur.named_children(&mut c).find(|n| {
                        matches!(
                            n.kind(),
                            "identifier"
                                | "field_identifier"
                                | "qualified_identifier"
                                | "function_declarator"
                                | "pointer_declarator"
                                | "reference_declarator"
                        )
                    })?;
                    cur = next;
                }
            }
        }
    }
    None
}

fn has_function_declarator(node: Node<'_>) -> bool {
    let mut cur = node;
    for _ in 0..6 {
        if cur.kind() == "function_declarator" {
            return true;
        }
        if let Some(next) = cur.child_by_field_name("declarator") {
            cur = next;
        } else {
            break;
        }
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
                    && let Some(ty_n) = p.child_by_field_name("type")
                    && let Some(ty) = strip_cpp_type_name(&source[ty_n.byte_range()])
                    && let Some(dn) = p.child_by_field_name("declarator")
                    && let Some(vname) = extract_cpp_declarator_name(dn, source)
                {
                    out.insert(vname, ty);
                }
            }
            return;
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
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
            if let Some(ty_n) = node.child_by_field_name("type")
                && let Some(ty) = strip_cpp_type_name(&source[ty_n.byte_range()])
            {
                let mut dc = node.walk();
                for ch in node.named_children(&mut dc) {
                    if ch.kind() == "init_declarator" {
                        if let Some(dn) = ch.child_by_field_name("declarator")
                            && let Some(vname) = extract_cpp_declarator_name(dn, source)
                        {
                            local_types.insert(vname, ty.clone());
                        }
                    } else if matches!(
                        ch.kind(),
                        "identifier" | "pointer_declarator" | "reference_declarator"
                    ) && let Some(vname) = extract_cpp_declarator_name(ch, source)
                    {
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
                                from_symbol: from_symbol.to_string(),
                                enclosing_class: enclosing_class.map(str::to_string),
                                line,
                                receiver_var: None,
                                callee,
                                local_types: local_types.clone(),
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
                            calls.push(CppCallSite {
                                from_symbol: from_symbol.to_string(),
                                enclosing_class: enclosing_class.map(str::to_string),
                                line,
                                receiver_var: recv,
                                callee: field,
                                local_types: local_types.clone(),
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
        if matches!(ch.kind(), "class_specifier" | "struct_specifier") {
            continue;
        }
        walk_cpp_body(ch, source, from_symbol, enclosing_class, local_types, calls);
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
            if let Some(body) = node.child_by_field_name("body")
                && let Some(name_n) = node.child_by_field_name("name")
            {
                let cname = source[name_n.byte_range()].trim().to_string();
                if !cname.is_empty() {
                    let kind = if node.kind() == "class_specifier" {
                        "class"
                    } else {
                        "struct"
                    };
                    let mut bases = Vec::new();
                    let mut fields = HashMap::new();
                    let mut nc = node.walk();
                    for ch in node.named_children(&mut nc) {
                        if ch.kind() == "base_class_clause" {
                            let mut bc = ch.walk();
                            for bsub in ch.named_children(&mut bc) {
                                if matches!(
                                    bsub.kind(),
                                    "type_identifier" | "qualified_identifier"
                                ) && let Some(bt) =
                                    strip_cpp_type_name(&source[bsub.byte_range()])
                                {
                                    bases.push(bt);
                                }
                            }
                        }
                    }
                    // Pass 1: collect fields in class body
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        if member.kind() == "field_declaration"
                            && let Some(dn) = member.child_by_field_name("declarator")
                            && !has_function_declarator(dn)
                            && let Some(ty_n) = member.child_by_field_name("type")
                            && let Some(ty) = strip_cpp_type_name(&source[ty_n.byte_range()])
                            && let Some(fname) = extract_cpp_declarator_name(dn, source)
                        {
                            fields.insert(fname, ty);
                        }
                    }

                    parsed.decls.push(CppDecl {
                        file: rel.to_string(),
                        symbol: cname.clone(),
                        bare_name: cname.clone(),
                        owner_class: None,
                        kind: kind.to_string(),
                        is_definition: true,
                        line: node.start_position().row + 1,
                        signature: first_line_header(node, source),
                    });
                    parsed.classes.push(CppClassInfo {
                        file: rel.to_string(),
                        name: cname.clone(),
                        line: node.start_position().row + 1,
                        bases,
                        fields: fields.clone(),
                    });

                    // Pass 2: walk methods / nested declarations in class body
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
                let (owner_class, bare_name, symbol) = if let Some((prefix, tail)) =
                    raw_name.rsplit_once("::")
                {
                    let owner = prefix.rsplit("::").next().unwrap_or(prefix).to_string();
                    (Some(owner.clone()), tail.to_string(), format!("{owner}::{tail}"))
                } else if let Some(cls) = class_scope {
                    (Some(cls.to_string()), raw_name.clone(), format!("{cls}::{raw_name}"))
                } else {
                    (None, raw_name.clone(), raw_name)
                };
                let kind = if owner_class.is_some() {
                    "method"
                } else {
                    "function"
                };
                parsed.decls.push(CppDecl {
                    file: rel.to_string(),
                    symbol: symbol.clone(),
                    bare_name,
                    owner_class: owner_class.clone(),
                    kind: kind.to_string(),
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
            if let Some(decl) = node.child_by_field_name("declarator")
                && has_function_declarator(decl)
                && let Some(raw_name) = extract_cpp_declarator_name(decl, source)
            {
                let (owner_class, bare_name, symbol) = if let Some(cls) = class_scope {
                    (Some(cls.to_string()), raw_name.clone(), format!("{cls}::{raw_name}"))
                } else {
                    (None, raw_name.clone(), raw_name)
                };
                parsed.decls.push(CppDecl {
                    file: rel.to_string(),
                    symbol,
                    bare_name,
                    owner_class,
                    kind: if class_scope.is_some() {
                        "method"
                    } else {
                        "function"
                    }
                    .to_string(),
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
        || base.ends_with("_test.c")
        || base.ends_with("_test.cc")
        || base.ends_with("_test.cpp")
        || base.ends_with("_test.cxx")
        || base.ends_with("_unittest.cc")
        || base.ends_with("_unittest.cpp");

    let mut parsed = ParsedCppFile {
        rel: rel.to_string(),
        is_test,
        includes: Vec::new(),
        decls: Vec::new(),
        classes: Vec::new(),
        calls: Vec::new(),
    };

    // Parse `.h` files with Cpp grammar so both C and C++ headers parse classes/methods cleanly.
    let grammar = if rel.ends_with(".c") {
        GrammarId::C
    } else {
        GrammarId::Cpp
    };
    let Some(tree) = parse_tree(grammar, source) else {
        return parsed;
    };
    let empty_fields = HashMap::new();
    walk_cpp_top(
        tree.root_node(),
        rel,
        source,
        None,
        &empty_fields,
        &mut parsed,
    );
    parsed
}

fn resolve_cpp_include(from_rel: &str, include_raw: &str, known_files: &HashSet<String>) -> Option<String> {
    let inc = include_raw.replace('\\', "/");
    let from_dir = match from_rel.rsplit_once('/') {
        Some((d, _)) => d,
        None => "",
    };
    let mut candidates = Vec::new();
    if !from_dir.is_empty() {
        candidates.push(format!("{from_dir}/{inc}"));
    }
    candidates.push(inc.clone());
    candidates.push(format!("include/{inc}"));
    candidates.push(format!("src/{inc}"));
    for c in candidates {
        if known_files.contains(&c) {
            return Some(c);
        }
    }
    let suffix = format!("/{inc}");
    let matches: Vec<&String> = known_files
        .iter()
        .filter(|f| f.ends_with(&suffix))
        .collect();
    if matches.len() == 1 {
        return Some(matches[0].clone());
    }
    None
}

pub fn index_cpp_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_cpp_worktree_inner(root, worktree_id))
}

fn index_cpp_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (_canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        CPP_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_cpp_source,
        is_cpp_config,
    );

    let sources = load_matching_sources(&walked, is_cpp_source);
    if sources.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.to_string(),
            lang: "cpp".to_string(),
            config_hash,
            tree_stamp,
            edges: Vec::new(),
            exports: Vec::new(),
        });
    }

    let parsed_files: Vec<ParsedCppFile> = sources
        .par_iter()
        .map(|(rel, src)| parse_cpp_file(rel, src))
        .collect();

    let known_files: HashSet<String> = parsed_files.iter().map(|p| p.rel.clone()).collect();

    // Symbol -> best definition (prefer `is_definition == true`, then header decl)
    let mut sym_defs: HashMap<String, &CppDecl> = HashMap::new();
    let mut header_decls: Vec<&CppDecl> = Vec::new();
    let mut classes_by_name: HashMap<String, &CppClassInfo> = HashMap::new();
    let mut class_methods: HashMap<String, Vec<&CppDecl>> = HashMap::new();
    let mut exports: Vec<ExportedSymbolSig> = Vec::new();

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

    let mut edges: Vec<SemanticEdge> = Vec::new();

    // 1. Header declaration <-> implementation definition links so impact on either file connects callers!
    for hdecl in &header_decls {
        if let Some(impl_def) = sym_defs.get(&hdecl.symbol)
            && impl_def.is_definition
            && impl_def.file != hdecl.file
        {
            edges.push(SemanticEdge {
                from_file: impl_def.file.clone(),
                from_symbol: impl_def.symbol.clone(),
                from_line: impl_def.line,
                to_file: hdecl.file.clone(),
                to_symbol: hdecl.symbol.clone(),
                to_line: hdecl.line,
                kind: EdgeKind::References,
                source: EdgeSource::SyntaxInferred,
                detail: format!("cpp_impl_of_decl:{}", hdecl.symbol),
            });
            edges.push(SemanticEdge {
                from_file: hdecl.file.clone(),
                from_symbol: hdecl.symbol.clone(),
                from_line: hdecl.line,
                to_file: impl_def.file.clone(),
                to_symbol: impl_def.symbol.clone(),
                to_line: impl_def.line,
                kind: EdgeKind::ReExports,
                source: EdgeSource::SyntaxInferred,
                detail: format!("cpp_decl_to_impl:{}", hdecl.symbol),
            });
        }
    }

    // 2. C++ inheritance edges (`DynamicCandidate`)
    for pf in &parsed_files {
        for ci in &pf.classes {
            for base_name in &ci.bases {
                let Some(base_ci) = classes_by_name.get(base_name) else {
                    continue;
                };
                edges.push(SemanticEdge {
                    from_file: ci.file.clone(),
                    from_symbol: ci.name.clone(),
                    from_line: ci.line,
                    to_file: base_ci.file.clone(),
                    to_symbol: base_ci.name.clone(),
                    to_line: base_ci.line,
                    kind: EdgeKind::ImplementsTrait,
                    source: EdgeSource::DynamicCandidate,
                    detail: format!("cpp_inherits:{}->{}", ci.name, base_ci.name),
                });
                if let (Some(sub_ms), Some(base_ms)) = (
                    class_methods.get(&ci.name),
                    class_methods.get(&base_ci.name),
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
                                detail: format!("cpp_override:{}->{}", sm.symbol, bm.symbol),
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. Includes & calls
    for pf in &parsed_files {
        for inc in &pf.includes {
            if let Some(target_hdr) = resolve_cpp_include(&pf.rel, &inc.raw_path, &known_files) {
                edges.push(SemanticEdge {
                    from_file: pf.rel.clone(),
                    from_symbol: "<module>".to_string(),
                    from_line: inc.line,
                    to_file: target_hdr,
                    to_symbol: "*".to_string(),
                    to_line: 1,
                    kind: EdgeKind::Imports,
                    source: EdgeSource::SyntaxInferred,
                    detail: format!("cpp_include:{}", inc.raw_path),
                });
            }
        }

        for call in &pf.calls {
            let target_def: Option<(&CppDecl, String)> = if let Some(ref recv) = call.receiver_var {
                let recv_clean = recv.trim_start_matches("this->").trim();
                let ty_opt = if recv_clean == "this" {
                    call.enclosing_class.clone()
                } else {
                    call.local_types.get(recv_clean).cloned().or_else(|| {
                        call.enclosing_class
                            .as_ref()
                            .and_then(|c| classes_by_name.get(c))
                            .and_then(|ci| ci.fields.get(recv_clean).cloned())
                    })
                };
                ty_opt.and_then(|cls| {
                    let q = format!("{cls}::{}", call.callee);
                    sym_defs
                        .get(&q)
                        .copied()
                        .map(|d| (d, format!("cpp_member_call:{q}")))
                })
            } else {
                // Direct/qualified call (`helper()`, `Engine::run()`, `ns::Engine::run()`, or member inside class)
                let norm_callee = if let Some((p, tail)) = call.callee.rsplit_once("::") {
                    let owner = p.rsplit("::").next().unwrap_or(p);
                    format!("{owner}::{tail}")
                } else {
                    call.callee.clone()
                };
                sym_defs
                    .get(&norm_callee)
                    .copied()
                    .map(|d| (d, format!("cpp_call:{norm_callee}")))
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
                        let tail = call.callee.rsplit("::").next().unwrap_or(&call.callee);
                        sym_defs
                            .get(tail)
                            .copied()
                            .map(|d| (d, format!("cpp_call:{tail}")))
                    })
            };

            if let Some((td, detail)) = target_def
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
                    detail,
                });
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "cpp".to_string(),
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
    fn indexes_cpp_headers_implementations_member_calls_and_inheritance() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("include")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();

        fs::write(
            root.join("include/engine.hpp"),
            r#"#pragma once

class BaseEngine {
public:
    virtual int run(int x);
};

class FastEngine : public BaseEngine {
public:
    int run(int x);
};
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/engine.cpp"),
            r#"#include "engine.hpp"

int BaseEngine::run(int x) { return x; }

int FastEngine::run(int x) { return x * 2; }
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/main.cpp"),
            r#"#include "engine.hpp"

int dispatch(FastEngine* eng, int v) {
    return eng->run(v);
}
"#,
        )
        .unwrap();

        let snap = index_cpp_worktree(root, "wt-cpp").unwrap();
        assert_eq!(snap.lang, "cpp");

        // `eng->run(v)` resolves to `FastEngine::run` in `src/engine.cpp`
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "src/main.cpp"
                && e.from_symbol == "dispatch"
                && e.to_file == "src/engine.cpp"
                && e.to_symbol == "FastEngine::run"
                && e.kind == EdgeKind::Calls
        }), "{:#?}", snap.edges);

        // Header-to-impl link connects `include/engine.hpp` and `src/engine.cpp`
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "include/engine.hpp"
                && e.to_file == "src/engine.cpp"
                && e.to_symbol == "FastEngine::run"
        }), "{:#?}", snap.edges);

        // Derived override `FastEngine::run -> BaseEngine::run`
        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "FastEngine::run"
                && e.to_symbol == "BaseEngine::run"
                && e.kind == EdgeKind::ImplementsTrait
                && e.source == EdgeSource::DynamicCandidate
        }), "{:#?}", snap.edges);
    }
}
