use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::CandidateSources;
use crate::outline::{c_declarator_name, c_parameter_list};
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    ResolutionScope, SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, cached_lookup, field,
    find_in_hierarchy, first_line_header, recover_tree, relative_source_path, walk_method_body,
};

pub const CPP_SEMANTIC_ANALYZER_VERSION: &str = "cpp-sem-v3";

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

pub(crate) const LANGUAGE: SyntaxLanguage = SyntaxLanguage {
    name: "cpp",
    version: CPP_SEMANTIC_ANALYZER_VERSION,
    is_source: is_cpp_source,
    is_config: is_cpp_config,
};

pub fn compute_cpp_stamps(root: &Path) -> (String, String) {
    LANGUAGE.stamps(root)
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
    kind: &'static str,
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

#[derive(Debug, Clone, Default)]
struct ParsedCppFile {
    parse_issue: Option<String>,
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

fn has_function_declarator(mut cur: Node<'_>) -> bool {
    loop {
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

fn cpp_bindings(node: Node<'_>, source: &str, bindings: &mut HashMap<String, String>) {
    let Some(ty) = field(node, "type", source).and_then(strip_cpp_type_name) else {
        return;
    };
    for decl in node.children_by_field_name("declarator", &mut node.walk()) {
        if !has_function_declarator(decl)
            && let Some(name) = c_declarator_name(decl, source)
        {
            bindings.insert(name.into(), ty.clone());
        }
    }
}

fn collect_cpp_calls(
    body: Node<'_>,
    decl: Node<'_>,
    source: &str,
    from_symbol: &str,
    enclosing_class: Option<&str>,
    fields: &HashMap<String, String>,
    calls: &mut Vec<CppCallSite>,
) {
    let mut params = HashMap::new();
    if let Some(list) = c_parameter_list(decl) {
        for p in list.named_children(&mut list.walk()) {
            if matches!(
                p.kind(),
                "parameter_declaration" | "optional_parameter_declaration"
            ) {
                cpp_bindings(p, source, &mut params);
            }
        }
    }
    walk_method_body(body, fields, params, |node, types| match node.kind() {
        "declaration" => cpp_bindings(node, source, types.locals()),
        "call_expression" => {
            let Some(func) = node.child_by_field_name("function") else {
                return;
            };
            let (target, receiver) = match func.kind() {
                "identifier" | "qualified_identifier" => (func, None),
                "field_expression" => {
                    let Some(member) = func.child_by_field_name("field") else {
                        return;
                    };
                    // 这里只能按变量或字段名查类型。链式调用的返回值无法按名称解析，
                    // 仍由遍历器继续访问内部调用和各层的参数。
                    let receiver = func.child_by_field_name("argument");
                    if receiver.is_some_and(|node| node.kind() == "call_expression") {
                        return;
                    }
                    let receiver = receiver
                        .map(|node| source[node.byte_range()].trim())
                        .filter(|s| !s.is_empty());
                    (member, receiver)
                }
                _ => return,
            };
            let callee = source[target.byte_range()].trim();
            if !callee.is_empty() {
                calls.push(CppCallSite {
                    from_symbol: from_symbol.into(),
                    enclosing_class: enclosing_class.map(str::to_owned),
                    line: node.start_position().row + 1,
                    receiver_var: receiver.map(str::to_owned),
                    resolved_receiver_type: receiver.and_then(|recv| types.receiver_type(recv)),
                    callee: callee.into(),
                });
            }
        }
        _ => {}
    });
}

fn walk_cpp_top(
    node: Node<'_>,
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
                    for member in body.named_children(&mut body.walk()) {
                        if member.kind() == "field_declaration" {
                            cpp_bindings(member, source, &mut fields);
                        }
                    }
                    let line = node.start_position().row + 1;
                    parsed.decls.push(CppDecl {
                        file: parsed.rel.clone(),
                        symbol: cname.clone(),
                        bare_name: cname.clone(),
                        owner_class: None,
                        kind: if node.kind() == "class_specifier" {
                            "class"
                        } else {
                            "struct"
                        },
                        is_definition: true,
                        line,
                        signature: first_line_header(node, source),
                    });
                    for member in body.named_children(&mut body.walk()) {
                        walk_cpp_top(member, source, Some(&cname), &fields, parsed);
                    }
                    parsed.classes.push(CppClassInfo {
                        file: parsed.rel.clone(),
                        name: cname,
                        line,
                        bases,
                        fields,
                    });
                }
            }
            return;
        }
        "function_definition" | "declaration" | "field_declaration" => {
            let definition = node.kind() == "function_definition";
            for decl in node.children_by_field_name("declarator", &mut node.walk()) {
                if !definition && !has_function_declarator(decl) {
                    continue;
                }
                let Some(name) = c_declarator_name(decl, source) else {
                    continue;
                };
                let (owner, bare) =
                    if definition && let Some((prefix, method)) = name.rsplit_once("::") {
                        (prefix.rsplit("::").next(), method)
                    } else {
                        (class_scope, name)
                    };
                let symbol =
                    owner.map_or_else(|| bare.to_owned(), |name| format!("{name}::{bare}"));
                if definition && let Some(body) = node.child_by_field_name("body") {
                    collect_cpp_calls(
                        body,
                        decl,
                        source,
                        &symbol,
                        owner,
                        class_fields,
                        &mut parsed.calls,
                    );
                }
                parsed.decls.push(CppDecl {
                    file: parsed.rel.clone(),
                    symbol,
                    bare_name: bare.into(),
                    owner_class: owner.map(str::to_owned),
                    kind: if owner.is_some() {
                        "method"
                    } else {
                        "function"
                    },
                    is_definition: definition,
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
        walk_cpp_top(ch, source, class_scope, class_fields, parsed);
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
        ..Default::default()
    };
    let grammar = if rel.ends_with(".c") {
        GrammarId::C
    } else {
        GrammarId::Cpp
    };
    if let Some(tree) = recover_tree(rel, grammar, source, &mut parsed.parse_issue) {
        walk_cpp_top(tree.root_node(), source, None, &HashMap::new(), &mut parsed);
    }
    parsed
}

fn include_key(path: &str) -> std::borrow::Cow<'_, str> {
    let name = path.rsplit('/').next().unwrap();
    if cfg!(windows) {
        name.to_ascii_lowercase().into()
    } else {
        name.into()
    }
}

fn resolve_cpp_include<'a>(
    from_rel: &str,
    raw: &str,
    by_name: &HashMap<std::borrow::Cow<'a, str>, Vec<&'a str>>,
) -> Option<&'a str> {
    let inc = raw.replace('\\', "/");
    let paths = by_name.get(include_key(&inc).as_ref())?;
    let local = relative_source_path(from_rel, &inc);
    let candidates = [
        local,
        Some(inc.clone()),
        Some(format!("include/{inc}")),
        Some(format!("src/{inc}")),
    ];
    for candidate in candidates.iter().flatten() {
        if let Some(path) = paths.iter().copied().find(|&p| p == candidate) {
            return Some(path);
        }
    }
    if cfg!(windows)
        && let Some(path) = candidates.iter().flatten().find_map(|candidate| {
            paths
                .iter()
                .copied()
                .find(|p| p.eq_ignore_ascii_case(candidate))
        })
    {
        return Some(path);
    }
    let suffix = format!("/{inc}");
    let mut matched = paths.iter().copied().filter(|path| {
        path.ends_with(&suffix)
            || (cfg!(windows)
                && path
                    .as_bytes()
                    .get(path.len().saturating_sub(suffix.len())..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes())))
    });
    let unique = matched.next()?;
    matched.next().is_none().then_some(unique)
}

pub fn index_cpp_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedCppFile>> =
        LazyLock::new(SemanticParsedFileCache::default);
    LANGUAGE.index(root, worktree_id, &CACHE, parse_cpp_file, resolve)
}

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
) -> Result<Vec<olem_proto::SemanticEdge>> {
    input.syntax(None, parse_cpp_file, resolve)
}

fn resolve(
    _: &Path,
    _: &[WalkedFileEntry],
    parsed_files: &[Arc<ParsedCppFile>],
    scope: ResolutionScope,
) -> Result<SyntaxGraph> {
    let mut graph = SyntaxGraph::new(scope);
    graph.parse_issue = parsed_files.iter().find_map(|f| f.parse_issue.clone());
    let mut declarations = HashMap::new();
    let mut ambiguous = HashSet::new();
    let mut by_name: HashMap<_, Vec<_>> = HashMap::new();
    let mut sym_defs = HashMap::new();
    let mut header_decls = Vec::new();
    let mut classes_by_name = HashMap::new();
    let mut class_methods: HashMap<_, Vec<_>> = HashMap::new();
    let mut base_methods = HashMap::new();
    for pf in parsed_files {
        by_name
            .entry(include_key(&pf.rel))
            .or_default()
            .push(pf.rel.as_str());
        if scope == ResolutionScope::Candidates {
            declarations.insert(pf.rel.as_str(), &pf.decls);
        }
        for d in &pf.decls {
            if !pf.is_test {
                graph.export(&d.file, &d.symbol, d.kind, &d.signature, d.line);
            }
            if d.is_definition {
                if let Some(prev) = sym_defs.insert(d.symbol.as_str(), d)
                    && scope == ResolutionScope::Candidates
                    && prev.is_definition
                {
                    ambiguous.insert(d.symbol.as_str());
                }
            } else {
                header_decls.push(d);
                sym_defs.entry(d.symbol.as_str()).or_insert(d);
            }
            if let Some(ref cls) = d.owner_class {
                class_methods.entry(cls.as_str()).or_default().push(d);
                base_methods
                    .entry((cls.as_str(), d.bare_name.as_str()))
                    .or_insert(d);
            }
        }
        for ci in &pf.classes {
            classes_by_name.entry(ci.name.as_str()).or_insert(ci);
        }
    }

    let parents = |name: &str| {
        classes_by_name
            .get(name)
            .map(|class| class.bases.as_slice())
    };
    for hdecl in &header_decls {
        if let Some(imp) = sym_defs.get(hdecl.symbol.as_str())
            && imp.is_definition
            && imp.file != hdecl.file
        {
            graph.link(
                (&imp.file, &imp.symbol, imp.line),
                (&hdecl.file, &hdecl.symbol, hdecl.line),
                EdgeKind::References,
                EdgeSource::SyntaxInferred,
                format!("cpp_impl_of_decl:{}", hdecl.symbol),
            );
            graph.link(
                (&hdecl.file, &hdecl.symbol, hdecl.line),
                (&imp.file, &imp.symbol, imp.line),
                EdgeKind::ReExports,
                EdgeSource::SyntaxInferred,
                format!("cpp_decl_to_impl:{}", hdecl.symbol),
            );
        }
    }
    for pf in parsed_files {
        for ci in &pf.classes {
            for base_name in &ci.bases {
                let Some(base_ci) = classes_by_name.get(base_name.as_str()) else {
                    continue;
                };
                graph.link(
                    (&ci.file, &ci.name, ci.line),
                    (&base_ci.file, &base_ci.name, base_ci.line),
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("cpp_inherits:{}->{}", ci.name, base_ci.name),
                );
                for sm in class_methods.get(ci.name.as_str()).into_iter().flatten() {
                    if let Some(bm) =
                        base_methods.get(&(base_ci.name.as_str(), sm.bare_name.as_str()))
                    {
                        graph.link(
                            (&sm.file, &sm.symbol, sm.line),
                            (&bm.file, &bm.symbol, bm.line),
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!("cpp_override:{}->{}", sm.symbol, bm.symbol),
                        );
                    }
                }
            }
        }
        // A unique bare name in a partial tree is insufficient. Require a declaration
        // in the caller or one of its directly included headers.
        let mut visible = HashSet::new();
        if scope == ResolutionScope::Candidates {
            visible.extend(pf.decls.iter().map(|d| d.symbol.as_str()));
        }
        for inc in &pf.includes {
            if let Some(hdr) = resolve_cpp_include(&pf.rel, &inc.raw_path, &by_name) {
                if let Some(decls) = declarations.get(hdr) {
                    visible.extend(decls.iter().map(|d| d.symbol.as_str()));
                }
                graph.link(
                    (&pf.rel, "<module>", inc.line),
                    (hdr, "*", 1),
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("cpp_include:{}", inc.raw_path),
                );
            }
        }
        let lookup = |symbol: &str| {
            let decl = *sym_defs.get(symbol)?;
            if scope == ResolutionScope::Candidates
                && (!decl.is_definition || ambiguous.contains(symbol) || !visible.contains(symbol))
            {
                return None;
            }
            Some(decl)
        };
        // 头文件可见性取决于调用所在文件，不能跨文件复用查找结果。
        let mut member = cached_lookup(pf.calls.len(), |(owner, name)| {
            find_in_hierarchy(owner, parents, |class| {
                let method = base_methods.get(&(class, name))?;
                lookup(&method.symbol)
            })
        });
        let mut field_type = cached_lookup(pf.calls.len(), |(owner, name): (&str, &str)| {
            find_in_hierarchy(owner, parents, |class| {
                classes_by_name
                    .get(class)?
                    .fields
                    .get(name)
                    .map(String::as_str)
            })
        });
        for call in &pf.calls {
            let callee = call.callee.as_str();
            let owner = call.enclosing_class.as_deref();
            let target_def = if let Some(recv) = call.receiver_var.as_deref() {
                let rc = recv.trim_start_matches("this->").trim();
                let ty = if rc == "this" {
                    owner
                } else {
                    call.resolved_receiver_type
                        .as_deref()
                        .or_else(|| field_type((owner?, rc)))
                };
                ty.and_then(|cls| member((cls, callee)))
                    .map(|decl| (decl, "cpp_member_call"))
            } else {
                let normalized = callee
                    .rsplit_once("::")
                    .filter(|_| scope == ResolutionScope::Worktree)
                    .map(|(p, t)| format!("{}::{t}", p.rsplit("::").next().unwrap()));
                owner
                    .and_then(|cls| member((cls, callee)))
                    .map(|decl| (decl, "cpp_this_call"))
                    .or_else(|| {
                        lookup(normalized.as_deref().unwrap_or(callee))
                            .or_else(|| {
                                if scope == ResolutionScope::Candidates {
                                    return None;
                                }
                                lookup(callee.rsplit("::").next().unwrap())
                            })
                            .map(|decl| (decl, "cpp_call"))
                    })
            };
            if let Some((td, kind)) = target_def
                && !(td.file == pf.rel && td.symbol == call.from_symbol)
            {
                graph.link(
                    (&pf.rel, &call.from_symbol, call.line),
                    (&td.file, &td.symbol, td.line),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    format!("{kind}:{}", td.symbol),
                );
            }
        }
    }
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_inherited_calls_respect_each_callers_includes() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            ("api.hpp", "struct A { void run() {} }; struct B : A {};"),
            ("a.cpp", "void first(B &b) { b.run(); }"),
            (
                "b.cpp",
                "#include \"api.hpp\"\nvoid use(B &b) { b.run();\n b.run(); }",
            ),
            ("c.cpp", "void last(B &b) { b.run(); }"),
        ];
        let result = crate::resolve_candidate_calls(dir.path(), &files, &[]).unwrap();
        let calls: Vec<_> = result
            .edges
            .iter()
            .map(|e| (e.from_file.as_str(), e.from_line, e.to_symbol.as_str()))
            .collect();
        assert_eq!(calls, [("b.cpp", 2, "A::run"), ("b.cpp", 3, "A::run")]);
    }

    #[test]
    fn method_chains_retain_the_receiver_and_nested_argument_calls_once() {
        let source = format!(
            "void use(Pipe &p) {{ p.next(first()){}.done(last()); }}",
            ".next(1)".repeat(128)
        );
        let file = parse_cpp_file("client.cpp", &source);
        let names: Vec<_> = file.calls.iter().map(|call| call.callee.as_str()).collect();
        assert_eq!(names, ["next", "first", "last"]);
        assert_eq!(
            file.calls[0].resolved_receiver_type.as_deref(),
            Some("Pipe")
        );
    }
}
