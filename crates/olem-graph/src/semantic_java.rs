use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, field, find_in_hierarchy,
    first_line_header, text, walk_method_body,
};

pub const JAVA_SEMANTIC_ANALYZER_VERSION: &str = "java-sem-v2";

fn is_java_source(rel: &str) -> bool {
    rel.ends_with(".java")
}
fn is_java_config(rel: &str) -> bool {
    matches!(rel, "pom.xml" | "build.gradle" | "build.gradle.kts")
        || ["/pom.xml", "/build.gradle", "/build.gradle.kts"]
            .iter()
            .any(|s| rel.ends_with(s))
}

pub(crate) const LANGUAGE: SyntaxLanguage = SyntaxLanguage {
    name: "java",
    version: JAVA_SEMANTIC_ANALYZER_VERSION,
    is_source: is_java_source,
    is_config: is_java_config,
};

pub fn compute_java_stamps(root: &Path) -> (String, String) {
    LANGUAGE.stamps(root)
}

#[derive(Debug, Clone)]
struct JavaMethodInfo {
    name: String,
    qualified_symbol: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
struct JavaTypeInfo {
    file: String,
    simple_name: String,
    fqn: String,
    kind: &'static str,
    line: usize,
    signature: String,
    supertypes: Vec<String>,
    methods: Vec<JavaMethodInfo>,
}

#[derive(Debug, Clone)]
struct JavaCallSite {
    enclosing_type_fqn: Arc<str>,
    from_symbol: Arc<str>,
    line: usize,
    receiver: Option<String>,
    resolved_receiver_type: Option<String>,
    method_name: String,
    is_ctor: bool,
}

#[derive(Debug, Clone, Default)]
struct ParsedJavaFile {
    rel: String,
    package: String,
    explicit_imports: HashMap<String, String>,
    wildcard_imports: Vec<String>,
    static_imports: HashMap<String, String>,
    static_wildcards: Vec<String>,
    import_lines: Vec<(String, usize)>,
    types: Vec<JavaTypeInfo>,
    calls: Vec<JavaCallSite>,
}

fn strip_java_type_name(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_end_matches("...").trim();
    if matches!(s, "" | "void" | "var") {
        return None;
    }
    while let Some(p) = s.strip_suffix("[]") {
        s = p.trim();
    }
    if let Some(i) = s.find('<') {
        s = s[..i].trim();
    }
    if let Some(last) = s.split_whitespace().last() {
        s = last;
    }
    (!s.is_empty()
        && !matches!(
            s,
            "boolean" | "byte" | "short" | "int" | "long" | "float" | "double" | "char"
        ))
    .then(|| s.into())
}

fn extract_java_supertypes(type_node: Node<'_>, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut c = type_node.walk();
    for ch in type_node.named_children(&mut c).filter(|n| {
        matches!(
            n.kind(),
            "superclass" | "super_interfaces" | "extends_interfaces"
        )
    }) {
        let mut stack = vec![ch];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "type_identifier" | "scoped_type_identifier" => {
                    if let Some(t) = strip_java_type_name(&source[n.byte_range()]) {
                        out.push(t);
                    }
                }
                "generic_type" => {
                    if let Some(t) = n
                        .named_child(0)
                        .and_then(|f| strip_java_type_name(&source[f.byte_range()]))
                    {
                        out.push(t);
                    }
                }
                _ => {
                    let mut nc = n.walk();
                    stack.extend(n.named_children(&mut nc));
                }
            }
        }
    }
    out
}

fn java_type(node: Node<'_>, source: &str) -> Option<String> {
    field(node, "type", source).and_then(strip_java_type_name)
}

// A local whose type is unknown still shadows an identically named field.
type JavaBindings = HashMap<String, Option<String>>;

fn java_params(node: Node<'_>, source: &str, out: &mut JavaBindings) {
    let Some(params) = node.child_by_field_name("parameters") else {
        return;
    };
    for arg in params.named_children(&mut params.walk()) {
        if let Some(name) = field(arg, "name", source) {
            out.insert(name.into(), java_type(arg, source));
        } else if arg.kind() == "spread_parameter" {
            let mut cursor = arg.walk();
            let mut children = arg
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "modifiers");
            if let Some(ty) = children.next()
                && let Some(name) = children.find_map(|n| field(n, "name", source))
            {
                out.insert(name.into(), strip_java_type_name(text(ty, source)));
            }
        }
    }
}

fn java_variables<'a>(node: Node<'a>, source: &str, mut bind: impl FnMut(&str, Option<Node<'a>>)) {
    for var in node.named_children(&mut node.walk()) {
        if var.kind() == "variable_declarator"
            && let Some(name) = field(var, "name", source)
        {
            bind(name, var.child_by_field_name("value"));
        }
    }
}

fn collect_java_calls(
    node: Node<'_>,
    source: &str,
    enclosing_type_fqn: &str,
    from_symbol: &str,
    fields: &JavaBindings,
    calls: &mut Vec<JavaCallSite>,
    anonymous_counts: &mut HashMap<Arc<str>, usize>,
) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let mut params = HashMap::new();
    java_params(node, source, &mut params);
    // Named types are indexed separately. Enter an anonymous class only after its constructor arguments.
    let mut owners: Vec<(usize, Arc<str>, Arc<str>)> = vec![(
        body.end_byte(),
        enclosing_type_fqn.into(),
        from_symbol.into(),
    )];
    walk_method_body(body, fields, params, |node, types| {
        while owners.len() > 1 && owners.last().unwrap().0 <= node.start_byte() {
            owners.pop();
        }
        let (_, owner, caller) = owners.last().unwrap();
        match node.kind() {
            "class_body" => {
                let next_anonymous = anonymous_counts.entry(Arc::clone(owner)).or_default();
                *next_anonymous += 1;
                let id = format!("{owner}${next_anonymous}");
                owners.push((node.end_byte(), id.into(), "<init>".into()));
            }
            "method_declaration" => {
                if let Some(name) = field(node, "name", source) {
                    let symbol = format!("{}::{name}", owner.rsplit('.').next().unwrap());
                    owners.push((node.end_byte(), Arc::clone(owner), symbol.into()));
                    java_params(node, source, types.locals());
                }
            }
            "field_declaration" | "local_variable_declaration" => {
                let declared = java_type(node, source);
                java_variables(node, source, |name, value| {
                    let ty = declared.clone().or_else(|| {
                        let value = value?;
                        match value.kind() {
                            "object_creation_expression" => java_type(value, source),
                            "identifier" | "field_access" => {
                                types.receiver_type(text(value, source)).flatten()
                            }
                            _ => None,
                        }
                    });
                    types.locals().insert(name.into(), ty);
                });
            }
            "enhanced_for_statement" => {
                if let Some(name) = field(node, "name", source) {
                    types.locals().insert(name.into(), java_type(node, source));
                }
            }
            "method_invocation" | "object_creation_expression" => {
                let is_ctor = node.kind() == "object_creation_expression";
                let (receiver, resolved, method_name) = if is_ctor {
                    let Some(ty) = java_type(node, source) else {
                        return;
                    };
                    let simple = ty.rsplit('.').next().unwrap().to_string();
                    (Some(ty), None, simple)
                } else {
                    let Some(name) = field(node, "name", source) else {
                        return;
                    };
                    let object = node.child_by_field_name("object");
                    let recv = object.map(|obj| text(obj, source));
                    let binding = object.and_then(|obj| match obj.kind() {
                        "array_access" => field(obj, "array", source),
                        _ => recv,
                    });
                    let resolved = binding.and_then(|r| types.receiver_type(r)).flatten();
                    let receiver = recv.map(|r| r.strip_prefix("this.").unwrap_or(r).to_owned());
                    (receiver, resolved, name.into())
                };
                calls.push(JavaCallSite {
                    enclosing_type_fqn: Arc::clone(owner),
                    from_symbol: Arc::clone(caller),
                    line: node.start_position().row + 1,
                    receiver,
                    resolved_receiver_type: resolved,
                    method_name,
                    is_ctor,
                });
            }
            _ => {}
        }
    });
}

fn collect_java_type_decl(
    node: Node<'_>,
    enclosing_prefix: Option<&str>,
    source: &str,
    parsed: &mut ParsedJavaFile,
) {
    let kind = match node.kind() {
        "class_declaration" => "class",
        "interface_declaration" | "annotation_type_declaration" => "interface",
        "enum_declaration" => "enum",
        "record_declaration" => "record",
        _ => return,
    };
    let Some(simple) = field(node, "name", source).map(str::to_owned) else {
        return;
    };
    let prefix = enclosing_prefix.unwrap_or(&parsed.package);
    let fqn = if prefix.is_empty() {
        simple.clone()
    } else {
        format!("{prefix}.{simple}")
    };
    let mut fields = HashMap::new();
    if node.kind() == "record_declaration" {
        java_params(node, source, &mut fields);
    }
    let mut method_nodes = Vec::new();
    let supertypes = extract_java_supertypes(node, source);
    if let Some(body) = node.child_by_field_name("body") {
        let mut bc = body.walk();
        for member in body.named_children(&mut bc) {
            match member.kind() {
                "field_declaration" => {
                    let ty = java_type(member, source);
                    java_variables(member, source, |name, _| {
                        fields.insert(name.into(), ty.clone());
                    });
                }
                "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration" => method_nodes.push(member),
                _ => collect_java_type_decl(member, Some(&fqn), source, parsed),
            }
        }
    }
    let mut methods = Vec::with_capacity(method_nodes.len());
    let mut anonymous_counts = HashMap::new();
    for member in method_nodes {
        if let Some(name) = field(member, "name", source) {
            let symbol = format!("{simple}::{name}");
            collect_java_calls(
                member,
                source,
                &fqn,
                &symbol,
                &fields,
                &mut parsed.calls,
                &mut anonymous_counts,
            );
            methods.push(JavaMethodInfo {
                name: name.into(),
                qualified_symbol: symbol,
                line: member.start_position().row + 1,
                signature: first_line_header(member, source),
            });
        }
    }
    parsed.types.push(JavaTypeInfo {
        file: parsed.rel.clone(),
        simple_name: simple,
        fqn,
        kind,
        line: node.start_position().row + 1,
        signature: first_line_header(node, source),
        supertypes,
        methods,
    });
}

fn parse_java_file(rel: &str, source: &str) -> ParsedJavaFile {
    let mut parsed = ParsedJavaFile {
        rel: rel.into(),
        ..Default::default()
    };
    let Some(tree) = parse_tree(GrammarId::Java, source) else {
        return parsed;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "package_declaration" => {
                parsed.package = source[child.byte_range()]
                    .trim()
                    .trim_start_matches("package")
                    .trim_end_matches(';')
                    .trim()
                    .into();
            }
            "import_declaration" => {
                let line = child.start_position().row + 1;
                let raw = source[child.byte_range()]
                    .trim()
                    .trim_start_matches("import")
                    .trim_end_matches(';')
                    .trim();
                let (is_static, spec) = raw
                    .strip_prefix("static ")
                    .map_or((false, raw), |r| (true, r.trim()));
                if spec.is_empty() {
                    continue;
                }
                if is_static {
                    if let Some(owner) = spec.strip_suffix(".*") {
                        parsed.static_wildcards.push(owner.into());
                        parsed.import_lines.push((owner.into(), line));
                    } else if let Some((owner, member)) = spec.rsplit_once('.') {
                        parsed.static_imports.insert(member.into(), owner.into());
                        parsed.import_lines.push((owner.into(), line));
                    }
                } else if let Some(pkg) = spec.strip_suffix(".*") {
                    parsed.wildcard_imports.push(pkg.into());
                } else if let Some((_, simple)) = spec.rsplit_once('.') {
                    parsed.explicit_imports.insert(simple.into(), spec.into());
                    parsed.import_lines.push((spec.into(), line));
                }
            }
            _ => collect_java_type_decl(child, None, source, &mut parsed),
        }
    }
    parsed
}

pub fn index_java_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedJavaFile>> =
        LazyLock::new(SemanticParsedFileCache::default);
    LANGUAGE.index(root, worktree_id, &CACHE, parse_java_file, resolve)
}

fn resolve(
    _: &Path,
    _: &[WalkedFileEntry],
    parsed_files: &[Arc<ParsedJavaFile>],
) -> Result<SyntaxGraph> {
    let mut graph = SyntaxGraph::default();
    let mut by_fqn = HashMap::new();
    let mut by_pkg_simple = HashMap::new();
    let mut by_simple = HashMap::new();
    for pf in parsed_files {
        let is_test = pf.rel.contains("/src/test/")
            || pf.rel.starts_with("src/test/")
            || pf.rel.ends_with("Test.java")
            || pf.rel.ends_with("Tests.java");
        for ty in &pf.types {
            let name = ty.simple_name.as_str();
            by_fqn.insert(ty.fqn.as_str(), ty);
            by_pkg_simple.insert((pf.package.as_str(), name), ty.fqn.as_str());
            by_simple
                .entry(name)
                .and_modify(|candidate| *candidate = None)
                .or_insert(Some(ty.fqn.as_str()));
            if !is_test {
                graph.export(&ty.file, &ty.simple_name, ty.kind, &ty.signature, ty.line);
                for m in &ty.methods {
                    graph.export(
                        &ty.file,
                        &m.qualified_symbol,
                        "method",
                        &m.signature,
                        m.line,
                    );
                }
            }
        }
    }
    let resolve_type_fqn = |pf: &ParsedJavaFile, raw: &str| {
        let name = raw.trim();
        let in_package = |pkg: &str| by_pkg_simple.get(&(pkg, name)).copied();
        by_fqn
            .get(name)
            .or_else(|| {
                pf.explicit_imports
                    .get(name)
                    .and_then(|fqn| by_fqn.get(fqn.as_str()))
            })
            .map(|ty| ty.fqn.as_str())
            .or_else(|| in_package(&pf.package))
            .or_else(|| pf.wildcard_imports.iter().find_map(|pkg| in_package(pkg)))
            .or_else(|| by_simple.get(name).copied().flatten())
    };
    let mut methods = HashMap::new();
    for (&name, &ty) in &by_fqn {
        for method in &ty.methods {
            methods
                .entry((name, method.name.as_str()))
                .or_insert((ty, method));
        }
    }
    let mut resolved_supers = HashMap::new();
    for pf in parsed_files {
        for ty in &pf.types {
            let supers: Vec<_> = ty
                .supertypes
                .iter()
                .filter_map(|s| resolve_type_fqn(pf, s).map(str::to_owned))
                .collect();
            if !supers.is_empty() {
                resolved_supers.insert(ty.fqn.as_str(), supers);
            }
        }
    }
    let parents = |name: &str| resolved_supers.get(name).map(Vec::as_slice);
    let find_method_on_type = |start: &str, method: &str| {
        find_in_hierarchy(start, parents, |owner| {
            methods.get(&(owner, method)).copied()
        })
    };

    for pf in parsed_files {
        for (fqn, line) in &pf.import_lines {
            if let Some(t) = by_fqn.get(fqn.as_str()) {
                graph.link(
                    (&pf.rel, "<module>", *line),
                    (&t.file, &t.simple_name, t.line),
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("java_import:{fqn}"),
                );
            }
        }
        for ty in &pf.types {
            for sup_fqn in parents(&ty.fqn).into_iter().flatten() {
                let sup = by_fqn[sup_fqn.as_str()];
                graph.link(
                    (&ty.file, &ty.simple_name, ty.line),
                    (&sup.file, &sup.simple_name, sup.line),
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("java_impl:{}->{}", ty.simple_name, sup.simple_name),
                );
                for m in &ty.methods {
                    if let Some((_, sm)) = methods.get(&(sup.fqn.as_str(), m.name.as_str())) {
                        graph.link(
                            (&ty.file, &m.qualified_symbol, m.line),
                            (&sup.file, &sm.qualified_symbol, sm.line),
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!(
                                "java_override:{}->{}",
                                m.qualified_symbol, sm.qualified_symbol
                            ),
                        );
                    }
                }
            }
        }
        for call in &pf.calls {
            let caller: (&str, &str, usize) = (&pf.rel, &call.from_symbol, call.line);
            if call.is_ctor {
                if let Some(ty_raw) = call.receiver.as_deref()
                    && let Some(tfqn) = resolve_type_fqn(pf, ty_raw)
                {
                    let tt = by_fqn[tfqn];
                    let (ts, tl) = methods
                        .get(&(tfqn, tt.simple_name.as_str()))
                        .map(|(_, m)| m)
                        .map(|m| (m.qualified_symbol.as_str(), m.line))
                        .unwrap_or((tt.simple_name.as_str(), tt.line));
                    graph.link(
                        caller,
                        (&tt.file, ts, tl),
                        EdgeKind::Calls,
                        EdgeSource::SyntaxInferred,
                        format!("java_new:{}", tt.simple_name),
                    );
                }
                continue;
            }
            let target = match call.receiver.as_deref() {
                None | Some("this") => {
                    find_method_on_type(&call.enclosing_type_fqn, &call.method_name)
                        .map(|(t, m)| (t, m, format!("java_this_call:{}", m.qualified_symbol)))
                        .or_else(|| {
                            if let Some(owner) = pf.static_imports.get(&call.method_name) {
                                return find_method_on_type(owner, &call.method_name).map(
                                    |(t, m)| {
                                        (t, m, format!("java_static_import:{}", m.qualified_symbol))
                                    },
                                );
                            }
                            pf.static_wildcards.iter().find_map(|o| {
                                find_method_on_type(o, &call.method_name).map(|(t, m)| {
                                    (t, m, format!("java_static_wildcard:{}", m.qualified_symbol))
                                })
                            })
                        })
                }
                Some("super") => parents(&call.enclosing_type_fqn).and_then(|ss| {
                    ss.iter().find_map(|sf| {
                        find_method_on_type(sf, &call.method_name)
                            .map(|(t, m)| (t, m, format!("java_super_call:{}", m.qualified_symbol)))
                    })
                }),
                Some(recv) => call
                    .resolved_receiver_type
                    .as_deref()
                    .and_then(|tn| resolve_type_fqn(pf, tn))
                    .or_else(|| resolve_type_fqn(pf, recv))
                    .and_then(|tfqn| {
                        find_method_on_type(tfqn, &call.method_name)
                            .map(|(t, m)| (t, m, format!("java_call:{recv}.{}", call.method_name)))
                    }),
            };
            if let Some((tt, tm, detail)) = target
                && !(tt.file == pf.rel && tm.qualified_symbol == call.from_symbol.as_ref())
            {
                graph.link(
                    caller,
                    (&tt.file, &tm.qualified_symbol, tm.line),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    detail,
                );
            }
        }
    }
    Ok(graph)
}
