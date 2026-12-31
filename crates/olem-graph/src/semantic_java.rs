use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::CandidateSources;
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    ResolutionScope, SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, cached_lookup, field,
    first_line_header, recover_tree, text, walk_method_body,
};

pub const JAVA_SEMANTIC_ANALYZER_VERSION: &str = "java-sem-v6";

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
    parameter_types: Vec<String>,
    return_type: Option<String>,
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
enum JavaReceiver {
    Name(String),
    // Preorder visits the longest receiver first. Nested calls can share its source.
    Invocation {
        source: Arc<str>,
        range: Range<usize>,
    },
}

impl JavaReceiver {
    fn invocation(span: Range<usize>, source: &str, chain: &mut Option<(usize, Arc<str>)>) -> Self {
        if let Some((base, buffer)) = chain
            && span.start >= *base
            && span.end <= *base + buffer.len()
        {
            return Self::Invocation {
                source: Arc::clone(buffer),
                range: span.start - *base..span.end - *base,
            };
        }
        let buffer: Arc<str> = source[span.clone()].into();
        *chain = Some((span.start, Arc::clone(&buffer)));
        Self::Invocation {
            source: buffer,
            range: 0..span.len(),
        }
    }
    fn text(&self) -> &str {
        match self {
            Self::Name(name) => name,
            Self::Invocation { source, range } => {
                let raw = source[range.clone()].trim();
                raw.strip_prefix("this.").unwrap_or(raw)
            }
        }
    }
}

#[derive(Debug, Clone)]
struct JavaCallSite {
    enclosing_type_fqn: Arc<str>,
    from_symbol: Arc<str>,
    declaration_line: usize,
    line: usize,
    receiver: Option<JavaReceiver>,
    resolved_receiver_type: Option<String>,
    receiver_call_span: Option<(usize, usize)>,
    call_span: (usize, usize),
    method_name: String,
    arguments: Vec<String>,
    service_type: Option<String>,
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
    parse_error: Option<String>,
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

#[derive(Debug, Clone)]
enum JavaBinding {
    Type(String),
    CallResult((usize, usize)),
}

// A local whose type is unknown still shadows an identically named field.
type JavaBindings = HashMap<String, Option<JavaBinding>>;

fn java_params(node: Node<'_>, source: &str, out: &mut JavaBindings) {
    let Some(params) = node.child_by_field_name("parameters") else {
        return;
    };
    for arg in params.named_children(&mut params.walk()) {
        if let Some(name) = field(arg, "name", source) {
            out.insert(
                name.into(),
                java_declared_type(arg, source).map(JavaBinding::Type),
            );
        } else if arg.kind() == "spread_parameter" {
            let mut cursor = arg.walk();
            let mut children = arg
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "modifiers");
            if let Some(ty) = children.next()
                && let Some(name) = children.find_map(|n| field(n, "name", source))
            {
                out.insert(
                    name.into(),
                    strip_java_type_name(text(ty, source)).map(JavaBinding::Type),
                );
            }
        }
    }
}

fn java_parameter_types(node: Node<'_>, source: &str) -> Vec<String> {
    node.child_by_field_name("parameters")
        .map(|params| {
            params
                .named_children(&mut params.walk())
                .filter(|arg| !matches!(arg.kind(), "receiver_parameter"))
                .map(|arg| {
                    field(arg, "type", source)
                        .unwrap_or("")
                        .split_whitespace()
                        .collect::<String>()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn java_declared_type(node: Node<'_>, source: &str) -> Option<String> {
    let ty = field(node, "type", source)?;
    (ty != "var").then(|| ty.split_whitespace().collect())
}

fn java_argument_type(
    node: Node<'_>,
    source: &str,
    binding: impl FnOnce(&str) -> Option<JavaBinding>,
) -> String {
    let raw = text(node, source);
    match node.kind() {
        "string_literal" => "String",
        "character_literal" => "char",
        "true" | "false" => "boolean",
        "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal" => {
            if raw.ends_with(['l', 'L']) {
                "long"
            } else {
                "int"
            }
        }
        "decimal_floating_point_literal" | "hex_floating_point_literal" => {
            if raw.ends_with(['f', 'F']) {
                "float"
            } else {
                "double"
            }
        }
        "identifier" | "field_access" => {
            if let Some(JavaBinding::Type(ty)) = binding(raw) {
                return ty;
            } else {
                ""
            }
        }
        "object_creation_expression" | "cast_expression" => {
            return java_declared_type(node, source).unwrap_or_default();
        }
        _ => "",
    }
    .into()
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
    let declaration_line = node.start_position().row + 1;
    // Named types are indexed separately. Enter an anonymous class only after its constructor arguments.
    let mut owners: Vec<(usize, Arc<str>, Arc<str>)> = vec![(
        body.end_byte(),
        enclosing_type_fqn.into(),
        from_symbol.into(),
    )];
    let mut chain: Option<(usize, Arc<str>)> = None;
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
                let declared = java_declared_type(node, source);
                java_variables(node, source, |name, value| {
                    let binding = declared.clone().map(JavaBinding::Type).or_else(|| {
                        let value = value?;
                        match value.kind() {
                            "object_creation_expression" => {
                                java_type(value, source).map(JavaBinding::Type)
                            }
                            "identifier" | "field_access" => {
                                types.receiver_type(text(value, source)).flatten()
                            }
                            "method_invocation" => Some(JavaBinding::CallResult((
                                value.start_byte(),
                                value.end_byte(),
                            ))),
                            _ => None,
                        }
                    });
                    types.locals().insert(name.into(), binding);
                });
            }
            "enhanced_for_statement" => {
                if let Some(name) = field(node, "name", source) {
                    types
                        .locals()
                        .insert(name.into(), java_type(node, source).map(JavaBinding::Type));
                }
            }
            "method_invocation" | "object_creation_expression" => {
                let is_ctor = node.kind() == "object_creation_expression";
                let mut receiver_call_span = None;
                let (receiver, resolved, method_name) = if is_ctor {
                    let Some(ty) = java_type(node, source) else {
                        return;
                    };
                    let simple = ty.rsplit('.').next().unwrap().to_string();
                    (Some(JavaReceiver::Name(ty)), None, simple)
                } else {
                    let Some(name) = field(node, "name", source) else {
                        return;
                    };
                    let (receiver, binding) = match node.child_by_field_name("object") {
                        Some(obj)
                            if matches!(
                                obj.kind(),
                                "method_invocation" | "object_creation_expression"
                            ) =>
                        {
                            let receiver =
                                JavaReceiver::invocation(obj.byte_range(), source, &mut chain);
                            let span = (obj.start_byte(), obj.end_byte());
                            (Some(receiver), Some(JavaBinding::CallResult(span)))
                        }
                        Some(obj) => {
                            let raw = text(obj, source);
                            let binding = match obj.kind() {
                                "array_access" => field(obj, "array", source),
                                _ => Some(raw),
                            };
                            let receiver = JavaReceiver::Name(
                                raw.strip_prefix("this.").unwrap_or(raw).to_owned(),
                            );
                            let binding = binding.and_then(|r| types.receiver_type(r)).flatten();
                            (Some(receiver), binding)
                        }
                        None => (None, None),
                    };
                    let resolved = match binding {
                        Some(JavaBinding::Type(ty)) => strip_java_type_name(&ty),
                        Some(JavaBinding::CallResult(span)) => {
                            receiver_call_span = Some(span);
                            None
                        }
                        None => None,
                    };
                    (receiver, resolved, name.into())
                };
                let mut arguments = Vec::new();
                let mut service_type = None;
                if let Some(args) = node.child_by_field_name("arguments") {
                    for arg in args
                        .named_children(&mut args.walk())
                        .filter(|n| !n.is_extra())
                    {
                        if arguments.is_empty()
                            && arg.kind() == "class_literal"
                            && matches!(
                                method_name.as_str(),
                                "getBean" | "getInstance" | "resolve" | "getService"
                            )
                        {
                            service_type = arg
                                .named_child(0)
                                .and_then(|n| strip_java_type_name(text(n, source)));
                        }
                        arguments.push(java_argument_type(arg, source, |name| {
                            types.receiver_type(name).flatten()
                        }));
                    }
                }
                calls.push(JavaCallSite {
                    enclosing_type_fqn: Arc::clone(owner),
                    from_symbol: Arc::clone(caller),
                    declaration_line,
                    line: node.start_position().row + 1,
                    receiver,
                    resolved_receiver_type: resolved,
                    receiver_call_span,
                    call_span: (node.start_byte(), node.end_byte()),
                    method_name,
                    arguments,
                    service_type,
                    is_ctor,
                });
            }
            _ => {}
        }
    });
}

fn java_method_accepts_arity(method: &JavaMethodInfo, argument_count: usize) -> bool {
    if method
        .parameter_types
        .last()
        .is_some_and(|ty| ty.ends_with("..."))
    {
        argument_count + 1 >= method.parameter_types.len()
    } else {
        method.parameter_types.len() == argument_count
    }
}

fn java_hierarchy<'a>(
    start: &'a str,
    supers: &'a HashMap<&str, Vec<&'a str>>,
) -> impl Iterator<Item = &'a str> {
    let mut pending = VecDeque::new();
    let mut seen = HashSet::new();
    std::iter::successors(Some(start), move |name| {
        if let Some(parents) = supers.get(*name) {
            for &parent in parents {
                if parent != start && seen.insert(parent) {
                    pending.push_back(parent);
                }
            }
        }
        pending.pop_front()
    })
}

fn java_find_method<'a>(
    start: &str,
    method_name: &str,
    arguments: &[String],
    by_fqn: &HashMap<&'a str, &'a JavaTypeInfo>,
    supers: &HashMap<&str, Vec<&str>>,
) -> Option<(&'a JavaTypeInfo, &'a JavaMethodInfo)> {
    let mut signatures = HashSet::new();
    let mut candidates = Vec::new();
    for owner_name in java_hierarchy(start, supers) {
        let Some(owner) = by_fqn.get(owner_name).copied() else {
            continue;
        };
        let start = owner.methods.partition_point(|m| m.name.as_str() < method_name);
        for method in owner.methods[start..]
            .iter()
            .take_while(|method| method.name == method_name)
            .filter(|method| java_method_accepts_arity(method, arguments.len()))
        {
            let signature = match method.parameter_types.as_slice() {
                [] => Cow::Borrowed(""),
                [ty] if !ty.is_empty() => Cow::Borrowed(ty.as_str()),
                types if types.iter().any(String::is_empty) => {
                    Cow::Borrowed(method.signature.as_str())
                }
                types => Cow::Owned(types.join("\u{1f}")),
            };
            if signatures.insert(signature) {
                candidates.push((owner, method));
            }
        }
    }
    // Break ties only on complete signatures. Never guess boxing or widening.
    if candidates.len() > 1 && arguments.iter().all(|arg| !arg.is_empty()) {
        candidates.retain(|(_, method)| {
            method
                .parameter_types
                .iter()
                .map(|s| s.strip_prefix("java.lang.").unwrap_or(s))
                .eq(arguments
                    .iter()
                    .map(|s| s.strip_prefix("java.lang.").unwrap_or(s)))
        });
    }
    if candidates.len() == 1 {
        candidates.pop()
    } else {
        None
    }
}

fn java_find_signature<'a>(
    start: &str,
    method_name: &str,
    parameter_types: &[String],
    by_fqn: &HashMap<&'a str, &'a JavaTypeInfo>,
    supers: &HashMap<&str, Vec<&str>>,
) -> Option<(&'a JavaTypeInfo, &'a JavaMethodInfo)> {
    for owner_name in java_hierarchy(start, supers) {
        let Some(owner) = by_fqn.get(owner_name).copied() else {
            continue;
        };
        let start = owner.methods.partition_point(|method| {
            (method.name.as_str(), method.parameter_types.as_slice())
                < (method_name, parameter_types)
        });
        if let Some(method) = owner
            .methods
            .get(start)
            .filter(|method| method.name == method_name && method.parameter_types == parameter_types)
        {
            return Some((owner, method));
        }
    }
    None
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
                    let ty = java_declared_type(member, source);
                    java_variables(member, source, |name, _| {
                        fields.insert(name.into(), ty.clone().map(JavaBinding::Type));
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
                parameter_types: java_parameter_types(member, source),
                return_type: java_type(member, source),
            });
        }
    }
    methods.sort_by(|a, b| (&a.name, &a.parameter_types).cmp(&(&b.name, &b.parameter_types)));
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
    let Some(tree) = recover_tree(rel, GrammarId::Java, source, &mut parsed.parse_error)
        .filter(|_| parsed.parse_error.is_none())
    else {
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

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
) -> Result<Vec<olem_proto::SemanticEdge>> {
    let parsed: Vec<_> = input
        .parse(parse_java_file)
        .into_iter()
        .filter(|file| file.parse_error.is_none())
        .collect();
    let graph = resolve(input.root, &[], &parsed, ResolutionScope::Candidates)?;
    Ok(graph.edges)
}

fn resolve(
    _: &Path,
    _: &[WalkedFileEntry],
    parsed_files: &[Arc<ParsedJavaFile>],
    scope: ResolutionScope,
) -> Result<SyntaxGraph> {
    for file in parsed_files {
        if let Some(error) = file.parse_error.as_deref() {
            return Err(anyhow::anyhow!(error.to_owned()));
        }
    }
    let mut graph = SyntaxGraph::new(scope);
    let mut by_fqn = HashMap::new();
    let mut duplicates = HashSet::new();
    let mut by_pkg_simple = HashMap::new();
    let mut by_simple = HashMap::new();
    for pf in parsed_files {
        let is_test = pf.rel.contains("/src/test/")
            || pf.rel.starts_with("src/test/")
            || pf.rel.ends_with("Test.java")
            || pf.rel.ends_with("Tests.java");
        for ty in &pf.types {
            let name = ty.simple_name.as_str();
            if by_fqn.insert(ty.fqn.as_str(), ty).is_some() {
                duplicates.insert(ty.fqn.as_str());
            }
            by_pkg_simple.insert((pf.package.as_str(), name), ty.fqn.as_str());
            if scope == ResolutionScope::Worktree {
                by_simple
                    .entry(name)
                    .and_modify(|candidate| *candidate = None)
                    .or_insert(Some(ty.fqn.as_str()));
            }
            if !is_test && scope == ResolutionScope::Worktree {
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
    // Two modules may define the same package and class. Keep both definitions
    // for file-based selection, never bind a use to whichever file was last.
    by_fqn.retain(|name, _| !duplicates.contains(name));
    let resolve_type_fqn = |pf: &ParsedJavaFile, raw: &str| {
        let name = raw.trim();
        if let Some(explicit) = pf.explicit_imports.get(name) {
            return by_fqn.get(explicit.as_str()).map(|ty| ty.fqn.as_str());
        }
        let in_package = |pkg: &str| {
            by_pkg_simple
                .get(&(pkg, name))
                .copied()
                .filter(|n| !duplicates.contains(n))
        };
        by_fqn
            .get(name)
            .filter(|_| {
                scope == ResolutionScope::Worktree || pf.package.is_empty() || name.contains('.')
            })
            .map(|ty| ty.fqn.as_str())
            .or_else(|| in_package(&pf.package))
            .or_else(|| {
                let mut matches = pf.wildcard_imports.iter().filter_map(|pkg| in_package(pkg));
                let first = matches.next()?;
                matches.all(|other| other == first).then_some(first)
            })
            .or_else(|| by_simple.get(name).copied().flatten())
    };
    let mut resolved_supers = HashMap::new();
    for pf in parsed_files {
        for ty in &pf.types {
            let supers: Vec<_> = ty
                .supertypes
                .iter()
                .filter_map(|s| resolve_type_fqn(pf, s))
                .collect();
            if !supers.is_empty() {
                resolved_supers.insert(ty.fqn.as_str(), supers);
            }
        }
    }
    let parents = |name: &str| resolved_supers.get(name).map(Vec::as_slice);
    let parsed_by_rel: HashMap<&str, &ParsedJavaFile> = parsed_files
        .iter()
        .map(|pf| (pf.rel.as_str(), pf.as_ref()))
        .collect();

    let sites = parsed_files.iter().map(|pf| pf.calls.len()).sum();
    let mut lookup = cached_lookup(sites, |(start, name, args)| {
        java_find_method(start, name, args, &by_fqn, &resolved_supers)
    });
    let mut call_targets = HashMap::new();
    for pf in parsed_files {
        let mut ordered_calls: Vec<&JavaCallSite> = pf.calls.iter().collect();
        ordered_calls.sort_by_key(|call| {
            (
                call.call_span.0,
                call.call_span.1.saturating_sub(call.call_span.0),
            )
        });
        let mut inferred = HashMap::new();
        for call in ordered_calls {
            if call.is_ctor {
                let Some(JavaReceiver::Name(type_raw)) = &call.receiver else {
                    continue;
                };
                let Some(type_fqn) = resolve_type_fqn(pf, type_raw) else {
                    continue;
                };
                let ty = by_fqn[type_fqn];
                inferred.insert(call.call_span, type_fqn);
                if let Some(target) = lookup((type_fqn, &ty.simple_name, &call.arguments)) {
                    call_targets.insert((pf.rel.as_str(), call.call_span), (target, "java_new"));
                }
                continue;
            }

            if let Some(service) = call
                .service_type
                .as_deref()
                .and_then(|s| resolve_type_fqn(pf, s))
            {
                inferred.insert(call.call_span, service);
            }
            let mut find = |owner| lookup((owner, &call.method_name, &call.arguments));
            let target = match &call.receiver {
                Some(JavaReceiver::Name(name)) if name == "this" => {
                    find(&call.enclosing_type_fqn).map(|t| (t, "java_this_call"))
                }
                Some(JavaReceiver::Name(name)) if name == "super" => {
                    parents(&call.enclosing_type_fqn)
                        .and_then(|supers| supers.iter().copied().find_map(&mut find))
                        .map(|t| (t, "java_super_call"))
                }
                None => find(&call.enclosing_type_fqn)
                    .map(|t| (t, "java_this_call"))
                    .or_else(|| {
                        pf.static_imports
                            .get(&call.method_name)
                            .and_then(|owner| resolve_type_fqn(pf, owner))
                            .and_then(&mut find)
                            .map(|t| (t, "java_static_import"))
                    })
                    .or_else(|| {
                        let mut matches = pf
                            .static_wildcards
                            .iter()
                            .filter_map(|owner| resolve_type_fqn(pf, owner))
                            .filter_map(&mut find);
                        let first = matches.next()?;
                        matches
                            .all(|(ty, m)| ty.fqn == first.0.fqn && m.line == first.1.line)
                            .then_some((first, "java_static_wildcard"))
                    }),
                Some(recv) => {
                    let receiver_type = call
                        .resolved_receiver_type
                        .as_deref()
                        .and_then(|raw| resolve_type_fqn(pf, raw))
                        .or_else(|| {
                            call.receiver_call_span
                                .and_then(|span| inferred.get(&span).copied())
                        })
                        .or_else(|| match recv {
                            JavaReceiver::Name(name) => resolve_type_fqn(pf, name),
                            JavaReceiver::Invocation { .. } => None,
                        });
                    receiver_type.and_then(find).map(|t| (t, "java_call"))
                }
            };
            let Some((target, kind)) = target else {
                continue;
            };
            if !inferred.contains_key(&call.call_span)
                && let Some(return_type) = target.1.return_type.as_deref()
                && let Some(owner_file) = parsed_by_rel.get(target.0.file.as_str())
                && let Some(return_fqn) = resolve_type_fqn(owner_file, return_type)
            {
                inferred.insert(call.call_span, return_fqn);
            }
            call_targets.insert((pf.rel.as_str(), call.call_span), (target, kind));
        }
    }

    for pf in parsed_files {
        if scope == ResolutionScope::Worktree {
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
                for &sup_fqn in parents(&ty.fqn).into_iter().flatten() {
                    let sup = by_fqn[sup_fqn];
                    graph.link(
                        (&ty.file, &ty.simple_name, ty.line),
                        (&sup.file, &sup.simple_name, sup.line),
                        EdgeKind::ImplementsTrait,
                        EdgeSource::DynamicCandidate,
                        format!("java_impl:{}->{}", ty.simple_name, sup.simple_name),
                    );
                    for m in &ty.methods {
                        if let Some((_, sm)) = java_find_signature(
                            sup_fqn,
                            &m.name,
                            &m.parameter_types,
                            &by_fqn,
                            &resolved_supers,
                        ) {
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
        }
        for call in &pf.calls {
            let caller: (&str, &str, usize) = (&pf.rel, &call.from_symbol, call.line);
            if call.is_ctor {
                if let Some(JavaReceiver::Name(ty_raw)) = &call.receiver
                    && let Some(tfqn) = resolve_type_fqn(pf, ty_raw)
                {
                    let tt = by_fqn[tfqn];
                    let constructor = call_targets
                        .get(&(pf.rel.as_str(), call.call_span))
                        .map(|((_, method), _)| *method);
                    let ctor_idx = tt
                        .methods
                        .partition_point(|method| method.name.as_str() < tt.simple_name.as_str());
                    let has_declared_constructor = tt
                        .methods
                        .get(ctor_idx)
                        .is_some_and(|method| method.name == tt.simple_name);
                    if constructor.is_none() && has_declared_constructor {
                        continue;
                    }
                    let (ts, tl) = constructor
                        .map(|method| (method.qualified_symbol.as_str(), method.line))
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
            let target = call_targets.get(&(pf.rel.as_str(), call.call_span));
            if scope == ResolutionScope::Worktree
                && target.is_none()
                && (call.receiver_call_span.is_some()
                    || call.resolved_receiver_type.as_deref().is_some_and(|ty| {
                        resolve_type_fqn(pf, ty).is_some() || by_simple.get(ty) == Some(&None)
                    })
                    || call.receiver.is_none() && pf.static_wildcards.len() > 1
                    || call.receiver.is_none()
                        && by_fqn
                            .get(call.enclosing_type_fqn.as_ref())
                            .is_some_and(|ty| {
                                ty.methods.iter().any(|m| m.name == call.method_name)
                            }))
            {
                graph.link(
                    caller,
                    ("", &call.method_name, 0),
                    EdgeKind::References,
                    EdgeSource::SyntaxInferred,
                    "unresolved:dynamic_dispatch".to_string(),
                );
            }
            if let Some(((tt, tm), kind)) = target
                && !(scope == ResolutionScope::Candidates && tt.file == pf.rel)
                && !(tt.file == pf.rel
                    && tm.qualified_symbol == call.from_symbol.as_ref()
                    && tm.line == call.declaration_line)
            {
                let detail = match call.receiver.as_ref().map(JavaReceiver::text) {
                    Some(recv) if !matches!(recv, "this" | "super") => {
                        // 按完整长度一次分配，避免长接收表达式在追加方法名时扩容。
                        [*kind, ":", recv, ".", &call.method_name].concat()
                    }
                    _ => format!("{kind}:{}", tm.qualified_symbol),
                };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn hierarchy_visits_each_type_once_in_breadth_first_order_even_with_cycles() {
        let supers = HashMap::from([
            ("Child", vec!["Left", "Right"]),
            ("Left", vec!["Root"]),
            ("Right", vec!["Root"]),
            ("Root", vec!["Child", "Left"]),
        ]);
        assert_eq!(
            java_hierarchy("Child", &supers).collect::<Vec<_>>(),
            ["Child", "Left", "Right", "Root"]
        );
    }

    #[test]
    fn repeated_lookups_preserve_overloads_overrides_and_call_details_in_both_scopes() {
        let files = [
            Arc::new(parse_java_file(
                "Base.java",
                r#"package app;
class Base { void pick(int x) {} void pick(String x) {} }
class Mid extends Base { void pick(int x) {} }
class Util { static void one() {} static void two() {} }"#,
            )),
            Arc::new(parse_java_file(
                "Client.java",
                r#"package app;
import static app.Util.one;
import static app.Util.*;
class Client extends Mid {
    void run(Base other) {
        pick(1);
        this.pick(2);
        super.pick(3);
        pick("text");
        other.pick(4);
        other.pick(unknown);
        one();
        two();
    }
}"#,
            )),
        ];
        let run = |scope| resolve(Path::new("."), &[], &files, scope).unwrap().edges;
        let worktree = run(ResolutionScope::Worktree);
        assert!(
            worktree
                .iter()
                .any(|e| e.detail == "java_override:Mid::pick->Base::pick")
        );
        let calls: Vec<_> = worktree
            .into_iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .collect();
        assert_eq!(calls, run(ResolutionScope::Candidates));
        assert_eq!(
            calls
                .iter()
                .map(|e| (e.from_line, e.to_symbol.as_str(), e.detail.as_str()))
                .collect::<Vec<_>>(),
            [
                (6, "Mid::pick", "java_this_call:Mid::pick"),
                (7, "Mid::pick", "java_this_call:Mid::pick"),
                (8, "Mid::pick", "java_super_call:Mid::pick"),
                (9, "Base::pick", "java_this_call:Base::pick"),
                (10, "Base::pick", "java_call:other.pick"),
                (12, "Util::one", "java_static_import:Util::one"),
                (13, "Util::two", "java_static_wildcard:Util::two"),
            ]
        );
    }

    #[test]
    fn chained_receivers_share_source_and_keep_their_own_expression() {
        let file = parse_java_file(
            "Client.java",
            "class Client { void run() { this.start().next(α.a().b()).done(); other().end(); } }",
        );
        let receivers: Vec<_> = file
            .calls
            .iter()
            .filter_map(|call| {
                let receiver = call.receiver.as_ref()?;
                let JavaReceiver::Invocation { source, .. } = receiver else {
                    return None;
                };
                Some((source, receiver.text()))
            })
            .collect();
        assert_eq!(
            receivers.iter().map(|r| r.1).collect::<Vec<_>>(),
            ["start().next(α.a().b())", "start()", "α.a()", "other()"]
        );
        assert!(Arc::ptr_eq(receivers[0].0, receivers[1].0));
        assert!(Arc::ptr_eq(receivers[0].0, receivers[2].0));
        assert!(!Arc::ptr_eq(receivers[0].0, receivers[3].0));
    }

    #[test]
    fn java_resolves_factory_chains_inherited_calls_and_unambiguous_overloads() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Client.java"),
            r#"package app;
class Service { void run() {} }
class Factory { Service create() { return null; } }
class Base { void inherited() {} }
class Overloaded {
    void select(int value) {}
    void select(String value) {}
    void unique() {}
    void unique(int first, int second) {}
}
class Client extends Base {
    void test(Factory factory, Overloaded overloaded) {
        factory.create().run();
        Service first = factory.create();
        first.run();
        inherited();
        overloaded.select(1);
        overloaded.unique();
    }
}
"#,
        )
        .unwrap();

        let snap = index_java_worktree(dir.path(), "java-factory-chain").unwrap();
        let calls_to = |symbol: &str| {
            snap.edges
                .iter()
                .filter(|edge| {
                    edge.from_symbol == "Client::test"
                        && edge.to_symbol == symbol
                        && edge.kind == EdgeKind::Calls
                })
                .count()
        };
        assert_eq!(calls_to("Factory::create"), 2, "{:#?}", snap.edges);
        assert_eq!(calls_to("Service::run"), 2, "{:#?}", snap.edges);
        assert_eq!(calls_to("Base::inherited"), 1, "{:#?}", snap.edges);
        assert_eq!(calls_to("Overloaded::unique"), 1, "{:#?}", snap.edges);
        assert_eq!(calls_to("Overloaded::select"), 1, "{:#?}", snap.edges);
        assert!(
            snap.edges
                .iter()
                .any(|e| e.to_symbol == "Overloaded::select" && e.to_line == 6)
        );
    }

    #[test]
    fn ambiguous_modules_and_unavailable_explicit_imports_do_not_fall_back_to_another_service() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["One.java", "Two.java"] {
            fs::write(
                dir.path().join(file),
                "package shared; class Service { void pay(){} }",
            )
            .unwrap();
        }
        fs::write(
            dir.path().join("Other.java"),
            "package existing; class Other { void save(){} }",
        )
        .unwrap();
        fs::write(dir.path().join("Client.java"),"package app; import shared.Service; import missing.Other; class Client { void run(Service p, Other o) { p.pay(); o.save(); }}").unwrap();
        let s = index_java_worktree(dir.path(), "ambiguous").unwrap();
        assert!(
            !s.edges.iter().any(|e| e.kind == EdgeKind::Calls),
            "{:?}",
            s.edges
        );
        assert!(
            s.edges
                .iter()
                .any(|e| e.to_symbol == "pay" && e.unresolved_reason().is_some())
        );
    }

    #[test]
    fn resolves_only_exact_overloads_and_class_tokens() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Client.java"),
            r#"class Service {
    void run(String name) {}
    void run(int num) {}
}
class Client {
    void task(Context context, String input) {
        var service = context.getBean(Service.class);
        service.run(input);
        context.getInstance(Service.class).run(3);
        service.run(unknown());
    }
}"#,
        )
        .unwrap();
        let snap = index_java_worktree(dir.path(), "service-tokens").unwrap();
        let calls: Vec<_> = snap
            .edges
            .iter()
            .filter(|e| e.to_symbol == "Service::run")
            .map(|e| (e.from_line, e.to_line))
            .collect();
        assert_eq!(calls, [(8, 2), (9, 3)]);
        assert!(
            snap.edges.iter().any(|e| e.from_line == 10
                && e.to_symbol == "run"
                && e.unresolved_reason().is_some())
        );
    }

    #[test]
    fn syntax_errors_are_reported_instead_of_indexing_partial_java_definitions() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Broken.java"),
            "class Good { void run() {} }\nclass Broken { void bad( }\n",
        )
        .unwrap();

        let error = index_java_worktree(dir.path(), "java-broken").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("Broken.java"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("Tree-sitter syntax error"),
            "unexpected error: {message}"
        );
    }
}
