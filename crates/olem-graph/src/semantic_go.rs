use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::CandidateSources;
use crate::outline::{extract_go_receiver_type, walk_preorder};
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    ResolutionScope, SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, call_selector,
    first_line_header, join_source_path, optional_file, read_config, recover_tree, selector_parts,
    walk_method_body,
};

pub const GO_SEMANTIC_ANALYZER_VERSION: &str = "go-sem-v3";
const MAX_DYNAMIC_IMPLS_PER_IFACE: usize = 32;

fn is_go_source(rel: &str) -> bool {
    rel.ends_with(".go")
}
fn is_go_config(rel: &str) -> bool {
    matches!(rel, "go.mod" | "go.work") || rel.ends_with("/go.mod") || rel.ends_with("/go.work")
}

pub(crate) const LANGUAGE: SyntaxLanguage = SyntaxLanguage {
    name: "go",
    version: GO_SEMANTIC_ANALYZER_VERSION,
    is_source: is_go_source,
    is_config: is_go_config,
};

pub fn compute_go_stamps(root: &Path) -> (String, String) {
    LANGUAGE.stamps(root)
}

#[derive(Debug, Clone)]
struct GoImport {
    alias: Option<String>,
    path: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct GoDecl {
    file: String,
    symbol: String,
    bare_name: String,
    receiver: Option<String>,
    kind: String,
    line: usize,
    signature: String,
    return_type: Option<(String, String)>,
}

#[derive(Debug, Clone)]
struct GoCallSite {
    from_symbol: String,
    line: usize,
    segments: Vec<String>,
    complete_selector: bool,
    receiver: Option<GoBinding>,
}

#[derive(Debug, Clone, Default)]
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
    parse_error: Option<String>,
}

fn rel_parent_dir(rel: &str) -> String {
    rel.rsplit_once('/')
        .map_or_else(String::new, |(d, _)| d.into())
}
fn unquote_go_string(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].into()
    } else {
        t.into()
    }
}

fn extract_go_type_ref(node: Node<'_>, source: &str) -> Option<(String, String)> {
    match node.kind() {
        "type_identifier" => {
            let t = source[node.byte_range()].trim();
            (!t.is_empty()).then(|| (String::new(), t.into()))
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
        res.named_children(&mut c)
            .filter(|ch| ch.kind() == "parameter_declaration")
            .find_map(|ch| {
                ch.child_by_field_name("type")
                    .and_then(|t| extract_go_type_ref(t, source))
                    .filter(|tr| tr.1 != "error")
            })
    } else {
        extract_go_type_ref(res, source).filter(|(_, t)| t != "error")
    }
}

fn collect_go_params_types(
    params_node: Node<'_>,
    source: &str,
    out: &mut HashMap<String, GoBinding>,
) {
    let mut c = params_node.walk();
    for ch in params_node.named_children(&mut c).filter(|n| {
        matches!(
            n.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        )
    }) {
        let Some(ty_ref) = ch
            .child_by_field_name("type")
            .and_then(|t| extract_go_type_ref(t, source))
        else {
            continue;
        };
        let mut pc = ch.walk();
        for sub in ch
            .named_children(&mut pc)
            .filter(|s| s.kind() == "identifier")
        {
            let name = source[sub.byte_range()].trim();
            if !name.is_empty() && name != "_" {
                out.insert(name.into(), GoBinding::Type(ty_ref.clone()));
            }
        }
    }
}

#[derive(Debug, Clone)]
enum GoBinding {
    Type((String, String)),
    Constructor(String, String),
    Unknown,
}

fn infer_go_binding(mut rhs: Node<'_>, source: &str) -> Option<GoBinding> {
    while rhs.kind() == "unary_expression" {
        rhs = rhs.child_by_field_name("operand")?;
    }
    let ty = match rhs.kind() {
        "composite_literal" => rhs.child_by_field_name("type")?,
        "call_expression" => {
            let parts = selector_parts(rhs.child_by_field_name("function")?, source);
            match parts.as_slice() {
                [name] if name == "new" => rhs.child_by_field_name("arguments")?.named_child(0)?,
                [name] => return Some(GoBinding::Constructor(String::new(), name.clone())),
                [pkg, name] => return Some(GoBinding::Constructor(pkg.clone(), name.clone())),
                _ => return None,
            }
        }
        _ => return None,
    };
    extract_go_type_ref(ty, source).map(GoBinding::Type)
}

fn walk_go_body_calls(
    function: Node<'_>,
    source: &str,
    from_symbol: &str,
    calls: &mut Vec<GoCallSite>,
) {
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    let mut params = HashMap::new();
    for field in ["receiver", "parameters"] {
        if let Some(node) = function.child_by_field_name(field) {
            collect_go_params_types(node, source, &mut params);
        }
    }
    walk_method_body(body, &HashMap::new(), params, |node, bindings| {
        match node.kind() {
            "short_var_declaration" | "var_spec" => {
                let left = node.child_by_field_name("left").unwrap_or(node);
                let value = node
                    .child_by_field_name("right")
                    .or_else(|| node.child_by_field_name("value"))
                    .unwrap_or(node);
                let ty = node
                    .child_by_field_name("type")
                    .and_then(|n| extract_go_type_ref(n, source));
                let mut cursor = left.walk();
                let mut values = value.walk();
                let mut rhs = value.named_children(&mut values);
                for name in left
                    .named_children(&mut cursor)
                    .filter(|n| n.kind() == "identifier")
                {
                    let ident = source[name.byte_range()].trim();
                    let expr = rhs.next();
                    if !ident.is_empty() && ident != "_" {
                        let binding = ty
                            .clone()
                            .map(GoBinding::Type)
                            .or_else(|| expr.and_then(|n| infer_go_binding(n, source)))
                            .unwrap_or(GoBinding::Unknown);
                        bindings.locals().insert(ident.into(), binding);
                    }
                }
            }
            "call_expression" => {
                let Some(func) = node.child_by_field_name("function") else {
                    return;
                };
                let (segments, complete_selector) = call_selector(func, source);
                if let Some(first) = segments.first() {
                    calls.push(GoCallSite {
                        from_symbol: from_symbol.into(),
                        line: node.start_position().row + 1,
                        receiver: bindings.receiver_type(first),
                        complete_selector,
                        segments,
                    });
                }
            }
            _ => {}
        }
    });
}

fn parse_go_file(rel: &str, source: &str) -> ParsedGoFile {
    let mut parsed = ParsedGoFile {
        rel: rel.into(),
        pkg_dir: rel_parent_dir(rel),
        is_test: rel.ends_with("_test.go"),
        ..Default::default()
    };
    let Some(tree) = recover_tree(rel, GrammarId::Go, source, &mut parsed.parse_error)
        .filter(|_| parsed.parse_error.is_none())
    else {
        return parsed;
    };
    let text = |node: Node<'_>| source[node.byte_range()].trim();
    let name_of = |node: Node<'_>| {
        node.child_by_field_name("name")
            .map(text)
            .filter(|s| !s.is_empty())
    };
    walk_preorder(tree.root_node(), |node, _| {
        let line = node.start_position().row + 1;
        match node.kind() {
            "source_file" | "import_declaration" | "import_spec_list" | "type_declaration" => {
                return true;
            }
            "package_clause" => {
                if let Some(name) = node.named_child(0) {
                    parsed.pkg_name = text(name).into();
                }
            }
            "import_spec" => {
                if let Some(path) = node
                    .child_by_field_name("path")
                    .map(text)
                    .map(unquote_go_string)
                    && !path.is_empty()
                {
                    parsed.imports.push(GoImport {
                        alias: name_of(node).map(str::to_owned),
                        path,
                        line,
                    });
                }
            }
            "type_spec" | "function_declaration" | "method_declaration" => {
                let Some(name) = name_of(node) else {
                    return false;
                };
                let receiver = (node.kind() == "method_declaration")
                    .then(|| extract_go_receiver_type(node, source))
                    .flatten();
                let symbol = receiver
                    .as_ref()
                    .map_or_else(|| name.to_owned(), |r| format!("{r}::{name}"));
                let kind = if node.kind() == "type_spec" {
                    parse_go_members(node, name, source, &mut parsed)
                } else {
                    walk_go_body_calls(node, source, &symbol, &mut parsed.calls);
                    if node.kind() == "method_declaration" {
                        "method"
                    } else {
                        "func"
                    }
                };
                parsed.decls.push(GoDecl {
                    file: rel.into(),
                    symbol,
                    bare_name: name.into(),
                    receiver,
                    kind: kind.into(),
                    line,
                    signature: first_line_header(node, source),
                    return_type: extract_go_return_type(node, source),
                });
            }
            _ => {}
        }
        false
    });
    parsed
}

fn parse_go_members(
    spec: Node<'_>,
    name: &str,
    source: &str,
    file: &mut ParsedGoFile,
) -> &'static str {
    let Some(ty) = spec.child_by_field_name("type") else {
        return "type";
    };
    match ty.kind() {
        "struct_type" => {
            let mut fields = HashMap::new();
            walk_preorder(ty, |node, _| {
                if node.kind() != "field_declaration" {
                    return true;
                }
                if let Some(ty) = node
                    .child_by_field_name("type")
                    .and_then(|n| extract_go_type_ref(n, source))
                {
                    let mut cursor = node.walk();
                    let mut names = node
                        .named_children(&mut cursor)
                        .filter(|n| n.kind() == "field_identifier")
                        .map(|n| source[n.byte_range()].trim())
                        .filter(|s| !s.is_empty())
                        .peekable();
                    if names.peek().is_none() {
                        fields.insert(ty.1.clone(), ty);
                    } else {
                        fields.extend(names.map(|s| (s.to_owned(), ty.clone())));
                    }
                }
                false
            });
            file.struct_fields.insert(name.into(), fields);
            "struct"
        }
        "interface_type" => {
            let mut methods = HashSet::new();
            walk_preorder(ty, |node, _| {
                if !matches!(node.kind(), "method_elem" | "method_spec") {
                    return true;
                }
                if let Some(method) = node
                    .child_by_field_name("name")
                    .or_else(|| {
                        node.named_child(0)
                            .filter(|n| n.kind() == "field_identifier")
                    })
                    .map(|n| source[n.byte_range()].trim())
                    .filter(|s| !s.is_empty())
                {
                    methods.insert(method.to_owned());
                }
                false
            });
            if !methods.is_empty() {
                file.interfaces
                    .insert(name.into(), (spec.start_position().row + 1, methods));
            }
            "interface"
        }
        _ => "type",
    }
}

fn parse_go_modules(
    root: &Path,
    walked: &[WalkedFileEntry],
    scope: ResolutionScope,
) -> Result<HashMap<String, Vec<String>>> {
    let mut manifests: BTreeSet<_> = walked
        .iter()
        .filter_map(|file| {
            let path = file.rel_path.as_str();
            (path == "go.mod" || path.ends_with("/go.mod")).then(|| path.to_owned())
        })
        .collect();
    // go.work may explicitly select a manifest excluded by the directory walk.
    let workspace = root.join("go.work");
    if scope == ResolutionScope::Worktree && optional_file(&workspace)? {
        let mut in_use = false;
        for raw in read_config(&workspace)?.lines() {
            let line = raw.split("//").next().unwrap().trim();
            let entry = if let Some(("use", rest)) = line.split_once(char::is_whitespace) {
                rest.trim()
            } else if in_use {
                line
            } else {
                continue;
            };
            if matches!(entry, "(" | ")") {
                in_use = entry == "(";
                continue;
            }
            if entry.is_empty() {
                continue;
            }
            let Some(rel) = join_source_path(entry.trim_matches('"'), "go.mod") else {
                continue;
            };
            if !manifests.contains(&rel) && optional_file(&root.join(&rel))? {
                manifests.insert(rel);
            }
        }
    }
    let mut modules = HashMap::<String, Vec<String>>::new();
    for rel in manifests {
        let text = read_config(&root.join(&rel))?;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("module")
                && let Some(name) = fields.next()
            {
                modules
                    .entry(name.trim_matches('"').to_owned())
                    .or_default()
                    .push(rel_parent_dir(&rel));
                break;
            }
        }
    }
    for paths in modules.values_mut() {
        paths.sort_unstable();
    }
    Ok(modules)
}

fn resolve_go_import_dir<'a>(
    path: &str,
    modules: &HashMap<String, Vec<String>>,
    dirs: &HashSet<&'a str>,
) -> Option<&'a str> {
    let mut prefix = path;
    loop {
        if let Some(roots) = modules.get(prefix) {
            let sub = path[prefix.len()..].trim_start_matches('/');
            for root in roots {
                let found = match (root.is_empty(), sub.is_empty()) {
                    (true, _) => dirs.get(sub),
                    (_, true) => dirs.get(root.as_str()),
                    _ => dirs.get(format!("{root}/{sub}").as_str()),
                };
                if let Some(&dir) = found {
                    return Some(dir);
                }
            }
        }
        prefix = prefix.rsplit_once('/')?.0;
    }
}

pub fn index_go_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedGoFile>> =
        LazyLock::new(SemanticParsedFileCache::default);
    LANGUAGE.index(root, worktree_id, &CACHE, parse_go_file, resolve)
}

struct GoImports<'a> {
    dir: &'a str,
    aliases: HashMap<&'a str, &'a str>,
    dots: Vec<&'a str>,
}

impl<'a> GoImports<'a> {
    fn package(&self, alias: &str) -> Option<&'a str> {
        if alias.is_empty() {
            Some(self.dir)
        } else {
            self.aliases.get(alias).copied()
        }
    }

    fn qualified<'b>(&self, (pkg, name): &'b (String, String)) -> Option<(&'a str, &'b str)> {
        Some((self.package(pkg)?, name))
    }
}

type Receiver<'a> = (&'a str, &'a str);
type GoMethods<'a> = HashMap<(&'a str, &'a str, &'a str), &'a GoDecl>;

fn link_go_implementations(
    files: &[Arc<ParsedGoFile>],
    methods: &GoMethods<'_>,
    declarations: &HashMap<Receiver<'_>, &GoDecl>,
    graph: &mut SyntaxGraph,
) {
    if files.iter().all(|file| file.interfaces.is_empty()) {
        return;
    }
    // Start with the rarest required method. Only store actual receivers and
    // order them before the limit, so the same project yields the same edges.
    let mut receivers: HashMap<&str, Vec<Receiver<'_>>> = HashMap::new();
    for &(dir, name, method) in methods.keys() {
        receivers.entry(method).or_default().push((dir, name));
    }
    for list in receivers.values_mut() {
        list.sort_unstable();
    }
    for file in files {
        for (iface, (line, required)) in &file.interfaces {
            let Some(candidates) = required
                .iter()
                .map(|m| receivers.get(m.as_str()).map_or(&[][..], Vec::as_slice))
                .min_by_key(|list| list.len())
            else {
                continue;
            };
            let matching = candidates.iter().copied().filter(|&(dir, name)| {
                (dir != file.pkg_dir || name != iface)
                    && required
                        .iter()
                        .all(|m| methods.contains_key(&(dir, name, m)))
            });
            for (dir, name) in matching.take(MAX_DYNAMIC_IMPLS_PER_IFACE) {
                if let Some(decl) = declarations.get(&(dir, name)) {
                    graph.link(
                        (&decl.file, name, decl.line),
                        (&file.rel, iface, *line),
                        EdgeKind::ImplementsTrait,
                        EdgeSource::DynamicCandidate,
                        format!("go_iface_impl:{name}->{iface}"),
                    );
                }
                for m in required {
                    let method = methods[&(dir, name, m.as_str())];
                    graph.link(
                        (&method.file, &method.symbol, method.line),
                        (&file.rel, &format!("{iface}::{m}"), *line),
                        EdgeKind::ImplementsTrait,
                        EdgeSource::DynamicCandidate,
                        format!("go_iface_method:{}->{iface}::{m}", method.symbol),
                    );
                }
            }
        }
    }
}

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
) -> Result<Vec<olem_proto::SemanticEdge>> {
    let entries = input.entries("go.mod")?;
    let parsed: Vec<_> = input
        .parse(parse_go_file)
        .into_iter()
        .filter(|file| file.parse_error.is_none())
        .collect();
    let graph = resolve(input.root, &entries, &parsed, ResolutionScope::Candidates)?;
    Ok(graph.edges)
}

fn resolve(
    canon_root: &Path,
    walked: &[WalkedFileEntry],
    files: &[Arc<ParsedGoFile>],
    scope: ResolutionScope,
) -> Result<SyntaxGraph> {
    for file in files {
        if let Some(error) = file.parse_error.as_deref() {
            return Err(anyhow::anyhow!(error.to_owned()));
        }
    }
    let mut graph = SyntaxGraph::new(scope);
    let mods = parse_go_modules(canon_root, walked, scope)?;
    let mut dirs = HashSet::new();
    let mut packages = HashMap::new();
    let mut declarations = HashMap::new();
    let mut methods = GoMethods::new();
    let mut fields = HashMap::new();
    let mut interfaces = HashMap::new();

    for file in files {
        let dir = file.pkg_dir.as_str();
        dirs.insert(dir);
        if !file.is_test {
            packages.entry(dir).or_insert(file);
        }
        for decl in &file.decls {
            if !file.is_test {
                graph.export(
                    &decl.file,
                    &decl.symbol,
                    &decl.kind,
                    &decl.signature,
                    decl.line,
                );
            }
            if let Some(recv) = decl.receiver.as_deref() {
                methods.entry((dir, recv, &decl.bare_name)).or_insert(decl);
            } else {
                declarations
                    .entry((dir, decl.bare_name.as_str()))
                    .or_insert(decl);
            }
        }
        for (name, members) in &file.struct_fields {
            for (field, ty) in members {
                fields.insert(
                    (dir, name.as_str(), field.as_str()),
                    (file.rel.as_str(), ty),
                );
            }
        }
        for (name, (line, methods)) in &file.interfaces {
            interfaces.insert((dir, name.as_str()), (file.rel.as_str(), *line, methods));
        }
    }
    if scope == ResolutionScope::Worktree {
        link_go_implementations(files, &methods, &declarations, &mut graph);
    }

    // A type in a return value or field is relative to the file that declares it.
    let mut imports = HashMap::new();
    for file in files {
        let mut local = GoImports {
            dir: &file.pkg_dir,
            aliases: HashMap::new(),
            dots: Vec::new(),
        };
        for imp in &file.imports {
            let Some(dir) = resolve_go_import_dir(&imp.path, &mods, &dirs) else {
                continue;
            };
            let package = packages.get(dir);
            if let Some(rep) = package {
                graph.link(
                    (&file.rel, "<module>", imp.line),
                    (&rep.rel, "*", 1),
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("go_import:{}", imp.path),
                );
            }
            match imp.alias.as_deref() {
                Some("_") => {}
                Some(".") => local.dots.push(dir),
                alias => {
                    let name = alias
                        .or_else(|| {
                            package
                                .map(|p| p.pkg_name.as_str())
                                .filter(|s| !s.is_empty() && !s.ends_with("_test"))
                        })
                        .unwrap_or_else(|| imp.path.rsplit('/').next().unwrap());
                    local.aliases.insert(name, dir);
                }
            }
        }
        imports.insert(file.rel.as_str(), local);
    }

    for file in files {
        let local = &imports[file.rel.as_str()];
        for call in &file.calls {
            if scope == ResolutionScope::Candidates && !call.complete_selector {
                continue;
            }
            let caller = (&*file.rel, &*call.from_symbol, call.line);
            let mut link = |d: &GoDecl, detail: String| {
                graph.link(
                    caller,
                    (&d.file, &d.symbol, d.line),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    detail,
                );
            };
            let recursive = |d: &GoDecl| d.file == file.rel && d.symbol == call.from_symbol;
            let (field, method) = match call.segments.as_slice() {
                [bare] => {
                    if let Some(target) = std::iter::once(local.dir)
                        .chain(local.dots.iter().copied())
                        .find_map(|dir| declarations.get(&(dir, bare.as_str())))
                        && !recursive(target)
                    {
                        link(target, format!("go_call:{bare}"));
                    }
                    continue;
                }
                [lhs, rhs] => {
                    if call.receiver.is_none()
                        && let Some(dir) = local.package(lhs)
                        && let Some(target) = declarations.get(&(dir, rhs.as_str()))
                    {
                        link(target, format!("go_pkg_call:{lhs}.{rhs}"));
                        continue;
                    }
                    (None, rhs)
                }
                [_, field, method] => (Some(field), method),
                _ => continue,
            };
            let receiver = match &call.receiver {
                Some(GoBinding::Type(ty)) => local.qualified(ty),
                Some(GoBinding::Constructor(alias, name)) => local
                    .package(alias)
                    .and_then(|dir| declarations.get(&(dir, name.as_str())))
                    .and_then(|decl| {
                        imports[decl.file.as_str()].qualified(decl.return_type.as_ref()?)
                    }),
                _ => None,
            };
            let Some((mut dir, mut name)) = receiver else {
                continue;
            };
            if let Some(field) = field {
                let Some(next) = fields
                    .get(&(dir, name, field.as_str()))
                    .and_then(|(file, ty)| imports[file].qualified(ty))
                else {
                    continue;
                };
                (dir, name) = next;
            }
            if let Some(target) = methods.get(&(dir, name, method.as_str())) {
                if field.is_none() && recursive(target) {
                    continue;
                }
                let kind = if field.is_some() {
                    "go_field_method"
                } else {
                    "go_method_call"
                };
                link(target, format!("{kind}:{name}.{method}"));
            } else if let Some(&(path, line, members)) = interfaces.get(&(dir, name))
                && members.contains(method)
            {
                let kind = if field.is_some() {
                    "go_field_iface_call"
                } else {
                    "go_iface_call"
                };
                graph.link(
                    caller,
                    (path, &format!("{name}::{method}"), line),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    format!("{kind}:{name}.{method}"),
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
    fn inner_constructor_shadows_an_outer_receiver_only_inside_its_block() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("main.go"),
            r#"package p
type Outer struct{}
func (Outer) Handle() {}
type Inner struct{}
func (Inner) Handle() {}
func New() Inner { return Inner{} }
func Dispatch(x Outer) {
    {
        x := New()
        x.Handle()
    }
    x.Handle()
}
"#,
        )
        .unwrap();
        let data = index_go_worktree(dir.path(), "go").unwrap();
        let mut calls: Vec<_> = data
            .edges
            .iter()
            .filter(|e| e.from_symbol == "Dispatch" && e.to_symbol.ends_with("::Handle"))
            .map(|e| (e.from_line, e.to_symbol.as_str()))
            .collect();
        calls.sort();
        assert_eq!(calls, [(10, "Inner::Handle"), (12, "Outer::Handle")]);
    }

    #[test]
    fn constructor_and_field_types_use_imports_from_their_declaring_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (path, body) in [
            ("go.mod", "module example.com/demo\n"),
            (
                "runner/run.go",
                "package runner\ntype Task struct{}\nfunc (Task) Run() {}\n",
            ),
            (
                "decoy/run.go",
                "package decoy\ntype Task struct{}\nfunc (Task) Run() {}\n",
            ),
            (
                "build/build.go",
                "package build\nimport dep \"example.com/demo/runner\"\ntype Box struct { T dep.Task }\nfunc New() dep.Task { return dep.Task{} }\n",
            ),
            (
                "use.go",
                "package demo\nimport (\n \"example.com/demo/build\"\n dep \"example.com/demo/decoy\"\n)\nfunc Use(b build.Box, d dep.Task) {\n t := build.New()\n t.Run()\n b.T.Run()\n d.Run()\n}\n",
            ),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        let data = index_go_worktree(root, "go").unwrap();
        let mut calls: Vec<_> = data
            .edges
            .iter()
            .filter(|e| e.from_symbol == "Use" && e.to_symbol == "Task::Run")
            .map(|e| (e.from_line, e.to_file.as_str()))
            .collect();
        calls.sort();
        assert_eq!(
            calls,
            [
                (8, "runner/run.go"),
                (9, "runner/run.go"),
                (10, "decoy/run.go")
            ]
        );
    }

    #[test]
    fn interface_candidate_limit_selects_stable_receivers() {
        let dir = tempfile::tempdir().unwrap();
        let mut src = String::from("package p\ntype Runner interface { Run() }\n");
        for i in (0..60).rev() {
            src.push_str(&format!(
                "type Item{i:02} struct{{}}\nfunc (Item{i:02}) Run() {{}}\n"
            ));
        }
        std::fs::write(dir.path().join("types.go"), src).unwrap();
        let data = index_go_worktree(dir.path(), "go").unwrap();
        let mut implementations: Vec<_> = data
            .edges
            .iter()
            .filter(|e| e.to_symbol == "Runner")
            .map(|e| &e.from_symbol)
            .collect();
        implementations.sort();
        assert_eq!(implementations.len(), 32);
        assert_eq!(implementations[0], "Item00");
        assert_eq!(implementations[31], "Item31");
    }

    #[test]
    fn syntax_errors_are_reported_instead_of_indexing_partial_go_definitions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("broken.go"),
            "package p\nfunc Good() {}\nfunc Broken( {\n",
        )
        .unwrap();

        let error = index_go_worktree(dir.path(), "go-broken").unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("broken.go"), "unexpected error: {message}");
        assert!(
            message.contains("Tree-sitter syntax error"),
            "unexpected error: {message}"
        );
    }
}
