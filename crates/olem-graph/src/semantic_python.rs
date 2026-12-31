use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::{
    CallBindings, CandidateCall, CandidateForwarder, CandidateSources, ForwardRoutes, StaticBinding,
};
use crate::semantic_common::{
    ResolutionScope, SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, call_selector, field,
    first_line_header, recover_tree, selector_parts, text,
};

pub const PYTHON_SEMANTIC_ANALYZER_VERSION: &str = "py-sem-v3";

fn is_python_source(rel: &str) -> bool {
    rel.ends_with(".py") || rel.ends_with(".pyi")
}
fn is_python_config(rel: &str) -> bool {
    matches!(rel, "pyproject.toml" | "setup.cfg" | "setup.py") || rel.ends_with("/pyproject.toml")
}

pub(crate) const LANGUAGE: SyntaxLanguage = SyntaxLanguage {
    name: "python",
    version: PYTHON_SEMANTIC_ANALYZER_VERSION,
    is_source: is_python_source,
    is_config: is_python_config,
};

pub fn compute_python_stamps(root: &Path) -> (String, String) {
    LANGUAGE.stamps(root)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PyImport {
    module: String,
    imported: Option<String>,
    alias: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct PyDef {
    file: String,
    symbol: String,
    kind: &'static str,
    line: usize,
    signature: String,
}

impl PyDef {
    fn location(&self) -> (&str, &str, usize) {
        (&self.file, &self.symbol, self.line)
    }
}

#[derive(Debug, Clone, Default)]
struct PyClassInfo {
    name: String,
    line: usize,
    bases: Vec<String>,
    self_attr_types: HashMap<String, String>,
    methods: std::ops::Range<usize>,
}

#[derive(Debug, Clone)]
struct PyCallSite {
    from_symbol: String,
    enclosing_class: Option<usize>,
    line: usize,
    segments: Vec<String>,
    complete_selector: bool,
    resolved_first_type: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ParsedPyFile {
    rel: String,
    is_init: bool,
    is_test: bool,
    dynamic_exports: bool,
    imports: Vec<PyImport>,
    defs: Vec<PyDef>,
    classes: Vec<PyClassInfo>,
    calls: Vec<PyCallSite>,
    parse_error: Option<String>,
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
    let segs = selector_parts(func, source);
    segs.last()
        .is_some_and(|l| l.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .then(|| segs.join("."))
}

type PyBindings<'tree, 's> = CallBindings<'tree, 's, usize>;

#[derive(Default)]
struct PyBodyCalls<'tree, 's> {
    calls: Vec<PyCallSite>,
    bindings: Option<PyBindings<'tree, 's>>,
    dynamic_exports: bool,
    types: HashMap<usize, HashMap<String, String>>,
}

fn py_candidate_selector<'tree>(
    bindings: &PyBindings<'tree, '_>,
    scope: usize,
    func: Node<'tree>,
) -> Option<Vec<String>> {
    let source = bindings.source;
    if func.kind() != "call" {
        let (segments, complete) = call_selector(func, source);
        return complete.then_some(segments);
    }
    if field(func, "function", source) != Some("getattr")
        || bindings.lookup(scope, "getattr").is_some()
    {
        return None;
    }
    let args = func.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut items = args.named_children(&mut cursor).filter(|n| !n.is_extra());
    let (mut parts, complete) = call_selector(items.next()?, source);
    let member = bindings.member_name(scope, items.next()?)?;
    if !complete || items.next().is_some() {
        return None;
    }
    parts.push(member);
    Some(parts)
}

// Runtime namespace access can change the name another module imports. Use
// the same rule for a source in this batch and a saved forwarding summary.
fn dynamic_namespace(id: Node<'_>, source: &str) -> bool {
    match &source[id.byte_range()] {
        "exec" | "eval" | "globals" | "locals" | "vars" | "setattr" | "delattr" | "__dict__"
        | "__import__" | "__builtins__" => true,
        "modules" => id.parent().is_some_and(|p| {
            p.kind() == "attribute" && p.child_by_field_name("attribute") == Some(id)
        }),
        _ => false,
    }
}

fn collect_py_binding<'tree>(
    bindings: &mut PyBindings<'tree, '_>,
    scope: usize,
    node: Node<'tree>,
) {
    use StaticBinding::*;
    let source = bindings.source;
    let left = match node.kind() {
        "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
            node.child_by_field_name("left")
        }
        "named_expression" | "function_definition" | "class_definition" => {
            node.child_by_field_name("name")
        }
        "as_pattern" => node.child_by_field_name("alias"),
        "global_statement" => {
            for id in node.named_children(&mut node.walk()) {
                bindings.bind(0, text(id, source), Unknown);
            }
            return;
        }
        "delete_statement" => node.named_child(0),
        "import_statement" | "import_from_statement" => {
            for item in node.named_children(&mut node.walk()) {
                if Some(item) != node.child_by_field_name("module_name") && !item.is_extra() {
                    let name = field(item, "alias", source)
                        .unwrap_or_else(|| text(item, source).split('.').next().unwrap());
                    bindings.bind(scope, name, Unknown);
                }
            }
            return;
        }
        _ => return,
    };
    let Some(left) = left else { return };
    let direct = node.kind() == "assignment"
        && node.parent().and_then(|p| p.parent()).is_some_and(|p| {
            p.kind() == "module"
                || p.parent()
                    .is_some_and(|p| p.kind() == "function_definition")
        });
    if left.kind() == "identifier" {
        let binding = if direct {
            node.child_by_field_name("right").map_or(Unknown, Value)
        } else {
            Unknown
        };
        bindings.bind(scope, text(left, source), binding);
    } else {
        if direct
            && let Some(value) = node.child_by_field_name("right")
            && bindings.unpack(scope, left, value).is_some()
        {
            return;
        }
        crate::outline::walk_preorder(left, |part, _| {
            if part.kind() == "identifier" {
                bindings.bind(scope, text(part, source), Unknown);
            }
            part.is_named() && !matches!(part.kind(), "attribute" | "subscript")
        });
    }
}

fn bind_py_parameters(bindings: &mut PyBindings<'_, '_>, scope: usize, function: Node<'_>) {
    let Some(params) = function.child_by_field_name("parameters") else {
        return;
    };
    let mut positional = true;
    for (i, param) in params
        .named_children(&mut params.walk())
        .filter(|n| !n.is_extra() && n.kind() != "positional_separator")
        .enumerate()
    {
        let name = param
            .child_by_field_name("name")
            .or_else(|| param.named_child(0))
            .unwrap_or(param);
        if matches!(
            param.kind(),
            "keyword_separator" | "list_splat_pattern" | "dictionary_splat_pattern"
        ) || name.kind().ends_with("splat_pattern")
        {
            positional = false;
        }
        let name = if name.kind().ends_with("splat_pattern") {
            name.named_child(0).unwrap_or(name)
        } else {
            name
        };
        if name.kind() == "identifier" {
            bindings.bind(
                scope,
                text(name, bindings.source),
                if positional {
                    StaticBinding::Parameter(i)
                } else {
                    StaticBinding::Unknown
                },
            );
        }
    }
}

fn walk_py_body<'tree, 's>(
    root: Node<'tree>,
    source: &'s str,
    from: &str,
    owner: Option<usize>,
    locals: &mut HashMap<String, String>,
    attributes: &mut HashMap<String, String>,
    calls: &mut PyBodyCalls<'tree, 's>,
) {
    let function = if root.kind() == "block" {
        root.parent().unwrap().start_byte() + 1
    } else {
        0
    };
    let mut nested = Vec::new();
    crate::outline::walk_preorder(root, |node, depth| {
        // lambda 表达式和开头的匿名关键字同名，起始位置也相同。只有表达式创建作用域。
        if !node.is_named() {
            return false;
        }
        if let Some(bindings) = &mut calls.bindings {
            while nested.last().is_some_and(|(level, _)| *level >= depth) {
                nested.pop();
            }
            let scope = nested.last().map_or(function, |&(_, scope)| scope);
            match node.kind() {
                "identifier" => {
                    calls.dynamic_exports |= dynamic_namespace(node, source);
                    return false;
                }
                "exec_statement" | "wildcard_import" => calls.dynamic_exports = true,
                "call" => bindings.calls.push(CandidateCall {
                    node,
                    scope,
                    function: scope,
                    caller: from.into(),
                    owner,
                }),
                "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression" => {
                    let id = node.start_byte() + 1;
                    debug_assert!(scope < id, "父作用域 {scope} 应先于子作用域 {id}");
                    bindings.parents.insert(id, scope);
                    nested.push((depth, id));
                    if node.kind() == "lambda" {
                        bind_py_parameters(bindings, id, node);
                    }
                }
                "yield" if owner.is_none() && nested.is_empty() => {
                    // Calling a generator creates an iterator without running its body.
                    if let Some(name) = root.parent().and_then(|n| field(n, "name", source)) {
                        bindings.bind(0, name, StaticBinding::Unknown);
                    }
                }
                _ => collect_py_binding(bindings, scope, node),
            }
        }
        match node.kind() {
            "class_definition" | "function_definition" => return false,
            "assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let ty = node
                        .child_by_field_name("type")
                        .and_then(|t| strip_py_type_annotation(&source[t.byte_range()]))
                        .or_else(|| {
                            let rhs = node.child_by_field_name("right")?;
                            if rhs.kind() == "identifier" {
                                locals.get(source[rhs.byte_range()].trim()).cloned()
                            } else {
                                infer_py_ctor_type(rhs, source)
                            }
                        });
                    match selector_parts(left, source).as_slice() {
                        [name] if left.kind() == "identifier" => {
                            if let Some(ty) = ty {
                                locals.insert(name.clone(), ty);
                            } else {
                                locals.remove(name);
                            }
                        }
                        [obj, field] if obj == "self" => {
                            if let Some(ty) = ty {
                                attributes.insert(field.clone(), ty);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "call" if calls.bindings.is_none() => {
                if let Some(func) = node.child_by_field_name("function") {
                    let (segments, complete_selector) = call_selector(func, source);
                    if let Some(first) = segments.first() {
                        calls.calls.push(PyCallSite {
                            from_symbol: from.into(),
                            enclosing_class: owner,
                            line: node.start_position().row + 1,
                            resolved_first_type: locals.get(first).cloned(),
                            complete_selector,
                            segments,
                        });
                    }
                }
            }
            _ => {}
        }
        true
    });
}

fn unwrap_py_decorated(node: Node<'_>) -> Node<'_> {
    node.child_by_field_name("definition").unwrap_or(node)
}

fn parse_py_imports<'s>(
    file: &mut ParsedPyFile,
    node: Node<'_>,
    source: &'s str,
    mut bindings: Option<&mut PyBindings<'_, 's>>,
) {
    let text = |n: Node<'_>| source[n.byte_range()].trim();
    let module = node.child_by_field_name("module_name");
    let base = module.map(|m| {
        let path = text(m);
        let suffix = path.trim_start_matches('.');
        let dots = path.len() - suffix.len();
        if dots == 0 {
            path.to_owned()
        } else {
            resolve_py_relative_module(&file.rel, dots, suffix.trim()).unwrap_or_default()
        }
    });
    let mut c = node.walk();
    for item in node.named_children(&mut c).filter(|n| Some(*n) != module) {
        let path = match item.kind() {
            "wildcard_import" if bindings.is_some() => {
                file.dynamic_exports = true;
                continue;
            }
            "aliased_import" => item.child_by_field_name("name").map(text),
            "dotted_name" | "identifier" => Some(text(item)),
            _ => None,
        };
        let Some(path) = path.filter(|s| !s.is_empty()) else {
            continue;
        };
        let alias = item
            .child_by_field_name("alias")
            .map(text)
            .unwrap_or_else(|| {
                if base.is_some() {
                    path
                } else {
                    path.split('.').next().unwrap()
                }
            });
        if !alias.is_empty() {
            if let Some(bindings) = bindings.as_deref_mut() {
                bindings.bind(0, alias, StaticBinding::Import);
            }
            file.imports.push(PyImport {
                module: base.as_deref().unwrap_or(path).into(),
                imported: base.as_ref().map(|_| path.to_owned()),
                alias: alias.into(),
                line: node.start_position().row + 1,
            });
        }
    }
}

fn capture_forwarder(path: &str, root: Node<'_>, source: &str) -> Option<Vec<PyImport>> {
    let mut file = ParsedPyFile {
        rel: path.into(),
        ..Default::default()
    };
    let mut names = HashSet::new();
    for node in root
        .named_children(&mut root.walk())
        .filter(|n| !n.is_extra())
    {
        if node.kind() == "expression_statement" {
            // Package initializers often include a docstring, a version or
            // __all__. Never discard a call, interpolation or rebinding.
            let item = node.named_child(0)?;
            let value = match item.kind() {
                "string" => item,
                "assignment" if item.child_by_field_name("type").is_none() => {
                    let left = item.child_by_field_name("left")?;
                    if left.kind() != "identifier" || !names.insert(text(left, source)) {
                        return None;
                    }
                    item.child_by_field_name("right")?
                }
                _ => return None,
            };
            let mut literal = true;
            crate::outline::walk_preorder(value, |n, _| {
                literal &= !n.is_named()
                    || n.is_extra()
                    || matches!(
                        n.kind(),
                        "list"
                            | "tuple"
                            | "string"
                            | "string_start"
                            | "string_content"
                            | "string_end"
                            | "integer"
                            | "float"
                            | "true"
                            | "false"
                            | "none"
                    );
                literal && n.is_named()
            });
            if !literal {
                return None;
            }
            continue;
        }
        if node.kind() != "import_from_statement"
            || node
                .named_children(&mut node.walk())
                .any(|n| n.kind() == "wildcard_import")
        {
            return None;
        }
        parse_py_imports(&mut file, node, source, None);
    }
    if file.imports.is_empty()
        || file.imports.iter().any(|imp| {
            imp.module.is_empty() || imp.imported.is_none() || !names.insert(imp.alias.as_str())
        })
    {
        return None;
    }
    Some(file.imports)
}

pub(crate) fn analyze_forwarder(
    path: &str,
    root: Node<'_>,
    source: &str,
) -> Option<(Vec<PyImport>, bool)> {
    if let Some(imports) = capture_forwarder(path, root, source) {
        return Some((imports, false));
    }
    let mut file = ParsedPyFile {
        rel: path.into(),
        ..Default::default()
    };
    let mut bindings = PyBindings::new(source);
    let mut local = None;
    let mut dynamic = false;
    crate::outline::walk_preorder(root, |node, depth| {
        if dynamic || !node.is_named() || node.is_extra() {
            return false;
        }
        if local.is_some_and(|level| level >= depth) {
            local = None;
        }
        // A wildcard or access to the module namespace can replace arbitrary
        // names. A global declaration only puts the named bindings at risk.
        match node.kind() {
            "wildcard_import" | "exec_statement" => dynamic = true,
            "identifier" => {
                dynamic = dynamic_namespace(node, source);
                return false;
            }
            "global_statement" => collect_py_binding(&mut bindings, 0, node),
            "import_from_statement" if depth == 1 => {
                parse_py_imports(&mut file, node, source, Some(&mut bindings));
            }
            _ if local.is_none() => match node.kind() {
                "block"
                    if node.parent().is_some_and(|p| {
                        matches!(p.kind(), "function_definition" | "class_definition")
                    }) =>
                {
                    local = Some(depth)
                }
                "lambda" => local = Some(depth),
                "match_statement" | "type_alias_statement" => dynamic = true,
                _ => collect_py_binding(&mut bindings, 0, node),
            },
            _ => {}
        }
        !dynamic
    });
    if dynamic {
        return None;
    }
    file.imports.retain(|imp| {
        !imp.module.is_empty()
            && imp.imported.is_some()
            && matches!(
                bindings.lookup(0, &imp.alias),
                Some((_, StaticBinding::Import))
            )
    });
    (!file.imports.is_empty()).then_some((file.imports, true))
}

fn parse_py_file(rel: &str, source: &str, resolution: ResolutionScope) -> ParsedPyFile {
    let base = rel.rsplit('/').next().unwrap();
    let mut parsed = ParsedPyFile {
        rel: rel.into(),
        is_init: matches!(base, "__init__.py" | "__init__.pyi"),
        is_test: base.starts_with("test_")
            || base.ends_with("_test.py")
            || rel.starts_with("tests/")
            || rel.contains("/tests/"),
        ..Default::default()
    };
    let Some(tree) = recover_tree(rel, GrammarId::Python, source, &mut parsed.parse_error)
        .filter(|_| parsed.parse_error.is_none())
    else {
        return parsed;
    };
    let name = |node: Node<'_>| {
        node.child_by_field_name("name")
            .map(|n| source[n.byte_range()].trim())
            .filter(|s| !s.is_empty())
    };
    let mut calls = PyBodyCalls {
        bindings: (resolution == ResolutionScope::Candidates).then(|| CallBindings::new(source)),
        ..Default::default()
    };
    let mut module_locals = HashMap::new();
    let mut cursor = tree.walk();
    for node in tree
        .root_node()
        .named_children(&mut cursor)
        .map(unwrap_py_decorated)
    {
        match node.kind() {
            "import_statement" | "import_from_statement" => {
                parse_py_imports(&mut parsed, node, source, calls.bindings.as_mut())
            }
            "function_definition" => {
                if let Some(bare) = name(node) {
                    if let Some(bindings) = &mut calls.bindings {
                        let binding = if node.parent().is_some_and(|p| p.kind() == "module")
                            && node.child(0).is_none_or(|n| n.kind() != "async")
                        {
                            StaticBinding::Value(node)
                        } else {
                            StaticBinding::Unknown
                        };
                        bindings.bind(0, bare, binding);
                    }
                    parsed.function(node, source, bare, None, &mut calls);
                }
            }
            "class_definition" => {
                let Some(class) = name(node) else { continue };
                if let Some(bindings) = &mut calls.bindings {
                    bindings.bind(0, class, StaticBinding::Unknown);
                }
                let line = node.start_position().row + 1;
                parsed.defs.push(PyDef {
                    file: rel.into(),
                    symbol: class.into(),
                    kind: "class",
                    line,
                    signature: first_line_header(node, source),
                });
                let mut info = PyClassInfo {
                    name: class.into(),
                    line,
                    ..Default::default()
                };
                if let Some(bases) = node.child_by_field_name("superclasses") {
                    let mut cursor = bases.walk();
                    info.bases.extend(
                        bases
                            .named_children(&mut cursor)
                            .map(|b| selector_parts(b, source).join("."))
                            .filter(|s| !matches!(s.as_str(), "" | "object" | "ABC" | "Protocol")),
                    );
                }
                if let Some(body) = node.child_by_field_name("body") {
                    let mut methods = Vec::new();
                    let mut cursor = body.walk();
                    for member in body.named_children(&mut cursor).map(unwrap_py_decorated) {
                        if member.kind() == "function_definition" {
                            if let Some(bare) = name(member) {
                                methods.push((member, bare));
                            }
                        } else if member.kind() == "expression_statement"
                            && let Some(assign) =
                                member.named_child(0).filter(|n| n.kind() == "assignment")
                            && let Some(left) = assign
                                .child_by_field_name("left")
                                .filter(|n| n.kind() == "identifier")
                            && let Some(ty) = assign
                                .child_by_field_name("type")
                                .and_then(|n| strip_py_type_annotation(&source[n.byte_range()]))
                        {
                            info.self_attr_types
                                .insert(source[left.byte_range()].trim().into(), ty);
                        }
                    }
                    methods.sort_by_key(|(_, name)| *name != "__init__");
                    let first = parsed.defs.len();
                    for (member, bare) in methods {
                        parsed.function(member, source, bare, Some(&mut info), &mut calls);
                    }
                    info.methods = first..parsed.defs.len();
                }
                parsed.classes.push(info);
            }
            _ => walk_py_body(
                node,
                source,
                "<module>",
                None,
                &mut module_locals,
                &mut HashMap::new(),
                &mut calls,
            ),
        }
    }
    if let Some(mut bindings) = calls.bindings {
        // A module-level import can be imported again from this module. Only
        // forward it while its name is unambiguous and has not been rebound.
        parsed.dynamic_exports |= calls.dynamic_exports;
        parsed.imports.retain(|imp| {
            matches!(
                bindings.lookup(0, &imp.alias),
                Some((_, StaticBinding::Import))
            )
        });
        calls.types.insert(0, module_locals);
        bindings.resolve(|bindings, site, scope, func| {
            let Some((_, segments, resolved_first_type)) =
                bindings.dispatch(scope, func, |scope, value| {
                    let segments = py_candidate_selector(bindings, scope, value)?;
                    let first = segments.first()?;
                    let (owner, binding) = bindings.lookup(scope, first)?;
                    let ty = match binding {
                        StaticBinding::Import => None,
                        StaticBinding::Parameter(_)
                            if matches!(first.as_str(), "self" | "cls") && site.owner.is_some() =>
                        {
                            None
                        }
                        StaticBinding::Parameter(_) | StaticBinding::Value(_)
                            if segments.len() == 2 =>
                        {
                            Some(calls.types.get(&owner)?.get(first)?.clone())
                        }
                        _ => return None,
                    };
                    Some((owner, segments, ty))
                })
            else {
                return;
            };
            calls.calls.push(PyCallSite {
                from_symbol: site.caller.clone(),
                enclosing_class: site.owner,
                line: site.node.start_position().row + 1,
                resolved_first_type,
                complete_selector: true,
                segments,
            });
        });
    }
    parsed.calls = calls.calls;
    parsed
}

impl ParsedPyFile {
    fn function<'tree, 's>(
        &mut self,
        node: Node<'tree>,
        source: &'s str,
        bare: &str,
        class: Option<&mut PyClassInfo>,
        calls: &mut PyBodyCalls<'tree, 's>,
    ) {
        let owner = class.as_ref().map(|_| self.classes.len());
        let symbol = class
            .as_ref()
            .map_or_else(|| bare.to_owned(), |c| format!("{}::{bare}", c.name));
        if let Some(body) = node.child_by_field_name("body") {
            let mut locals = HashMap::new();
            let scope = node.start_byte() + 1;
            if let Some(params) = node.child_by_field_name("parameters") {
                if let Some(bindings) = &mut calls.bindings {
                    bindings.parents.insert(scope, 0);
                    bind_py_parameters(bindings, scope, node);
                }
                extract_py_params_types(params, source, &mut locals);
            }
            let mut attrs = HashMap::new();
            walk_py_body(
                body,
                source,
                &symbol,
                owner,
                &mut locals,
                class.map_or(&mut attrs, |c| &mut c.self_attr_types),
                calls,
            );
            if calls.bindings.is_some() && !locals.is_empty() {
                calls.types.insert(scope, locals);
            }
        }
        self.defs.push(PyDef {
            file: self.rel.clone(),
            symbol,
            kind: if owner.is_some() {
                "method"
            } else {
                "function"
            },
            line: node.start_position().row + 1,
            signature: first_line_header(node, source),
        });
    }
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
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedPyFile>> =
        LazyLock::new(SemanticParsedFileCache::default);
    LANGUAGE.index(
        root,
        worktree_id,
        &CACHE,
        |rel, source| parse_py_file(rel, source, ResolutionScope::Worktree),
        |_, _, parsed, scope| resolve(parsed, scope, &[]),
    )
}

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
    forwarders: &[&CandidateForwarder],
    mixed_callers: &mut HashSet<&str>,
) -> Result<Vec<olem_proto::SemanticEdge>> {
    let parsed = input.parse(|rel, source| parse_py_file(rel, source, ResolutionScope::Candidates));
    let mut clean = Vec::with_capacity(parsed.len());
    for file in parsed {
        if file.parse_error.is_some() {
            mixed_callers.remove(file.rel.as_str());
            continue;
        }
        if !mixed_callers.is_empty() && file.calls.is_empty() {
            mixed_callers.remove(file.rel.as_str());
        }
        clean.push(file);
    }
    Ok(resolve(&clean, ResolutionScope::Candidates, forwarders)?.edges)
}

fn resolve<'a>(
    parsed_files: &'a [Arc<ParsedPyFile>],
    scope: ResolutionScope,
    forwarders: &[&'a CandidateForwarder],
) -> Result<SyntaxGraph> {
    for file in parsed_files {
        if let Some(error) = file.parse_error.as_deref() {
            return Err(anyhow::anyhow!(error.to_owned()));
        }
    }
    let mut graph = SyntaxGraph::new(scope);
    let summaries = forwarders.iter().filter_map(|module| match &module.routes {
        ForwardRoutes::Python(imports) => Some((module.path(), imports.as_slice())),
        _ => None,
    });
    let mut modules = HashMap::new();
    let mut ambiguous = HashSet::new();
    for path in parsed_files
        .iter()
        .map(|f| f.rel.as_str())
        .chain(summaries.clone().map(|(path, _)| path))
    {
        for name in py_module_names_for_rel(path) {
            if !forwarders.is_empty() && modules.contains_key(&name) {
                ambiguous.insert(name);
            } else {
                modules.entry(name).or_insert(path);
            }
        }
    }
    for name in ambiguous {
        modules.remove(&name);
    }
    let mut definitions = HashMap::new();
    let mut base_methods = HashMap::new();
    for file in parsed_files {
        for def in &file.defs {
            let path = file.rel.as_str();
            definitions.insert((path, def.symbol.as_str()), def);
            if let Some((owner, name)) = def.symbol.split_once("::") {
                base_methods.entry((path, owner, name)).or_insert(def);
            }
            if !file.is_test {
                graph.export(path, &def.symbol, def.kind, &def.signature, def.line);
            }
        }
    }

    // Collapse each re-export path once. Revisiting an unresolved alias in the
    // current path means the imports form a cycle without a definition.
    let mut redirects = HashMap::new();
    for (path, imports) in parsed_files
        .iter()
        .filter(|f| !f.dynamic_exports && (f.is_init || scope == ResolutionScope::Candidates))
        .map(|f| (f.rel.as_str(), f.imports.as_slice()))
        .chain(summaries)
    {
        for imp in imports {
            if let Some(name) = imp.imported.as_deref()
                && let Some(&target) = modules.get(&imp.module)
            {
                redirects.insert((path, imp.alias.as_str()), (target, name));
            }
        }
    }
    let mut exports = HashMap::new();
    for &start in redirects.keys() {
        let mut path = Vec::new();
        let mut key = start;
        let target = loop {
            if let Some(def) = definitions.get(&key) {
                break Some(def.location());
            }
            if let Some(&value) = exports.get(&key) {
                break value;
            }
            let Some(&next) = redirects.get(&key) else {
                break (scope == ResolutionScope::Worktree).then_some((key.0, key.1, 1));
            };
            exports.insert(key, None);
            path.push(key);
            key = next;
        };
        for key in path {
            exports.insert(key, target);
        }
    }
    let resolve_export = |file: &'a str, name: &'a str| {
        let key = (file, name);
        if let Some(&value) = exports.get(&key) {
            return value;
        }
        definitions
            .get(&key)
            .map(|d| d.location())
            .or_else(|| (scope == ResolutionScope::Worktree).then_some((file, name, 1)))
    };
    for file in parsed_files {
        let path = file.rel.as_str();
        let mut symbols = HashMap::new();
        let mut namespaces = HashMap::new();
        for imp in &file.imports {
            let alias = imp.alias.as_str();
            let module = &imp.module;
            let source = if file.is_init && imp.imported.is_some() {
                ((path, alias, imp.line), EdgeKind::ReExports)
            } else {
                ((path, "<module>", imp.line), EdgeKind::Imports)
            };
            let (target, detail) = if let Some(name) = imp.imported.as_deref() {
                let sub = if module.is_empty() {
                    name.into()
                } else {
                    format!("{module}.{name}")
                };
                if let Some(&target) = modules.get(&sub) {
                    namespaces.insert(alias, target);
                    ((target, "*", 1), format!("py_from_mod:{sub}"))
                } else {
                    let Some(&file) = modules.get(module) else {
                        continue;
                    };
                    let Some(target) = resolve_export(file, name) else {
                        continue;
                    };
                    symbols.insert(alias, target);
                    (target, format!("py_from:{sub}"))
                }
            } else {
                let Some(&target) = modules.get(module) else {
                    continue;
                };
                namespaces.insert(alias, target);
                namespaces.insert(module.as_str(), target);
                ((target, "*", 1), format!("py_import:{module}"))
            };
            graph.link(
                source.0,
                target,
                source.1,
                EdgeSource::SyntaxInferred,
                detail,
            );
        }
        let class = |name: &'a str| {
            if let Some(def) = definitions.get(&(path, name)).filter(|d| d.kind == "class") {
                return Some(def.location());
            }
            if let Some(&imported) = symbols.get(name) {
                return Some(imported);
            }
            let (prefix, symbol) = name.rsplit_once('.')?;
            resolve_export(namespaces.get(prefix)?, symbol)
        };
        for ty in &file.classes {
            for raw in &ty.bases {
                let Some(base) = class(raw) else { continue };
                graph.link(
                    (path, &ty.name, ty.line),
                    base,
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("py_inherits:{}->{}", ty.name, base.1),
                );
                for method in &file.defs[ty.methods.clone()] {
                    let name = method.symbol.rsplit("::").next().unwrap();
                    if let Some(parent) = base_methods.get(&(base.0, base.1, name)) {
                        graph.link(
                            method.location(),
                            parent.location(),
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!("py_override:{}->{}", method.symbol, parent.symbol),
                        );
                    }
                }
            }
        }
        for call in &file.calls {
            if scope == ResolutionScope::Candidates && !call.complete_selector {
                continue;
            }
            let owner = call.enclosing_class.map(|id| &file.classes[id]);
            let method = |raw: &'a str, name: &str, kind: &str| {
                let (file, class_name, _) = class(raw)?;
                let target = definitions
                    .get(&(file, &format!("{class_name}::{name}")))
                    .copied()?;
                Some((
                    target.location(),
                    format!("py_{kind}_call:{class_name}.{name}"),
                ))
            };
            let link = match call.segments.as_slice() {
                [bare] => {
                    if let Some(&target) = symbols.get(bare.as_str()) {
                        Some((target, format!("py_call:{bare}")))
                    } else {
                        definitions
                            .get(&(path, bare.as_str()))
                            .filter(|d| d.symbol != call.from_symbol)
                            .map(|d| (d.location(), format!("py_local_call:{bare}")))
                    }
                }
                [lhs, rhs] if matches!(lhs.as_str(), "self" | "cls") && owner.is_some() => owner
                    .and_then(|ty| method(&ty.name, rhs, "self"))
                    .filter(|(target, _)| target.1 != call.from_symbol),
                [obj, attr, name] if obj == "self" => owner
                    .and_then(|ty| ty.self_attr_types.get(attr))
                    .and_then(|ty| method(ty, name, "self_attr")),
                [_, rhs]
                    if scope == ResolutionScope::Candidates
                        && call.resolved_first_type.is_some() =>
                {
                    call.resolved_first_type
                        .as_deref()
                        .and_then(|ty| method(ty, rhs, "method"))
                }
                [lhs, rhs] => {
                    if let Some(&module) = namespaces.get(lhs.as_str()) {
                        resolve_export(module, rhs)
                            .map(|target| (target, format!("py_mod_call:{lhs}.{rhs}")))
                    } else {
                        call.resolved_first_type
                            .as_deref()
                            .and_then(|ty| method(ty, rhs, "method"))
                            .or_else(|| method(lhs, rhs, "cls"))
                    }
                }
                [prefix @ .., name] => {
                    let module = prefix.join(".");
                    namespaces
                        .get(module.as_str())
                        .and_then(|path| resolve_export(path, name))
                        .map(|target| (target, format!("py_mod_call:{module}.{name}")))
                }
                [] => None,
            };
            if let Some((target, detail)) = link {
                graph.link(
                    (path, &call.from_symbol, call.line),
                    target,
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
    fn reexports_reach_the_definition_and_cycles_do_not_invent_a_callee() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for n in 0..8 {
            let folder = root.join(format!("p{n}"));
            fs::create_dir(&folder).unwrap();
            let next = if n == 7 {
                "from lib import run".into()
            } else {
                format!("from p{} import run", n + 1)
            };
            fs::write(
                folder.join("__init__.py"),
                format!("{next}\nfrom p{} import looped\n", (n + 1) % 8),
            )
            .unwrap();
        }
        fs::write(root.join("lib.py"), "\ndef run(): pass\n").unwrap();
        fs::write(
            root.join("main.py"),
            "from p0 import run, looped\ndef invoke():\n    run()\n    looped()\n",
        )
        .unwrap();
        let graph = index_python_worktree(root, "cycle").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.from_symbol == "invoke" && e.kind == EdgeKind::Calls)
            .map(|e| (e.to_file.as_str(), e.to_symbol.as_str(), e.to_line))
            .collect();
        assert_eq!(calls, [("lib.py", "run", 2)]);
    }

    #[test]
    fn python_receiver_types_survive_module_statements_but_not_reassignment() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("cli.py"), "class Runner:\n    def run(self): pass\nr = Runner()\nr.run()\ndef test(x: Runner, other):\n    x.run()\n    x = other\n    x.run()\n").unwrap();
        let graph = index_python_worktree(dir.path(), "scope").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.to_symbol == "Runner::run")
            .map(|e| e.from_line)
            .collect();
        assert_eq!(calls, [4, 6]);
    }

    #[test]
    fn syntax_errors_are_reported_instead_of_indexing_partial_python_definitions() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("broken.py"),
            "def good():\n    pass\ndef broken(\n",
        )
        .unwrap();

        let error = index_python_worktree(dir.path(), "python-broken").unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("broken.py"), "unexpected error: {message}");
        assert!(
            message.contains("Tree-sitter syntax error"),
            "unexpected error: {message}"
        );
    }
}
