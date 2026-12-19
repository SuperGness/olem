use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage, first_line_header, selector_parts,
};

pub const PYTHON_SEMANTIC_ANALYZER_VERSION: &str = "py-sem-v2";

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

#[derive(Debug, Clone)]
struct PyImport {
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
    resolved_first_type: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ParsedPyFile {
    rel: String,
    is_init: bool,
    is_test: bool,
    imports: Vec<PyImport>,
    defs: Vec<PyDef>,
    classes: Vec<PyClassInfo>,
    calls: Vec<PyCallSite>,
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

fn walk_py_body(
    root: Node<'_>,
    source: &str,
    from: &str,
    owner: Option<usize>,
    locals: &mut HashMap<String, String>,
    attributes: &mut HashMap<String, String>,
    calls: &mut Vec<PyCallSite>,
) {
    crate::outline::walk_preorder(root, |node, _| {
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
            "call" => {
                if let Some(func) = node.child_by_field_name("function") {
                    let segments = selector_parts(func, source);
                    if let Some(first) = segments.first() {
                        calls.push(PyCallSite {
                            from_symbol: from.into(),
                            enclosing_class: owner,
                            line: node.start_position().row + 1,
                            resolved_first_type: locals.get(first).cloned(),
                            segments,
                        });
                    }
                }
            }
            _ => {}
        }
        node.is_named()
    });
}

fn unwrap_py_decorated(node: Node<'_>) -> Node<'_> {
    node.child_by_field_name("definition").unwrap_or(node)
}

fn parse_py_imports(file: &mut ParsedPyFile, node: Node<'_>, source: &str) {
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
            file.imports.push(PyImport {
                module: base.as_deref().unwrap_or(path).into(),
                imported: base.as_ref().map(|_| path.to_owned()),
                alias: alias.into(),
                line: node.start_position().row + 1,
            });
        }
    }
}

fn parse_py_file(rel: &str, source: &str) -> ParsedPyFile {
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
    let Some(tree) = parse_tree(GrammarId::Python, source) else {
        return parsed;
    };
    let name = |node: Node<'_>| {
        node.child_by_field_name("name")
            .map(|n| source[n.byte_range()].trim())
            .filter(|s| !s.is_empty())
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
                parse_py_imports(&mut parsed, node, source)
            }
            "function_definition" => {
                if let Some(bare) = name(node) {
                    parsed.function(node, source, bare, None);
                }
            }
            "class_definition" => {
                let Some(class) = name(node) else { continue };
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
                        parsed.function(member, source, bare, Some(&mut info));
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
                &mut parsed.calls,
            ),
        }
    }
    parsed
}

impl ParsedPyFile {
    fn function(
        &mut self,
        node: Node<'_>,
        source: &str,
        bare: &str,
        class: Option<&mut PyClassInfo>,
    ) {
        let owner = class.as_ref().map(|_| self.classes.len());
        let symbol = class
            .as_ref()
            .map_or_else(|| bare.to_owned(), |c| format!("{}::{bare}", c.name));
        if let Some(body) = node.child_by_field_name("body") {
            let mut locals = HashMap::new();
            if let Some(params) = node.child_by_field_name("parameters") {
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
                &mut self.calls,
            );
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
    LANGUAGE.index(root, worktree_id, &CACHE, parse_py_file, resolve)
}

fn resolve<'a>(
    _: &Path,
    _: &[WalkedFileEntry],
    parsed_files: &'a [Arc<ParsedPyFile>],
) -> Result<SyntaxGraph> {
    let mut graph = SyntaxGraph::default();
    let mut modules = HashMap::new();
    let mut definitions = HashMap::new();
    let mut base_methods = HashMap::new();
    for file in parsed_files {
        for name in py_module_names_for_rel(&file.rel) {
            modules.entry(name).or_insert(file.rel.as_str());
        }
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
    for file in parsed_files.iter().filter(|f| f.is_init) {
        for imp in &file.imports {
            if let Some(name) = imp.imported.as_deref()
                && let Some(&target) = modules.get(&imp.module)
            {
                redirects.insert((file.rel.as_str(), imp.alias.as_str()), (target, name));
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
                break Some((key.0, key.1, 1));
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
        Some(
            definitions
                .get(&key)
                .map_or((file, name, 1), |d| d.location()),
        )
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
}
