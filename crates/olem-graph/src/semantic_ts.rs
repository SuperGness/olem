use anyhow::{Context, Result};
use olem_proto::git::slash_path;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge, SemanticIndexSnapshot,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::scip_wire::compiler_scip_edges;
use crate::search::collect_walk_files_cached;
use crate::semantic_common::{
    CompilerStamps, SemanticParsedFileCache, analyzer_config, compiler_stamps, field,
    join_source_path, normalize_sig, optional_file, read_config, relative_source_path,
    report_invalid_stamp, semantic_root, text,
};

#[derive(Debug, Clone, Default)]
pub struct TsConfigResolved {
    pub base_url: Option<String>,
    pub paths: BTreeMap<String, Vec<String>>,
    pub source_files: Vec<String>,
}

struct TsExport {
    name: String,
    symbol: String,
    kind: String,
    line: usize,
    signature: String,
}

struct Binding {
    local: String,
    imported: String,
}

// All names in one import or re-export share a single module resolution.
struct ModuleClause {
    specifier: String,
    line: usize,
    names: Vec<Binding>,
}

struct TsUsage {
    caller: String,
    line: usize,
    kind: EdgeKind,
    target: TsTarget,
}

enum TsTarget {
    Imported(String),
    Local {
        symbol: String,
        line: usize,
        detail: String,
    },
}

struct ParsedTsFile {
    grammar: GrammarId,
    exports: Vec<TsExport>,
    imports: Vec<ModuleClause>,
    reexports: Vec<ModuleClause>,
    usages: Vec<TsUsage>,
}

/// Strips JSONC `//` comments, `/* ... */` block comments, and trailing commas outside strings.
pub fn strip_jsonc(input: &str) -> String {
    let mut chars = input.trim_start_matches('\u{feff}').chars();
    let mut out = String::with_capacity(input.len());
    let mut comma = None;
    while let Some(c) = chars.next() {
        let rest = chars.as_str();
        match c {
            '/' if rest.starts_with('/') => {
                let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
                chars = rest[end..].chars();
                continue;
            }
            '/' if rest.starts_with('*') => {
                let Some((_, tail)) = rest[1..].split_once("*/") else {
                    // Leave the unfinished comment for the JSON parser to report.
                    out.push('/');
                    out.push_str(rest);
                    break;
                };
                // A comment cannot join adjacent pieces of a number or keyword.
                let scalar = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-');
                if out.ends_with(scalar) && tail.starts_with(scalar) {
                    out.push(' ');
                }
                chars = tail.chars();
                continue;
            }
            '"' => {
                comma = None;
                out.push(c);
                while let Some(ch) = chars.next() {
                    out.push(ch);
                    if ch == '"' {
                        break;
                    }
                    if ch == '\\'
                        && let Some(escaped) = chars.next()
                    {
                        out.push(escaped);
                    }
                }
                continue;
            }
            ',' => comma = Some(out.len()),
            ']' | '}' => {
                if let Some(pos) = comma.take() {
                    out.remove(pos);
                }
            }
            _ if !c.is_ascii_whitespace() => comma = None,
            _ => {}
        }
        out.push(c);
    }
    out
}

/// Inspect all declared aliases, keeping the nearest definition for each key.
/// When building an index, TypeScript uses only the nearest paths table.
pub fn load_tsconfig_resolved(root: &Path) -> TsConfigResolved {
    semantic_root(root)
        .and_then(|root| try_load_tsconfig(&root, AliasScope::All))
        .unwrap_or_else(|error| {
            olem_proto::log_daemon_event("warn", "tsconfig_read_failed", &format!("{error:#}"));
            TsConfigResolved::default()
        })
}

enum AliasScope {
    All,
    Effective,
    NoSources,
}

fn try_load_tsconfig(root: &Path, scope: AliasScope) -> Result<TsConfigResolved> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Config {
        compiler_options: Option<serde_json::Map<String, Value>>,
        #[serde(default)]
        extends: Value,
    }

    let mut merged = TsConfigResolved::default();
    let mut visited = HashSet::new();
    let mut aliases = Vec::new();
    let path = root.join("tsconfig.json");
    let path = if optional_file(&path)? {
        path
    } else {
        root.join("jsconfig.json")
    };
    // Visit the nearest config first. Later entries in an extends list take precedence.
    let mut pending = vec![path];
    while let Some(mut path) = pending.pop() {
        if !optional_file(&path)? {
            if path.extension().is_some_and(|ext| ext == "json") {
                continue;
            }
            path.as_mut_os_string().push(".json");
            if !optional_file(&path)? {
                continue;
            }
        }
        let canon = fs::canonicalize(&path)
            .with_context(|| format!("stage=tsconfig_resolve path={}", path.display()))?;
        if !visited.insert(canon.clone()) {
            continue;
        }
        let rel = olem_proto::strip_prefix_platform(&canon, root);
        if let Some(rel) = &rel {
            merged.source_files.push(slash_path(rel));
        }
        let json = strip_jsonc(&read_config(&canon)?);
        if json.trim().is_empty() {
            continue;
        }
        let config: Config = match serde_json::from_str(&json)
            .with_context(|| format!("stage=tsconfig_parse path={}", canon.display()))
        {
            Ok(config) => config,
            Err(error) if matches!(scope, AliasScope::NoSources) => {
                // A workspace without JS or TS sources has no aliases to resolve.
                olem_proto::log_daemon_event(
                    "warn",
                    "tsconfig_parse_failed",
                    &format!("{error:#}"),
                );
                continue;
            }
            Err(error) => return Err(error),
        };
        let dir = canon.parent().unwrap();
        if let Some(mut options) = config.compiler_options {
            let base = rel.as_deref().unwrap_or(&canon).parent().unwrap();
            if merged.base_url.is_none()
                && let Some(url) = options.remove("baseUrl")
            {
                merged.base_url = serde_json::from_value::<Option<String>>(url)
                    .with_context(|| {
                        format!(
                            "stage=tsconfig_parse path={} field=baseUrl",
                            canon.display()
                        )
                    })?
                    .map(|url| slash_path(&base.join(url)));
            }
            // An explicit null clears the table. An absent key inherits it.
            if let Some(value) = options.remove("paths") {
                let paths = serde_json::from_value::<Option<BTreeMap<String, Vec<String>>>>(value)
                    .with_context(|| {
                        format!("stage=tsconfig_parse path={} field=paths", canon.display())
                    })?;
                aliases.push((base.to_owned(), paths));
            }
        }
        match config.extends {
            Value::String(ext) => pending.push(dir.join(ext)),
            Value::Array(list) => pending.extend(
                list.iter()
                    .filter_map(Value::as_str)
                    .map(|ext| dir.join(ext)),
            ),
            _ => {}
        }
    }
    // Without baseUrl, each alias is anchored at the config that declares it.
    for (dir, paths) in aliases {
        let Some(paths) = paths else {
            break;
        };
        for (pattern, mut targets) in paths {
            if merged.base_url.is_none() && !dir.as_os_str().is_empty() {
                for target in &mut targets {
                    *target = slash_path(&dir.join(&*target));
                }
            }
            merged.paths.entry(pattern).or_insert(targets);
        }
        if !matches!(scope, AliasScope::All) {
            break;
        }
    }
    merged.source_files.reverse();
    Ok(merged)
}

pub(crate) const TS_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts"];
const JS_EXTENSIONS: &[&str] = &[".js", ".jsx", ".mjs", ".cjs"];

pub(crate) fn is_ts_source_file(rel: &str) -> bool {
    TS_EXTENSIONS
        .iter()
        .chain(JS_EXTENSIONS)
        .any(|ext| rel.ends_with(ext))
}

/// Bump whenever TypeScript/NodeNext/CommonJS resolution rules change so stale SQLite snapshots invalidate.
pub const TS_SEMANTIC_ANALYZER_VERSION: &str = "ts-sem-v7";

/// Computes `(config_hash, tree_stamp)` for TypeScript/TSX sources and tsconfig/package.json.
pub fn compute_ts_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let canon_root = semantic_root(root)?;
        let walked = collect_walk_files_cached(&canon_root)?;
        ts_stamps_from_walk(&canon_root, &walked)
    })
    .map(|((cfg, tree, _), _)| (cfg, tree))
    .unwrap_or_else(report_invalid_stamp)
}

pub(crate) fn ts_stamps_from_walk(
    canon_root: &Path,
    walked: &[crate::search::WalkedFileEntry],
) -> Result<(CompilerStamps, TsConfigResolved)> {
    let src_files: Vec<(&str, &Path)> = walked
        .iter()
        .filter(|e| is_ts_source_file(&e.rel_path))
        .map(|e| (e.rel_path.as_str(), e.abs_path.as_path()))
        .collect();
    let scope = if src_files.is_empty() {
        AliasScope::NoSources
    } else {
        AliasScope::Effective
    };
    let tsconfig = try_load_tsconfig(canon_root, scope)?;
    let mut cfg_hasher = analyzer_config(TS_SEMANTIC_ANALYZER_VERSION);

    cfg_hasher.update(format!("{:?}:{:?}", tsconfig.base_url, tsconfig.paths).as_bytes());
    for name in ["OLEM_TSC_BIN", "OLEM_DISABLE_TSC", "OLEM_SCIP_PATH"] {
        cfg_hasher.update(name.as_bytes());
        cfg_hasher.update(
            std::env::var_os(name)
                .unwrap_or_default()
                .as_encoded_bytes(),
        );
        cfg_hasher.update(b"\0");
    }
    let mut cfg_paths = tsconfig
        .source_files
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    if optional_file(&canon_root.join("package.json"))? {
        cfg_paths.push("package.json");
    }
    cfg_paths.sort();
    cfg_paths.dedup();
    let stamps = compiler_stamps(
        canon_root,
        cfg_hasher,
        cfg_paths.into_iter().map(|rel| (rel, canon_root.join(rel))),
        &src_files,
    )?;
    Ok((stamps, tsconfig))
}

fn try_match_ts_file(norm: &str, known_files: &HashSet<String>) -> Option<String> {
    let lookup = |path: &str| {
        if let Some(file) = known_files.get(path) {
            return Some(file.clone());
        }
        #[cfg(windows)]
        return known_files
            .iter()
            .find(|k| k.eq_ignore_ascii_case(path))
            .cloned();
        #[cfg(not(windows))]
        None
    };
    let mut candidate = String::new();
    let mut probe = |stem: &str, ext: &str| {
        candidate.clear();
        candidate.push_str(stem);
        candidate.push_str(ext);
        lookup(&candidate)
    };
    // NodeNext / Node16 use different extension priorities for explicit JS imports.
    let substitutions: &[(&str, &[&str])] = &[
        (".mjs", &[".mts", ".d.mts", ".mjs"]),
        (".cjs", &[".cts", ".d.cts", ".cjs"]),
        (".js", &[".ts", ".tsx", ".d.ts", ".js", ".jsx"]),
        (".jsx", &[".tsx", ".ts", ".d.ts", ".jsx", ".js"]),
    ];
    for &(suffix, choices) in substitutions {
        if let Some(stem) = norm.strip_suffix(suffix) {
            return choices.iter().find_map(|ext| probe(stem, ext));
        }
    }

    let mut try_module = |stem: &str, declarations: &[&str]| {
        TS_EXTENSIONS
            .iter()
            .chain(declarations)
            .chain(JS_EXTENSIONS)
            .find_map(|ext| probe(stem, ext))
    };
    lookup(norm)
        .or_else(|| try_module(norm, &[".d.ts", ".d.mts", ".d.cts"]))
        .or_else(|| try_module(&format!("{norm}/index"), &[".d.ts"]))
}

pub fn resolve_ts_module_specifier(
    from_file: &str,
    specifier: &str,
    tsconfig: &TsConfigResolved,
    known_files: &HashSet<String>,
) -> Option<(String, String)> {
    let spec = specifier.trim();
    if spec.is_empty() {
        return None;
    }

    if spec.starts_with("./") || spec.starts_with("../") {
        let path = relative_source_path(from_file, spec)?;
        return Some((
            try_match_ts_file(&path, known_files)?,
            format!("ts_relative:{spec}"),
        ));
    }
    let lookup = |target: &str| {
        let path = join_source_path(tsconfig.base_url.as_deref().unwrap_or(""), target)?;
        try_match_ts_file(&path, known_files)
    };
    let rule = tsconfig
        .paths
        .get_key_value(spec)
        .map(|(pattern, targets)| (pattern, targets, None))
        .or_else(|| {
            tsconfig
                .paths
                .iter()
                .filter_map(|(pattern, targets)| {
                    let (prefix, suffix) = pattern.split_once('*')?;
                    let part = spec.strip_prefix(prefix)?.strip_suffix(suffix)?;
                    Some((prefix.len(), pattern, targets, Some(part)))
                })
                .max_by_key(|item| item.0)
                .map(|(_, pattern, targets, part)| (pattern, targets, part))
        });
    if let Some((pattern, targets, capture)) = rule {
        for target in targets {
            let replaced = capture.map(|part| target.replace('*', part));
            if let Some(path) = lookup(replaced.as_deref().unwrap_or(target)) {
                return Some((path, format!("tsconfig_path:{pattern}->{target}")));
            }
        }
    }
    tsconfig.base_url.as_ref()?;
    Some((lookup(spec)?, format!("tsconfig_baseurl:{spec}")))
}

fn unquote_js_str(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        t[1..t.len().saturating_sub(1)].to_string()
    } else {
        t.to_string()
    }
}

fn first_header(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let cut = slice.find(['{', ';', '\n']).unwrap_or(slice.len());
    normalize_sig(&slice[..cut], 256)
}

fn alias(node: Node<'_>, source: &str) -> Option<Binding> {
    let (imported, local) = match node.kind() {
        "shorthand_property_identifier_pattern" => (text(node, source), None),
        "pair_pattern" => (field(node, "key", source)?, field(node, "value", source)),
        "import_specifier" | "export_specifier" => {
            (field(node, "name", source)?, field(node, "alias", source))
        }
        _ => return None,
    };
    Some(Binding {
        local: local.unwrap_or(imported).into(),
        imported: imported.into(),
    })
}

fn import_clause(clause: Node<'_>, source: &str) -> Vec<Binding> {
    let mut names = Vec::new();
    crate::outline::walk_preorder(clause, |node, _| {
        match node.kind() {
            "import_clause" | "namespace_import" | "named_imports" | "object_pattern" => {
                return true;
            }
            "identifier" => {
                let default = node.parent().is_some_and(|p| p.kind() == "import_clause");
                names.push(Binding {
                    local: text(node, source).into(),
                    imported: if default { "default" } else { "*" }.into(),
                });
            }
            _ => names.extend(alias(node, source)),
        }
        false
    });
    names
}

fn parse_ts_file(grammar: GrammarId, source: &str) -> ParsedTsFile {
    let mut file = ParsedTsFile {
        grammar,
        exports: Vec::new(),
        imports: Vec::new(),
        reexports: Vec::new(),
        usages: Vec::new(),
    };
    let Some(tree) = parse_tree(grammar, source) else {
        return file;
    };
    let mut cursor = tree.walk();
    for node in tree.root_node().named_children(&mut cursor) {
        let line = node.start_position().row + 1;
        let mut c = node.walk();
        match node.kind() {
            "import_statement" => {
                if let Some(spec) = field(node, "source", source)
                    && let Some(clause) = node
                        .named_children(&mut c)
                        .find(|n| n.kind() == "import_clause")
                {
                    file.imports.push(ModuleClause {
                        specifier: unquote_js_str(spec),
                        line,
                        names: import_clause(clause, source),
                    });
                }
            }
            "export_statement" => file.export_statement(node, source),
            "lexical_declaration" | "variable_declaration" => {
                for decl in node
                    .named_children(&mut c)
                    .filter(|n| n.kind() == "variable_declarator")
                {
                    let Some(call) = decl
                        .child_by_field_name("value")
                        .filter(|v| v.kind() == "call_expression")
                    else {
                        continue;
                    };
                    if field(call, "function", source) != Some("require") {
                        continue;
                    }
                    if let Some(path) = call
                        .child_by_field_name("arguments")
                        .and_then(|a| a.named_child(0))
                        .filter(|n| matches!(n.kind(), "string" | "template_string"))
                        && let Some(local) = decl.child_by_field_name("name")
                    {
                        file.imports.push(ModuleClause {
                            specifier: unquote_js_str(text(path, source)),
                            line,
                            names: import_clause(local, source),
                        });
                    }
                }
            }
            "expression_statement" => {
                for assign in node
                    .named_children(&mut c)
                    .filter(|n| n.kind() == "assignment_expression")
                {
                    file.cjs_exports(assign, source);
                }
            }
            _ => {}
        }
    }
    file.usages = collect_usages(tree.root_node(), source, &file.imports);
    file
}

impl ParsedTsFile {
    fn export(&mut self, node: Node<'_>, source: &str, name: &str, default: bool, kind: &str) {
        self.exports.push(TsExport {
            name: if default { "default" } else { name }.into(),
            symbol: name.into(),
            kind: kind.into(),
            line: node.start_position().row + 1,
            signature: first_header(node, source),
        });
    }

    fn export_statement(&mut self, node: Node<'_>, source: &str) {
        let mut c = node.walk();
        let default = node.children(&mut c).any(|n| n.kind() == "default");
        if let Some(decl) = node.child_by_field_name("declaration") {
            match decl.kind() {
                "function_declaration"
                | "class_declaration"
                | "interface_declaration"
                | "type_alias_declaration"
                | "enum_declaration" => {
                    let name = field(decl, "name", source).unwrap_or("default");
                    self.export(
                        decl,
                        source,
                        name,
                        default,
                        decl.kind().trim_end_matches("_declaration"),
                    );
                }
                "lexical_declaration" | "variable_declaration" => {
                    for item in decl
                        .named_children(&mut c)
                        .filter(|n| n.kind() == "variable_declarator")
                    {
                        if let Some(name) = field(item, "name", source) {
                            self.export(item, source, name, default, "const");
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        let line = node.start_position().row + 1;
        let mut names = Vec::new();
        for part in node.children(&mut c) {
            match part.kind() {
                "*" | "namespace_export" => names.push(Binding {
                    local: "*".into(),
                    imported: "*".into(),
                }),
                "export_clause" => {
                    let mut children = part.walk();
                    names.extend(
                        part.named_children(&mut children)
                            .filter_map(|s| alias(s, source)),
                    );
                }
                "identifier" | "function_declaration" | "class_declaration" if default => {
                    let name = if part.kind() == "identifier" {
                        text(part, source)
                    } else {
                        field(part, "name", source).unwrap_or("default")
                    };
                    self.export(part, source, name, true, "default");
                }
                _ => {}
            }
        }
        if let Some(spec) = field(node, "source", source) {
            self.reexports.push(ModuleClause {
                specifier: unquote_js_str(spec),
                line,
                names,
            });
        } else if !names.is_empty() {
            let signature = normalize_sig(text(node, source), 256);
            for Binding { local, imported } in names {
                self.exports.push(TsExport {
                    symbol: if local == "default" {
                        imported
                    } else {
                        local.clone()
                    },
                    name: local,
                    kind: "export".into(),
                    line,
                    signature: signature.clone(),
                });
            }
        }
    }

    fn cjs_exports(&mut self, assign: Node<'_>, source: &str) {
        let (Some(lhs), Some(rhs)) = (
            field(assign, "left", source),
            assign.child_by_field_name("right"),
        ) else {
            return;
        };
        if let Some(name) = lhs
            .strip_prefix("module.exports.")
            .or_else(|| lhs.strip_prefix("exports."))
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('.'))
        {
            self.export(assign, source, name, false, "cjs_export");
            return;
        }
        if lhs != "module.exports" {
            return;
        }
        match rhs.kind() {
            "object" => {
                let mut c = rhs.walk();
                for prop in rhs.named_children(&mut c) {
                    let name = match prop.kind() {
                        "shorthand_property_identifier" => Some(text(prop, source)),
                        "pair" | "method_definition" => {
                            field(prop, "key", source).or_else(|| field(prop, "name", source))
                        }
                        _ => None,
                    };
                    if let Some(name) = name {
                        self.export(prop, source, name, false, "cjs_export");
                    }
                }
            }
            "identifier" => self.export(assign, source, text(rhs, source), true, "cjs_default"),
            "function_expression"
            | "function_declaration"
            | "arrow_function"
            | "class"
            | "class_declaration" => {
                self.export(
                    assign,
                    source,
                    field(rhs, "name", source).unwrap_or("default"),
                    true,
                    "cjs_default",
                );
            }
            _ => {}
        }
    }
}

// Collect definitions and uses together. References may precede their definitions.
fn collect_usages<'s>(root: Node<'_>, source: &'s str, imports: &[ModuleClause]) -> Vec<TsUsage> {
    let aliases: HashSet<_> = imports
        .iter()
        .flat_map(|clause| &clause.names)
        .map(|name| name.local.as_str())
        .collect();
    let mut defs = HashMap::new();
    let mut pending = Vec::new();
    let mut scopes = Vec::<(u32, &str, Option<&str>)>::new();
    crate::outline::walk_preorder(root, |node, depth| {
        if !node.is_named() {
            return false;
        }
        while scopes.last().is_some_and(|s| s.0 >= depth) {
            scopes.pop();
        }
        let (_, caller, class) = scopes.last().copied().unwrap_or((0, "<module>", None));
        let line = node.start_position().row + 1;
        let mut usage = |ident: &'s str, kind| {
            if !ident.is_empty() {
                pending.push((caller, line, node.start_byte(), class, ident, kind));
            }
        };
        match node.kind() {
            "class" | "class_declaration" => {
                let name = field(node, "name", source);
                let owner = if node.kind() == "class" {
                    caller
                } else {
                    name.unwrap_or(caller)
                };
                scopes.push((depth, owner, name));
            }
            "function_declaration" | "method_definition" | "variable_declarator" => {
                if node.kind() == "variable_declarator"
                    && !node.child_by_field_name("value").is_some_and(|v| {
                        matches!(v.kind(), "arrow_function" | "function_expression")
                    })
                {
                    return true;
                }
                if let Some(name) = field(node, "name", source) {
                    let owner = if node.kind() == "method_definition" {
                        class
                    } else {
                        None
                    };
                    defs.entry((owner, name))
                        .and_modify(|previous| *previous = None)
                        .or_insert(Some((node.byte_range(), line)));
                    scopes.push((depth, name, class));
                }
            }
            "call_expression" | "new_expression" => {
                let key = if node.kind() == "call_expression" {
                    "function"
                } else {
                    "constructor"
                };
                if let Some(full) = field(node, key, source) {
                    usage(full, EdgeKind::Calls);
                    if let Some((base, _)) = full.split_once('.') {
                        usage(base.trim(), EdgeKind::Calls);
                    }
                }
            }
            "jsx_opening_element" | "jsx_self_closing_element" => {
                if let Some(tag) = field(node, "name", source)
                    && tag.as_bytes()[0].is_ascii_uppercase()
                {
                    usage(tag.split('.').next().unwrap(), EdgeKind::Calls);
                }
            }
            "implements_clause" => {
                let mut c = node.walk();
                for child in node.named_children(&mut c) {
                    usage(
                        text(child, source).split('<').next().unwrap().trim(),
                        EdgeKind::ImplementsTrait,
                    );
                }
            }
            "type_identifier" => usage(text(node, source), EdgeKind::TypeRef),
            _ => {}
        }
        true
    });
    pending
        .into_iter()
        .filter_map(|(caller, line, pos, class, ident, kind)| {
            let root = ident.split('.').next().unwrap();
            let target = if aliases.contains(root) || aliases.contains(ident) {
                TsTarget::Imported(ident.to_owned())
            } else {
                if kind != EdgeKind::Calls {
                    return None;
                }
                let (owner, name) = match ident.split_once('.') {
                    Some(("this", method)) if !method.contains('.') => (Some(class?), method),
                    Some(_) => return None,
                    None => (None, ident),
                };
                let (span, target_line) = defs.get(&(owner, name))?.as_ref()?;
                if span.contains(&pos) {
                    return None;
                }
                let detail = match owner {
                    Some(owner) => format!("ts_this_call:{owner}.{name}"),
                    None => format!("ts_local_call:{name}"),
                };
                TsTarget::Local {
                    symbol: name.into(),
                    line: *target_line,
                    detail,
                }
            };
            Some(TsUsage {
                caller: caller.to_owned(),
                line,
                kind,
                target,
            })
        })
        .collect()
}

/// Builds the cross-file TypeScript/TSX semantic index for a worktree, sharing the exact
/// `SemanticIndexSnapshot` and `SemanticEdge` schema as Rust.
pub fn index_typescript_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| {
        index_typescript_worktree_inner(root, worktree_id)
    })
}

type TsExportOrigin = (String, String, usize, String);

type ExportKey<'a> = (&'a str, &'a str);
type TsRoute<'a> = (&'a str, &'a str, &'a str);
type TsRedirects<'a> = HashMap<ExportKey<'a>, Vec<TsRoute<'a>>>;
type TsDefinitions<'a> = HashMap<ExportKey<'a>, &'a TsExport>;

#[derive(Clone, Copy)]
enum ExportState<'a> {
    Missing,
    Cycle,
    Found((&'a str, &'a str, usize), Option<TsRoute<'a>>),
}

// Process each (module, symbol) once per traversal, even when two barrels
// re-export one another. Only the winning path needs a formatted explanation.
fn resolve_export<'a>(
    root: ExportKey<'a>,
    direct: &TsDefinitions<'a>,
    redirects: &TsRedirects<'a>,
) -> Option<TsExportOrigin> {
    use ExportState::*;
    let mut states = HashMap::new();
    let mut stack = vec![(root, false)];
    while let Some((key @ (file, name), finish)) = stack.pop() {
        if !finish {
            if states.contains_key(&key) {
                continue;
            }
            if let Some(def) = direct.get(&key) {
                states.insert(key, Found((file, &def.symbol, def.line), None));
                continue;
            }
        }
        let (named, routes) = if let Some(named) = redirects.get(&key) {
            (true, named)
        } else if name != "default"
            && let Some(stars) = redirects.get(&(file, "*"))
        {
            (false, stars)
        } else {
            states.insert(key, Missing);
            continue;
        };
        let child =
            |(target, imported, _): TsRoute<'a>| (target, if named { imported } else { name });
        if !finish {
            states.insert(key, Cycle);
            stack.push((key, true));
            stack.extend(routes.iter().rev().map(|&route| (child(route), false)));
            continue;
        }

        let mut winner = None;
        let mut fallback = None;
        let mut empty = Missing;
        for &route in routes {
            let next = child(route);
            match states[&next] {
                Found(target, _) => {
                    if let Some(((file, symbol, _), _)) = winner {
                        if (file, symbol) != (target.0, target.1) {
                            return None;
                        }
                    } else {
                        winner = Some((target, route));
                    }
                }
                Missing if named && fallback.is_none() => {
                    fallback = Some(((next.0, next.1, 1), route));
                }
                Cycle => empty = Cycle,
                Missing => {}
            }
        }
        let result = winner
            .or(fallback)
            .map_or(empty, |(target, route)| Found(target, Some(route)));
        states.insert(key, result);
    }

    let Found((path, symbol, line), _) = states[&root] else {
        return None;
    };
    let mut detail = String::new();
    let mut key = root;
    while let Found(_, route) = states[&key] {
        if !detail.is_empty() {
            detail.push('/');
        }
        let Some((next, imported, via)) = route else {
            detail.push_str("direct_export");
            break;
        };
        let tag = if imported == "*" {
            "reexport_star"
        } else {
            "reexport"
        };
        detail.push_str(&format!("{tag}({}->{via})", key.0));
        key = (next, if imported == "*" { key.1 } else { imported });
    }
    Some((path.into(), symbol.into(), line, detail))
}

fn index_typescript_worktree_inner(
    root: &Path,
    worktree_id: &str,
) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedTsFile>> =
        LazyLock::new(|| SemanticParsedFileCache::compiler(75));
    let root = semantic_root(root)?;
    let walked = collect_walk_files_cached(&root)?;
    let ((config_hash, tree_stamp, hashes), config) = ts_stamps_from_walk(&root, &walked)?;
    let files = CACHE.parse(
        &root,
        &walked,
        is_ts_source_file,
        Some(&hashes),
        |hit, e| hit.grammar == e.grammar,
        |e, source, _| {
            let file = parse_ts_file(e.grammar, source);
            let names: usize = file
                .imports
                .iter()
                .chain(&file.reexports)
                .map(|c| c.names.len())
                .sum();
            let bytes = 128 + file.exports.len() * 128 + names * 96 + file.usages.len() * 128;
            (file, bytes)
        },
    )?;
    let known: HashSet<_> = files.iter().map(|(rel, _)| rel.clone()).collect();
    let module = |rel: &str, clause: &ModuleClause| {
        resolve_ts_module_specifier(rel, &clause.specifier, &config, &known)
    };
    let links: Vec<Vec<_>> = files
        .iter()
        .map(|(rel, file)| {
            file.reexports
                .iter()
                .map(|clause| module(rel, clause))
                .collect()
        })
        .collect();
    let mut exports = Vec::new();
    let mut direct = HashMap::new();
    let mut redirects = HashMap::<_, Vec<_>>::new();
    for ((rel, file), targets) in files.iter().zip(&links) {
        for def in &file.exports {
            direct
                .entry((rel.as_str(), def.name.as_str()))
                .or_insert(def);
            exports.push(ExportedSymbolSig {
                file: rel.clone(),
                symbol: def.symbol.clone(),
                kind: def.kind.clone(),
                line: def.line,
                signature: def.signature.clone(),
                sig_hash: blake3::hash(def.signature.as_bytes()).to_hex().to_string(),
            });
        }
        for (clause, target) in file.reexports.iter().zip(targets) {
            for binding in &clause.names {
                let routes = redirects
                    .entry((rel.as_str(), binding.local.as_str()))
                    .or_default();
                if let Some((path, via)) = target {
                    routes.push((path.as_str(), binding.imported.as_str(), via.as_str()));
                }
            }
        }
    }

    let mut memo = HashMap::new();
    let mut resolve = |path: &str, name: &str, via: &str| {
        if let Some(def) = direct.get(&(path, name)) {
            return Some((
                path.into(),
                def.symbol.clone(),
                def.line,
                format!("{via}|direct_export"),
            ));
        }
        memo.entry((path.to_owned(), name.to_owned()))
            .or_insert_with(|| resolve_export((path, name), &direct, &redirects))
            .as_ref()
            .map(|(origin, symbol, line, chain)| {
                (
                    origin.clone(),
                    symbol.clone(),
                    *line,
                    format!("{via}|{chain}"),
                )
            })
    };
    let mut edges = compiler_scip_edges(&root, "typescript")?;
    let covered: HashSet<_> = edges.iter().map(|e| e.from_file.clone()).collect();
    for ((rel, file), targets) in files.iter().zip(&links) {
        if covered.contains(rel) {
            continue;
        }
        let mut seen = HashSet::new();
        let mut link =
            |caller: &str, line, kind, (to_file, to_symbol, to_line, detail): TsExportOrigin| {
                if seen.insert((
                    caller.to_owned(),
                    line,
                    to_file.clone(),
                    to_symbol.clone(),
                    kind,
                )) {
                    edges.push(SemanticEdge::new(
                        (rel.clone(), caller, line),
                        (to_file, to_symbol, to_line),
                        kind,
                        EdgeSource::SyntaxInferred,
                        detail,
                    ));
                }
            };
        let mut bindings = HashMap::new();
        let mut namespaces = HashMap::new();
        for clause in &file.imports {
            let Some((path, via)) = module(rel, clause) else {
                continue;
            };
            for Binding { local, imported } in &clause.names {
                let target = if imported == "*" {
                    namespaces.insert(local.as_str(), (path.clone(), via.clone()));
                    (path.clone(), "*".into(), 1, via.clone())
                } else {
                    let fallback = if imported == "default" {
                        local
                    } else {
                        imported
                    };
                    let target = resolve(&path, imported, &via).unwrap_or_else(|| {
                        (
                            path.clone(),
                            fallback.clone(),
                            1,
                            format!("{via}|module_fallback"),
                        )
                    });
                    bindings.insert(local.as_str(), target.clone());
                    target
                };
                link("<module>", clause.line, EdgeKind::Imports, target);
            }
        }
        for (clause, target) in file.reexports.iter().zip(targets) {
            if let Some((path, via)) = target {
                for name in &clause.names {
                    link(
                        &name.local,
                        clause.line,
                        EdgeKind::ReExports,
                        (path.clone(), name.imported.clone(), 1, via.clone()),
                    );
                }
            }
        }
        for usage in &file.usages {
            let target = match &usage.target {
                TsTarget::Local {
                    symbol,
                    line,
                    detail,
                } => Some((rel.clone(), symbol.clone(), *line, detail.clone())),
                TsTarget::Imported(ident) => {
                    if let Some((ns, member)) = ident.split_once('.')
                        && let Some((path, via)) = namespaces.get(ns)
                    {
                        Some(resolve(path, member, via).unwrap_or_else(|| {
                            (path.clone(), member.into(), 1, format!("{via}|ns_member"))
                        }))
                    } else if let Some(hit) = bindings.get(ident.as_str()) {
                        Some(hit.clone())
                    } else {
                        namespaces
                            .get(ident.as_str())
                            .and_then(|(path, via)| resolve(path, "default", via))
                    }
                }
            };
            if let Some(target) = target {
                link(&usage.caller, usage.line, usage.kind, target);
            }
        }
    }
    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "typescript".into(),
        config_hash,
        tree_stamp,
        edges,
        exports,
    })
}

#[cfg(test)]
mod scip_freshness_tests {
    use super::*;
    use crate::scip_wire::fixture::write_mixed_scip;
    use crate::test_project::write_file;

    #[test]
    fn cyclic_star_exports_reach_the_only_definition_without_guessing_on_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for index in 0..11 {
            let mut module = (0..11)
                .filter(|i| *i != index)
                .map(|i| format!("export * from './m{i}';\n"))
                .collect::<String>();
            if index == 10 {
                module.push_str("export * from './owner';\n");
            }
            if index == 3 {
                module.push_str("export * from './other';\n");
            }
            fs::write(root.join(format!("m{index}.ts")), module).unwrap();
        }
        write_file(
            root.join("owner.ts"),
            "export function goal() {}\nexport function ambiguous() {}",
        );
        write_file(root.join("other.ts"), "export function ambiguous() {}");
        write_file(
            root.join("main.ts"),
            "import {goal, ambiguous} from './m0';\nfunction exec(){goal();ambiguous();}",
        );
        let data = index_typescript_worktree(root, "cycle").unwrap();
        let mut calls: Vec<_> = data
            .edges
            .iter()
            .filter(|e| e.from_symbol == "exec")
            .map(|e| (e.to_symbol.as_str(), e.to_file.as_str()))
            .collect();
        calls.sort();
        assert_eq!(calls, [("ambiguous", "m0.ts"), ("goal", "owner.ts")]);
    }

    #[test]
    fn same_line_calls_match_their_lexical_class_and_exclude_recursion() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("calls.ts"), r#"function run() { helper(); run(); } function helper() {}
class First { ping() {} start() { this.ping(); this.start(); } } class Second { ping() {} tick() { this.ping(); } }
class Missing { go() { this.ping(); } }
"#).unwrap();
        let data = index_typescript_worktree(dir.path(), "scope").unwrap();
        let mut calls: Vec<_> = data
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| {
                (
                    e.from_symbol.as_str(),
                    e.to_symbol.as_str(),
                    e.detail.as_str(),
                )
            })
            .collect();
        calls.sort();
        assert_eq!(
            calls,
            [
                ("run", "helper", "ts_local_call:helper"),
                ("start", "ping", "ts_this_call:First.ping"),
                ("tick", "ping", "ts_this_call:Second.ping"),
            ]
        );
    }

    #[test]
    fn export_modifiers_are_tokens_not_text_in_the_function_body() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("lib.ts"),
            "export function named() { return 'export default'; }\nexport /* public */ default function real() {}\n",
        );
        write_file(
            root.join("main.ts"),
            "import run, {named} from './lib';\nfunction execute() { run(); named(); }\n",
        );
        let data = index_typescript_worktree(root, "scope").unwrap();
        let mut calls: Vec<_> = data
            .edges
            .iter()
            .filter(|e| e.from_symbol == "execute")
            .map(|e| (e.to_symbol.as_str(), e.to_line))
            .collect();
        calls.sort();
        assert_eq!(calls, [("named", 1), ("real", 2)]);
    }

    #[test]
    fn ts_aliases_resolve_from_the_declaring_config_and_use_only_the_best_match() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("tsconfig.json"), r#"{"extends":"./config/base"}"#);
        write_file(
            root.join("config/base.json"),
            r#"{"compilerOptions":{"paths":{
            "@*":["./broad/*"], "@util/*":["./near/*"], "@util/x":["./exact/x"]
        }}}"#,
        );
        let files = [
            "broad/util/x",
            "config/broad/util/z",
            "config/near/x",
            "config/near/y",
            "config/exact/x",
        ]
        .map(|name| format!("{name}.ts"))
        .into();
        let config = try_load_tsconfig(&fs::canonicalize(root).unwrap(), AliasScope::All).unwrap();
        let resolve =
            |name| resolve_ts_module_specifier("index.ts", name, &config, &files).map(|p| p.0);
        assert_eq!(resolve("@util/x").as_deref(), Some("config/exact/x.ts"));
        assert_eq!(resolve("@util/y").as_deref(), Some("config/near/y.ts"));
        assert_eq!(resolve("@util/z"), None);
    }

    #[test]
    fn null_compiler_options_and_paths_do_not_block_typescript_indexing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("api.ts"), "export function run() {}");
        write_file(
            root.join("main.ts"),
            r#"import { run } from "@alias"; run();"#,
        );
        write_file(
            root.join("base.json"),
            r#"{"compilerOptions":{"paths":{"@alias":["./api"]}}}"#,
        );
        for (options, inherited) in [
            ("null", true),
            ("{}", true),
            (r#"{"paths":null}"#, false),
            (r#"{"paths":{}}"#, false),
            (r#"{"paths":{"@other":["./api"]}}"#, false),
        ] {
            let config = format!(r#"{{"extends":"./base","compilerOptions":{options}}}"#);
            write_file(root.join("tsconfig.json"), &config);
            let graph = index_typescript_worktree(root, "optional").unwrap();
            assert!(graph.exports.iter().any(|e| e.symbol == "run"));
            assert_eq!(
                graph
                    .edges
                    .iter()
                    .any(|e| e.from_file == "main.ts" && e.to_file == "api.ts"),
                inherited,
                "{config}"
            );
        }
    }

    #[test]
    fn jsonc_keeps_paths_after_cr_comments_and_fails_on_incomplete_config() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config = root.join("tsconfig.json");
        write_file(root.join("entry.ts"), "export const entry = 1;");
        write_file(
            config.clone(),
            "\u{feff}// one\r{\"compilerOptions\":{\"paths\":{\"@/*\":[\"./src/*\",/* default */],},}}",
        );
        assert_eq!(load_tsconfig_resolved(root).paths["@/*"], ["./src/*"]);
        for invalid in [
            r#"{"compilerOptions":{"strict":tru/* gap */e}}"#,
            "{}/*unfinished",
        ] {
            write_file(config.clone(), invalid);
            let error = index_typescript_worktree(root, "bad-config").unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains("stage=tsconfig_parse") && message.contains("tsconfig.json"),
                "{message}"
            );
        }
    }

    #[test]
    fn tsconfig_inheritance_preserves_nearest_aliases_and_detects_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("tsconfig.json"),
            r#"{
            "extends": "./base-0",
            "compilerOptions": {"paths": {"@local/*": ["./local/*"]}}
        }"#,
        )
        .unwrap();
        for level in 0..10 {
            fs::write(
                root.join(format!("base-{level}.json")),
                format!(r#"{{"extends": "./base-{}"}}"#, level + 1),
            )
            .unwrap();
        }
        fs::write(
            root.join("base-10.json"),
            r#"{
            "extends": "tsconfig.json",
            "compilerOptions": {
                "baseUrl": "src",
                "paths": {"@local/*": ["./wrong/*"], "@base/*": ["shared/*"]}
            }
        }"#,
        )
        .unwrap();
        let config = try_load_tsconfig(&fs::canonicalize(root).unwrap(), AliasScope::All).unwrap();
        assert_eq!(config.base_url.as_deref(), Some("src"));
        assert_eq!(config.paths["@local/*"], ["./local/*"]);
        assert_eq!(config.paths["@base/*"], ["shared/*"]);
        assert_eq!(config.source_files.len(), 12);
        assert_eq!(config.source_files[0], "base-10.json");
        assert_eq!(config.source_files[11], "tsconfig.json");
    }

    #[test]
    fn stale_ts_file_falls_back_to_syntax_inference() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("lib.ts"), "export function helper() {}\n");
        write_file(
            root.join("a.ts"),
            "import { helper } from './lib';\nexport function fromA() {\n  helper();\n}\n",
        );
        write_file(
            root.join("b.ts"),
            "import { helper } from './lib';\nexport function fromB() {\n  helper();\n}\n",
        );
        let sym = "scip-typescript npm demo 1.0.0 src/`lib.ts`/helper().";
        write_mixed_scip(root, "typescript", sym, ["lib.ts", "a.ts", "b.ts"], 2);

        let snap = index_typescript_worktree(root, "wt-ts-scip-fresh").unwrap();
        let from = |file: &str, source: EdgeSource| {
            snap.edges
                .iter()
                .any(|e| e.from_file == file && e.source == source)
        };
        assert!(from("a.ts", EdgeSource::Scip), "{:?}", snap.edges);
        assert!(!from("a.ts", EdgeSource::SyntaxInferred));
        assert!(from("b.ts", EdgeSource::SyntaxInferred), "{:?}", snap.edges);
        assert!(!from("b.ts", EdgeSource::Scip));
    }
}
