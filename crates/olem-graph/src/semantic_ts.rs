use anyhow::{Context, Result};
use olem_proto::git::slash_path;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge, SemanticIndexSnapshot,
};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::{
    CallBindings, CandidateCall, CandidateForwarder, CandidateSources, ForwardRoutes, StaticBinding,
};
use crate::scip_wire::ScipOverlay;
use crate::search::collect_walk_files_cached;
use crate::semantic_common::{
    CompilerStamps, ResolutionScope, SemanticParsedFileCache, analyzer_config, compiler_stamps,
    field, join_source_path, normalize_sig, optional_file, read_config, relative_source_path,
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
    visible: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Binding {
    local: String,
    imported: String,
}

// All names in one import or re-export share a single module resolution.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ModuleClause {
    specifier: String,
    line: usize,
    names: Vec<Binding>,
}

struct TsUsage {
    callback: bool,
    caller: String,
    line: usize,
    kind: EdgeKind,
    target: TsTarget,
}

#[derive(PartialEq, Eq)]
enum TsTarget {
    Imported(String),
    Local {
        symbol: String,
        line: usize,
        detail: String,
    },
    TypedMember {
        owners: Vec<String>,
        member: String,
        report_unresolved: bool,
    },
    UnresolvedMember {
        member: String,
        detail: &'static str,
    },
}

struct TsMethod {
    owner: String,
    name: String,
    line: usize,
    signature: String,
    return_types: Vec<String>,
}

#[derive(Default)]
struct TsTypeFacts {
    parameters: HashMap<String, Vec<String>>,
    types: HashMap<String, usize>,
    aliases: HashMap<String, Vec<String>>,
    bases: HashMap<String, Vec<String>>,
    mixed: HashSet<String>,
    methods: Vec<TsMethod>,
    factories: HashMap<String, Vec<String>>,
    properties: HashMap<(String, String), Vec<String>>,
}

type VariableHistory = std::collections::BTreeMap<usize, Vec<String>>;
#[derive(Default)]
struct Bindings {
    parents: HashMap<usize, usize>,
    variables: HashMap<usize, HashMap<String, VariableHistory>>,
}

fn bind(updates: &mut Bindings, scope: usize, name: String, position: usize, types: Vec<String>) {
    updates
        .variables
        .entry(scope)
        .or_default()
        .entry(name)
        .or_default()
        .insert(position, types);
}

struct ParsedTsFile {
    parse_issue: Option<String>,
    grammar: GrammarId,
    exports: Vec<TsExport>,
    imports: Vec<ModuleClause>,
    /// Maps local binding name -> `(clause_idx, binding_idx)` into `self.imports`.
    imports_by_local: HashMap<String, Vec<(usize, usize)>>,
    reexports: Vec<ModuleClause>,
    usages: Vec<TsUsage>,
    type_facts: TsTypeFacts,
}

fn build_imports_index(imports: &[ModuleClause]) -> HashMap<String, Vec<(usize, usize)>> {
    let mut index: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (ci, clause) in imports.iter().enumerate() {
        for (bi, binding) in clause.names.iter().enumerate() {
            index.entry(binding.local.clone()).or_default().push((ci, bi));
        }
    }
    index
}

fn methods_for<'a>(methods: &'a [TsMethod], owner: &str, name: &str) -> &'a [TsMethod] {
    let start = methods.partition_point(|m| (m.owner.as_str(), m.name.as_str()) < (owner, name));
    let len = methods[start..]
        .iter()
        .take_while(|m| m.owner == owner && m.name == name)
        .count();
    &methods[start..start + len]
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

/// Resolve the nearest TypeScript configuration or return the parse/read error.
pub fn try_load_tsconfig_resolved(root: &Path) -> Result<TsConfigResolved> {
    semantic_root(root).and_then(|root| try_load_tsconfig(&root, AliasScope::All))
}

/// Inspect all declared aliases, keeping the nearest definition for each key.
/// When building an index, TypeScript uses only the nearest paths table.
pub fn load_tsconfig_resolved(root: &Path) -> TsConfigResolved {
    try_load_tsconfig_resolved(root).unwrap_or_else(|error| {
        olem_proto::log_daemon_event("warn", "tsconfig_read_failed", &format!("{error:#}"));
        TsConfigResolved::default()
    })
}

enum AliasScope {
    All,
    Effective,
    Candidates,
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
        let config: Config = serde_json::from_str(&json)
            .with_context(|| format!("stage=tsconfig_parse path={}", canon.display()))?;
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
        // A bounded source selection only consults the root project config.
        if matches!(scope, AliasScope::Candidates) {
            break;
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
pub const TS_SEMANTIC_ANALYZER_VERSION: &str = "ts-sem-v11";

/// Computes `(config_hash, tree_stamp)` for TypeScript/TSX sources and tsconfig/package.json.
pub fn compute_ts_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let canon_root = semantic_root(root)?;
        let walked = collect_walk_files_cached(&canon_root)?;
        ts_stamps_from_walk(
            &canon_root,
            &walked,
            &ScipOverlay::load(&canon_root, "typescript")?,
        )
        .map(|(stamps, _)| stamps.into_stamps())
    })
    .unwrap_or_else(report_invalid_stamp)
}

pub(crate) fn ts_stamps_from_walk<'src>(
    canon_root: &Path,
    walked: &'src [crate::search::WalkedFileEntry],
    scip: &ScipOverlay,
) -> Result<(CompilerStamps<'src>, TsConfigResolved)> {
    let src_files: Vec<_> = walked
        .iter()
        .enumerate()
        .filter_map(|(i, e)| is_ts_source_file(&e.rel_path).then_some(i))
        .collect();
    let tsconfig = if src_files.is_empty() {
        TsConfigResolved::default()
    } else {
        try_load_tsconfig(canon_root, AliasScope::Effective)?
    };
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
        scip.digest("typescript"),
        cfg_hasher,
        cfg_paths.into_iter().map(|rel| (rel, canon_root.join(rel))),
        walked,
        &src_files,
        |_| None,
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

// A `type` modifier is an anonymous token. An ordinary value named `type`
// is an identifier and must continue to resolve normally.
fn type_modifier(node: Node<'_>) -> bool {
    node.children(&mut node.walk()).any(|n| n.kind() == "type")
}

/// Public export names that refer to a differently named local declaration.
/// Ignore re-exports from other files. The module resolver handles those.
pub fn local_export_aliases(root: Node<'_>, source: &str) -> HashMap<String, String> {
    let mut names = HashMap::new();
    for node in root.named_children(&mut root.walk()) {
        if node.kind() != "export_statement"
            || node.child_by_field_name("source").is_some()
            || type_modifier(node)
        {
            continue;
        }
        let mut default = false;
        for part in node.children(&mut node.walk()) {
            match part.kind() {
                "default" => default = true,
                "export_clause" => {
                    for spec in part.named_children(&mut part.walk()) {
                        if !type_modifier(spec)
                            && let Some(binding) = alias(spec, source)
                            && binding.imported != binding.local
                        {
                            names.insert(binding.local, binding.imported);
                        }
                    }
                }
                "identifier" if default => {
                    names.insert("default".into(), text(part, source).into());
                }
                "function_declaration" | "class_declaration" if default => {
                    if let Some(name) = field(part, "name", source) {
                        names.insert("default".into(), name.into());
                    }
                }
                _ => {}
            }
        }
    }
    names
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

fn ts_type_refs(raw: &str) -> Vec<String> {
    fn split_union(raw: &str, out: &mut Vec<String>) {
        let mut depth = 0_i32;
        let mut start = 0;
        for (index, ch) in raw.char_indices() {
            match ch {
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => depth -= 1,
                '|' | '&' if depth == 0 => {
                    out.push(raw[start..index].trim().to_owned());
                    start = index + ch.len_utf8();
                }
                _ => {}
            }
        }
        out.push(raw[start..].trim().to_owned());
    }

    let mut parts = Vec::new();
    split_union(raw.trim().trim_start_matches(':').trim(), &mut parts);
    let mut names = Vec::new();
    for mut part in parts {
        part = part
            .trim_start_matches("readonly ")
            .trim_start_matches("keyof ")
            .trim_start_matches("typeof ")
            .trim()
            .trim_end_matches(['?', '!', ';'])
            .trim()
            .to_owned();
        if part.starts_with('(') && part.ends_with(')') {
            part = part[1..part.len() - 1].trim().to_owned();
        }
        if part.is_empty() || part.starts_with(['"', '\'']) || part.contains("=>") {
            continue;
        }
        if let Some(open) = part.find('<') {
            let base = part[..open].trim();
            let inner = part[open + 1..].trim_end_matches('>').trim();
            if matches!(base, "Promise" | "PromiseLike") {
                names.extend(
                    ts_type_refs(inner)
                        .into_iter()
                        .map(|ty| format!("@promise:{ty}")),
                );
                continue;
            }
            if matches!(base, "Awaited" | "NonNullable") {
                names.extend(ts_type_refs(inner));
                continue;
            }
            if matches!(
                base,
                "Array" | "ReadonlyArray" | "Map" | "ReadonlyMap" | "Set" | "ReadonlySet"
            ) {
                names.push("@builtin".to_owned());
                continue;
            }
            if part.ends_with('>')
                && base.split('.').all(|s| {
                    !s.is_empty()
                        && s.chars()
                            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
                })
            {
                names.push(format!("@generic:{part}"));
                continue;
            }
            part.truncate(open);
        }
        if part.ends_with("[]") {
            names.push("@builtin".to_owned());
            continue;
        }
        let part = part.trim_matches(['(', ')', '?', '!', '[', ']']).trim();
        if part.is_empty() {
            continue;
        }
        if matches!(part, "any" | "unknown" | "object") {
            names.push("@dynamic".to_owned());
            continue;
        }
        if matches!(
            part,
            "never"
                | "void"
                | "undefined"
                | "null"
                | "string"
                | "number"
                | "boolean"
                | "symbol"
                | "bigint"
                | "this"
                | "true"
                | "false"
        ) {
            names.push("@builtin".to_owned());
            continue;
        }
        // Keep qualified names such as `api.Client`, but reject object literals and
        // mapped/function types that do not denote a concrete class or interface.
        if part.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c == '_' || c == '$' || c.is_alphanumeric())
        }) {
            names.push(part.to_owned());
        }
    }
    names.sort();
    names.dedup();
    names
}

fn node_type_refs(node: Node<'_>, field_name: &str, source: &str) -> Vec<String> {
    field(node, field_name, source)
        .map(ts_type_refs)
        .unwrap_or_default()
}

fn ts_node_name(node: Node<'_>, source: &str) -> Option<String> {
    field(node, "name", source).map(str::to_owned).or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| child.kind() == "property_identifier" || child.kind() == "identifier")
            .map(|child| text(child, source).to_owned())
    })
}

fn jsdoc_type(node: Node<'_>, source: &str, param: Option<&str>) -> Option<Vec<String>> {
    let decl = node
        .parent()
        .filter(|n| n.kind() == "export_statement")
        .unwrap_or(node);
    let comment = decl
        .prev_named_sibling()
        .filter(|n| n.kind() == "comment")?;
    let doc = text(comment, source).strip_prefix("/**")?;
    for tag in doc.split('@').skip(1) {
        let Some((name, body)) = tag.split_once('{') else {
            continue;
        };
        let Some((ty, rest)) = body.split_once('}') else {
            continue;
        };
        let matched = match param {
            Some(p) => name.trim() == "param" && rest.split_whitespace().next() == Some(p),
            None => matches!(name.trim(), "returns" | "return"),
        };
        if matched {
            return Some(ts_type_refs(ty));
        }
    }
    None
}

fn callable_return_types(node: Node<'_>, source: &str, has_docs: bool) -> Vec<String> {
    field(node, "return_type", source)
        .map(ts_type_refs)
        .or_else(|| {
            if has_docs {
                jsdoc_type(node, source, None)
            } else {
                None
            }
        })
        .unwrap_or_default()
}

fn direct_new_return_types(node: Node<'_>, source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let Some(body) = node.child_by_field_name("body") else {
        return found;
    };
    if !source[body.byte_range()].contains("new") {
        return found;
    }
    if body.kind() == "new_expression" {
        return field(body, "constructor", source)
            .map(ts_type_refs)
            .unwrap_or_default();
    }
    crate::outline::walk_preorder(body, |child, _| {
        if child.id() != node.id()
            && matches!(
                child.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
            )
        {
            return false;
        }
        if child.kind() == "return_statement"
            && let Some(value) = child.named_child(0)
            && value.kind() == "new_expression"
            && let Some(ctor) = field(value, "constructor", source)
        {
            found.extend(ts_type_refs(ctor));
        }
        true
    });
    found.sort();
    found.dedup();
    found
}

fn parameter_items(params: Node<'_>, source: &str) -> Vec<(String, Vec<String>, bool)> {
    let mut items = Vec::new();
    crate::outline::walk_preorder(params, |node, _| {
        if node.kind() == "identifier" && node.parent() == Some(params) {
            items.push((
                text(node, source).to_owned(),
                vec!["@dynamic".to_owned()],
                false,
            ));
            return false;
        }
        if !matches!(
            node.kind(),
            "required_parameter" | "optional_parameter" | "rest_parameter"
        ) {
            return true;
        }
        let name = field(node, "pattern", source)
            .or_else(|| field(node, "name", source))
            .map(str::to_owned)
            .or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|child| child.kind() == "identifier")
                    .map(|child| text(child, source).to_owned())
            });
        if let Some(name) = name
            && !name.is_empty()
        {
            let raw = source[node.start_byte()..node.end_byte()].trim_start();
            let injected = ["private ", "public ", "protected ", "readonly "]
                .iter()
                .any(|modifier| raw.starts_with(modifier));
            items.push((name, node_type_refs(node, "type", source), injected));
        }
        false
    });
    items
}

fn constructor_properties(node: Node<'_>, source: &str) -> Vec<(String, Vec<String>)> {
    let Some(body) = node.child_by_field_name("body") else {
        return Vec::new();
    };
    if !source[body.byte_range()].contains("this") {
        return Vec::new();
    }
    let params = node
        .child_by_field_name("parameters")
        .map(|params| {
            parameter_items(params, source)
                .into_iter()
                .map(|(name, types, _)| (name, types))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();
    let mut properties = Vec::new();
    crate::outline::walk_preorder(body, |child, _| {
        if matches!(
            child.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ) {
            return false;
        }
        if child.kind() == "assignment_expression"
            && let (Some(left), Some(right)) = (
                child.child_by_field_name("left"),
                child.child_by_field_name("right"),
            )
            && let Some(name) = assigned_identifier(left, source)
            && let Some(property) = name.strip_prefix("this.")
        {
            let types = if right.kind() == "new_expression" {
                field(right, "constructor", source)
                    .map(ts_type_refs)
                    .unwrap_or_default()
            } else if right.kind() == "identifier" {
                params.get(text(right, source)).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            if !types.is_empty() {
                properties.push((property.to_owned(), types));
            }
        }
        true
    });
    properties
}

fn assigned_identifier(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" | "property_identifier" => Some(text(node, source).to_owned()),
        "member_expression" => {
            let object = field(node, "object", source)?;
            let property = field(node, "property", source)?;
            if object == "this" {
                Some(format!("this.{property}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn collect_type_facts(root: Node<'_>, source: &str) -> TsTypeFacts {
    let mut facts = TsTypeFacts::default();
    let has_docs = source.contains("/**");
    let has_generics = source.contains('<');
    let mut classes = Vec::<(u32, String)>::new();
    crate::outline::walk_preorder(root, |node, depth| {
        if !node.is_named() {
            return false;
        }
        while classes.last().is_some_and(|(d, _)| *d >= depth) {
            classes.pop();
        }
        let class = classes.last().map(|(_, name)| name);
        if has_generics
            && matches!(
                node.kind(),
                "class_declaration" | "interface_declaration" | "type_alias_declaration"
            )
            && let Some(params) = node.child_by_field_name("type_parameters")
            && let Some(name) = ts_node_name(node, source)
        {
            facts.parameters.insert(
                name,
                params
                    .named_children(&mut params.walk())
                    .filter_map(|n| field(n, "name", source).map(str::to_owned))
                    .collect(),
            );
        }
        match node.kind() {
            "class_declaration" | "class" | "interface_declaration" => {
                if let Some(name) = ts_node_name(node, source) {
                    facts
                        .types
                        .insert(name.clone(), node.start_position().row + 1);
                    classes.push((depth, name));
                }
            }
            "extends_clause" | "extends_type_clause" => {
                if let Some(name) = class {
                    let bases = facts.bases.entry(name.clone()).or_default();
                    for base in node
                        .named_children(&mut node.walk())
                        .filter(|n| !n.is_extra() && n.kind() != "type_arguments")
                    {
                        if base.kind() == "call_expression" {
                            // A mixin can replace any inherited method.
                            facts.mixed.insert(name.clone());
                            if let Some(args) = base.child_by_field_name("arguments")
                                && args.named_child_count() == 1
                                && let Some(arg) = args.named_child(0)
                            {
                                bases.extend(ts_type_refs(text(arg, source)));
                            }
                        } else {
                            bases.extend(ts_type_refs(text(base, source)));
                        }
                    }
                }
            }
            "type_alias_declaration" => {
                if let Some(name) = field(node, "name", source) {
                    let types = field(node, "value", source)
                        .map(ts_type_refs)
                        .unwrap_or_default();
                    facts.aliases.insert(name.to_owned(), types);
                }
            }
            "method_definition" | "method_signature" => {
                if let (Some(owner), Some(name)) = (class, ts_node_name(node, source)) {
                    let mut returns = callable_return_types(node, source, has_docs);
                    if returns.is_empty() {
                        returns = direct_new_return_types(node, source);
                    }
                    facts.methods.push(TsMethod {
                        owner: owner.clone(),
                        name: name.clone(),
                        line: node.start_position().row + 1,
                        signature: first_header(node, source),
                        return_types: returns,
                    });
                    if name == "constructor"
                        && let Some(params) = node.child_by_field_name("parameters")
                    {
                        for (param, types, injected) in parameter_items(params, source) {
                            if injected && !types.is_empty() {
                                facts.properties.insert((owner.clone(), param), types);
                            }
                        }
                    }
                    if name == "constructor" && node.kind() == "method_definition" {
                        for (property, types) in constructor_properties(node, source) {
                            facts.properties.insert((owner.clone(), property), types);
                        }
                    }
                }
            }
            "function_declaration" | "function_expression" => {
                if let Some(name) = ts_node_name(node, source) {
                    let mut returns = callable_return_types(node, source, has_docs);
                    if returns.is_empty() {
                        returns = direct_new_return_types(node, source);
                    }
                    if !returns.is_empty()
                        && (class.is_none() || node.kind() == "function_declaration")
                    {
                        facts.factories.entry(name).or_default().extend(returns);
                    }
                }
            }
            "arrow_function" => {
                let mut parent = node.parent();
                let mut name = None;
                for _ in 0..4 {
                    let Some(current) = parent else { break };
                    if matches!(
                        current.kind(),
                        "variable_declarator" | "public_field_definition"
                    ) {
                        name = ts_node_name(current, source);
                        break;
                    }
                    parent = current.parent();
                }
                if let Some(name) = name {
                    let mut returns = callable_return_types(node, source, has_docs);
                    if returns.is_empty() {
                        returns = direct_new_return_types(node, source);
                    }
                    if let Some(owner) = class
                        && node
                            .parent()
                            .is_some_and(|parent| parent.kind() == "public_field_definition")
                    {
                        facts.methods.push(TsMethod {
                            owner: owner.clone(),
                            name,
                            line: node.start_position().row + 1,
                            signature: first_header(node, source),
                            return_types: returns,
                        });
                    } else if !returns.is_empty() {
                        facts.factories.entry(name).or_default().extend(returns);
                    }
                }
            }
            "public_field_definition" | "property_signature" => {
                if let (Some(owner), Some(name)) = (class, ts_node_name(node, source)) {
                    let mut types = node_type_refs(node, "type", source);
                    if types.is_empty()
                        && let Some(value) = node.child_by_field_name("value")
                        && value.kind() == "new_expression"
                        && let Some(ctor) = field(value, "constructor", source)
                    {
                        types = ts_type_refs(ctor);
                    }
                    if !types.is_empty() {
                        facts.properties.insert((owner.clone(), name), types);
                    }
                }
            }
            _ => {}
        }
        true
    });
    facts
        .methods
        .sort_by(|a, b| (&a.owner, &a.name, a.line).cmp(&(&b.owner, &b.name, b.line)));
    facts
}

fn latest_variable_types<'a>(
    scope: usize,
    name: &str,
    position: usize,
    updates: &'a Bindings,
) -> Option<(usize, &'a [String])> {
    let mut scope = Some(scope);
    while let Some(current) = scope {
        if let Some((_, types)) = updates
            .variables
            .get(&current)
            .and_then(|names| names.get(name))
            .and_then(|history| history.range(..=position).next_back())
        {
            return Some((current, types));
        }
        scope = updates.parents.get(&current).copied();
    }
    None
}

// An assignment in a branch or a loop may never execute. Keep the previous
// receiver as a candidate after control returns to the enclosing scope.
fn conditional_exit(mut node: Node<'_>, owner: usize) -> Option<usize> {
    while let Some(p) = node.parent() {
        if p.start_byte() < owner {
            break;
        }
        let conditional = match p.kind() {
            "if_statement" | "ternary_expression" => {
                p.child_by_field_name("condition") != Some(node)
            }
            "for_statement" | "for_in_statement" | "while_statement" => {
                p.child_by_field_name("body") == Some(node)
            }
            "binary_expression" => {
                p.child_by_field_name("right") == Some(node)
                    && p.child_by_field_name("operator")
                        .is_some_and(|op| matches!(op.kind(), "&&" | "||" | "??"))
            }
            "switch_case" | "catch_clause" => return Some(p.end_byte()),
            _ => false,
        };
        if conditional {
            return Some(node.end_byte());
        }
        node = p;
    }
    None
}

fn imported_call_ref(
    name: &str,
    imports: &[ModuleClause],
    imports_by_local: &HashMap<String, Vec<(usize, usize)>>,
) -> Option<String> {
    let hits = imports_by_local.get(name)?;
    hits.iter().find_map(|&(ci, bi)| {
        let binding = &imports[ci].names[bi];
        (binding.imported != "*").then(|| format!("@factory:{ci}:{}", binding.imported))
    })
}

fn member_access<'a>(node: Node<'a>, source: &str) -> Option<(Node<'a>, String)> {
    match node.kind() {
        "member_expression" => Some((
            node.child_by_field_name("object")?,
            field(node, "property", source)?.to_owned(),
        )),
        "subscript_expression" => {
            let object = node.child_by_field_name("object")?;
            let index = node
                .child_by_field_name("index")
                .or_else(|| node.named_child(1))?;
            (index.kind() == "string"
                || (index.kind() == "template_string" && !text(index, source).contains("${")))
            .then(|| (object, unquote_js_str(text(index, source))))
        }
        _ => None,
    }
}

fn namespace_call_ref(
    object: Node<'_>,
    member: &str,
    source: &str,
    imports: &[ModuleClause],
    imports_by_local: &HashMap<String, Vec<(usize, usize)>>,
) -> Option<String> {
    if object.kind() != "identifier" {
        return None;
    }
    let name = text(object, source);
    let hits = imports_by_local.get(name)?;
    hits.iter().find_map(|&(ci, bi)| {
        (imports[ci].names[bi].imported == "*").then(|| format!("@factory:{ci}:{member}"))
    })
}

#[derive(Clone, Copy)]
struct ExpressionContext<'a> {
    source: &'a str,
    scope: usize,
    position: usize,
    class: Option<&'a str>,
    facts: &'a TsTypeFacts,
    updates: &'a Bindings,
    imports: &'a [ModuleClause],
    imports_by_local: &'a HashMap<String, Vec<(usize, usize)>>,
}

fn expression_type_refs(node: Node<'_>, ctx: ExpressionContext<'_>, depth: usize) -> Vec<String> {
    let ExpressionContext {
        source,
        scope,
        position,
        class,
        facts,
        updates,
        imports,
        imports_by_local,
    } = ctx;
    if depth > 12 {
        return Vec::new();
    }
    let mut result = match node.kind() {
        "this" => class.map(|name| vec![name.to_owned()]).unwrap_or_default(),
        "identifier" => {
            let name = text(node, source);
            latest_variable_types(scope, name, position, updates)
                .map(|(_, types)| types.to_vec())
                .unwrap_or_else(|| {
                    if facts.types.contains_key(name)
                        || facts.aliases.contains_key(name)
                        || imports_by_local.contains_key(name)
                    {
                        vec![name.to_owned()]
                    } else {
                        Vec::new()
                    }
                })
        }
        "new_expression" => field(node, "constructor", source)
            .map(|name| match field(node, "type_arguments", source) {
                Some(args) => ts_type_refs(&format!("{name}{args}")),
                None => ts_type_refs(name),
            })
            .unwrap_or_default(),
        "call_expression" => {
            let Some(function) = node.child_by_field_name("function") else {
                return Vec::new();
            };
            if let Some((object, member)) = member_access(function, source) {
                let owners = expression_type_refs(object, ctx, depth + 1);
                if is_di_member(&member)
                    && !owners
                        .iter()
                        .any(|owner| !methods_for(&facts.methods, owner, &member).is_empty())
                {
                    let di_types = di_call_types(node, source, facts, imports_by_local);
                    if !di_types.is_empty() {
                        return di_types;
                    }
                }
                if let Some(factory) =
                    namespace_call_ref(object, &member, source, imports, imports_by_local)
                {
                    vec![factory]
                } else {
                    let mut returns = Vec::new();
                    for owner in owners {
                        let methods = methods_for(&facts.methods, &owner, &member);
                        if methods.is_empty() {
                            returns.push(format!("@member:{owner}:{member}"));
                        } else {
                            for method in methods {
                                returns.extend(method.return_types.iter().cloned());
                            }
                        }
                    }
                    returns
                }
            } else if function.kind() == "identifier" {
                let name = text(function, source);
                if let Some(returns) = facts.factories.get(name) {
                    returns.clone()
                } else {
                    imported_call_ref(name, imports, imports_by_local)
                        .into_iter()
                        .collect()
                }
            } else {
                Vec::new()
            }
        }
        "member_expression" => {
            let Some(object) = node.child_by_field_name("object") else {
                return Vec::new();
            };
            let Some(name) = field(node, "property", source) else {
                return Vec::new();
            };
            let owners = expression_type_refs(object, ctx, depth + 1);
            let mut types = Vec::new();
            for owner in owners {
                if let Some(found) = facts.properties.get(&(owner.clone(), name.to_owned())) {
                    types.extend(found.iter().cloned());
                } else if owner.starts_with('@') {
                    types.push(format!("@property:{owner}:{name}"));
                }
            }
            types
        }
        "subscript_expression" => {
            let Some((object, name)) = member_access(node, source) else {
                return Vec::new();
            };
            let owners = expression_type_refs(object, ctx, depth + 1);
            let mut types = Vec::new();
            for owner in owners {
                if let Some(found) = facts.properties.get(&(owner.clone(), name.clone())) {
                    types.extend(found.iter().cloned());
                }
            }
            types
        }
        "parenthesized_expression" | "non_null_expression" => node
            .named_child(0)
            .map(|child| expression_type_refs(child, ctx, depth + 1))
            .unwrap_or_default(),
        "await_expression" => node
            .named_child(0)
            .map(|child| {
                expression_type_refs(child, ctx, depth + 1)
                    .into_iter()
                    .map(|ty| ty.strip_prefix("@promise:").unwrap_or(&ty).to_owned())
                    .collect()
            })
            .unwrap_or_default(),
        "as_expression" | "satisfies_expression" => node_type_refs(node, "type", source),
        "ternary_expression" | "conditional_expression" => {
            let mut types = Vec::new();
            let mut c = node.walk();
            for child in node.named_children(&mut c).skip(1) {
                types.extend(expression_type_refs(child, ctx, depth + 1));
            }
            types
        }
        _ => Vec::new(),
    };
    result.sort();
    result.dedup();
    result
}

fn owner_is_dynamic<'a>(
    owner: &'a str,
    facts: &'a TsTypeFacts,
    depth: usize,
    seen: &mut HashSet<(&'a str, usize)>,
) -> bool {
    if depth > 8 || owner == "@dynamic" {
        return owner == "@dynamic";
    }
    facts.aliases.get(owner).is_some_and(|types| {
        seen.insert((owner, depth))
            && types
                .iter()
                .any(|ty| owner_is_dynamic(ty, facts, depth + 1, seen))
    })
}

fn is_di_member(member: &str) -> bool {
    matches!(
        member,
        "get" | "resolve" | "resolveSync" | "inject" | "locate"
    )
}

fn di_call_types(
    node: Node<'_>,
    source: &str,
    facts: &TsTypeFacts,
    imports_by_local: &HashMap<String, Vec<(usize, usize)>>,
) -> Vec<String> {
    let mut types = node
        .child_by_field_name("type_arguments")
        .map(|args| ts_type_refs(text(args, source).trim_matches(['<', '>'])))
        .unwrap_or_default();
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return types;
    };
    if types.is_empty()
        && let Some(token) = arguments.named_child(0)
    {
        match token.kind() {
            "identifier" | "type_identifier" => {
                let name = text(token, source);
                if facts.types.contains_key(name)
                    || facts.aliases.contains_key(name)
                    || imports_by_local.contains_key(name)
                {
                    types.push(name.to_owned());
                }
            }
            "string" | "string_fragment" | "template_string" => {
                let token = unquote_js_str(text(token, source));
                if !token.is_empty() {
                    types.push(format!("@di-string:{token}"));
                }
            }
            _ => {}
        }
    }
    types.sort();
    types.dedup();
    types
        .into_iter()
        .map(|ty| {
            if ty.starts_with("@di-string:") {
                ty
            } else {
                format!("@di:{ty}")
            }
        })
        .collect()
}

fn unresolved_member_detail(owners: &[String], facts: &TsTypeFacts) -> Option<&'static str> {
    let mut seen = HashSet::new();
    if owners
        .iter()
        .any(|owner| owner_is_dynamic(owner, facts, 0, &mut seen))
    {
        Some("unresolved:unknown_receiver_type")
    } else if owners.iter().any(|owner| {
        owner.starts_with("@member:") || owner.starts_with("@property:") || owner.starts_with("@di")
    }) {
        Some("unresolved:dynamic_dispatch")
    } else {
        None
    }
}

fn is_unresolved_builtin(receiver: Node<'_>, member: &str, source: &str) -> bool {
    const RECEIVERS: &[&str] = &[
        "Array",
        "Boolean",
        "Buffer",
        "Date",
        "JSON",
        "Math",
        "Number",
        "Object",
        "Promise",
        "Reflect",
        "RegExp",
        "Set",
        "String",
        "Symbol",
        "console",
        "document",
        "globalThis",
        "Intl",
        "Map",
        "process",
        "window",
        "WeakMap",
        "WeakSet",
    ];
    const MEMBERS: &[&str] = &[
        "at",
        "catch",
        "concat",
        "entries",
        "every",
        "filter",
        "finally",
        "forEach",
        "includes",
        "indexOf",
        "join",
        "keys",
        "map",
        "reduce",
        "slice",
        "some",
        "then",
        "toLocaleString",
        "toString",
        "values",
        "valueOf",
    ];
    let receiver_name = receiver
        .kind()
        .eq("identifier")
        .then(|| text(receiver, source));
    receiver_name.is_some_and(|name| RECEIVERS.contains(&name)) || MEMBERS.contains(&member)
}

fn module_import(node: Node<'_>, source: &str) -> Option<ModuleClause> {
    let spec = field(node, "source", source)?;
    let clause = node
        .named_children(&mut node.walk())
        .find(|n| n.kind() == "import_clause")?;
    Some(ModuleClause {
        specifier: unquote_js_str(spec),
        line: node.start_position().row + 1,
        names: import_clause(clause, source),
    })
}

// Track writes in nested functions without collecting usages or type facts.
// A write to a parameter or a local cannot replace a module-level alias.
fn mixed_forwarder_bindings<'tree>(
    root: Node<'tree>,
    bindings: &mut TsCandidateCalls<'tree, '_>,
) -> bool {
    let mut scopes = Vec::new();
    let mut dynamic = false;
    crate::outline::walk_preorder(root, |node, depth| {
        if dynamic || !node.is_named() || node.is_extra() {
            return false;
        }
        if node.kind() == "with_statement"
            || (matches!(node.kind(), "identifier" | "property_identifier")
                && matches!(
                    text(node, bindings.source),
                    "eval" | "Function" | "globalThis" | "module" | "exports" | "require"
                ))
        {
            dynamic = true;
            return false;
        }
        while scopes.last().is_some_and(|&(level, _, _)| level >= depth) {
            scopes.pop();
        }
        let (_, scope, function) = scopes.last().copied().unwrap_or_default();
        collect_ts_binding(bindings, node, scope, function);
        let nested = matches!(
            node.kind(),
            "function_declaration" | "method_definition" | "arrow_function" | "function_expression"
        );
        if nested
            || matches!(
                node.kind(),
                "statement_block"
                    | "for_statement"
                    | "for_in_statement"
                    | "catch_clause"
                    | "switch_body"
            )
        {
            let id = node.start_byte() + 1;
            bindings.parents.insert(id, scope);
            scopes.push((depth, id, if nested { id } else { function }));
        }
        true
    });
    for (scope, name) in std::mem::take(&mut bindings.writes) {
        if bindings
            .lookup(scope, name)
            .is_none_or(|(owner, _)| owner == 0)
        {
            bindings.bind(0, name, StaticBinding::Unknown);
        }
    }
    !dynamic
}

pub(crate) fn analyze_forwarder(
    grammar: GrammarId,
    root: Node<'_>,
    source: &str,
) -> Option<(ForwardRoutes, bool)> {
    let mut file = ParsedTsFile::empty(grammar);
    let mut constants = Vec::new();
    let mut needs_source = false;
    for node in root
        .named_children(&mut root.walk())
        .filter(|n| !n.is_extra())
    {
        // Type-only declarations emit no value. A mixed clause can still
        // forward the remaining runtime names.
        if matches!(node.kind(), "import_statement" | "export_statement") && type_modifier(node) {
            continue;
        }
        let mut valid = true;
        crate::outline::walk_preorder(node, |part, _| {
            if part.is_extra() {
                return false;
            }
            valid &= match part.kind() {
                "import_statement" | "export_statement" | "import_clause" | "named_imports"
                | "namespace_import" | "import_specifier" | "export_clause"
                | "export_specifier" | "identifier" | "string_fragment" => true,
                "lexical_declaration" => part.child(0).is_some_and(|n| n.kind() == "const"),
                "variable_declarator" => {
                    constants.push(part);
                    part.child_by_field_name("name")
                        .is_some_and(|n| n.kind() == "identifier")
                }
                "string" | "number" | "true" | "false" | "null" => {
                    node.child_by_field_name("source") == Some(part)
                        || part
                            .parent()
                            .is_some_and(|p| p.kind() == "variable_declarator")
                }
                "type" => {
                    needs_source = true;
                    true
                }
                _ => !part.is_named(),
            };
            valid && part.is_named()
        });
        if !valid {
            if matches!(node.kind(), "import_statement" | "export_statement")
                && node.child_by_field_name("source").is_some()
            {
                return None;
            }
            needs_source = true;
        }
        match node.kind() {
            "import_statement" => {
                if let Some(import) = module_import(node, source) {
                    file.imports.push(import);
                } else {
                    // A side-effect import contributes no local binding.
                    node.child_by_field_name("source")?;
                    needs_source = true;
                }
            }
            "export_statement" => file.export_statement(node, source, ResolutionScope::Candidates),
            "lexical_declaration" => {}
            _ => needs_source = true,
        }
    }
    let mut bindings = ts_candidate_bindings(source, &file.imports);
    let mut blocked = HashSet::new();
    if needs_source {
        if !mixed_forwarder_bindings(root, &mut bindings) {
            return None;
        }
        let imports: HashSet<_> = file
            .imports
            .iter()
            .flat_map(|c| {
                c.names
                    .iter()
                    .map(|b| (&c.specifier, &b.imported, &b.local))
            })
            .collect();
        for clause in &file.reexports {
            for b in &clause.names {
                match bindings.lookup(0, &b.local) {
                    None => continue,
                    Some((_, StaticBinding::Import))
                        if imports.contains(&(&clause.specifier, &b.imported, &b.local)) =>
                    {
                        continue;
                    }
                    _ => {
                        blocked.insert(b.local.clone());
                    }
                }
            }
        }
        if !file.exports.is_empty() && !file.imports.is_empty() {
            for alias in local_export_aliases(root, source).into_keys() {
                if bindings.lookup(0, &alias).is_some() {
                    blocked.insert(alias);
                }
            }
        }
    } else {
        for constant in constants {
            collect_ts_binding(&mut bindings, constant, 0, 0);
        }
    }
    forward_candidate_exports(
        root,
        &bindings,
        &file.imports,
        &mut file.exports,
        &mut file.reexports,
    );
    blocked.extend(file.exports.into_iter().map(|def| def.name));
    let mut names = HashSet::new();
    for clause in &file.reexports {
        if clause.specifier.is_empty() || clause.names.is_empty() {
            return None;
        }
        for name in &clause.names {
            if name.local != "*" && !names.insert(&name.local) {
                blocked.insert(name.local.clone());
            }
        }
    }
    if !blocked.is_empty() {
        needs_source = true;
        // A local export shadows only its own name in export-star. Never
        // persist a destructuring pattern or an initializer as a name.
        let simple = blocked.iter().all(|name| {
            name.chars()
                .all(|c| c == '_' || c == '$' || c.is_alphanumeric())
        });
        let mut star = false;
        for clause in &mut file.reexports {
            clause.names.retain(|b| {
                if b.local == "*" {
                    star = simple;
                    simple
                } else {
                    !blocked.contains(&b.local)
                }
            });
        }
        file.reexports.retain(|clause| !clause.names.is_empty());
        if star {
            let mut shadowed: Vec<_> = blocked.into_iter().collect();
            shadowed.sort_unstable();
            let routes = ForwardRoutes::TypeScriptWithShadows {
                clauses: file.reexports,
                shadowed,
            };
            return Some((routes, true));
        }
    }
    (!file.reexports.is_empty())
        .then_some((ForwardRoutes::TypeScript(file.reexports), needs_source))
}

fn parse_ts_file(
    rel: &str,
    grammar: GrammarId,
    source: &str,
    scope: ResolutionScope,
) -> ParsedTsFile {
    let mut file = ParsedTsFile::empty(grammar);
    let tree = match scope {
        ResolutionScope::Worktree => {
            crate::semantic_common::recover_tree(rel, grammar, source, &mut file.parse_issue)
        }
        ResolutionScope::Candidates => crate::parse_candidate_tree(grammar, source),
    };
    let Some(tree) = tree else { return file };
    let mut cursor = tree.walk();
    for node in tree.root_node().named_children(&mut cursor) {
        let line = node.start_position().row + 1;
        let mut c = node.walk();
        match node.kind() {
            "import_statement" => file.imports.extend(module_import(node, source)),
            "export_statement" => file.export_statement(node, source, scope),
            "function_declaration" => file.local_function(node, source),
            "lexical_declaration" | "variable_declaration" => {
                for decl in node
                    .named_children(&mut c)
                    .filter(|n| n.kind() == "variable_declarator")
                {
                    if decl.child_by_field_name("value").is_some_and(|v| {
                        matches!(v.kind(), "arrow_function" | "function_expression")
                    }) {
                        file.local_function(decl, source);
                        continue;
                    }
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
    file.type_facts = collect_type_facts(tree.root_node(), source);
    file.exports
        .extend(file.type_facts.methods.iter().map(|method| TsExport {
            name: format!("{}.{}", method.owner, method.name),
            symbol: format!("{}.{}", method.owner, method.name),
            kind: "local_method".into(),
            line: method.line,
            signature: method.signature.clone(),
            visible: false,
        }));
    file.imports_by_local = build_imports_index(&file.imports);
    file.usages = collect_usages(tree.root_node(), source, &mut file, scope);
    file
}

// Reuse the indexer's import and alias rules for tests missing from a partial
// graph. A same-named export in a different module is not a dependency.
pub(crate) fn test_imports(
    grammar: GrammarId,
    source: &str,
    names: Option<&HashSet<&str>>,
    mut target: impl FnMut(&str) -> bool,
) -> (bool, bool) {
    let Some(tree) = crate::parse_candidate_tree(grammar, source) else {
        return (false, false);
    };
    let mut matched = false;
    let mut namespaces = HashSet::new();
    let mut members = HashSet::new();
    crate::outline::walk_preorder(tree.root_node(), |node, _| {
        if matched || !node.is_named() {
            return false;
        }
        let (path, binding) = match node.kind() {
            "member_expression" => {
                if let Some(property) = field(node, "property", source)
                    && names.is_some_and(|n| n.contains(property))
                    && let Some(base) = field(node, "object", source)
                {
                    members.insert(base);
                }
                return true;
            }
            "import_statement" | "export_statement" => {
                let Some(path) = field(node, "source", source) else {
                    return true;
                };
                let mut cursor = node.walk();
                let clause = node
                    .named_children(&mut cursor)
                    .find(|n| matches!(n.kind(), "import_clause" | "export_clause"));
                (path, clause)
            }
            "call_expression"
                if matches!(field(node, "function", source), Some("require" | "import")) =>
            {
                let Some(path) = node
                    .child_by_field_name("arguments")
                    .and_then(|args| args.named_child(0))
                    .filter(|n| matches!(n.kind(), "string" | "template_string"))
                else {
                    return true;
                };
                let mut value = node;
                while let Some(wrapper) = value
                    .parent()
                    .filter(|n| matches!(n.kind(), "await_expression" | "parenthesized_expression"))
                {
                    value = wrapper;
                }
                let binding = value.parent().and_then(|parent| match parent.kind() {
                    "variable_declarator" => parent.child_by_field_name("name"),
                    "member_expression" => parent.child_by_field_name("property"),
                    _ => None,
                });
                (text(path, source), binding)
            }
            _ => return true,
        };
        let spec = path.trim_matches(['"', '\'', '`']);
        if !target(spec) {
            return false;
        }
        let Some(names) = names else {
            matched = true;
            return false;
        };
        if let Some(binding) = binding {
            match binding.kind() {
                "property_identifier" => matched = names.contains(text(binding, source)),
                "export_clause" => {
                    let mut cursor = binding.walk();
                    matched = binding
                        .named_children(&mut cursor)
                        .filter_map(|n| alias(n, source))
                        .any(|b| names.contains(b.imported.as_str()));
                }
                _ => {
                    for b in import_clause(binding, source) {
                        match b.imported.as_str() {
                            "*" => {
                                namespaces.insert(b.local);
                            }
                            "default" => matched |= names.contains(b.local.as_str()),
                            name => matched |= names.contains(name),
                        }
                    }
                }
            }
        }
        false
    });
    let linked = matched || members.iter().any(|base| namespaces.contains(*base));
    (linked, !tree.root_node().has_error())
}

impl ParsedTsFile {
    fn empty(grammar: GrammarId) -> Self {
        Self {
            parse_issue: None,
            grammar,
            exports: Vec::new(),
            imports: Vec::new(),
            imports_by_local: HashMap::new(),
            reexports: Vec::new(),
            usages: Vec::new(),
            type_facts: TsTypeFacts::default(),
        }
    }
    fn local_function(&mut self, node: Node<'_>, source: &str) {
        if let Some(name) = field(node, "name", source) {
            self.exports.push(TsExport {
                name: name.into(),
                symbol: name.into(),
                kind: "local_function".into(),
                line: node.start_position().row + 1,
                signature: first_header(node, source),
                visible: false,
            });
        }
    }

    fn export(&mut self, node: Node<'_>, source: &str, name: &str, default: bool, kind: &str) {
        self.exports.push(TsExport {
            name: if default { "default" } else { name }.into(),
            symbol: name.into(),
            kind: kind.into(),
            line: node.start_position().row + 1,
            signature: first_header(node, source),
            visible: true,
        });
    }

    fn export_statement(&mut self, node: Node<'_>, source: &str, scope: ResolutionScope) {
        let values_only = scope == ResolutionScope::Candidates;
        if values_only && type_modifier(node) {
            return;
        }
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
                            .filter(|&s| !values_only || !type_modifier(s))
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
            if values_only && names.is_empty() {
                return;
            }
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
                    visible: true,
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

type TsCandidateCalls<'tree, 's> = CallBindings<'tree, 's, String>;

fn ts_candidate_bindings<'tree, 's>(
    source: &'s str,
    imports: &'s [ModuleClause],
) -> TsCandidateCalls<'tree, 's> {
    let mut bindings = CallBindings::new(source);
    for name in imports.iter().flat_map(|clause| &clause.names) {
        bindings.bind(
            0,
            &name.local,
            if name.imported == "*" {
                StaticBinding::Namespace
            } else {
                StaticBinding::Import
            },
        );
    }
    bindings
}

fn collect_ts_binding<'tree>(
    bindings: &mut TsCandidateCalls<'tree, '_>,
    node: Node<'tree>,
    scope: usize,
    function: usize,
) {
    use StaticBinding::*;
    let source = bindings.source;
    let id = node.start_byte() + 1;
    // Retain type imports for typed receivers, but never call or forward
    // their local names as runtime bindings.
    if node.kind() == "import_statement" && source[node.byte_range()].contains("type") {
        let whole = type_modifier(node);
        crate::outline::walk_preorder(node, |part, _| {
            match part.kind() {
                "import_specifier" => {
                    if (whole || type_modifier(part))
                        && let Some(name) =
                            field(part, "alias", source).or_else(|| field(part, "name", source))
                    {
                        bindings.bind(0, name, Unknown);
                    }
                    return false;
                }
                "identifier" if whole => bindings.bind(0, text(part, source), Unknown),
                _ => {}
            }
            part.is_named()
        });
        return;
    }
    if node.kind() == "variable_declarator"
        && let Some(pattern) = node.child_by_field_name("name")
        && matches!(pattern.kind(), "object_pattern" | "array_pattern")
        && let Some(value) = node.child_by_field_name("value")
    {
        let owner = if node
            .parent()
            .is_some_and(|p| p.kind() == "variable_declaration")
        {
            function
        } else {
            scope
        };
        if bindings.unpack(owner, pattern, value).is_some() {
            return;
        }
    }
    let mut pattern = |owner, target: Node<'tree>, binding| {
        if target.kind() == "identifier" {
            bindings.bind(owner, text(target, source), binding);
        } else {
            // Destructuring shadows outer names but does not bind the whole value.
            crate::outline::walk_preorder(target, |part, _| {
                match part.kind() {
                    "identifier" | "shorthand_property_identifier_pattern" => {
                        bindings.bind(owner, text(part, source), Unknown);
                    }
                    "member_expression" | "subscript_expression" | "type_annotation" => {
                        return false;
                    }
                    _ => {}
                }
                part.is_named()
            });
        }
    };
    match node.kind() {
        "function_declaration" | "function_expression" | "arrow_function" | "method_definition" => {
            if let Some(name) = node.child_by_field_name("name") {
                match node.kind() {
                    "function_declaration" => pattern(scope, name, Value(node)),
                    "function_expression" => pattern(id, name, Unknown),
                    _ => {}
                }
            }
            if let Some(params) = node.child_by_field_name("parameters") {
                for (i, param) in params
                    .named_children(&mut params.walk())
                    .filter(|n| !n.is_extra())
                    .enumerate()
                {
                    let name = param.child_by_field_name("pattern").unwrap_or(param);
                    pattern(id, name, Parameter(i));
                }
            } else if let Some(param) = node.child_by_field_name("parameter") {
                pattern(id, param, Parameter(0));
            }
        }
        "variable_declarator" => {
            let Some(name) = node.child_by_field_name("name") else {
                return;
            };
            let value = node.child_by_field_name("value");
            // Top-level require bindings were already recorded with the imports.
            if scope == 0
                && value.is_some_and(|v| {
                    v.kind() == "call_expression" && field(v, "function", source) == Some("require")
                })
            {
                return;
            }
            let owner = if node
                .parent()
                .is_some_and(|p| p.kind() == "variable_declaration")
            {
                function
            } else {
                scope
            };
            pattern(owner, name, value.map_or(Unknown, Value));
        }
        "catch_clause" => {
            if let Some(param) = node.child_by_field_name("parameter") {
                pattern(id, param, Unknown);
            }
        }
        "class_declaration" | "enum_declaration" | "generator_function_declaration" => {
            if let Some(name) = field(node, "name", source) {
                bindings.bind(scope, name, Unknown);
            }
        }
        "assignment_expression"
        | "augmented_assignment_expression"
        | "update_expression"
        | "for_in_statement" => {
            if let Some(left) = node
                .child_by_field_name("left")
                .or_else(|| node.child_by_field_name("argument"))
            {
                if node.kind() == "for_in_statement" && node.child_by_field_name("kind").is_some() {
                    pattern(id, left, Unknown);
                } else {
                    crate::outline::walk_preorder(left, |part, _| {
                        if matches!(
                            part.kind(),
                            "identifier" | "shorthand_property_identifier_pattern"
                        ) {
                            bindings.writes.push((scope, text(part, source)));
                        }
                        part.is_named()
                            && !matches!(part.kind(), "member_expression" | "subscript_expression")
                    });
                }
            }
        }
        _ => {}
    }
}

fn ts_candidate_target<'tree>(
    bindings: &TsCandidateCalls<'tree, '_>,
    func: Node<'tree>,
    ctx: ExpressionContext<'_>,
) -> Option<TsTarget> {
    let source = ctx.source;
    if matches!(func.kind(), "identifier" | "shorthand_property_identifier") {
        let name = text(func, source);
        return match bindings.lookup(ctx.scope, name)? {
            (_, StaticBinding::Import | StaticBinding::Namespace) => {
                Some(TsTarget::Imported(name.to_owned()))
            }
            (owner, StaticBinding::Member { object, key })
                if object.end_byte() <= func.start_byte() =>
            {
                let (owner, receiver) = bindings.value(owner, object)?;
                let base = text(receiver, source);
                if receiver.kind() != "identifier"
                    || !matches!(
                        bindings.lookup(owner, base),
                        Some((_, StaticBinding::Namespace))
                    )
                {
                    return None;
                }
                let member = if key.kind() == "string" {
                    bindings.member_name(owner, key)?
                } else {
                    text(key, source).to_owned()
                };
                Some(TsTarget::Imported(format!("{base}.{member}")))
            }
            _ => None,
        };
    }
    let (receiver, member) = if func.kind() == "subscript_expression" {
        let name = bindings.member_name(ctx.scope, func.child_by_field_name("index")?)?;
        (func.child_by_field_name("object")?, name)
    } else {
        member_access(func, source)?
    };
    let (scope, object) = bindings.value(ctx.scope, receiver)?;
    if object.kind() == "identifier" {
        let name = text(object, source);
        match bindings.lookup(scope, name) {
            Some((_, StaticBinding::Namespace)) => {
                return Some(TsTarget::Imported(format!("{name}.{member}")));
            }
            Some((_, StaticBinding::Unknown)) => return None,
            Some((_, StaticBinding::Parameter(_)))
                if latest_variable_types(scope, name, ctx.position, ctx.updates).is_none() =>
            {
                return None;
            }
            _ => {}
        }
    }
    let owners = expression_type_refs(receiver, ctx, 0);
    (!owners.is_empty()).then_some(TsTarget::TypedMember {
        owners,
        member,
        report_unresolved: false,
    })
}

// `import {f} from './m'; export {f as g}` has the same destination as
// `export {f as g} from './m'`. Reuse the resolver's scope and write checks
// for local aliases, without turning a wrapper function into a direct call.
fn forward_candidate_exports(
    root: Node<'_>,
    bindings: &TsCandidateCalls<'_, '_>,
    imports: &[ModuleClause],
    exports: &mut Vec<TsExport>,
    reexports: &mut Vec<ModuleClause>,
) {
    let candidate = |def: &TsExport| matches!(def.kind.as_str(), "export" | "default" | "const");
    if imports.is_empty() || !exports.iter().any(candidate) {
        return;
    }
    let aliases = local_export_aliases(root, bindings.source);
    let imported: HashMap<_, _> = imports
        .iter()
        .flat_map(|clause| {
            clause
                .names
                .iter()
                .map(|b| (b.local.as_str(), (&clause.specifier, &b.imported)))
        })
        .collect();
    exports.retain(|def| {
        if !candidate(def) {
            return true;
        }
        let local = aliases.get(&def.name).unwrap_or(&def.symbol);
        let name = match bindings.lookup(0, local) {
            Some((_, StaticBinding::Import)) => local.as_str(),
            Some((_, StaticBinding::Value(value))) => {
                let Some((scope, id)) = bindings.value(0, value) else {
                    return true;
                };
                let name = text(id, bindings.source);
                if id.kind() != "identifier"
                    || !matches!(
                        bindings.lookup(scope, name),
                        Some((_, StaticBinding::Import))
                    )
                {
                    return true;
                }
                name
            }
            _ => return true,
        };
        let (specifier, original) = imported[name];
        reexports.push(ModuleClause {
            specifier: specifier.clone(),
            line: def.line,
            names: vec![Binding {
                local: def.name.clone(),
                imported: original.clone(),
            }],
        });
        false
    });
}

// Collect declarations, assignments and call sites from the one parsed tree.
fn collect_usages(
    root: Node<'_>,
    source: &str,
    file: &mut ParsedTsFile,
    resolution: ResolutionScope,
) -> Vec<TsUsage> {
    let imports = &file.imports;
    let imports_by_local = &file.imports_by_local;
    let facts = &file.type_facts;
    let mut candidates =
        (resolution == ResolutionScope::Candidates).then(|| ts_candidate_bindings(source, imports));
    let aliases: HashSet<_> = imports
        .iter()
        .flat_map(|clause| &clause.names)
        .map(|name| name.local.as_str())
        .collect();
    let mut defs =
        HashMap::<(Option<String>, String), Option<(std::ops::Range<usize>, usize)>>::new();
    let mut raw_usages = Vec::new();
    let mut typed_calls = Vec::new();
    let mut updates = Bindings::default();
    let mut classes = Vec::<(u32, String)>::new();
    let mut functions = Vec::<(u32, String, usize)>::new();
    let mut scopes = Vec::<(u32, usize)>::new();

    crate::outline::walk_preorder(root, |node, depth| {
        if !node.is_named() {
            return false;
        }
        while classes.last().is_some_and(|(d, _)| *d >= depth) {
            classes.pop();
        }
        while functions.last().is_some_and(|(d, _, _)| *d >= depth) {
            functions.pop();
        }
        while scopes.last().is_some_and(|(d, _)| *d >= depth) {
            scopes.pop();
        }
        let class = classes.last().map(|(_, name)| name.as_str());
        let scope = scopes.last().map_or(0, |(_, s)| *s);
        let (caller, function_scope) = functions
            .last()
            .map(|(_, caller, scope)| (caller.as_str(), *scope))
            .unwrap_or(("<module>", 0));
        let line = node.start_position().row + 1;
        if let Some(candidates) = &mut candidates {
            if matches!(node.kind(), "call_expression" | "new_expression") {
                candidates.calls.push(CandidateCall {
                    node,
                    scope,
                    function: function_scope,
                    caller: caller.to_owned(),
                    owner: class.map(str::to_owned),
                });
                return true;
            }
            collect_ts_binding(candidates, node, scope, function_scope);
        }
        let mut usage = |ident: &str, kind| {
            if !ident.is_empty() {
                raw_usages.push((
                    if kind == EdgeKind::ImplementsTrait {
                        class.unwrap_or(caller)
                    } else {
                        caller
                    }
                    .to_owned(),
                    line,
                    node.start_byte(),
                    scope,
                    class.map(str::to_owned),
                    ident.to_owned(),
                    kind,
                ));
            }
        };

        match node.kind() {
            "statement_block" | "for_statement" | "for_in_statement" | "catch_clause"
            | "switch_body" => {
                let id = node.start_byte() + 1;
                updates.parents.insert(id, scope);
                if let Some(bindings) = &mut candidates {
                    bindings.parents.insert(id, scope);
                }
                scopes.push((depth, id));
                if node.kind() == "catch_clause"
                    && let Some(param) = field(node, "parameter", source)
                {
                    bind(
                        &mut updates,
                        id,
                        param.to_owned(),
                        node.start_byte(),
                        Vec::new(),
                    );
                }
            }
            "class_declaration" | "class" | "interface_declaration" => {
                if let Some(name) = ts_node_name(node, source) {
                    classes.push((depth, name));
                }
            }
            "function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression" => {
                let method = node.kind() == "method_definition";
                let mut name = ts_node_name(node, source);
                if node.kind() == "arrow_function" || node.kind() == "function_expression" {
                    let mut parent = node.parent();
                    for _ in 0..4 {
                        let Some(current) = parent else { break };
                        if matches!(
                            current.kind(),
                            "variable_declarator" | "public_field_definition"
                        ) {
                            name = ts_node_name(current, source);
                            break;
                        }
                        parent = current.parent();
                    }
                }
                let owner = if method
                    || (node.kind() == "arrow_function"
                        && node
                            .parent()
                            .is_some_and(|p| p.kind() == "public_field_definition"))
                {
                    class.map(str::to_owned)
                } else {
                    None
                };
                let next_caller = match (owner.as_deref(), name.as_deref()) {
                    (Some(owner), Some(name)) => format!("{owner}.{name}"),
                    (None, Some(name)) => name.to_owned(),
                    _ => caller.to_owned(),
                };
                if let Some(name) = name.as_ref() {
                    let key = (owner.clone(), name.clone());
                    defs.entry(key)
                        .and_modify(|previous| *previous = None)
                        .or_insert(Some((node.byte_range(), line)));
                }
                let next_scope = node.start_byte() + 1;
                updates.parents.insert(next_scope, scope);
                if let Some(bindings) = &mut candidates {
                    bindings.parents.insert(next_scope, scope);
                }
                scopes.push((depth, next_scope));
                if let Some(params) = node.child_by_field_name("parameters") {
                    for (param, mut types, _) in parameter_items(params, source) {
                        if (types.is_empty() || types == ["@dynamic"])
                            && let Some(hint) = jsdoc_type(node, source, Some(&param))
                        {
                            types = hint;
                        }
                        bind(&mut updates, next_scope, param, node.start_byte(), types);
                    }
                }
                functions.push((depth, next_caller, next_scope));
            }
            "variable_declarator" => {
                if let Some(name) = field(node, "name", source)
                    && !name.contains(['{', '[', ','])
                {
                    let annotation = node_type_refs(node, "type", source);
                    let annotated = !annotation.is_empty();
                    let owner = if node
                        .parent()
                        .is_some_and(|d| d.kind() == "variable_declaration")
                    {
                        function_scope
                    } else {
                        scope
                    };
                    bind(
                        &mut updates,
                        owner,
                        name.to_owned(),
                        node.start_byte(),
                        annotation,
                    );
                    if let Some(value) = node.child_by_field_name("value") {
                        let types = expression_type_refs(
                            value,
                            ExpressionContext {
                                source,
                                scope,
                                position: value.start_byte(),
                                class,
                                facts,
                                updates: &updates,
                                imports,
                                imports_by_local,
                            },
                            0,
                        );
                        if !annotated {
                            bind(
                                &mut updates,
                                owner,
                                name.to_owned(),
                                value.end_byte(),
                                types,
                            );
                        }
                    }
                }
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) && let Some(name) = assigned_identifier(left, source)
                {
                    let types = expression_type_refs(
                        right,
                        ExpressionContext {
                            source,
                            scope,
                            position: right.start_byte(),
                            class,
                            facts,
                            updates: &updates,
                            imports,
                            imports_by_local,
                        },
                        0,
                    );
                    let previous = latest_variable_types(scope, &name, node.start_byte(), &updates);
                    // A nested function may not be called. Its writes must not
                    // overwrite the enclosing function's type history.
                    let owner = previous.map_or(function_scope, |(id, _)| id.max(function_scope));
                    let after = conditional_exit(node, owner).map(|exit| {
                        let mut merged = Vec::new();
                        if let Some((_, old)) = latest_variable_types(scope, &name, exit, &updates)
                            && !old.is_empty()
                            && !types.is_empty()
                        {
                            merged.extend_from_slice(old);
                            merged.extend_from_slice(&types);
                            merged.sort_unstable();
                            merged.dedup();
                        }
                        (exit, merged)
                    });
                    if let Some((exit, merged)) = after {
                        if node.end_byte() < exit {
                            bind(&mut updates, owner, name.clone(), node.end_byte(), types);
                        }
                        bind(&mut updates, owner, name, exit, merged);
                        return true;
                    }
                    bind(&mut updates, owner, name, node.end_byte(), types);
                }
            }
            "call_expression" | "new_expression" => {
                let key = if node.kind() == "call_expression" {
                    "function"
                } else {
                    "constructor"
                };
                if let Some(function) = field(node, "function", source) {
                    let callback_arg = match function.rsplit('.').next().unwrap() {
                        "queueMicrotask"
                        | "setTimeout"
                        | "setInterval"
                        | "setImmediate"
                        | "requestAnimationFrame"
                        | "then"
                        | "catch"
                        | "finally"
                        | "forEach"
                        | "map"
                        | "filter"
                        | "reduce" => Some(0),
                        "on" | "once" | "addEventListener" => Some(1),
                        _ => None,
                    };
                    if let Some(index) = callback_arg
                        && let Some(args) = node.child_by_field_name("arguments")
                        && let Some(arg) = args
                            .named_children(&mut args.walk())
                            .filter(|n| !n.is_extra())
                            .nth(index)
                        && matches!(arg.kind(), "identifier" | "member_expression")
                    {
                        usage(&format!("@callback:{}", text(arg, source)), EdgeKind::Calls);
                    }
                }
                if node.kind() == "call_expression"
                    && let Some(function) = node.child_by_field_name("function")
                    && let Some((receiver, member)) = member_access(function, source)
                {
                    let object = text(receiver, source);
                    if (object == "this"
                        && class.is_some_and(|owner| {
                            !methods_for(&facts.methods, owner, &member).is_empty()
                        }))
                        || namespace_call_ref(receiver, &member, source, imports, imports_by_local)
                            .is_some()
                    {
                        usage(&format!("{object}.{member}"), EdgeKind::Calls);
                    } else {
                        typed_calls.push((
                            caller.to_owned(),
                            line,
                            scope,
                            class.map(str::to_owned),
                            receiver,
                            member,
                            node.start_byte(),
                        ));
                    }
                } else if let Some(function) = node.child_by_field_name(key)
                    && function.kind() == "subscript_expression"
                    && let Some(index) = function.child_by_field_name("index")
                    && index.kind() == "identifier"
                {
                    raw_usages.push((
                        caller.to_owned(),
                        line,
                        node.start_byte(),
                        scope,
                        class.map(str::to_owned),
                        format!("@runtime:{}", text(index, source)),
                        EdgeKind::References,
                    ));
                } else if let Some(full) = field(node, key, source) {
                    usage(full, EdgeKind::Calls);
                }
            }
            "jsx_attribute" => {
                if let Some(attr) = node.named_child(0)
                    && text(attr, source)
                        .strip_prefix("on")
                        .and_then(|s| s.as_bytes().first())
                        .is_some_and(u8::is_ascii_uppercase)
                    && let Some(expr) = node.named_child(1).filter(|n| n.kind() == "jsx_expression")
                    && let Some(arg) = expr
                        .named_child(0)
                        .filter(|n| matches!(n.kind(), "identifier" | "member_expression"))
                {
                    usage(&format!("@callback:{}", text(arg, source)), EdgeKind::Calls);
                }
            }
            "jsx_opening_element" | "jsx_self_closing_element" => {
                if let Some(tag) = field(node, "name", source)
                    && tag.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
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

    let mut usages = raw_usages
        .into_iter()
        .filter_map(|(caller, line, pos, scope, class, ident, kind)| {
            let callback = ident.starts_with("@callback:");
            let ident = if callback {
                ident["@callback:".len()..].to_owned()
            } else {
                ident
            };
            let root = ident.split('.').next().unwrap();
            let target = if let Some(member) = ident.strip_prefix("@runtime:") {
                TsTarget::UnresolvedMember {
                    member: member.to_owned(),
                    detail: "unresolved:dynamic_dispatch",
                }
            } else if aliases.contains(root) || aliases.contains(ident.as_str()) {
                TsTarget::Imported(ident)
            } else if kind == EdgeKind::ImplementsTrait {
                TsTarget::Local {
                    line: *facts.types.get(&ident)?,
                    detail: format!("ts_implements:{ident}"),
                    symbol: ident,
                }
            } else {
                if kind != EdgeKind::Calls {
                    return None;
                }
                let (owner, name, this_call) = match ident.split_once('.') {
                    Some(("this", method)) if !method.contains('.') => {
                        (Some(class.clone()?), method, true)
                    }
                    Some(_) => return None,
                    None => (None, ident.as_str(), false),
                };
                let definition = defs
                    .get(&(owner.clone(), name.to_owned()))
                    .and_then(Option::as_ref);
                if definition.is_none()
                    && owner.is_none()
                    && latest_variable_types(scope, name, pos, &updates).is_some()
                {
                    return Some(TsUsage {
                        callback,
                        caller,
                        line,
                        kind: EdgeKind::References,
                        target: TsTarget::UnresolvedMember {
                            member: name.to_owned(),
                            detail: "unresolved:dynamic_dispatch",
                        },
                    });
                }
                let (span, target_line) = definition?;
                if span.contains(&pos) {
                    return None;
                }
                let symbol = owner
                    .as_ref()
                    .map(|owner| format!("{owner}.{name}"))
                    .unwrap_or_else(|| name.to_owned());
                let detail = if this_call {
                    format!("ts_this_call:{symbol}")
                } else {
                    format!("ts_local_call:{symbol}")
                };
                TsTarget::Local {
                    symbol,
                    line: *target_line,
                    detail,
                }
            };
            Some(TsUsage {
                callback,
                caller,
                line,
                kind,
                target,
            })
        })
        .collect::<Vec<_>>();

    for (caller, line, scope, class, receiver, member, position) in typed_calls {
        let owners = expression_type_refs(
            receiver,
            ExpressionContext {
                source,
                scope,
                position,
                class: class.as_deref(),
                facts,
                updates: &updates,
                imports,
                imports_by_local,
            },
            0,
        );
        usages.push(TsUsage {
            callback: false,
            caller,
            line,
            kind: EdgeKind::Calls,
            target: TsTarget::TypedMember {
                report_unresolved: !is_unresolved_builtin(receiver, &member, source)
                    && !matches!(
                        receiver.kind(),
                        "string" | "array" | "number" | "template_string"
                    )
                    && (owners.is_empty() || !owners.iter().all(|owner| owner == "@builtin")),
                owners,
                member,
            },
        });
    }
    if let Some(mut candidates) = candidates {
        candidates.resolve(|bindings, site, scope, func| {
            let ctx = ExpressionContext {
                source,
                scope,
                position: func.start_byte(),
                class: site.owner.as_deref(),
                facts,
                updates: &updates,
                imports,
                imports_by_local,
            };
            if let Some(target) = bindings.dispatch(scope, func, |scope, value| {
                ts_candidate_target(
                    bindings,
                    value,
                    ExpressionContext {
                        scope,
                        position: value.start_byte(),
                        ..ctx
                    },
                )
            }) {
                usages.push(TsUsage {
                    callback: false,
                    caller: site.caller.clone(),
                    line: site.node.start_position().row + 1,
                    kind: EdgeKind::Calls,
                    target,
                });
            }
        });
        forward_candidate_exports(
            root,
            &candidates,
            imports,
            &mut file.exports,
            &mut file.reexports,
        );
    }
    usages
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
// An unresolved module in a summary may also export the requested name.
// Keep that uncertainty separate from a known module without such an export.
type TsRedirects<'a> = HashMap<ExportKey<'a>, Option<Vec<TsRoute<'a>>>>;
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
    scope: ResolutionScope,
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
            (true, named.as_ref()?)
        } else if name != "default"
            && let Some(stars) = redirects.get(&(file, "*"))
        {
            (false, stars.as_ref()?)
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
                Missing if named && scope == ResolutionScope::Worktree && fallback.is_none() => {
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

fn generic_instance(name: &str) -> Option<(&str, Vec<&str>)> {
    let (base, inner) = name
        .strip_prefix("@generic:")?
        .strip_suffix('>')?
        .split_once('<')?;
    let mut depth = 0i32;
    let args = inner
        .split(|ch| match ch {
            '<' | '(' | '[' | '{' => {
                depth += 1;
                false
            }
            '>' | ')' | ']' | '}' => {
                depth -= 1;
                false
            }
            ',' => depth == 0,
            _ => false,
        })
        .map(str::trim)
        .collect();
    Some((base, args))
}

struct TypeResolver<'a> {
    files: HashMap<&'a str, &'a ParsedTsFile>,
    modules: HashMap<(&'a str, &'a str), (String, String)>,
    members: HashMap<(&'a str, &'a str, &'a str), Vec<&'a TsMethod>>,
}

// 同一次查找中，多条路径可能汇合到同一个类型。保留第二条路径用于判断
// 继承方法是否有歧义。深度不同的路径可继续向上查找的层数不同，需分别处理。
struct TypeMatches<'a, T> {
    paths: HashMap<(&'a str, &'a str, usize), u8>,
    items: Vec<T>,
}

impl<'a, T> TypeMatches<'a, T> {
    fn new() -> Self {
        Self {
            paths: HashMap::new(),
            items: Vec::new(),
        }
    }

    fn visit(&mut self, file: &'a str, name: &'a str, depth: usize) -> bool {
        let count = self.paths.entry((file, name, depth)).or_default();
        if *count == 2 {
            return false;
        }
        *count += 1;
        true
    }
}

impl<'a> TypeResolver<'a> {
    fn member_methods(
        &self,
        path: &str,
        owner: &str,
        member: &str,
        resolve: &mut impl FnMut(&str, &str, &str) -> Option<TsExportOrigin>,
        depth: usize,
        out: &mut TypeMatches<'a, (String, &'a TsMethod)>,
    ) -> bool {
        if depth > 16 {
            return true;
        }
        if let Some(methods) = self.members.get(&(path, owner, member)) {
            out.items
                .extend(methods.iter().map(|&method| (path.to_owned(), method)));
            return false;
        }
        let (&path, file) = self.files.get_key_value(path).unwrap();
        let mut uncertain = file.type_facts.mixed.contains(owner);
        if let Some((owner, bases)) = file.type_facts.bases.get_key_value(owner)
            && out.visit(path, owner, depth)
        {
            for base in bases {
                let mut parents = TypeMatches::new();
                self.expand(path, base, resolve, depth + 1, &mut parents);
                for (file, name) in parents.items {
                    uncertain |= self.member_methods(&file, &name, member, resolve, depth + 1, out);
                }
            }
        }
        uncertain
    }

    fn external_type<'b>(
        &'b self,
        path: &str,
        name: &'b str,
        depth: usize,
        memo: &mut HashMap<(&'b str, usize), bool>,
    ) -> bool {
        if depth > 16 {
            return false;
        }
        if name == "@builtin" {
            return true;
        }
        let file = self.files[path];
        if let Some(rest) = name.strip_prefix("@factory:") {
            let Some((index, _)) = rest.split_once(':') else {
                return false;
            };
            return index
                .parse::<usize>()
                .ok()
                .and_then(|i| file.imports.get(i))
                .is_some_and(|clause| {
                    !self
                        .modules
                        .contains_key(&(path, clause.specifier.as_str()))
                });
        }
        if let Some(rest) = name
            .strip_prefix("@member:")
            .or_else(|| name.strip_prefix("@property:"))
        {
            return rest
                .rsplit_once(':')
                .is_some_and(|(owner, _)| self.external_type(path, owner, depth + 1, memo));
        }
        if let Some(rest) = name
            .strip_prefix("@di:")
            .or_else(|| name.strip_prefix("@di-string:"))
        {
            return self.external_type(path, rest, depth + 1, memo);
        }
        if let Some(alias) = file.type_facts.aliases.get(name) {
            if let Some(&known) = memo.get(&(name, depth)) {
                return known;
            }
            let external = !alias.is_empty()
                && alias
                    .iter()
                    .all(|ty| self.external_type(path, ty, depth + 1, memo));
            memo.insert((name, depth), external);
            return external;
        }
        let local = name.split('.').next().unwrap_or(name);
        file.imports_by_local.get(local).is_some_and(|hits| {
            hits.iter().any(|&(ci, _)| {
                !self
                    .modules
                    .contains_key(&(path, file.imports[ci].specifier.as_str()))
            })
        })
    }

    fn expand(
        &self,
        path: &str,
        name: &str,
        resolve: &mut impl FnMut(&str, &str, &str) -> Option<TsExportOrigin>,
        depth: usize,
        out: &mut TypeMatches<'a, (String, String)>,
    ) {
        if depth > 16 {
            return;
        }
        let (&path, file) = self.files.get_key_value(path).unwrap();
        if let Some((base, _)) = generic_instance(name) {
            self.expand(path, base, resolve, depth + 1, out);
        } else if let Some(token) = name.strip_prefix("@di:") {
            self.expand(path, token, resolve, depth + 1, out);
        } else if let Some((name, alias)) = file.type_facts.aliases.get_key_value(name) {
            if out.visit(path, name, depth) {
                for ty in alias {
                    self.expand(path, ty, resolve, depth + 1, out);
                }
            }
        } else if let Some((name, _)) = file.type_facts.types.get_key_value(name) {
            // 链式调用的多种返回类型可能在每一层重复汇合。
            if out.visit(path, name, depth) {
                out.items.push((path.into(), name.clone()));
            }
        } else if let Some(rest) = name.strip_prefix("@factory:") {
            let (index, imported) = rest.split_once(':').unwrap();
            let clause = &file.imports[index.parse::<usize>().unwrap()];
            if let Some((target, via)) = self.modules.get(&(path, clause.specifier.as_str()))
                && let Some((origin, symbol, _, _)) = resolve(target, imported, via)
                && let Some(returns) = self.files[origin.as_str()]
                    .type_facts
                    .factories
                    .get(&symbol)
            {
                for ty in returns {
                    self.expand(&origin, ty, resolve, depth + 1, out);
                }
            }
        } else if let Some(rest) = name
            .strip_prefix("@member:")
            .or_else(|| name.strip_prefix("@property:"))
        {
            let (receiver, member) = rest.rsplit_once(':').unwrap();
            let mut owners = TypeMatches::new();
            self.expand(path, receiver, resolve, depth + 1, &mut owners);
            for (file, owner) in owners.items {
                let instance = generic_instance(receiver);
                let property = name.starts_with("@property:");
                let mut methods = TypeMatches::new();
                if !property
                    && self.member_methods(&file, &owner, member, resolve, depth + 1, &mut methods)
                {
                    continue;
                }
                let mut expand_type = |origin: &str, ty: &str| {
                    if let Some((_, args)) = &instance
                        && origin == file
                        && let Some(parameters) =
                            self.files[origin].type_facts.parameters.get(&owner)
                        && let Some(index) = parameters.iter().position(|p| p == ty)
                        && let Some(arg) = args.get(index)
                    {
                        for item in ts_type_refs(arg) {
                            self.expand(path, &item, resolve, depth + 1, out);
                        }
                    } else {
                        self.expand(origin, ty, resolve, depth + 1, out);
                    }
                };
                if property {
                    if let Some(types) = self.files[file.as_str()]
                        .type_facts
                        .properties
                        .get(&(owner.clone(), member.into()))
                    {
                        for ty in types {
                            expand_type(&file, ty);
                        }
                    }
                } else {
                    for (method_file, method) in methods.items {
                        for ty in &method.return_types {
                            expand_type(&method_file, ty);
                        }
                    }
                }
            }
        } else {
            let (local, member) = name
                .split_once('.')
                .map_or((name, None), |(n, m)| (n, Some(m)));
            if let Some(hits) = file.imports_by_local.get(local) {
                for &(ci, bi) in hits {
                    let clause = &file.imports[ci];
                    let binding = &clause.names[bi];
                    if (binding.imported == "*") != member.is_some() {
                        continue;
                    }
                    if let Some((target, via)) =
                        self.modules.get(&(path, clause.specifier.as_str()))
                        && let Some((origin, symbol, _, _)) =
                            resolve(target, member.unwrap_or(&binding.imported), via)
                    {
                        self.expand(&origin, &symbol, resolve, depth + 1, out);
                    }
                    break;
                }
            }
        }
    }
}

fn index_typescript_worktree_inner(
    root: &Path,
    worktree_id: &str,
) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedTsFile>> =
        LazyLock::new(|| SemanticParsedFileCache::compiler(75));
    let root = semantic_root(root)?;
    let walked = collect_walk_files_cached(&root)?;
    let scip = ScipOverlay::load(&root, "typescript")
        .with_context(|| format!("stage=scip_overlay root={}", root.display()))?;
    let (stamps, config) = ts_stamps_from_walk(&root, &walked, &scip)?;
    let hashes = stamps.file_hashes();
    let (config_hash, tree_stamp) = stamps.into_stamps();
    let files = CACHE.parse(
        &root,
        &walked,
        is_ts_source_file,
        Some(&hashes),
        |hit, e| hit.grammar == e.grammar,
        |e, source, _| {
            let file = parse_ts_file(&e.rel_path, e.grammar, source, ResolutionScope::Worktree);
            let names: usize = file
                .imports
                .iter()
                .chain(&file.reexports)
                .map(|c| c.names.len())
                .sum();
            let facts = &file.type_facts;
            let bytes = 128
                + file.exports.len() * 160
                + names * 96
                + file.usages.len() * 128
                + facts.methods.len() * 160
                + facts.factories.len() * 96
                + (facts.aliases.len() + facts.properties.len() + facts.types.len()) * 112;
            (file, bytes)
        },
    )?;
    let seed = scip.into_edges(&root)?.unwrap_or_default();
    let (edges, exports) = resolve_ts_files(&files, &config, seed, ResolutionScope::Worktree, &[]);
    Ok(SemanticIndexSnapshot {
        parse_issue: files.iter().find_map(|(_, f)| f.parse_issue.clone()),
        worktree_id: worktree_id.into(),
        lang: "typescript".into(),
        config_hash,
        tree_stamp,
        edges,
        exports,
    })
}

type TsForwarder<'a> = (&'a str, &'a [ModuleClause], &'a [String]);

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
    forwarders: &[&CandidateForwarder],
    mixed_callers: &mut HashSet<&str>,
) -> Result<Vec<SemanticEdge>> {
    let summaries: Vec<TsForwarder<'_>> = forwarders
        .iter()
        .filter_map(|module| match &module.routes {
            ForwardRoutes::TypeScript(clauses) => {
                Some((module.path(), clauses.as_slice(), &[][..]))
            }
            ForwardRoutes::TypeScriptWithShadows { clauses, shadowed } => {
                Some((module.path(), clauses.as_slice(), shadowed.as_slice()))
            }
            _ => None,
        })
        .collect();
    let files: Vec<_> = input
        .files
        .par_iter()
        .map(|&(rel, text)| {
            let grammar = GrammarId::from_path(Path::new(rel));
            (
                rel.to_owned(),
                Arc::new(parse_ts_file(
                    rel,
                    grammar,
                    text,
                    ResolutionScope::Candidates,
                )),
            )
        })
        .collect();
    if !mixed_callers.is_empty() {
        for (path, file) in &files {
            if !file.usages.iter().any(|u| u.kind == EdgeKind::Calls) {
                mixed_callers.remove(path.as_str());
            }
        }
    }
    let needs_config = files
        .iter()
        .flat_map(|(_, file)| file.imports.iter().chain(&file.reexports))
        .chain(summaries.iter().flat_map(|(_, clauses, _)| clauses.iter()))
        .any(|c| !c.specifier.starts_with('.'));
    let config = if needs_config {
        try_load_tsconfig(&semantic_root(input.root)?, AliasScope::Candidates)?
    } else {
        TsConfigResolved::default()
    };
    Ok(resolve_ts_files(
        &files,
        &config,
        Vec::new(),
        ResolutionScope::Candidates,
        &summaries,
    )
    .0)
}

fn resolve_ts_files(
    files: &[(String, Arc<ParsedTsFile>)],
    config: &TsConfigResolved,
    mut edges: Vec<SemanticEdge>,
    scope: ResolutionScope,
    forwarders: &[TsForwarder<'_>],
) -> (Vec<SemanticEdge>, Vec<ExportedSymbolSig>) {
    let known: HashSet<_> = files
        .iter()
        .map(|(rel, _)| rel.clone())
        .chain(forwarders.iter().map(|(path, _, _)| path.to_string()))
        .collect();
    let module = |rel: &str, clause: &ModuleClause| {
        resolve_ts_module_specifier(rel, &clause.specifier, config, &known)
    };
    let reexports = files
        .iter()
        .map(|(rel, file)| (rel.as_str(), file.reexports.as_slice()))
        .chain(forwarders.iter().map(|&(path, clauses, _)| (path, clauses)));
    let links: Vec<Vec<_>> = reexports
        .clone()
        .map(|(rel, clauses)| clauses.iter().map(|clause| module(rel, clause)).collect())
        .collect();
    let mut exports = Vec::new();
    let mut direct = HashMap::new();
    let mut redirects = TsRedirects::new();
    for &(path, _, shadowed) in forwarders {
        for name in shadowed {
            redirects.insert((path, name.as_str()), None);
        }
    }
    let files_by_name: HashMap<&str, &ParsedTsFile> = files
        .iter()
        .map(|(rel, file)| (rel.as_str(), file.as_ref()))
        .collect();
    let mut types = TypeResolver {
        files: files_by_name,
        modules: HashMap::new(),
        members: HashMap::new(),
    };
    for (rel, file) in files {
        for clause in &file.imports {
            if let Some(target) = module(rel, clause) {
                types.modules.insert((rel, &clause.specifier), target);
            }
        }
        for method in &file.type_facts.methods {
            types
                .members
                .entry((rel, &method.owner, &method.name))
                .or_default()
                .push(method);
        }
        for def in &file.exports {
            if def.visible {
                direct
                    .entry((rel.as_str(), def.name.as_str()))
                    .or_insert(def);
            }
            if scope == ResolutionScope::Candidates {
                continue;
            }
            exports.push(ExportedSymbolSig {
                file: rel.clone(),
                symbol: def.symbol.clone(),
                kind: def.kind.clone(),
                line: def.line,
                signature: def.signature.clone(),
                sig_hash: blake3::hash(def.signature.as_bytes()).to_hex().to_string(),
            });
        }
    }
    for (i, ((rel, clauses), targets)) in reexports.zip(&links).enumerate() {
        for (clause, target) in clauses.iter().zip(targets) {
            for binding in &clause.names {
                let routes = redirects
                    .entry((rel, binding.local.as_str()))
                    .or_insert_with(|| Some(Vec::new()));
                if let Some((path, via)) = target {
                    if let Some(routes) = routes {
                        routes.push((path.as_str(), binding.imported.as_str(), via.as_str()));
                    }
                } else if i >= files.len() {
                    *routes = None;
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
            .or_insert_with(|| resolve_export((path, name), &direct, &redirects, scope))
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
    let covered: HashSet<_> = edges.iter().map(|e| e.from_file.clone()).collect();
    for ((rel, file), targets) in files.iter().zip(&links) {
        if covered.contains(rel) {
            continue;
        }
        let mut seen = HashSet::new();
        let mut link = |caller: &str,
                        line,
                        kind,
                        (to_file, to_symbol, to_line, detail): TsExportOrigin,
                        source| {
            if scope == ResolutionScope::Candidates
                && (kind != EdgeKind::Calls
                    || source != EdgeSource::SyntaxInferred
                    || &to_file == rel)
            {
                return;
            }
            if seen.insert((
                caller.to_owned(),
                line,
                to_file.clone(),
                to_symbol.clone(),
                to_line,
                kind,
                source == EdgeSource::DynamicCandidate,
            )) {
                edges.push(SemanticEdge::new(
                    (rel.clone(), caller, line),
                    (to_file, to_symbol, to_line),
                    kind,
                    source,
                    detail,
                ));
            }
        };
        let mut bindings = HashMap::new();
        let mut namespaces = HashMap::new();
        for clause in &file.imports {
            let Some((path, via)) = types.modules.get(&(rel, &clause.specifier)).cloned() else {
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
                    let target = match resolve(&path, imported, &via) {
                        Some(target) => target,
                        None if scope == ResolutionScope::Candidates => continue,
                        None => (
                            path.clone(),
                            fallback.clone(),
                            1,
                            format!("{via}|module_fallback"),
                        ),
                    };
                    bindings.insert(local.as_str(), target.clone());
                    target
                };
                link(
                    "<module>",
                    clause.line,
                    EdgeKind::Imports,
                    target,
                    EdgeSource::SyntaxInferred,
                );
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
                        EdgeSource::SyntaxInferred,
                    );
                }
            }
        }
        for usage in &file.usages {
            if scope == ResolutionScope::Candidates
                && (usage.kind != EdgeKind::Calls || usage.callback)
            {
                continue;
            }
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
                        resolve(path, member, via).or_else(|| {
                            (scope == ResolutionScope::Worktree).then(|| {
                                (path.clone(), member.into(), 1, format!("{via}|ns_member"))
                            })
                        })
                    } else if let Some(hit) = bindings.get(ident.as_str()) {
                        Some(hit.clone())
                    } else {
                        namespaces
                            .get(ident.as_str())
                            .and_then(|(path, via)| resolve(path, "default", via))
                    }
                }
                TsTarget::TypedMember {
                    owners,
                    member,
                    report_unresolved,
                } => {
                    // A single locally declared method needs neither alias expansion
                    // nor hierarchy lookup. Use the same evidence as the general path.
                    if let [owner] = owners.as_slice()
                        && let Some(methods) = types.members.get(&(rel, owner, member))
                        && let [method] = methods.as_slice()
                        && !file.type_facts.aliases.contains_key(owner)
                    {
                        link(
                            &usage.caller,
                            usage.line,
                            usage.kind,
                            (
                                rel.clone(),
                                format!("{owner}.{member}"),
                                method.line,
                                format!("ts_typed_member:{owner}.{member}"),
                            ),
                            EdgeSource::SyntaxInferred,
                        );
                        continue;
                    }
                    let declared_alternatives = owners.len();
                    let mut matches = TypeMatches::new();
                    for owner in owners {
                        types.expand(rel, owner, &mut resolve, 0, &mut matches);
                    }
                    let mut resolved = matches.items;
                    resolved.sort_unstable();
                    resolved.dedup();
                    let mut ambiguous = declared_alternatives > 1
                        || resolved.len() > 1
                        || owners
                            .iter()
                            .any(|owner| owner.contains("@di:") || owner.contains("@di-string:"));
                    let mut targets = Vec::new();
                    for (owner_file, owner_type) in resolved {
                        let mut methods = TypeMatches::new();
                        ambiguous |= types.member_methods(
                            &owner_file,
                            &owner_type,
                            member,
                            &mut resolve,
                            0,
                            &mut methods,
                        );
                        if !methods.items.is_empty() {
                            ambiguous |= methods.items.len() > 1;
                            for (method_file, method) in methods.items {
                                targets.push((
                                    method_file,
                                    format!("{}.{member}", method.owner),
                                    method.line,
                                    format!("ts_typed_member:{}.{member}", method.owner),
                                ));
                            }
                        }
                    }
                    targets.sort();
                    targets.dedup();
                    let mut external = HashMap::new();
                    if targets.is_empty()
                        && *report_unresolved
                        && (owners.is_empty()
                            || !owners
                                .iter()
                                .all(|owner| types.external_type(rel, owner, 0, &mut external)))
                    {
                        let detail = unresolved_member_detail(owners, &file.type_facts).unwrap_or(
                            if owners.is_empty() {
                                "unresolved:unknown_receiver_type"
                            } else {
                                "unresolved:dynamic_dispatch"
                            },
                        );
                        link(
                            &usage.caller,
                            usage.line,
                            EdgeKind::References,
                            (String::new(), member.clone(), 0, detail.into()),
                            EdgeSource::SyntaxInferred,
                        );
                    }
                    let source = if ambiguous {
                        EdgeSource::DynamicCandidate
                    } else {
                        EdgeSource::SyntaxInferred
                    };
                    for candidate in targets {
                        link(&usage.caller, usage.line, usage.kind, candidate, source);
                    }
                    continue;
                }
                TsTarget::UnresolvedMember { member, detail } => {
                    link(
                        &usage.caller,
                        usage.line,
                        EdgeKind::References,
                        (String::new(), member.clone(), 0, (*detail).into()),
                        EdgeSource::SyntaxInferred,
                    );
                    continue;
                }
            };
            if let Some(mut target) = target {
                let source = if usage.callback {
                    target.3.insert_str(0, "ts_callback|");
                    EdgeSource::DynamicCandidate
                } else {
                    EdgeSource::SyntaxInferred
                };
                link(&usage.caller, usage.line, usage.kind, target, source);
            }
        }
    }
    (edges, exports)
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
                ("First.start", "First.ping", "ts_this_call:First.ping"),
                ("Second.tick", "Second.ping", "ts_this_call:Second.ping"),
                ("run", "helper", "ts_local_call:helper"),
            ]
        );
        assert!(data.exports.iter().any(|symbol| {
            symbol.file == "calls.ts"
                && symbol.symbol == "First.ping"
                && symbol.kind == "local_method"
        }));
        assert!(data.exports.iter().any(|symbol| {
            symbol.file == "calls.ts"
                && symbol.symbol == "Second.ping"
                && symbol.kind == "local_method"
        }));
    }

    #[test]
    fn typed_members_follow_parameters_fields_factories_aliases_and_subscripts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("models.ts"),
            r#"export interface Billing {
  collectPayment(): void;
}
export class Online {
  create(): Ticket { return new Ticket(); }
  onlineOnly() {}
  unused() {}
}
export class Offline {
  create(): Disk { return new Disk(); }
  offlineOnly() {}
}
export class Ticket { onlineOnly() {} }
export class Disk { offlineOnly() {} }
export class Service { run() {} }
export function makeService() { return new Service(); }
"#,
        );
        write_file(
            root.join("barrel.ts"),
            "export { Online as Live, Billing as BillingApi } from './models';\n",
        );
        write_file(
            root.join("main.ts"),
            r#"import { Live as Active, BillingApi as Bill } from './barrel';
import { makeService, Service, Offline } from './models';
class Controller {
  constructor(private service: Service) {}
  byField() { this.service.run(); }
}
function online(value: Active) { value.create().onlineOnly(); }
function offline(value: Offline) { value.create().offlineOnly(); }
function assigned() { let value: Offline; value = new Offline(); value.create().offlineOnly(); }
function billing(value: Bill) { value['collectPayment'](); }
function factory() { makeService().run(); }
"#,
        );
        let data = index_typescript_worktree(root, "typed").unwrap();
        let calls: Vec<_> = data
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Calls)
            .map(|edge| {
                (
                    edge.from_symbol.as_str(),
                    edge.to_file.as_str(),
                    edge.to_symbol.as_str(),
                    edge.source,
                )
            })
            .collect();
        assert!(
            calls.contains(&(
                "online",
                "models.ts",
                "Online.create",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "online",
                "models.ts",
                "Ticket.onlineOnly",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "offline",
                "models.ts",
                "Offline.create",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "offline",
                "models.ts",
                "Disk.offlineOnly",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "assigned",
                "models.ts",
                "Offline.create",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "billing",
                "models.ts",
                "Billing.collectPayment",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "factory",
                "models.ts",
                "Service.run",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&(
                "Controller.byField",
                "models.ts",
                "Service.run",
                EdgeSource::SyntaxInferred
            )),
            "{calls:?}"
        );
        assert!(
            calls
                .iter()
                .filter(|(caller, _, symbol, _)| *caller == "online" && *symbol == "Offline.create")
                .count()
                == 0
        );
        assert!(data.exports.iter().any(|symbol| {
            symbol.file == "models.ts"
                && symbol.symbol == "Online.unused"
                && symbol.kind == "local_method"
        }));
    }

    #[test]
    fn block_shadowing_and_conditional_assignments_preserve_receiver_alternatives() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("orders.ts"),
            r#"class Online { pay(){} }
class Offline { pay(){} }
function run(p: Online) {
  { const p = new Offline(); p.pay(); }
  p.pay();
  { p = new Offline(); }
  p.pay();
}
function choose(flag: boolean) {
  let obj = new Online();
  if (flag) obj = new Offline();
  obj.pay();
}
function varScope() {
  { var value = new Online(); }
  value.pay();
}
function capture(p: Online) {
  { const p = new Offline(); const inner = () => p.pay(); }
  p.pay();
}
function inside(flag: boolean) {
  let obj;
  if (flag) { obj = new Online(); obj.pay(); }
  obj.pay();
}
function shortCircuit(flag: boolean, value: Online) {
  flag && (value = new Offline());
  value.pay();
}
"#,
        );
        let snap = index_typescript_worktree(dir.path(), "blocks").unwrap();
        let mut calls = snap
            .edges
            .iter()
            .filter(|e| e.to_symbol.ends_with(".pay"))
            .map(|e| {
                (
                    e.from_line,
                    e.to_symbol.as_str(),
                    e.source == EdgeSource::DynamicCandidate,
                )
            })
            .collect::<Vec<_>>();
        calls.sort();
        assert_eq!(
            calls,
            [
                (4, "Offline.pay", false),
                (5, "Online.pay", false),
                (7, "Offline.pay", false),
                (12, "Offline.pay", true),
                (12, "Online.pay", true),
                (16, "Online.pay", false),
                (19, "Offline.pay", false),
                (20, "Online.pay", false),
                (24, "Online.pay", false),
                (29, "Offline.pay", true),
                (29, "Online.pay", true)
            ]
        );
    }

    #[test]
    fn union_typed_receivers_are_candidates_and_unknown_receivers_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("main.ts"),
            r#"class First { act() {} }
class Second { act() {} }
function ambiguous(value: First | Second) { value.act(); }
function unknown(value: any) { value.act(); }
function stale(value: any) { let local: First = new First(); local = value.create(); local.act(); }
"#,
        );
        let data = index_typescript_worktree(dir.path(), "ambiguous").unwrap();
        let mut candidates: Vec<_> = data
            .edges
            .iter()
            .filter(|edge| edge.source == EdgeSource::DynamicCandidate)
            .map(|edge| (edge.from_symbol.as_str(), edge.to_symbol.as_str()))
            .collect();
        candidates.sort();
        assert_eq!(
            candidates,
            [("ambiguous", "First.act"), ("ambiguous", "Second.act")]
        );
        assert!(
            !data
                .edges
                .iter()
                .any(|edge| edge.from_symbol == "unknown" && edge.kind == EdgeKind::Calls)
        );
        assert!(
            !data
                .edges
                .iter()
                .any(|edge| edge.from_symbol == "stale" && edge.to_symbol == "First.act")
        );
        let unknown = data
            .edges
            .iter()
            .find(|edge| edge.from_symbol == "unknown" && edge.to_symbol == "act")
            .expect("unknown receiver should leave reference evidence");
        assert_eq!(unknown.kind, EdgeKind::References);
        assert_eq!(unknown.source, EdgeSource::SyntaxInferred);
        assert!(unknown.to_file.is_empty());
        assert_eq!(unknown.to_line, 0);
        assert_eq!(unknown.detail, "unresolved:unknown_receiver_type");
    }

    #[test]
    fn dynamic_di_calls_and_runtime_member_chains_leave_reference_evidence() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("main.ts"),
            r#"function dynamic(container: any) {
  const service = container.get('PaymentService');
  service.pay();
}
function runtime(value: unknown) { value.act(); }
function builtin(value: any) { value.map(String); }
"#,
        );
        let data = index_typescript_worktree(dir.path(), "dynamic-di").unwrap();
        let evidence: Vec<_> = data
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::References)
            .map(|edge| {
                (
                    edge.from_symbol.as_str(),
                    edge.to_symbol.as_str(),
                    edge.to_file.as_str(),
                    edge.to_line,
                    edge.detail.as_str(),
                )
            })
            .collect();
        assert!(evidence.contains(&("dynamic", "get", "", 0, "unresolved:unknown_receiver_type")));
        assert!(evidence.contains(&("dynamic", "pay", "", 0, "unresolved:dynamic_dispatch")));
        assert!(evidence.contains(&("runtime", "act", "", 0, "unresolved:unknown_receiver_type")));
        assert!(
            !evidence
                .iter()
                .any(|(caller, member, ..)| { *caller == "builtin" && *member == "map" })
        );
    }

    #[test]
    fn class_and_generic_di_tokens_resolve_while_string_tokens_remain_candidates() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("main.ts"),
            r#"class PaymentService { pay() {} }
declare const container: { get<T>(): T; resolve<T>(): T };
function classToken() { container.get(PaymentService).pay(); }
function genericToken() { container.get<PaymentService>().pay(); }
function stringToken() { container.get('PaymentService').pay(); }
"#,
        );
        let data = index_typescript_worktree(dir.path(), "di-tokens").unwrap();
        let class_calls: Vec<_> = data
            .edges
            .iter()
            .filter(|edge| edge.from_symbol == "classToken" && edge.kind == EdgeKind::Calls)
            .map(|edge| edge.to_symbol.as_str())
            .collect();
        assert!(
            class_calls.contains(&"PaymentService.pay"),
            "{class_calls:?}"
        );
        let generic_calls: Vec<_> = data
            .edges
            .iter()
            .filter(|edge| edge.from_symbol == "genericToken" && edge.kind == EdgeKind::Calls)
            .map(|edge| edge.to_symbol.as_str())
            .collect();
        assert!(
            generic_calls.contains(&"PaymentService.pay"),
            "{generic_calls:?}"
        );
        let string_edge = data
            .edges
            .iter()
            .find(|edge| edge.from_symbol == "stringToken" && edge.to_symbol == "pay")
            .expect("string DI token should remain unresolved evidence");
        assert_eq!(string_edge.kind, EdgeKind::References);
        assert_eq!(string_edge.source, EdgeSource::SyntaxInferred);
        assert_eq!(string_edge.detail, "unresolved:dynamic_dispatch");
    }

    #[test]
    fn chained_union_returns_keep_each_type_without_enumerating_every_path() {
        let file = parse_ts_file(
            "nodes.ts",
            GrammarId::from_path(Path::new("nodes.ts")),
            "class A { next(): A | B | C { return this; } }
             class B { next(): A | B | C { return this; } }
             class C { next(): A | B | C { return this; } }",
            ResolutionScope::Candidates,
        );
        let types = TypeResolver {
            files: HashMap::from([("nodes.ts", &file)]),
            modules: HashMap::new(),
            members: file
                .type_facts
                .methods
                .iter()
                .map(|m| (("nodes.ts", m.owner.as_str(), m.name.as_str()), vec![m]))
                .collect(),
        };
        let chain = format!("{}A{}", "@member:".repeat(8), ":next".repeat(8));
        let mut matches = TypeMatches::new();
        types.expand("nodes.ts", &chain, &mut |_, _, _| None, 0, &mut matches);
        assert!(matches.items.len() <= 6);
        let names: HashSet<_> = matches.items.iter().map(|(_, ty)| ty.as_str()).collect();
        assert_eq!(names, HashSet::from(["A", "B", "C"]));
    }

    #[test]
    fn converging_aliases_and_bases_preserve_distinct_call_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let service = "export class Service { pay() {} }";
        let mut source =
            String::from("import {Service} from './service';\nimport {External} from 'library';\n");
        let mut aliases = "Service".to_owned();
        let mut bases = "Service".to_owned();
        let mut external = "External".to_owned();
        for level in 0..10 {
            for i in 0..3 {
                source.push_str(&format!(
                    "type A{level}_{i} = {aliases};\ninterface I{level}_{i} extends {bases} {{}}\ntype E{level}_{i} = {external};\n"
                ));
            }
            aliases = format!("A{level}_0 | A{level}_1 | A{level}_2");
            bases = format!("I{level}_0, I{level}_1, I{level}_2");
            external = format!("E{level}_0 | E{level}_1 | E{level}_2");
        }
        source.push_str(
            "export function direct(x: A9_0) { x.pay(); }\n\
             export function inherited(x: I9_0) { x.pay(); }\n\
             export function outside(x: E9_0) { x.pay(); }\n",
        );
        write_file(dir.path().join("service.ts"), service);
        write_file(dir.path().join("client.ts"), &source);
        let graph = index_typescript_worktree(dir.path(), "shared-paths").unwrap();
        let mut calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| (e.from_symbol.as_str(), e.to_symbol.as_str(), e.source))
            .collect();
        calls.sort_by_key(|e| e.0);
        assert_eq!(
            calls,
            [
                ("direct", "Service.pay", EdgeSource::SyntaxInferred),
                ("inherited", "Service.pay", EdgeSource::DynamicCandidate),
            ]
        );
        assert!(!graph.edges.iter().any(|e| e.from_symbol == "outside"));
        let candidates = crate::resolve_candidate_calls(
            dir.path(),
            &[("service.ts", service), ("client.ts", &source)],
            &[],
        )
        .unwrap();
        assert_eq!(candidates.edges.len(), 1);
        assert_eq!(candidates.edges[0].from_symbol, "direct");
    }

    #[test]
    fn jsx_and_mixin_calls_are_candidates_but_regular_inheritance_is_inferred() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("view.tsx"),
            r#"class Base { submit(){} }
class Plain extends Base {}
class Mixed extends WithAudit(Base) {}
function onSave(plain:Plain, mixed:Mixed) { plain.submit(); mixed.submit(); }
export function Panel() { return <button onClick={onSave} data-label={onSave} />; }
"#,
        );
        let s = index_typescript_worktree(dir.path(), "jsx").unwrap();
        let has = |from: &str, to: &str, source| {
            s.edges
                .iter()
                .any(|e| e.from_symbol == from && e.to_symbol == to && e.source == source)
        };
        assert!(
            has("Panel", "onSave", EdgeSource::DynamicCandidate),
            "{:?}",
            s.edges
        );
        assert!(has("onSave", "Base.submit", EdgeSource::SyntaxInferred));
        assert!(has("onSave", "Base.submit", EdgeSource::DynamicCandidate));
    }

    #[test]
    fn generic_returns_jsdoc_and_callback_sites_remain_distinct() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("box.ts"),
            "export class Box<T> { get(): T { throw Error(); } }",
        );
        write_file(
            dir.path().join("main.ts"),
            r#"import {Box} from './box';
class Service { pay(){} }
export function go(box: Box<Service>) { box.get().pay(); }
/** @param {Service} srv */
export function documented(srv) { srv.pay(); }
/** @returns {Service} */
function create() { return lookup(); }
export function later() { create().pay(); }
export function schedule() { queueMicrotask(later); setTimeout(later, 2); }
"#,
        );
        let snap = index_typescript_worktree(dir.path(), "ts-types").unwrap();
        for caller in ["go", "documented", "later"] {
            assert!(
                snap.edges.iter().any(|e| e.from_symbol == caller
                    && e.to_symbol == "Service.pay"
                    && e.kind == EdgeKind::Calls),
                "{caller} {:?}",
                snap.edges
            );
        }
        assert!(snap.edges.iter().any(|e| e.from_symbol == "schedule"
            && e.to_symbol == "later"
            && e.source == EdgeSource::DynamicCandidate
            && e.detail.starts_with("ts_callback")));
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
    fn local_and_imported_interfaces_retain_the_implementing_class() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("remote.ts"),
            "export interface Remote { charge(): void }",
        );
        write_file(
            dir.path().join("shop.ts"),
            r#"
            import { Remote as Api } from './remote';
            interface Billing { pay(): void }
            class Card implements Billing, Api {
                pay() {}
                charge() {}
            }
            const makeCard = () => new Card();
            const service = makeCard();
            function submit() { service.pay(); }
        "#,
        );
        let graph = index_typescript_worktree(dir.path(), "wt").unwrap();
        let mut implementations = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::ImplementsTrait)
            .map(|e| (e.from_symbol.as_str(), e.to_symbol.as_str()))
            .collect::<Vec<_>>();
        implementations.sort();
        assert_eq!(implementations, [("Card", "Billing"), ("Card", "Remote")]);
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::Calls
            && e.from_symbol == "submit"
            && e.to_symbol == "Card.pay"));
    }

    #[test]
    fn namespace_literal_brackets_and_bare_functions_do_not_alias_methods() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("payments.ts"),
            "export function collectPayment() {}",
        );
        write_file(
            dir.path().join("client.ts"),
            r#"
            import * as billing from './payments';
            function save() {}
            class Consumer {
                save() {}
                run(key: string) { save(); billing['collectPayment'](); billing[key](); }
            }
        "#,
        );
        let graph = index_typescript_worktree(dir.path(), "wt").unwrap();
        let got: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| (e.from_symbol.as_str(), e.to_symbol.as_str()))
            .collect();
        assert_eq!(
            got,
            [("Consumer.run", "save"), ("Consumer.run", "collectPayment")]
        );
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
