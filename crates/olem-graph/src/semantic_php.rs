use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    SemanticParsedFileCache, StampLookupMode, dedup_edges, dedup_exports, first_line_header,
    get_or_compute_lang_stamps, load_or_parse_sources, make_export_sig,
};

pub const PHP_SEMANTIC_ANALYZER_VERSION: &str = "php-sem-v2";

pub(crate) fn is_php_source(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".php") || lower.ends_with(".phtml")
}

pub(crate) fn is_php_config(rel: &str) -> bool {
    const EXACT: &[&str] = &[
        "composer.json",
        "composer.lock",
        "phpunit.xml",
        "phpunit.xml.dist",
        "phpstan.neon",
        "phpstan.neon.dist",
        "psalm.xml",
        "psalm.xml.dist",
    ];
    EXACT.contains(&rel.rsplit('/').next().unwrap_or(rel))
}

pub fn compute_php_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            PHP_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_php_source,
            is_php_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhpUseKind {
    Type,
    Function,
    Const,
}

#[derive(Debug, Clone, Default)]
struct PhpNamespaceScope {
    namespace: String,
    /// lowercased alias -> normalized FQN (no leading `\`)
    type_uses: HashMap<String, String>,
    func_uses: HashMap<String, String>,
    /// case-sensitive alias -> normalized FQN
    const_uses: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct PhpImportLine {
    kind: PhpUseKind,
    target_fqn: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct PhpMethodInfo {
    name: String,
    qualified_symbol: String,
    line: usize,
    signature: String,
    return_type: Option<String>,
    is_private: bool,
}

#[derive(Debug, Clone)]
struct PhpConstInfo {
    name: String,
    qualified_symbol: String,
    line: usize,
    signature: String,
    is_private: bool,
}

#[derive(Debug, Clone)]
struct PhpTypeInfo {
    file: String,
    scope_idx: usize,
    simple_name: String,
    fqn: String,
    kind: String,
    line: usize,
    signature: String,
    extends: Vec<String>,
    implements: Vec<String>,
    traits: Vec<String>,
    /// property name (without `$`) -> raw type string in `scope_idx`
    properties: HashMap<String, String>,
    methods: Vec<PhpMethodInfo>,
    constants: Vec<PhpConstInfo>,
}

#[derive(Debug, Clone)]
struct PhpFuncInfo {
    file: String,
    scope_idx: usize,
    simple_name: String,
    fqn: String,
    line: usize,
    signature: String,
    return_type: Option<String>,
}

#[derive(Debug, Clone)]
struct PhpTopConstInfo {
    file: String,
    simple_name: String,
    fqn: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
enum PhpReceiverExpr {
    This,
    Var {
        inferred_type: Option<String>,
        inferred_from_prop: Option<String>,
        inferred_from_call: Option<Box<PhpReceiverExpr>>,
    },
    ThisProp(String),
    NewType(String),
    StaticCall {
        scope: String,
        method: String,
    },
    MemberCall {
        object: Box<PhpReceiverExpr>,
        method: String,
    },
    FuncCall(String),
    Unknown,
}

#[derive(Debug, Clone)]
enum PhpCallKind {
    New {
        class_raw: String,
    },
    StaticMethod {
        scope_raw: String,
        method: String,
    },
    MemberMethod {
        receiver: PhpReceiverExpr,
        method: String,
    },
    Function {
        func_raw: String,
    },
    DynamicArrayCallable {
        target_class_raw: String,
        method: String,
    },
}

#[derive(Debug, Clone)]
struct PhpCallSite {
    scope_idx: usize,
    enclosing_type_fqn: Option<String>,
    from_symbol: String,
    line: usize,
    kind: PhpCallKind,
}

#[derive(Debug, Clone)]
struct PhpTypeRefSite {
    scope_idx: usize,
    enclosing_type_fqn: Option<String>,
    from_symbol: String,
    line: usize,
    type_raw: String,
    detail: &'static str,
}

#[derive(Debug, Clone)]
struct PhpConstAccessSite {
    scope_idx: usize,
    enclosing_type_fqn: Option<String>,
    from_symbol: String,
    line: usize,
    scope_raw: String,
    member_name: String,
}

/// Bare/qualified constant read (`LIMIT`, `Cfg\LIMIT`, `\App\LIMIT`) in expression position.
#[derive(Debug, Clone)]
struct PhpConstRefSite {
    scope_idx: usize,
    from_symbol: String,
    line: usize,
    raw: String,
}

#[derive(Debug, Clone)]
struct ParsedPhpFile {
    rel: String,
    scopes: Vec<PhpNamespaceScope>,
    imports: Vec<PhpImportLine>,
    file_includes: Vec<(String, usize)>,
    types: Vec<PhpTypeInfo>,
    functions: Vec<PhpFuncInfo>,
    top_consts: Vec<PhpTopConstInfo>,
    calls: Vec<PhpCallSite>,
    type_refs: Vec<PhpTypeRefSite>,
    const_accesses: Vec<PhpConstAccessSite>,
    const_refs: Vec<PhpConstRefSite>,
}

fn parsed_php_cache() -> &'static SemanticParsedFileCache<ParsedPhpFile> {
    static CACHE: OnceLock<SemanticParsedFileCache<ParsedPhpFile>> = OnceLock::new();
    CACHE.get_or_init(SemanticParsedFileCache::default)
}

fn normalize_fqn(raw: &str) -> String {
    raw.trim().trim_start_matches('\\').to_string()
}

fn join_ns(ns: &str, name: &str) -> String {
    let n = normalize_fqn(name);
    if ns.is_empty() {
        n
    } else if n.is_empty() {
        ns.to_string()
    } else {
        format!("{ns}\\{n}")
    }
}

fn php_simple_name(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches('\\')
        .rsplit('\\')
        .next()
        .unwrap_or("")
}

fn is_php_builtin_type(raw: &str) -> bool {
    let low = raw.trim().trim_start_matches('\\').to_ascii_lowercase();
    matches!(
        low.as_str(),
        "" | "int"
            | "integer"
            | "float"
            | "double"
            | "string"
            | "bool"
            | "boolean"
            | "array"
            | "object"
            | "callable"
            | "iterable"
            | "mixed"
            | "void"
            | "never"
            | "null"
            | "false"
            | "true"
            | "resource"
            | "numeric"
            | "scalar"
            | "class-string"
            | "non-empty-string"
            | "positive-int"
            | "list"
    )
}

/// Extracts named type candidates from a PHP type AST node (`named_type`, `optional_type`,
/// `union_type`, `intersection_type`, `disjunctive_normal_form_type`).
fn extract_php_type_names(node: Node<'_>, source: &str, out: &mut Vec<String>) {
    match node.kind() {
        "named_type" | "name" | "qualified_name" | "relative_name" => {
            let txt = source[node.byte_range()].trim();
            if !txt.is_empty() && !is_php_builtin_type(txt) {
                out.push(txt.to_string());
            }
        }
        "primitive_type" | "bottom_type" => {}
        _ => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                extract_php_type_names(ch, source, out);
            }
        }
    }
}

fn first_php_type_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut names = Vec::new();
    extract_php_type_names(node, source, &mut names);
    names.into_iter().next()
}

fn strip_phpdoc_type_token(tok: &str) -> Option<String> {
    let cleaned = tok
        .trim()
        .trim_start_matches('?')
        .trim_matches(|c| matches!(c, '(' | ')' | ','));
    if cleaned.is_empty() {
        return None;
    }
    for part in cleaned.split(['|', '&']) {
        let p = part.trim().trim_start_matches('?');
        // Skip collection types like `User[]`, `array<int, User>`, `list<User>` as direct receiver types
        if p.ends_with("[]") {
            continue;
        }
        let base = p.split('<').next().unwrap_or(p).trim();
        if !base.is_empty() && !is_php_builtin_type(base) {
            return Some(base.to_string());
        }
    }
    None
}

#[derive(Default)]
struct PhpDocHints {
    var_type: Option<String>,
    named_vars: HashMap<String, String>,
    params: HashMap<String, String>,
    return_type: Option<String>,
}

fn extract_preceding_phpdoc(node: Node<'_>, source: &str) -> PhpDocHints {
    let mut hints = PhpDocHints::default();
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "comment" {
            let txt = source[sib.byte_range()].trim();
            if txt.starts_with("/**") {
                parse_phpdoc_block(txt, &mut hints);
            }
            break;
        }
        if matches!(sib.kind(), "attribute_list" | "attribute_group") {
            prev = sib.prev_sibling();
            continue;
        }
        break;
    }
    hints
}

fn parse_phpdoc_block(doc: &str, hints: &mut PhpDocHints) {
    for raw_line in doc.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches("/**")
            .trim_end_matches("*/")
            .trim_start_matches('*')
            .trim();
        if let Some(rest) = line.strip_prefix("@param")
            && rest.starts_with(char::is_whitespace)
        {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 2
                && let Some(ty) = strip_phpdoc_type_token(toks[0])
            {
                let var = toks[1].trim_start_matches('&').trim_start_matches("...");
                if let Some(name) = var.strip_prefix('$')
                    && !name.is_empty()
                {
                    hints.params.insert(name.to_string(), ty);
                }
            }
        } else if let Some(rest) = line.strip_prefix("@return")
            && rest.starts_with(char::is_whitespace)
        {
            if let Some(tok) = rest.split_whitespace().next()
                && let Some(ty) = strip_phpdoc_type_token(tok)
            {
                hints.return_type = Some(ty);
            }
        } else if let Some(rest) = line.strip_prefix("@var")
            && rest.starts_with(char::is_whitespace)
        {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(&first) = toks.first()
                && let Some(ty) = strip_phpdoc_type_token(first)
            {
                if let Some(var) = toks.get(1).and_then(|v| v.strip_prefix('$'))
                    && !var.is_empty()
                {
                    hints.named_vars.insert(var.to_string(), ty.clone());
                }
                hints.var_type = Some(ty);
            }
        }
    }
}

fn php_node_header(node: Node<'_>, source: &str) -> String {
    let decl_start = node
        .named_child(0)
        .filter(|c| c.kind() == "attribute_list")
        .and_then(|ann| {
            let after = source.get(ann.end_byte()..node.end_byte())?;
            let trimmed = after.trim_start_matches([' ', '\t', '\r', '\n']);
            (!trimmed.is_empty()).then(|| node.end_byte() - trimmed.len())
        })
        .unwrap_or_else(|| node.start_byte());
    // The full declaration header ends where the body starts (or at `;` for abstract/interface
    // members and enum cases), so parameter/return types on continuation lines are included.
    let header_end = node
        .child_by_field_name("body")
        .map_or(node.end_byte(), |b| b.start_byte())
        .max(decl_start);
    let header = source[decl_start..header_end]
        .trim_end()
        .trim_end_matches(';');
    compact_php_signature(header)
}

/// Layout-insensitive signature text: whitespace runs collapse, padding inside `(...)` and
/// before `,` and multi-line trailing commas are dropped, so only real declaration changes alter
/// it. Long headers keep a prefix plus a hash of the whole header because exported signatures
/// are later capped at 180 chars before hashing.
fn compact_php_signature(header: &str) -> String {
    let mut out = String::with_capacity(header.len());
    let mut pending_space = false;
    for ch in header.trim().chars() {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        if ch == ')' && out.ends_with(',') {
            out.pop();
        }
        if pending_space && !out.ends_with('(') && !matches!(ch, ')' | ',') {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch);
    }
    const MAX_INLINE: usize = 170;
    if out.len() <= MAX_INLINE {
        return out;
    }
    let cut = out
        .char_indices()
        .map(|(i, _)| i)
        .take_while(|&i| i <= 150)
        .last()
        .unwrap_or(0);
    let digest = blake3::hash(out.as_bytes()).to_hex();
    format!("{} #{}", &out[..cut], &digest[..12])
}

fn unquote_php_string(node: Node<'_>, source: &str) -> Option<String> {
    let raw = source[node.byte_range()].trim();
    if raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')))
    {
        return Some(raw[1..raw.len() - 1].to_string());
    }
    None
}

/// Extracts a relative file path from `require`/`include` expressions such as:
/// - `'helpers.php'`
/// - `__DIR__ . '/helpers.php'`
/// - `dirname(__DIR__) . '/src/boot.php'`
fn extract_php_include_path(expr: Node<'_>, source: &str) -> Option<String> {
    match expr.kind() {
        "string" | "encapsed_string" => unquote_php_string(expr, source),
        "parenthesized_expression" => expr
            .named_child(0)
            .and_then(|inner| extract_php_include_path(inner, source)),
        "binary_expression" => {
            let op = expr.child_by_field_name("operator")?;
            if source[op.byte_range()].trim() != "." {
                return None;
            }
            let left = expr.child_by_field_name("left")?;
            let right = expr.child_by_field_name("right")?;
            let rhs = extract_php_include_path(right, source)?;
            let ups = php_dir_expr_parent_levels(source[left.byte_range()].trim())?;
            Some(format!(
                "{}{}",
                "../".repeat(ups),
                rhs.trim_start_matches('/')
            ))
        }
        _ => None,
    }
}

/// Number of parent levels above the current file's directory denoted by `__DIR__`,
/// `dirname(__FILE__)`, `dirname(__DIR__)`, or `dirname(__DIR__, N)`.
fn php_dir_expr_parent_levels(expr: &str) -> Option<usize> {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "__DIR__" || compact.eq_ignore_ascii_case("dirname(__FILE__)") {
        return Some(0);
    }
    let inner = compact
        .strip_prefix("dirname(")
        .or_else(|| compact.strip_prefix("\\dirname("))?
        .strip_suffix(')')?;
    match inner.split_once(',') {
        None if inner == "__DIR__" => Some(1),
        Some(("__DIR__", n)) => n.parse::<usize>().ok().filter(|&n| (1..=16).contains(&n)),
        _ => None,
    }
}

fn has_private_modifier(node: Node<'_>, source: &str) -> bool {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if ch.kind() == "visibility_modifier" && source[ch.byte_range()].trim() == "private" {
            return true;
        }
    }
    false
}

fn parse_namespace_use_decl(
    node: Node<'_>,
    source: &str,
    scope: &mut PhpNamespaceScope,
    imports: &mut Vec<PhpImportLine>,
) {
    let outer_kind = node
        .child_by_field_name("type")
        .map(|t| match source[t.byte_range()].trim() {
            "function" => PhpUseKind::Function,
            "const" => PhpUseKind::Const,
            _ => PhpUseKind::Type,
        })
        .unwrap_or(PhpUseKind::Type);

    let mut prefix = String::new();
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if ch.kind() == "namespace_name" {
            prefix = normalize_fqn(&source[ch.byte_range()]);
            break;
        }
    }

    let mut record_clause = |clause: Node<'_>, pfx: &str| {
        let clause_kind = clause
            .child_by_field_name("type")
            .map(|t| match source[t.byte_range()].trim() {
                "function" => PhpUseKind::Function,
                "const" => PhpUseKind::Const,
                _ => PhpUseKind::Type,
            })
            .unwrap_or(outer_kind);
        let mut target = None;
        let mut cc = clause.walk();
        for ch in clause.named_children(&mut cc) {
            if matches!(ch.kind(), "qualified_name" | "name") {
                target = Some(normalize_fqn(&source[ch.byte_range()]));
                break;
            }
        }
        let Some(raw_target) = target else {
            return;
        };
        let fqn = if pfx.is_empty() {
            raw_target
        } else {
            format!("{pfx}\\{raw_target}")
        };
        let alias = clause
            .child_by_field_name("alias")
            .map(|a| source[a.byte_range()].trim().to_string())
            .unwrap_or_else(|| php_simple_name(&fqn).to_string());
        if alias.is_empty() || fqn.is_empty() {
            return;
        }
        match clause_kind {
            PhpUseKind::Type => {
                scope
                    .type_uses
                    .insert(alias.to_ascii_lowercase(), fqn.clone());
            }
            PhpUseKind::Function => {
                scope
                    .func_uses
                    .insert(alias.to_ascii_lowercase(), fqn.clone());
            }
            PhpUseKind::Const => {
                scope.const_uses.insert(alias, fqn.clone());
            }
        }
        imports.push(PhpImportLine {
            kind: clause_kind,
            target_fqn: fqn,
            line: clause.start_position().row + 1,
        });
    };

    if let Some(group) = node.child_by_field_name("body") {
        let mut gc = group.walk();
        for ch in group.named_children(&mut gc) {
            if ch.kind() == "namespace_use_clause" {
                record_clause(ch, &prefix);
            }
        }
    } else {
        let mut nc = node.walk();
        for ch in node.named_children(&mut nc) {
            if ch.kind() == "namespace_use_clause" {
                record_clause(ch, "");
            }
        }
    }
}

#[derive(Clone, Default)]
struct LocalVarBinding {
    direct_type: Option<String>,
    from_prop: Option<String>,
    from_call: Option<PhpReceiverExpr>,
}

struct PhpFileParser<'a> {
    rel: &'a str,
    source: &'a str,
    scopes: Vec<PhpNamespaceScope>,
    imports: Vec<PhpImportLine>,
    file_includes: Vec<(String, usize)>,
    types: Vec<PhpTypeInfo>,
    functions: Vec<PhpFuncInfo>,
    top_consts: Vec<PhpTopConstInfo>,
    calls: Vec<PhpCallSite>,
    type_refs: Vec<PhpTypeRefSite>,
    const_accesses: Vec<PhpConstAccessSite>,
    const_refs: Vec<PhpConstRefSite>,
}

impl<'a> PhpFileParser<'a> {
    fn new(rel: &'a str, source: &'a str) -> Self {
        Self {
            rel,
            source,
            scopes: vec![PhpNamespaceScope::default()],
            imports: Vec::new(),
            file_includes: Vec::new(),
            types: Vec::new(),
            functions: Vec::new(),
            top_consts: Vec::new(),
            calls: Vec::new(),
            type_refs: Vec::new(),
            const_accesses: Vec::new(),
            const_refs: Vec::new(),
        }
    }

    fn parse(mut self, root: Node<'_>) -> ParsedPhpFile {
        let mut cur_scope = 0usize;
        let mut top_locals: HashMap<String, LocalVarBinding> = HashMap::new();
        let mut c = root.walk();
        for child in root.named_children(&mut c) {
            match child.kind() {
                "namespace_definition" => {
                    let ns = child
                        .child_by_field_name("name")
                        .map(|n| normalize_fqn(&self.source[n.byte_range()]))
                        .unwrap_or_default();
                    let new_scope = self.scopes.len();
                    self.scopes.push(PhpNamespaceScope {
                        namespace: ns,
                        ..Default::default()
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        let mut ns_locals = HashMap::new();
                        let mut bc = body.walk();
                        for stmt in body.named_children(&mut bc) {
                            self.visit_top_level_stmt(stmt, new_scope, &mut ns_locals);
                        }
                    } else {
                        cur_scope = new_scope;
                        top_locals.clear();
                    }
                }
                _ => {
                    self.visit_top_level_stmt(child, cur_scope, &mut top_locals);
                }
            }
        }
        ParsedPhpFile {
            rel: self.rel.to_string(),
            scopes: self.scopes,
            imports: self.imports,
            file_includes: self.file_includes,
            types: self.types,
            functions: self.functions,
            top_consts: self.top_consts,
            calls: self.calls,
            type_refs: self.type_refs,
            const_accesses: self.const_accesses,
            const_refs: self.const_refs,
        }
    }

    fn visit_top_level_stmt(
        &mut self,
        node: Node<'_>,
        scope_idx: usize,
        top_locals: &mut HashMap<String, LocalVarBinding>,
    ) {
        match node.kind() {
            "namespace_use_declaration" => {
                parse_namespace_use_decl(
                    node,
                    self.source,
                    &mut self.scopes[scope_idx],
                    &mut self.imports,
                );
            }
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => {
                self.parse_type_decl(node, scope_idx);
            }
            "function_definition" => {
                self.parse_function_decl(node, scope_idx);
            }
            "const_declaration" => {
                let ns = self.scopes[scope_idx].namespace.clone();
                let mut c = node.walk();
                for el in node
                    .named_children(&mut c)
                    .filter(|ch| ch.kind() == "const_element")
                {
                    let mut ec = el.walk();
                    if let Some(name_node) = el.named_children(&mut ec).find(|n| n.kind() == "name")
                    {
                        let name = self.source[name_node.byte_range()].trim().to_string();
                        if !name.is_empty() {
                            self.top_consts.push(PhpTopConstInfo {
                                file: self.rel.to_string(),
                                fqn: join_ns(&ns, &name),
                                simple_name: name,
                                line: el.start_position().row + 1,
                                signature: php_node_header(node, self.source),
                            });
                        }
                    }
                }
            }
            _ => {
                self.walk_expr_or_stmt(node, scope_idx, None, "<file>", top_locals);
            }
        }
    }

    fn collect_attributes(
        &mut self,
        node: Node<'_>,
        scope_idx: usize,
        enclosing_type_fqn: Option<&str>,
        from_symbol: &str,
    ) {
        let Some(attr_list) = node.child_by_field_name("attributes") else {
            return;
        };
        let mut c1 = attr_list.walk();
        for group in attr_list
            .named_children(&mut c1)
            .filter(|n| n.kind() == "attribute_group")
        {
            let mut c2 = group.walk();
            for attr in group
                .named_children(&mut c2)
                .filter(|n| n.kind() == "attribute")
            {
                let mut c3 = attr.walk();
                if let Some(name_node) = attr
                    .named_children(&mut c3)
                    .find(|n| matches!(n.kind(), "name" | "qualified_name" | "relative_name"))
                {
                    let raw = self.source[name_node.byte_range()].trim().to_string();
                    if !raw.is_empty() {
                        let line = attr.start_position().row + 1;
                        self.type_refs.push(PhpTypeRefSite {
                            scope_idx,
                            enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                            from_symbol: from_symbol.to_string(),
                            line,
                            type_raw: raw.clone(),
                            detail: "php_attribute",
                        });
                        if attr.child_by_field_name("parameters").is_some() {
                            self.calls.push(PhpCallSite {
                                scope_idx,
                                enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                                from_symbol: from_symbol.to_string(),
                                line,
                                kind: PhpCallKind::New { class_raw: raw },
                            });
                        }
                    }
                }
            }
        }
    }

    fn parse_type_decl(&mut self, node: Node<'_>, scope_idx: usize) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let simple_name = self.source[name_node.byte_range()].trim().to_string();
        if simple_name.is_empty() {
            return;
        }
        let kind = match node.kind() {
            "interface_declaration" => "interface",
            "trait_declaration" => "trait",
            "enum_declaration" => "enum",
            _ => "class",
        }
        .to_string();
        let ns = self.scopes[scope_idx].namespace.clone();
        let fqn = join_ns(&ns, &simple_name);
        let line = node.start_position().row + 1;
        let signature = php_node_header(node, self.source);

        self.collect_attributes(node, scope_idx, Some(&fqn), &simple_name);

        let mut extends = Vec::new();
        let mut implements = Vec::new();
        let mut traits = Vec::new();
        let mut properties: HashMap<String, String> = HashMap::new();
        let mut methods = Vec::new();
        let mut constants = Vec::new();

        let mut hc = node.walk();
        for ch in node.named_children(&mut hc) {
            match ch.kind() {
                "base_clause" => {
                    let mut bc = ch.walk();
                    for item in ch.named_children(&mut bc) {
                        if matches!(item.kind(), "name" | "qualified_name" | "relative_name") {
                            let raw = self.source[item.byte_range()].trim().to_string();
                            if !raw.is_empty() {
                                extends.push(raw);
                            }
                        }
                    }
                }
                "class_interface_clause" => {
                    let mut ic = ch.walk();
                    for item in ch.named_children(&mut ic) {
                        if matches!(item.kind(), "name" | "qualified_name" | "relative_name") {
                            let raw = self.source[item.byte_range()].trim().to_string();
                            if !raw.is_empty() {
                                implements.push(raw);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Pass 1 over body: collect traits, properties (including constructor promotion),
        // constants, enum cases, and method signatures before walking method bodies so
        // `$this->prop->method()` resolves regardless of declaration order.
        let body_opt = node.child_by_field_name("body");
        let mut method_nodes: Vec<(Node<'_>, String, PhpDocHints)> = Vec::new();
        if let Some(body) = body_opt {
            let mut bc = body.walk();
            for member in body.named_children(&mut bc) {
                match member.kind() {
                    "use_declaration" => {
                        let mut uc = member.walk();
                        for ch in member.named_children(&mut uc) {
                            if matches!(ch.kind(), "name" | "qualified_name" | "relative_name") {
                                let raw = self.source[ch.byte_range()].trim().to_string();
                                if !raw.is_empty() {
                                    traits.push(raw);
                                }
                            }
                        }
                    }
                    "property_declaration" => {
                        let doc = extract_preceding_phpdoc(member, self.source);
                        let native_ty = member
                            .child_by_field_name("type")
                            .and_then(|t| first_php_type_name(t, self.source));
                        let mut all_ty_refs = Vec::new();
                        if let Some(tn) = member.child_by_field_name("type") {
                            extract_php_type_names(tn, self.source, &mut all_ty_refs);
                        }
                        let mut pc = member.walk();
                        for el in member
                            .named_children(&mut pc)
                            .filter(|n| n.kind() == "property_element")
                        {
                            if let Some(vn) = el.child_by_field_name("name") {
                                let pname = self.source[vn.byte_range()]
                                    .trim()
                                    .trim_start_matches('$')
                                    .to_string();
                                if !pname.is_empty() {
                                    let chosen_ty = native_ty
                                        .clone()
                                        .or_else(|| doc.named_vars.get(&pname).cloned())
                                        .or_else(|| doc.var_type.clone());
                                    if let Some(ty) = chosen_ty {
                                        properties.insert(pname.clone(), ty);
                                    }
                                    for tr in &all_ty_refs {
                                        self.type_refs.push(PhpTypeRefSite {
                                            scope_idx,
                                            enclosing_type_fqn: Some(fqn.clone()),
                                            from_symbol: format!("{simple_name}::{pname}"),
                                            line: el.start_position().row + 1,
                                            type_raw: tr.clone(),
                                            detail: "php_prop_type",
                                        });
                                    }
                                }
                            }
                        }
                    }
                    "const_declaration" => {
                        let is_priv = has_private_modifier(member, self.source);
                        let mut cc = member.walk();
                        for el in member
                            .named_children(&mut cc)
                            .filter(|n| n.kind() == "const_element")
                        {
                            let mut ec = el.walk();
                            if let Some(nn) =
                                el.named_children(&mut ec).find(|n| n.kind() == "name")
                            {
                                let cname = self.source[nn.byte_range()].trim().to_string();
                                if !cname.is_empty() {
                                    constants.push(PhpConstInfo {
                                        qualified_symbol: format!("{simple_name}::{cname}"),
                                        name: cname,
                                        line: el.start_position().row + 1,
                                        signature: php_node_header(member, self.source),
                                        is_private: is_priv,
                                    });
                                }
                            }
                        }
                    }
                    "enum_case" => {
                        if let Some(nn) = member.child_by_field_name("name") {
                            let cname = self.source[nn.byte_range()].trim().to_string();
                            if !cname.is_empty() {
                                constants.push(PhpConstInfo {
                                    qualified_symbol: format!("{simple_name}::{cname}"),
                                    name: cname,
                                    line: member.start_position().row + 1,
                                    signature: php_node_header(member, self.source),
                                    is_private: false,
                                });
                            }
                        }
                    }
                    "method_declaration" => {
                        if let Some(mn) = member.child_by_field_name("name") {
                            let mname = self.source[mn.byte_range()].trim().to_string();
                            if !mname.is_empty() {
                                let qsym = format!("{simple_name}::{mname}");
                                let doc = extract_preceding_phpdoc(member, self.source);
                                let ret_ty = member
                                    .child_by_field_name("return_type")
                                    .and_then(|rt| first_php_type_name(rt, self.source))
                                    .or_else(|| doc.return_type.clone());
                                if let Some(rt) = member.child_by_field_name("return_type") {
                                    let mut rtypes = Vec::new();
                                    extract_php_type_names(rt, self.source, &mut rtypes);
                                    for tr in rtypes {
                                        self.type_refs.push(PhpTypeRefSite {
                                            scope_idx,
                                            enclosing_type_fqn: Some(fqn.clone()),
                                            from_symbol: qsym.clone(),
                                            line: member.start_position().row + 1,
                                            type_raw: tr,
                                            detail: "php_return_type",
                                        });
                                    }
                                }
                                // PHP 8 constructor property promotion (`public readonly UserRepo $repo`)
                                if let Some(params) = member.child_by_field_name("parameters") {
                                    let mut pc = params.walk();
                                    for p in params.named_children(&mut pc) {
                                        if p.kind() == "property_promotion_parameter"
                                            && let Some(vn) = p.child_by_field_name("name")
                                        {
                                            let pname = self.source[vn.byte_range()]
                                                .trim()
                                                .trim_start_matches('&')
                                                .trim_start_matches('$')
                                                .to_string();
                                            let pty = p
                                                .child_by_field_name("type")
                                                .and_then(|t| first_php_type_name(t, self.source))
                                                .or_else(|| doc.params.get(&pname).cloned());
                                            if !pname.is_empty()
                                                && let Some(ty) = pty
                                            {
                                                properties.insert(pname, ty);
                                            }
                                        }
                                    }
                                }
                                self.collect_attributes(member, scope_idx, Some(&fqn), &qsym);
                                methods.push(PhpMethodInfo {
                                    name: mname,
                                    qualified_symbol: qsym.clone(),
                                    line: member.start_position().row + 1,
                                    signature: php_node_header(member, self.source),
                                    return_type: ret_ty,
                                    is_private: has_private_modifier(member, self.source),
                                });
                                method_nodes.push((member, qsym, doc));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        // Pass 2: walk method parameters & bodies with local type tracking.
        for (mnode, qsym, doc) in method_nodes {
            let mut locals: HashMap<String, LocalVarBinding> = HashMap::new();
            self.extract_callable_params(mnode, &doc, scope_idx, Some(&fqn), &qsym, &mut locals);
            if let Some(mbody) = mnode.child_by_field_name("body") {
                self.walk_expr_or_stmt(mbody, scope_idx, Some(&fqn), &qsym, &mut locals);
            }
        }

        self.types.push(PhpTypeInfo {
            file: self.rel.to_string(),
            scope_idx,
            simple_name,
            fqn,
            kind,
            line,
            signature,
            extends,
            implements,
            traits,
            properties,
            methods,
            constants,
        });
    }

    fn parse_function_decl(&mut self, node: Node<'_>, scope_idx: usize) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let simple_name = self.source[name_node.byte_range()].trim().to_string();
        if simple_name.is_empty() {
            return;
        }
        let ns = self.scopes[scope_idx].namespace.clone();
        let fqn = join_ns(&ns, &simple_name);
        let line = node.start_position().row + 1;
        let doc = extract_preceding_phpdoc(node, self.source);
        let ret_ty = node
            .child_by_field_name("return_type")
            .and_then(|rt| first_php_type_name(rt, self.source))
            .or_else(|| doc.return_type.clone());
        if let Some(rt) = node.child_by_field_name("return_type") {
            let mut rtypes = Vec::new();
            extract_php_type_names(rt, self.source, &mut rtypes);
            for tr in rtypes {
                self.type_refs.push(PhpTypeRefSite {
                    scope_idx,
                    enclosing_type_fqn: None,
                    from_symbol: simple_name.clone(),
                    line,
                    type_raw: tr,
                    detail: "php_return_type",
                });
            }
        }
        self.collect_attributes(node, scope_idx, None, &simple_name);

        let mut locals = HashMap::new();
        self.extract_callable_params(node, &doc, scope_idx, None, &simple_name, &mut locals);
        if let Some(body) = node.child_by_field_name("body") {
            self.walk_expr_or_stmt(body, scope_idx, None, &simple_name, &mut locals);
        }

        self.functions.push(PhpFuncInfo {
            file: self.rel.to_string(),
            scope_idx,
            simple_name,
            fqn,
            line,
            signature: php_node_header(node, self.source),
            return_type: ret_ty,
        });
    }

    fn extract_callable_params(
        &mut self,
        callable: Node<'_>,
        doc: &PhpDocHints,
        scope_idx: usize,
        enclosing_type_fqn: Option<&str>,
        from_symbol: &str,
        locals: &mut HashMap<String, LocalVarBinding>,
    ) {
        let Some(params) = callable.child_by_field_name("parameters") else {
            return;
        };
        let mut c = params.walk();
        for p in params.named_children(&mut c) {
            if !matches!(
                p.kind(),
                "simple_parameter" | "property_promotion_parameter" | "variadic_parameter"
            ) {
                continue;
            }
            let pname = p.child_by_field_name("name").map(|n| {
                self.source[n.byte_range()]
                    .trim()
                    .trim_start_matches('&')
                    .trim_start_matches('$')
                    .to_string()
            });
            let mut native_refs = Vec::new();
            if let Some(tn) = p.child_by_field_name("type") {
                extract_php_type_names(tn, self.source, &mut native_refs);
                for tr in &native_refs {
                    self.type_refs.push(PhpTypeRefSite {
                        scope_idx,
                        enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                        from_symbol: from_symbol.to_string(),
                        line: p.start_position().row + 1,
                        type_raw: tr.clone(),
                        detail: "php_param_type",
                    });
                }
            }
            if let Some(name) = pname
                && !name.is_empty()
            {
                let ty = native_refs
                    .into_iter()
                    .next()
                    .or_else(|| doc.params.get(&name).cloned());
                if let Some(t) = ty {
                    locals.insert(
                        name,
                        LocalVarBinding {
                            direct_type: Some(t),
                            ..Default::default()
                        },
                    );
                }
            }
        }
    }

    fn expr_to_receiver(
        &self,
        expr: Node<'_>,
        locals: &HashMap<String, LocalVarBinding>,
    ) -> PhpReceiverExpr {
        match expr.kind() {
            "parenthesized_expression" => expr
                .named_child(0)
                .map(|inner| self.expr_to_receiver(inner, locals))
                .unwrap_or(PhpReceiverExpr::Unknown),
            "variable_name" => {
                let name = self.source[expr.byte_range()]
                    .trim()
                    .trim_start_matches('$');
                if name == "this" {
                    PhpReceiverExpr::This
                } else {
                    let b = locals.get(name);
                    PhpReceiverExpr::Var {
                        inferred_type: b.and_then(|x| x.direct_type.clone()),
                        inferred_from_prop: b.and_then(|x| x.from_prop.clone()),
                        inferred_from_call: b.and_then(|x| x.from_call.clone().map(Box::new)),
                    }
                }
            }
            "member_access_expression" | "nullsafe_member_access_expression" => {
                if let (Some(obj), Some(prop)) = (
                    expr.child_by_field_name("object"),
                    expr.child_by_field_name("name"),
                ) && obj.kind() == "variable_name"
                    && self.source[obj.byte_range()].trim() == "$this"
                    && prop.kind() == "name"
                {
                    let pname = self.source[prop.byte_range()].trim().to_string();
                    if !pname.is_empty() {
                        return PhpReceiverExpr::ThisProp(pname);
                    }
                }
                PhpReceiverExpr::Unknown
            }
            "object_creation_expression" => self
                .extract_new_class_name(expr)
                .map(PhpReceiverExpr::NewType)
                .unwrap_or(PhpReceiverExpr::Unknown),
            "scoped_call_expression" => {
                let scope = expr
                    .child_by_field_name("scope")
                    .map(|s| self.source[s.byte_range()].trim().to_string());
                let method = expr
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")
                    .map(|n| self.source[n.byte_range()].trim().to_string());
                match (scope, method) {
                    (Some(s), Some(m)) if !s.is_empty() && !m.is_empty() => {
                        PhpReceiverExpr::StaticCall {
                            scope: s,
                            method: m,
                        }
                    }
                    _ => PhpReceiverExpr::Unknown,
                }
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                let obj = expr
                    .child_by_field_name("object")
                    .map(|o| self.expr_to_receiver(o, locals));
                let method = expr
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")
                    .map(|n| self.source[n.byte_range()].trim().to_string());
                match (obj, method) {
                    (Some(o), Some(m))
                        if !matches!(o, PhpReceiverExpr::Unknown) && !m.is_empty() =>
                    {
                        PhpReceiverExpr::MemberCall {
                            object: Box::new(o),
                            method: m,
                        }
                    }
                    _ => PhpReceiverExpr::Unknown,
                }
            }
            "function_call_expression" => {
                if let Some(f) = expr.child_by_field_name("function")
                    && matches!(f.kind(), "name" | "qualified_name" | "relative_name")
                {
                    let raw = self.source[f.byte_range()].trim().to_string();
                    if !raw.is_empty() {
                        return PhpReceiverExpr::FuncCall(raw);
                    }
                }
                PhpReceiverExpr::Unknown
            }
            _ => PhpReceiverExpr::Unknown,
        }
    }

    fn extract_new_class_name(&self, node: Node<'_>) -> Option<String> {
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            if matches!(ch.kind(), "name" | "qualified_name" | "relative_name") {
                let raw = self.source[ch.byte_range()].trim();
                if !raw.is_empty() {
                    return Some(raw.to_string());
                }
            }
        }
        None
    }

    fn infer_binding_from_rhs(
        &self,
        rhs: Node<'_>,
        locals: &HashMap<String, LocalVarBinding>,
    ) -> Option<LocalVarBinding> {
        match self.expr_to_receiver(rhs, locals) {
            PhpReceiverExpr::NewType(t) => Some(LocalVarBinding {
                direct_type: Some(t),
                ..Default::default()
            }),
            PhpReceiverExpr::ThisProp(p) => Some(LocalVarBinding {
                from_prop: Some(p),
                ..Default::default()
            }),
            recv @ (PhpReceiverExpr::StaticCall { .. }
            | PhpReceiverExpr::MemberCall { .. }
            | PhpReceiverExpr::FuncCall(_)) => Some(LocalVarBinding {
                from_call: Some(recv),
                ..Default::default()
            }),
            PhpReceiverExpr::Var {
                inferred_type,
                inferred_from_prop,
                inferred_from_call,
                ..
            } if inferred_type.is_some()
                || inferred_from_prop.is_some()
                || inferred_from_call.is_some() =>
            {
                Some(LocalVarBinding {
                    direct_type: inferred_type,
                    from_prop: inferred_from_prop,
                    from_call: inferred_from_call.map(|b| *b),
                })
            }
            _ => None,
        }
    }

    fn record_array_callable(
        &mut self,
        node: Node<'_>,
        scope_idx: usize,
        enclosing_type_fqn: Option<&str>,
        from_symbol: &str,
        locals: &HashMap<String, LocalVarBinding>,
    ) {
        if node.kind() != "array_creation_expression" {
            return;
        }
        let mut c = node.walk();
        let elems: Vec<Node<'_>> = node
            .named_children(&mut c)
            .filter(|n| n.kind() == "array_element_initializer")
            .collect();
        if elems.len() != 2 {
            return;
        }
        let Some(first) = elems[0].named_child(0) else {
            return;
        };
        let Some(second) = elems[1].named_child(0) else {
            return;
        };
        let Some(method_name) = unquote_php_string(second, self.source) else {
            return;
        };
        if method_name.is_empty()
            || !method_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return;
        }
        let target_cls = if first.kind() == "class_constant_access_expression" {
            let mut fc = first.walk();
            let children: Vec<Node<'_>> = first.named_children(&mut fc).collect();
            if children.len() >= 2
                && self.source[children[1].byte_range()]
                    .trim()
                    .eq_ignore_ascii_case("class")
            {
                Some(self.source[children[0].byte_range()].trim().to_string())
            } else {
                None
            }
        } else if first.kind() == "variable_name" {
            let v = self.source[first.byte_range()]
                .trim()
                .trim_start_matches('$');
            if v == "this" {
                Some("self".to_string())
            } else {
                locals.get(v).and_then(|b| b.direct_type.clone())
            }
        } else {
            None
        };
        if let Some(cls) = target_cls
            && !cls.is_empty()
        {
            self.calls.push(PhpCallSite {
                scope_idx,
                enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                from_symbol: from_symbol.to_string(),
                line: node.start_position().row + 1,
                kind: PhpCallKind::DynamicArrayCallable {
                    target_class_raw: cls,
                    method: method_name,
                },
            });
        }
    }

    fn forget_bound_variables(
        &self,
        node: Node<'_>,
        locals: &mut HashMap<String, LocalVarBinding>,
    ) {
        if node.kind() == "variable_name" {
            let name = self.source[node.byte_range()]
                .trim()
                .trim_start_matches('$');
            locals.remove(name);
            return;
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            self.forget_bound_variables(ch, locals);
        }
    }

    fn walk_expr_or_stmt(
        &mut self,
        node: Node<'_>,
        scope_idx: usize,
        enclosing_type_fqn: Option<&str>,
        from_symbol: &str,
        locals: &mut HashMap<String, LocalVarBinding>,
    ) {
        match node.kind() {
            "require_expression"
            | "require_once_expression"
            | "include_expression"
            | "include_once_expression" => {
                if let Some(arg) = node.named_child(0)
                    && let Some(path) = extract_php_include_path(arg, self.source)
                {
                    self.file_includes
                        .push((path, node.start_position().row + 1));
                }
            }
            "expression_statement" => {
                // Capture `/** @var Foo $x */` right above `$x = ...;`
                let doc = extract_preceding_phpdoc(node, self.source);
                for (v, ty) in doc.named_vars {
                    locals.insert(
                        v,
                        LocalVarBinding {
                            direct_type: Some(ty),
                            ..Default::default()
                        },
                    );
                }
            }
            "assignment_expression" | "reference_assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    self.walk_expr_or_stmt(
                        right,
                        scope_idx,
                        enclosing_type_fqn,
                        from_symbol,
                        locals,
                    );
                    if left.kind() == "variable_name" {
                        let vname = self.source[left.byte_range()]
                            .trim()
                            .trim_start_matches('$')
                            .to_string();
                        if !vname.is_empty() && vname != "this" {
                            // An uninferable RHS must drop the stale binding: after
                            // `$x = new A; $x = $unknown;` calls on `$x` are no longer `A::*`.
                            match self.infer_binding_from_rhs(right, locals) {
                                Some(binding) => locals.insert(vname, binding),
                                None => locals.remove(&vname),
                            };
                        }
                    } else {
                        // Destructuring (`[$a, $b] = ...` / `list($a) = ...`) rebinds every
                        // target to an unknown type.
                        if left.kind() == "list_literal" {
                            self.forget_bound_variables(left, locals);
                        }
                        self.walk_expr_or_stmt(
                            left,
                            scope_idx,
                            enclosing_type_fqn,
                            from_symbol,
                            locals,
                        );
                    }
                    return;
                }
            }
            "foreach_statement" => {
                // Loop key/value variables are rebound each iteration (element type unknown).
                let body_id = node.child_by_field_name("body").map(|b| b.id());
                let mut fc = node.walk();
                for (i, ch) in node.named_children(&mut fc).enumerate() {
                    if i > 0 && Some(ch.id()) != body_id {
                        self.forget_bound_variables(ch, locals);
                    }
                }
            }
            "name" | "qualified_name" => {
                if is_php_const_ref_context(node) {
                    let raw = self.source[node.byte_range()].trim().to_string();
                    if !raw.is_empty() {
                        self.const_refs.push(PhpConstRefSite {
                            scope_idx,
                            from_symbol: from_symbol.to_string(),
                            line: node.start_position().row + 1,
                            raw,
                        });
                    }
                }
                return;
            }
            "catch_clause" => {
                let mut catch_types = Vec::new();
                if let Some(tl) = node.child_by_field_name("type") {
                    extract_php_type_names(tl, self.source, &mut catch_types);
                    for tr in &catch_types {
                        self.type_refs.push(PhpTypeRefSite {
                            scope_idx,
                            enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                            from_symbol: from_symbol.to_string(),
                            line: node.start_position().row + 1,
                            type_raw: tr.clone(),
                            detail: "php_catch_type",
                        });
                    }
                }
                let mut inner_locals = locals.clone();
                if let Some(vn) = node.child_by_field_name("name")
                    && let Some(first_ty) = catch_types.into_iter().next()
                {
                    let name = self.source[vn.byte_range()]
                        .trim()
                        .trim_start_matches('$')
                        .to_string();
                    if !name.is_empty() {
                        inner_locals.insert(
                            name,
                            LocalVarBinding {
                                direct_type: Some(first_ty),
                                ..Default::default()
                            },
                        );
                    }
                }
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_expr_or_stmt(
                        body,
                        scope_idx,
                        enclosing_type_fqn,
                        from_symbol,
                        &mut inner_locals,
                    );
                }
                return;
            }
            "binary_expression" => {
                if let Some(op) = node.child_by_field_name("operator")
                    && self.source[op.byte_range()]
                        .trim()
                        .eq_ignore_ascii_case("instanceof")
                    && let Some(rhs) = node.child_by_field_name("right")
                    && matches!(rhs.kind(), "name" | "qualified_name" | "relative_name")
                {
                    let raw = self.source[rhs.byte_range()].trim().to_string();
                    if !raw.is_empty() {
                        self.type_refs.push(PhpTypeRefSite {
                            scope_idx,
                            enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                            from_symbol: from_symbol.to_string(),
                            line: node.start_position().row + 1,
                            type_raw: raw,
                            detail: "php_instanceof",
                        });
                    }
                }
            }
            "object_creation_expression" => {
                if let Some(cls) = self.extract_new_class_name(node) {
                    self.calls.push(PhpCallSite {
                        scope_idx,
                        enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                        from_symbol: from_symbol.to_string(),
                        line: node.start_position().row + 1,
                        kind: PhpCallKind::New { class_raw: cls },
                    });
                }
            }
            "scoped_call_expression" => {
                if let (Some(sc), Some(mn)) = (
                    node.child_by_field_name("scope"),
                    node.child_by_field_name("name"),
                ) && mn.kind() == "name"
                {
                    let scope_raw = self.source[sc.byte_range()].trim().to_string();
                    let method = self.source[mn.byte_range()].trim().to_string();
                    if !scope_raw.is_empty() && !method.is_empty() {
                        self.calls.push(PhpCallSite {
                            scope_idx,
                            enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                            from_symbol: from_symbol.to_string(),
                            line: node.start_position().row + 1,
                            kind: PhpCallKind::StaticMethod { scope_raw, method },
                        });
                    }
                }
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                if let (Some(obj), Some(mn)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("name"),
                ) && mn.kind() == "name"
                {
                    let method = self.source[mn.byte_range()].trim().to_string();
                    if !method.is_empty() {
                        let receiver = self.expr_to_receiver(obj, locals);
                        self.calls.push(PhpCallSite {
                            scope_idx,
                            enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                            from_symbol: from_symbol.to_string(),
                            line: node.start_position().row + 1,
                            kind: PhpCallKind::MemberMethod { receiver, method },
                        });
                    }
                }
            }
            "function_call_expression" => {
                if let Some(fn_node) = node.child_by_field_name("function")
                    && matches!(fn_node.kind(), "name" | "qualified_name" | "relative_name")
                {
                    let func_raw = self.source[fn_node.byte_range()].trim().to_string();
                    if !func_raw.is_empty() {
                        // Top-level `define('CONST_NAME', ...)`
                        if func_raw.eq_ignore_ascii_case("define")
                            && enclosing_type_fqn.is_none()
                            && from_symbol == "<file>"
                            && let Some(args) = node.child_by_field_name("arguments")
                            && let Some(first_arg) = args.named_child(0)
                            && let Some(expr) = first_arg.named_child(0)
                            && let Some(cname) = unquote_php_string(expr, self.source)
                            && !cname.is_empty()
                        {
                            let cname_norm = normalize_fqn(&cname);
                            self.top_consts.push(PhpTopConstInfo {
                                file: self.rel.to_string(),
                                simple_name: php_simple_name(&cname_norm).to_string(),
                                fqn: cname_norm,
                                line: node.start_position().row + 1,
                                signature: first_line_header(node, self.source),
                            });
                        } else {
                            self.calls.push(PhpCallSite {
                                scope_idx,
                                enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                                from_symbol: from_symbol.to_string(),
                                line: node.start_position().row + 1,
                                kind: PhpCallKind::Function { func_raw },
                            });
                        }
                    }
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut ac = args.walk();
                    for arg in args.named_children(&mut ac) {
                        if let Some(inner) = arg.named_child(0)
                            && inner.kind() == "array_creation_expression"
                        {
                            self.record_array_callable(
                                inner,
                                scope_idx,
                                enclosing_type_fqn,
                                from_symbol,
                                locals,
                            );
                        }
                    }
                }
            }
            "class_constant_access_expression" => {
                let mut cc = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cc).collect();
                if children.len() >= 2
                    && matches!(
                        children[0].kind(),
                        "name" | "qualified_name" | "relative_name" | "relative_scope"
                    )
                    && children[1].kind() == "name"
                {
                    let scope_raw = self.source[children[0].byte_range()].trim().to_string();
                    let member_name = self.source[children[1].byte_range()].trim().to_string();
                    if !scope_raw.is_empty() && !member_name.is_empty() {
                        if member_name.eq_ignore_ascii_case("class") {
                            self.type_refs.push(PhpTypeRefSite {
                                scope_idx,
                                enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                                from_symbol: from_symbol.to_string(),
                                line: node.start_position().row + 1,
                                type_raw: scope_raw,
                                detail: "php_class_literal",
                            });
                        } else {
                            self.const_accesses.push(PhpConstAccessSite {
                                scope_idx,
                                enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                                from_symbol: from_symbol.to_string(),
                                line: node.start_position().row + 1,
                                scope_raw,
                                member_name,
                            });
                        }
                    }
                }
            }
            "scoped_property_access_expression" => {
                if let (Some(sc), Some(vn)) = (
                    node.child_by_field_name("scope"),
                    node.child_by_field_name("name"),
                ) && matches!(
                    sc.kind(),
                    "name" | "qualified_name" | "relative_name" | "relative_scope"
                ) {
                    let scope_raw = self.source[sc.byte_range()].trim().to_string();
                    let prop = self.source[vn.byte_range()]
                        .trim()
                        .trim_start_matches('$')
                        .to_string();
                    if !scope_raw.is_empty() && !prop.is_empty() {
                        self.const_accesses.push(PhpConstAccessSite {
                            scope_idx,
                            enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                            from_symbol: from_symbol.to_string(),
                            line: node.start_position().row + 1,
                            scope_raw,
                            member_name: prop,
                        });
                    }
                }
            }
            "anonymous_function" | "arrow_function" => {
                let mut closure_locals = locals.clone();
                let doc = extract_preceding_phpdoc(node, self.source);
                self.extract_callable_params(
                    node,
                    &doc,
                    scope_idx,
                    enclosing_type_fqn,
                    from_symbol,
                    &mut closure_locals,
                );
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_expr_or_stmt(
                        body,
                        scope_idx,
                        enclosing_type_fqn,
                        from_symbol,
                        &mut closure_locals,
                    );
                }
                return;
            }
            "anonymous_class" => {
                // Record `new class extends Base implements Iface {}` type refs
                let mut ac = node.walk();
                for ch in node.named_children(&mut ac) {
                    if matches!(ch.kind(), "base_clause" | "class_interface_clause") {
                        let mut ic = ch.walk();
                        for item in ch.named_children(&mut ic) {
                            if matches!(item.kind(), "name" | "qualified_name" | "relative_name") {
                                let raw = self.source[item.byte_range()].trim().to_string();
                                if !raw.is_empty() {
                                    self.type_refs.push(PhpTypeRefSite {
                                        scope_idx,
                                        enclosing_type_fqn: enclosing_type_fqn.map(str::to_string),
                                        from_symbol: from_symbol.to_string(),
                                        line: item.start_position().row + 1,
                                        type_raw: raw,
                                        detail: "php_anon_class_base",
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            self.walk_expr_or_stmt(ch, scope_idx, enclosing_type_fqn, from_symbol, locals);
        }
    }
}

/// Whether a `name`/`qualified_name` node is read as a constant value (as opposed to a function,
/// class, namespace, label or declaration name). Unresolvable candidates are dropped later.
fn is_php_const_ref_context(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_field = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|n| n.id() == node.id())
    };
    match parent.kind() {
        "echo_statement"
        | "binary_expression"
        | "unary_op_expression"
        | "parenthesized_expression"
        | "return_statement"
        | "conditional_expression"
        | "array_element_initializer"
        | "expression_statement"
        | "match_condition_list"
        | "match_conditional_expression"
        | "case_statement"
        | "cast_expression"
        | "sequence_expression"
        | "print_intrinsic"
        | "subscript_expression"
        | "throw_expression" => true,
        "argument" => !is_field("name"),
        "assignment_expression" | "augmented_assignment_expression" => is_field("right"),
        "simple_parameter" | "property_promotion_parameter" => is_field("default_value"),
        _ => false,
    }
}

fn parse_php_file(rel: &str, source: &str) -> ParsedPhpFile {
    let Some(tree) = parse_tree(GrammarId::Php, source) else {
        return ParsedPhpFile {
            rel: rel.to_string(),
            scopes: vec![PhpNamespaceScope::default()],
            imports: Vec::new(),
            file_includes: Vec::new(),
            types: Vec::new(),
            functions: Vec::new(),
            top_consts: Vec::new(),
            calls: Vec::new(),
            type_refs: Vec::new(),
            const_accesses: Vec::new(),
            const_refs: Vec::new(),
        };
    };
    PhpFileParser::new(rel, source).parse(tree.root_node())
}

#[derive(Default)]
struct ComposerPsr4Map {
    /// `(normalized_ns_prefix_lower, Vec<normalized_dir_prefix>)`
    mappings: Vec<(String, Vec<String>)>,
}

impl ComposerPsr4Map {
    fn load(root: &Path) -> Self {
        let mut out = Self::default();
        let composer = root.join("composer.json");
        let Ok(raw) = fs::read_to_string(&composer) else {
            return out;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return out;
        };
        for section in ["autoload", "autoload-dev"] {
            let Some(psr4) = val
                .get(section)
                .and_then(|s| s.get("psr-4"))
                .and_then(|p| p.as_object())
            else {
                continue;
            };
            for (ns_prefix, dirs_val) in psr4 {
                let norm_ns = ns_prefix.trim().trim_matches('\\').to_ascii_lowercase();
                let mut dirs = Vec::new();
                if let Some(s) = dirs_val.as_str() {
                    dirs.push(s.trim().trim_matches('/').replace('\\', "/"));
                } else if let Some(arr) = dirs_val.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            dirs.push(s.trim().trim_matches('/').replace('\\', "/"));
                        }
                    }
                }
                if !dirs.is_empty() {
                    out.mappings.push((norm_ns, dirs));
                }
            }
        }
        // Longest namespace prefix first for most specific match
        out.mappings.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
        out
    }

    fn expected_rel_paths(&self, fqn: &str) -> Vec<String> {
        let norm = normalize_fqn(fqn);
        let low = norm.to_ascii_lowercase();
        let mut out = Vec::new();
        for (pfx, dirs) in &self.mappings {
            let rest = if pfx.is_empty() {
                Some(norm.as_str())
            } else if low.starts_with(pfx)
                && norm.as_bytes().get(pfx.len()).is_some_and(|&b| b == b'\\')
            {
                Some(&norm[pfx.len() + 1..])
            } else {
                None
            };
            if let Some(rel_class) = rest {
                let rel_path = format!("{}.php", rel_class.replace('\\', "/"));
                for d in dirs {
                    if d.is_empty() {
                        out.push(rel_path.clone());
                    } else {
                        out.push(format!("{d}/{rel_path}"));
                    }
                }
            }
        }
        out
    }
}

fn resolve_relative_php_path(from_rel: &str, include_target: &str) -> String {
    let base_dir = Path::new(from_rel).parent().unwrap_or(Path::new(""));
    let joined = base_dir.join(include_target.trim_start_matches("./"));
    let mut parts: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::CurDir => {}
            _ => {}
        }
    }
    parts.join("/")
}

pub fn index_php_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_php_worktree_inner(root, worktree_id))
}

fn index_php_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        PHP_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_php_source,
        is_php_config,
    );
    let parsed = load_or_parse_sources(
        parsed_php_cache(),
        &canon_root,
        &walked,
        is_php_source,
        parse_php_file,
    );
    if parsed.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: "php".into(),
            config_hash,
            tree_stamp,
            edges: vec![],
            exports: vec![],
        });
    }

    let psr4 = ComposerPsr4Map::load(&canon_root);
    let files_by_rel: HashMap<&str, &ParsedPhpFile> = parsed
        .iter()
        .map(|pf| (pf.rel.as_str(), pf.as_ref()))
        .collect();

    // Global symbol tables (ASCII-lowercased keys for PHP's case-insensitive types/functions)
    let mut types_by_fqn: HashMap<String, Vec<&PhpTypeInfo>> = HashMap::new();
    let mut types_by_simple: HashMap<String, Vec<&PhpTypeInfo>> = HashMap::new();
    let mut funcs_by_fqn: HashMap<String, Vec<&PhpFuncInfo>> = HashMap::new();
    let mut funcs_by_simple: HashMap<String, Vec<&PhpFuncInfo>> = HashMap::new();
    let mut consts_by_fqn: HashMap<String, &PhpTopConstInfo> = HashMap::new();
    let mut exports = Vec::new();

    for pf in &parsed {
        for ty in &pf.types {
            types_by_fqn
                .entry(ty.fqn.to_ascii_lowercase())
                .or_default()
                .push(ty);
            types_by_simple
                .entry(ty.simple_name.to_ascii_lowercase())
                .or_default()
                .push(ty);
            exports.push(make_export_sig(
                &ty.file,
                &ty.simple_name,
                &ty.kind,
                ty.signature.clone(),
                ty.line,
            ));
            for m in &ty.methods {
                if !m.is_private {
                    exports.push(make_export_sig(
                        &ty.file,
                        &m.qualified_symbol,
                        "method",
                        m.signature.clone(),
                        m.line,
                    ));
                }
            }
            for c in &ty.constants {
                if !c.is_private {
                    exports.push(make_export_sig(
                        &ty.file,
                        &c.qualified_symbol,
                        if ty.kind == "enum" { "case" } else { "const" },
                        c.signature.clone(),
                        c.line,
                    ));
                }
            }
        }
        for f in &pf.functions {
            funcs_by_fqn
                .entry(f.fqn.to_ascii_lowercase())
                .or_default()
                .push(f);
            funcs_by_simple
                .entry(f.simple_name.to_ascii_lowercase())
                .or_default()
                .push(f);
            exports.push(make_export_sig(
                &f.file,
                &f.simple_name,
                "function",
                f.signature.clone(),
                f.line,
            ));
        }
        for c in &pf.top_consts {
            consts_by_fqn.entry(c.fqn.clone()).or_insert(c);
            exports.push(make_export_sig(
                &c.file,
                &c.simple_name,
                "const",
                c.signature.clone(),
                c.line,
            ));
        }
    }

    let pick_type = |fqn_raw: &str| -> Option<&PhpTypeInfo> {
        let key = normalize_fqn(fqn_raw).to_ascii_lowercase();
        let list = types_by_fqn.get(&key)?;
        if list.len() == 1 {
            return Some(list[0]);
        }
        let expected = psr4.expected_rel_paths(fqn_raw);
        for exp in &expected {
            if let Some(hit) = list.iter().find(|t| t.file == *exp) {
                return Some(*hit);
            }
        }
        list.first().copied()
    };

    let resolve_type_fqn = |pf: &ParsedPhpFile,
                            scope_idx: usize,
                            enclosing_fqn: Option<&str>,
                            raw: &str|
     -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_php_builtin_type(trimmed) {
            return None;
        }
        let low = trimmed.to_ascii_lowercase();
        if matches!(low.as_str(), "self" | "static" | "$this") {
            return enclosing_fqn.map(str::to_string);
        }
        if low == "parent" {
            let cur = enclosing_fqn.and_then(&pick_type)?;
            let first_parent = cur.extends.first()?;
            let owner_pf = files_by_rel.get(cur.file.as_str()).copied().unwrap_or(pf);
            let scope = owner_pf.scopes.get(cur.scope_idx)?;
            let parent_fqn = resolve_raw_in_scope(scope, first_parent, PhpUseKind::Type);
            return pick_type(&parent_fqn).map(|t| t.fqn.clone());
        }
        let scope = pf.scopes.get(scope_idx)?;
        let candidate = resolve_raw_in_scope(scope, trimmed, PhpUseKind::Type);
        if let Some(hit) = pick_type(&candidate) {
            return Some(hit.fqn.clone());
        }
        if !trimmed.starts_with('\\') && !trimmed.contains('\\') {
            if let Some(hit) = pick_type(trimmed) {
                return Some(hit.fqn.clone());
            }
            if let Some(list) = types_by_simple.get(&low)
                && list.len() == 1
            {
                return Some(list[0].fqn.clone());
            }
        }
        None
    };

    // Build resolved inheritance + interface + trait graph per type FQN (lowercased key)
    let mut resolved_supers: HashMap<String, Vec<String>> = HashMap::new();
    for pf in &parsed {
        for ty in &pf.types {
            let mut supers = Vec::new();
            for raw in ty
                .traits
                .iter()
                .chain(ty.extends.iter())
                .chain(ty.implements.iter())
            {
                if let Some(sfqn) = resolve_type_fqn(pf, ty.scope_idx, Some(&ty.fqn), raw)
                    && !sfqn.eq_ignore_ascii_case(&ty.fqn)
                    && !supers
                        .iter()
                        .any(|x: &String| x.eq_ignore_ascii_case(&sfqn))
                {
                    supers.push(sfqn);
                }
            }
            resolved_supers.insert(ty.fqn.to_ascii_lowercase(), supers);
        }
    }

    let find_method_on_type =
        |start_fqn: &str, method: &str| -> Option<(&PhpTypeInfo, &PhpMethodInfo)> {
            let method_lc = method.to_ascii_lowercase();
            let mut queue = std::collections::VecDeque::from([start_fqn.to_string()]);
            let mut seen = HashSet::new();
            while let Some(cur) = queue.pop_front() {
                let key = cur.to_ascii_lowercase();
                if !seen.insert(key.clone()) {
                    continue;
                }
                if let Some(ty) = pick_type(&cur)
                    && let Some(m) = ty
                        .methods
                        .iter()
                        .find(|m| m.name.to_ascii_lowercase() == method_lc)
                {
                    return Some((ty, m));
                }
                if let Some(ss) = resolved_supers.get(&key) {
                    for s in ss {
                        queue.push_back(s.clone());
                    }
                }
            }
            None
        };

    let find_const_on_type =
        |start_fqn: &str, cname: &str| -> Option<(&PhpTypeInfo, &PhpConstInfo)> {
            let mut queue = std::collections::VecDeque::from([start_fqn.to_string()]);
            let mut seen = HashSet::new();
            while let Some(cur) = queue.pop_front() {
                let key = cur.to_ascii_lowercase();
                if !seen.insert(key.clone()) {
                    continue;
                }
                if let Some(ty) = pick_type(&cur)
                    && let Some(c) = ty.constants.iter().find(|c| c.name == cname)
                {
                    return Some((ty, c));
                }
                if let Some(ss) = resolved_supers.get(&key) {
                    for s in ss {
                        queue.push_back(s.clone());
                    }
                }
            }
            None
        };

    let find_prop_type_on_type = |start_fqn: &str, prop: &str| -> Option<String> {
        let mut queue = std::collections::VecDeque::from([start_fqn.to_string()]);
        let mut seen = HashSet::new();
        while let Some(cur) = queue.pop_front() {
            let key = cur.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(ty) = pick_type(&cur)
                && let Some(raw_ty) = ty.properties.get(prop)
            {
                let pf_owner = *files_by_rel.get(ty.file.as_str())?;
                if let Some(resolved) =
                    resolve_type_fqn(pf_owner, ty.scope_idx, Some(&ty.fqn), raw_ty)
                {
                    return Some(resolved);
                }
            }
            if let Some(ss) = resolved_supers.get(&key) {
                for s in ss {
                    queue.push_back(s.clone());
                }
            }
        }
        None
    };

    let resolve_func = |pf: &ParsedPhpFile, scope_idx: usize, raw: &str| -> Option<&PhpFuncInfo> {
        let scope = pf.scopes.get(scope_idx)?;
        let candidate = resolve_raw_in_scope(scope, raw, PhpUseKind::Function);
        if let Some(list) = funcs_by_fqn.get(&candidate.to_ascii_lowercase())
            && let Some(&hit) = list.first()
        {
            return Some(hit);
        }
        // PHP unqualified function calls fall back to global namespace!
        if !raw.starts_with('\\') && !raw.contains('\\') {
            let low = raw.trim().to_ascii_lowercase();
            if let Some(list) = funcs_by_fqn.get(&low)
                && let Some(&hit) = list.first()
            {
                return Some(hit);
            }
            if let Some(list) = funcs_by_simple.get(&low)
                && list.len() == 1
            {
                return Some(list[0]);
            }
        }
        None
    };

    // Helper: resolve receiver expression into a target type FQN (supports chained calls up to depth 4)
    #[allow(clippy::too_many_arguments)]
    fn resolve_receiver_type<'a>(
        expr: &PhpReceiverExpr,
        depth: usize,
        pf: &ParsedPhpFile,
        scope_idx: usize,
        enclosing_fqn: Option<&str>,
        files_by_rel: &HashMap<&str, &ParsedPhpFile>,
        resolve_type_fqn: &impl Fn(&ParsedPhpFile, usize, Option<&str>, &str) -> Option<String>,
        find_method_on_type: &impl Fn(&str, &str) -> Option<(&'a PhpTypeInfo, &'a PhpMethodInfo)>,
        find_prop_type_on_type: &impl Fn(&str, &str) -> Option<String>,
        resolve_func: &impl Fn(&ParsedPhpFile, usize, &str) -> Option<&'a PhpFuncInfo>,
    ) -> Option<String> {
        if depth > 4 {
            return None;
        }
        match expr {
            PhpReceiverExpr::This => enclosing_fqn.map(str::to_string),
            PhpReceiverExpr::NewType(raw) => resolve_type_fqn(pf, scope_idx, enclosing_fqn, raw),
            PhpReceiverExpr::ThisProp(prop) => {
                let owner = enclosing_fqn?;
                find_prop_type_on_type(owner, prop)
            }
            PhpReceiverExpr::Var {
                inferred_type,
                inferred_from_prop,
                inferred_from_call,
                ..
            } => {
                if let Some(ty) = inferred_type
                    && let Some(fqn) = resolve_type_fqn(pf, scope_idx, enclosing_fqn, ty)
                {
                    return Some(fqn);
                }
                if let Some(prop) = inferred_from_prop
                    && let Some(owner) = enclosing_fqn
                    && let Some(fqn) = find_prop_type_on_type(owner, prop)
                {
                    return Some(fqn);
                }
                if let Some(call_expr) = inferred_from_call {
                    return resolve_receiver_type(
                        call_expr,
                        depth + 1,
                        pf,
                        scope_idx,
                        enclosing_fqn,
                        files_by_rel,
                        resolve_type_fqn,
                        find_method_on_type,
                        find_prop_type_on_type,
                        resolve_func,
                    );
                }
                None
            }
            PhpReceiverExpr::StaticCall { scope, method } => {
                let owner_fqn = resolve_type_fqn(pf, scope_idx, enclosing_fqn, scope)?;
                let (tt, tm) = find_method_on_type(&owner_fqn, method)?;
                let ret_raw = tm.return_type.as_deref()?;
                if ret_raw.eq_ignore_ascii_case("self") || ret_raw.eq_ignore_ascii_case("static") {
                    return Some(owner_fqn);
                }
                let owner_pf = *files_by_rel.get(tt.file.as_str())?;
                resolve_type_fqn(owner_pf, tt.scope_idx, Some(&tt.fqn), ret_raw)
            }
            PhpReceiverExpr::MemberCall { object, method } => {
                let obj_fqn = resolve_receiver_type(
                    object,
                    depth + 1,
                    pf,
                    scope_idx,
                    enclosing_fqn,
                    files_by_rel,
                    resolve_type_fqn,
                    find_method_on_type,
                    find_prop_type_on_type,
                    resolve_func,
                )?;
                let (tt, tm) = find_method_on_type(&obj_fqn, method)?;
                let ret_raw = tm.return_type.as_deref()?;
                if ret_raw.eq_ignore_ascii_case("self")
                    || ret_raw.eq_ignore_ascii_case("static")
                    || ret_raw.eq_ignore_ascii_case("$this")
                {
                    return Some(obj_fqn);
                }
                let owner_pf = *files_by_rel.get(tt.file.as_str())?;
                resolve_type_fqn(owner_pf, tt.scope_idx, Some(&tt.fqn), ret_raw)
            }
            PhpReceiverExpr::FuncCall(raw) => {
                let f = resolve_func(pf, scope_idx, raw)?;
                let ret_raw = f.return_type.as_deref()?;
                let owner_pf = *files_by_rel.get(f.file.as_str())?;
                resolve_type_fqn(owner_pf, f.scope_idx, None, ret_raw)
            }
            PhpReceiverExpr::Unknown => None,
        }
    }

    let mut edges = Vec::new();
    let mut push_edge = |from_file: &str,
                         from_symbol: &str,
                         from_line: usize,
                         to_file: &str,
                         to_symbol: &str,
                         to_line: usize,
                         kind: EdgeKind,
                         source: EdgeSource,
                         detail: String| {
        edges.push(SemanticEdge {
            from_file: from_file.into(),
            from_symbol: from_symbol.into(),
            from_line,
            to_file: to_file.into(),
            to_symbol: to_symbol.into(),
            to_line,
            kind,
            source,
            detail,
        });
    };

    for pf in &parsed {
        // 1. Namespace `use` imports
        for imp in &pf.imports {
            match imp.kind {
                PhpUseKind::Type => {
                    if let Some(tt) = pick_type(&imp.target_fqn)
                        && tt.file != pf.rel
                    {
                        push_edge(
                            &pf.rel,
                            "<imports>",
                            imp.line,
                            &tt.file,
                            &tt.simple_name,
                            tt.line,
                            EdgeKind::Imports,
                            EdgeSource::SyntaxInferred,
                            format!("php_use:{}", imp.target_fqn),
                        );
                    }
                }
                PhpUseKind::Function => {
                    if let Some(list) = funcs_by_fqn.get(&imp.target_fqn.to_ascii_lowercase())
                        && let Some(&tf) = list.first()
                        && tf.file != pf.rel
                    {
                        push_edge(
                            &pf.rel,
                            "<imports>",
                            imp.line,
                            &tf.file,
                            &tf.simple_name,
                            tf.line,
                            EdgeKind::Imports,
                            EdgeSource::SyntaxInferred,
                            format!("php_use_function:{}", imp.target_fqn),
                        );
                    }
                }
                PhpUseKind::Const => {
                    if let Some(&tc) = consts_by_fqn.get(&imp.target_fqn)
                        && tc.file != pf.rel
                    {
                        push_edge(
                            &pf.rel,
                            "<imports>",
                            imp.line,
                            &tc.file,
                            &tc.simple_name,
                            tc.line,
                            EdgeKind::Imports,
                            EdgeSource::SyntaxInferred,
                            format!("php_use_const:{}", imp.target_fqn),
                        );
                    }
                }
            }
        }

        // 2. `require` / `include` file imports
        for (inc_raw, line) in &pf.file_includes {
            let resolved = resolve_relative_php_path(&pf.rel, inc_raw);
            if files_by_rel.contains_key(resolved.as_str()) && resolved != pf.rel {
                push_edge(
                    &pf.rel,
                    "<imports>",
                    *line,
                    &resolved,
                    "<file>",
                    1,
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("php_include:{inc_raw}"),
                );
            }
        }

        // 3. Inheritance / interface implementation / trait inclusion edges
        for ty in &pf.types {
            for sup_fqn in resolved_supers
                .get(&ty.fqn.to_ascii_lowercase())
                .into_iter()
                .flatten()
            {
                let Some(sup) = pick_type(sup_fqn) else {
                    continue;
                };
                push_edge(
                    &ty.file,
                    &ty.simple_name,
                    ty.line,
                    &sup.file,
                    &sup.simple_name,
                    sup.line,
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("php_inherit:{}->{}", ty.simple_name, sup.simple_name),
                );
                for m in &ty.methods {
                    let mlc = m.name.to_ascii_lowercase();
                    if let Some(sm) = sup
                        .methods
                        .iter()
                        .find(|sm| sm.name.to_ascii_lowercase() == mlc)
                    {
                        push_edge(
                            &ty.file,
                            &m.qualified_symbol,
                            m.line,
                            &sup.file,
                            &sm.qualified_symbol,
                            sm.line,
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!(
                                "php_override:{}->{}",
                                m.qualified_symbol, sm.qualified_symbol
                            ),
                        );
                    }
                }
            }
        }

        // 4. Type references (attributes, `::class`, param/prop/return types, catch, instanceof)
        for tr in &pf.type_refs {
            if let Some(tfqn) = resolve_type_fqn(
                pf,
                tr.scope_idx,
                tr.enclosing_type_fqn.as_deref(),
                &tr.type_raw,
            ) && let Some(tt) = pick_type(&tfqn)
                && !(tt.file == pf.rel && tt.simple_name == tr.from_symbol)
            {
                push_edge(
                    &pf.rel,
                    &tr.from_symbol,
                    tr.line,
                    &tt.file,
                    &tt.simple_name,
                    tt.line,
                    EdgeKind::TypeRef,
                    EdgeSource::SyntaxInferred,
                    format!("{}:{}", tr.detail, tt.simple_name),
                );
            }
        }

        // 4b. Direct reads of top-level constants (`const X` / `define('X', ...)`), resolved per
        // PHP rules: `use const` alias / qualified name, then `ns\X`, then global `X` fallback.
        for cr in &pf.const_refs {
            let Some(scope) = pf.scopes.get(cr.scope_idx) else {
                continue;
            };
            let candidate = resolve_raw_in_scope(scope, &cr.raw, PhpUseKind::Const);
            let hit = consts_by_fqn.get(candidate.as_str()).or_else(|| {
                (!cr.raw.contains('\\'))
                    .then(|| consts_by_fqn.get(cr.raw.trim()))
                    .flatten()
            });
            if let Some(&tc) = hit {
                push_edge(
                    &pf.rel,
                    &cr.from_symbol,
                    cr.line,
                    &tc.file,
                    &tc.simple_name,
                    tc.line,
                    EdgeKind::References,
                    EdgeSource::SyntaxInferred,
                    format!("php_const_ref:{}", tc.fqn),
                );
            }
        }

        // 5. Class constant, enum case, and static property accesses
        for acc in &pf.const_accesses {
            if let Some(tfqn) = resolve_type_fqn(
                pf,
                acc.scope_idx,
                acc.enclosing_type_fqn.as_deref(),
                &acc.scope_raw,
            ) {
                if let Some((tt, tc)) = find_const_on_type(&tfqn, &acc.member_name) {
                    push_edge(
                        &pf.rel,
                        &acc.from_symbol,
                        acc.line,
                        &tt.file,
                        &tc.qualified_symbol,
                        tc.line,
                        EdgeKind::References,
                        EdgeSource::SyntaxInferred,
                        format!("php_const:{}", tc.qualified_symbol),
                    );
                } else if let Some(tt) = pick_type(&tfqn)
                    && !(tt.file == pf.rel && tt.simple_name == acc.from_symbol)
                {
                    push_edge(
                        &pf.rel,
                        &acc.from_symbol,
                        acc.line,
                        &tt.file,
                        &tt.simple_name,
                        tt.line,
                        EdgeKind::References,
                        EdgeSource::SyntaxInferred,
                        format!("php_member_ref:{}::{}", tt.simple_name, acc.member_name),
                    );
                }
            }
        }

        // 6. Call sites (`new`, `Foo::bar()`, `$obj->bar()`, `helper()`, `[Foo::class, 'bar']`)
        for call in &pf.calls {
            match &call.kind {
                PhpCallKind::New { class_raw } => {
                    if let Some(tfqn) = resolve_type_fqn(
                        pf,
                        call.scope_idx,
                        call.enclosing_type_fqn.as_deref(),
                        class_raw,
                    ) && let Some(tt) = pick_type(&tfqn)
                    {
                        let (to_file, to_sym, to_line) =
                            if let Some((ct, cm)) = find_method_on_type(&tfqn, "__construct") {
                                (ct.file.as_str(), cm.qualified_symbol.as_str(), cm.line)
                            } else {
                                (tt.file.as_str(), tt.simple_name.as_str(), tt.line)
                            };
                        if !(to_file == pf.rel && to_sym == call.from_symbol) {
                            push_edge(
                                &pf.rel,
                                &call.from_symbol,
                                call.line,
                                to_file,
                                to_sym,
                                to_line,
                                EdgeKind::Calls,
                                EdgeSource::SyntaxInferred,
                                format!("php_new:{}", tt.simple_name),
                            );
                        }
                    }
                }
                PhpCallKind::StaticMethod { scope_raw, method } => {
                    if let Some(tfqn) = resolve_type_fqn(
                        pf,
                        call.scope_idx,
                        call.enclosing_type_fqn.as_deref(),
                        scope_raw,
                    ) && let Some((tt, tm)) = find_method_on_type(&tfqn, method)
                        && !(tt.file == pf.rel && tm.qualified_symbol == call.from_symbol)
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &tt.file,
                            &tm.qualified_symbol,
                            tm.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("php_static_call:{}::{}", tt.simple_name, tm.name),
                        );
                    }
                }
                PhpCallKind::MemberMethod { receiver, method } => {
                    if let Some(obj_fqn) = resolve_receiver_type(
                        receiver,
                        0,
                        pf,
                        call.scope_idx,
                        call.enclosing_type_fqn.as_deref(),
                        &files_by_rel,
                        &resolve_type_fqn,
                        &find_method_on_type,
                        &find_prop_type_on_type,
                        &resolve_func,
                    ) && let Some((tt, tm)) = find_method_on_type(&obj_fqn, method)
                        && !(tt.file == pf.rel && tm.qualified_symbol == call.from_symbol)
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &tt.file,
                            &tm.qualified_symbol,
                            tm.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("php_method_call:{}", tm.qualified_symbol),
                        );
                    }
                }
                PhpCallKind::Function { func_raw } => {
                    if let Some(tf) = resolve_func(pf, call.scope_idx, func_raw)
                        && !(tf.file == pf.rel && tf.simple_name == call.from_symbol)
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &tf.file,
                            &tf.simple_name,
                            tf.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("php_func_call:{}", tf.simple_name),
                        );
                    }
                }
                PhpCallKind::DynamicArrayCallable {
                    target_class_raw,
                    method,
                } => {
                    if let Some(tfqn) = resolve_type_fqn(
                        pf,
                        call.scope_idx,
                        call.enclosing_type_fqn.as_deref(),
                        target_class_raw,
                    ) && let Some((tt, tm)) = find_method_on_type(&tfqn, method)
                        && !(tt.file == pf.rel && tm.qualified_symbol == call.from_symbol)
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &tt.file,
                            &tm.qualified_symbol,
                            tm.line,
                            EdgeKind::Calls,
                            EdgeSource::DynamicCandidate,
                            format!("php_callable:{}", tm.qualified_symbol),
                        );
                    }
                }
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "php".into(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}

fn resolve_raw_in_scope(scope: &PhpNamespaceScope, raw: &str, kind: PhpUseKind) -> String {
    let trimmed = raw.trim();
    if let Some(fq) = trimmed.strip_prefix('\\') {
        return fq.to_string();
    }
    if let Some(rel) = trimmed
        .strip_prefix("namespace\\")
        .or_else(|| trimmed.strip_prefix("NAMESPACE\\"))
    {
        return join_ns(&scope.namespace, rel);
    }
    let (first, rest) = match trimmed.split_once('\\') {
        Some((f, r)) => (f, Some(r)),
        None => (trimmed, None),
    };
    let mapped_head = match (kind, rest) {
        (PhpUseKind::Type, _) => scope.type_uses.get(&first.to_ascii_lowercase()),
        (PhpUseKind::Function, None) => scope.func_uses.get(&first.to_ascii_lowercase()),
        (PhpUseKind::Const, None) => scope.const_uses.get(first),
        // Qualified `Alias\func()` or `Alias\CONST` always resolves `Alias` via namespace/type `use`!
        (PhpUseKind::Function | PhpUseKind::Const, Some(_)) => {
            scope.type_uses.get(&first.to_ascii_lowercase())
        }
    };
    if let Some(base) = mapped_head {
        return match rest {
            Some(r) => format!("{base}\\{r}"),
            None => base.clone(),
        };
    }
    join_ns(&scope.namespace, trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn php_signatures_cover_multiline_headers_and_ignore_layout() {
        let sig_of = |src: &str, sym: &str| -> String {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("A.php"), src).unwrap();
            let snap = index_php_worktree(dir.path(), "wt").unwrap();
            snap.exports
                .iter()
                .find(|e| e.symbol == sym)
                .unwrap_or_else(|| panic!("missing {sym}: {:?}", snap.exports))
                .signature
                .clone()
        };
        let v1 = "<?php\nclass A {\n    public function run(\n        int $id,\n        string $mode,\n    ): bool {\n        return true;\n    }\n}\n";
        let v2 = "<?php\nclass A {\n    public function run(\n        int $id,\n        int $mode,\n    ): ?bool {\n        return true;\n    }\n}\n";
        let one_line = "<?php\nclass A {\n    public function run(int $id, string $mode): bool { return false; }\n}\n";
        let s1 = sig_of(v1, "A::run");
        assert_eq!(s1, "public function run(int $id, string $mode): bool");
        assert_ne!(
            s1,
            sig_of(v2, "A::run"),
            "continuation-line type changes must alter the signature"
        );
        assert_eq!(
            s1,
            sig_of(one_line, "A::run"),
            "pure layout/body changes must not"
        );

        let iface =
            "<?php\ninterface I {\n    public function find(\n        int $id\n    ): ?A;\n}\n";
        assert_eq!(
            sig_of(iface, "I::find"),
            "public function find(int $id): ?A"
        );

        let long_params: Vec<String> = (0..20).map(|i| format!("        int $param{i},")).collect();
        let long = |ty: &str| {
            format!(
                "<?php\nfunction big(\n{}\n        {ty} $last\n): void {{}}\n",
                long_params.join("\n")
            )
        };
        let (l1, l2) = (sig_of(&long("int"), "big"), sig_of(&long("string"), "big"));
        assert!(l1.len() <= 180, "{l1}");
        assert_ne!(
            l1, l2,
            "changes past the 180-char cap must still alter the signature"
        );
    }

    #[test]
    fn php_rebinding_clears_stale_local_types() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("A.php"),
            "<?php\nclass A { public function run(): void {} }\n",
        )
        .unwrap();
        fs::write(
            root.join("main.php"),
            r#"<?php
function plain($unknown) {
    $x = new A;
    $x = $unknown;
    $x->run();
}
function destructured() {
    $y = new A;
    [$y] = make();
    $y->run();
}
function looped(array $items) {
    $z = new A;
    foreach ($items as $z) {
        $z->run();
    }
}
function still_typed() {
    $w = new A;
    $w->run();
}
"#,
        )
        .unwrap();
        let snap = index_php_worktree(root, "wt").unwrap();
        let callers: Vec<&str> = snap
            .edges
            .iter()
            .filter(|e| e.to_symbol == "A::run" && e.kind == EdgeKind::Calls)
            .map(|e| e.from_symbol.as_str())
            .collect();
        assert_eq!(callers, vec!["still_typed"], "{:#?}", snap.edges);
    }

    #[test]
    fn php_indexes_direct_top_level_constant_reads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/limits.php"),
            "<?php\nnamespace App;\n\nconst LIMIT = 3;\nconst OTHER = 4;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/global.php"),
            "<?php\ndefine('MAX_RETRY', 5);\n",
        )
        .unwrap();
        fs::write(
            root.join("src/same_ns.php"),
            "<?php\nnamespace App;\n\nfunction cap(int $n): int {\n    return min($n, LIMIT);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/other_ns.php"),
            r#"<?php
namespace Web;

use const App\OTHER;

function view(): array {
    echo \App\LIMIT;
    $tries = MAX_RETRY;
    return [OTHER, strlen('x')];
}
"#,
        )
        .unwrap();
        let snap = index_php_worktree(root, "wt").unwrap();
        let refs = |from_file: &str, to_sym: &str| {
            snap.edges.iter().any(|e| {
                e.from_file == from_file
                    && e.to_symbol == to_sym
                    && e.kind == EdgeKind::References
                    && e.detail.starts_with("php_const_ref:")
            })
        };
        assert!(refs("src/same_ns.php", "LIMIT"), "{:#?}", snap.edges);
        assert!(refs("src/other_ns.php", "LIMIT"), "fully qualified read");
        assert!(refs("src/other_ns.php", "OTHER"), "`use const` alias");
        assert!(
            refs("src/other_ns.php", "MAX_RETRY"),
            "global fallback to define()"
        );
        assert!(
            !snap
                .edges
                .iter()
                .any(|e| e.detail.starts_with("php_const_ref:") && e.to_symbol == "strlen"),
            "function names must not be treated as constants"
        );
    }

    #[test]
    fn php_include_dir_expressions_resolve_parent_levels() {
        assert_eq!(php_dir_expr_parent_levels("__DIR__"), Some(0));
        assert_eq!(php_dir_expr_parent_levels("dirname(__FILE__)"), Some(0));
        assert_eq!(php_dir_expr_parent_levels("dirname(__DIR__)"), Some(1));
        assert_eq!(
            php_dir_expr_parent_levels("dirname( __DIR__ , 2 )"),
            Some(2)
        );
        assert_eq!(php_dir_expr_parent_levels("\\dirname(__DIR__, 3)"), Some(3));
        assert_eq!(php_dir_expr_parent_levels("dirname(__DIR__, $n)"), None);
        assert_eq!(php_dir_expr_parent_levels("$base"), None);
        assert_eq!(
            resolve_relative_php_path("app/Http/Kernel.php", "../../bootstrap/app.php"),
            "bootstrap/app.php"
        );
        assert!(is_php_config("composer.json"));
        assert!(is_php_config("packages/core/phpunit.xml.dist"));
        assert!(!is_php_config("src/composer.json.php"));
    }

    #[test]
    fn php_semantic_indexes_psr4_namespaces_traits_promoted_props_chains_enums_and_includes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/Domain")).unwrap();
        fs::create_dir_all(root.join("src/Repo")).unwrap();
        fs::create_dir_all(root.join("src/Service")).unwrap();
        fs::create_dir_all(root.join("src/Support")).unwrap();

        fs::write(
            root.join("composer.json"),
            r#"{"autoload":{"psr-4":{"App\\":"src/"}}}"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Support/helpers.php"),
            r#"<?php
namespace App\Support;

function format_cents(int $cents): string {
    return (string) $cents;
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Domain/OrderStatus.php"),
            r#"<?php
namespace App\Domain;

enum OrderStatus: string {
    case Pending = 'pending';
    case Paid = 'paid';
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Domain/Auditable.php"),
            r#"<?php
namespace App\Domain;

trait Auditable {
    public function recordAudit(string $msg): void {}
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Domain/Order.php"),
            r#"<?php
namespace App\Domain;

class Order {
    use Auditable;

    public function __construct(public int $id) {}
    public function markPaid(): self {
        $this->recordAudit('paid');
        return $this;
    }
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Repo/OrderRepoInterface.php"),
            r#"<?php
namespace App\Repo;

use App\Domain\Order;

interface OrderRepoInterface {
    public function find(int $id): ?Order;
    public function save(Order $order): void;
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Repo/SqlOrderRepo.php"),
            r#"<?php
namespace App\Repo;

use App\Domain\Order;

class SqlOrderRepo implements OrderRepoInterface {
    public function find(int $id): ?Order {
        return new Order($id);
    }
    public function save(Order $order): void {}
}
"#,
        )
        .unwrap();

        fs::write(
            root.join("src/Service/CheckoutService.php"),
            r#"<?php
namespace App\Service;

require_once __DIR__ . '/../Support/helpers.php';

use App\Domain\{Order, OrderStatus};
use App\Repo\OrderRepoInterface as Repo;
use function App\Support\format_cents;

class CheckoutService {
    public function __construct(private readonly Repo $repo) {}

    public function complete(int $orderId): string {
        $status = OrderStatus::Paid;
        $order = $this->repo->find($orderId);
        $order?->markPaid();
        $this->repo->save($order);
        return format_cents($orderId) . $status->value;
    }
}
"#,
        )
        .unwrap();

        let snap = index_php_worktree(root, "wt-php").unwrap();
        assert_eq!(snap.lang, "php");
        let has_edge = |from_file: &str, to_file: &str, to_sym: &str, kind: EdgeKind| {
            snap.edges.iter().any(|e| {
                e.from_file == from_file
                    && e.to_file == to_file
                    && e.to_symbol == to_sym
                    && e.kind == kind
            })
        };

        // 1. `require_once __DIR__ . '/../Support/helpers.php'` file import
        assert!(
            has_edge(
                "src/Service/CheckoutService.php",
                "src/Support/helpers.php",
                "<file>",
                EdgeKind::Imports
            ),
            "expected require_once file import edge, got: {:#?}",
            snap.edges
        );
        // 2. Grouped & aliased `use` + `use function` imports
        assert!(has_edge(
            "src/Service/CheckoutService.php",
            "src/Repo/OrderRepoInterface.php",
            "OrderRepoInterface",
            EdgeKind::Imports
        ));
        assert!(has_edge(
            "src/Service/CheckoutService.php",
            "src/Support/helpers.php",
            "format_cents",
            EdgeKind::Imports
        ));
        // 3. Constructor-promoted property `$this->repo->find($id)` -> chained return type `?Order` -> `$order?->markPaid()`
        assert!(has_edge(
            "src/Service/CheckoutService.php",
            "src/Repo/OrderRepoInterface.php",
            "OrderRepoInterface::find",
            EdgeKind::Calls
        ));
        assert!(
            has_edge(
                "src/Service/CheckoutService.php",
                "src/Domain/Order.php",
                "Order::markPaid",
                EdgeKind::Calls
            ),
            "expected chained return-type call to Order::markPaid, got: {:#?}",
            snap.edges
        );
        assert!(has_edge(
            "src/Service/CheckoutService.php",
            "src/Repo/OrderRepoInterface.php",
            "OrderRepoInterface::save",
            EdgeKind::Calls
        ));
        // 4. Function call via `use function`
        assert!(has_edge(
            "src/Service/CheckoutService.php",
            "src/Support/helpers.php",
            "format_cents",
            EdgeKind::Calls
        ));
        // 5. Enum case reference (`OrderStatus::Paid`)
        assert!(has_edge(
            "src/Service/CheckoutService.php",
            "src/Domain/OrderStatus.php",
            "OrderStatus::Paid",
            EdgeKind::References
        ));
        // 6. Trait method call (`$this->recordAudit` inside `Order` resolves to `Auditable::recordAudit`)
        assert!(has_edge(
            "src/Domain/Order.php",
            "src/Domain/Auditable.php",
            "Auditable::recordAudit",
            EdgeKind::Calls
        ));
        // 7. Interface implementation & override edges (`SqlOrderRepo::save` -> `OrderRepoInterface::save`)
        assert!(has_edge(
            "src/Repo/SqlOrderRepo.php",
            "src/Repo/OrderRepoInterface.php",
            "OrderRepoInterface::save",
            EdgeKind::ImplementsTrait
        ));
        // 8. `new Order($id)` constructor call edge
        assert!(has_edge(
            "src/Repo/SqlOrderRepo.php",
            "src/Domain/Order.php",
            "Order::__construct",
            EdgeKind::Calls
        ));

        // 9. Stamps change deterministically when a PHP file changes
        let (cfg1, tree1) = compute_php_stamps(root);
        fs::write(
            root.join("src/Support/helpers.php"),
            "<?php\nnamespace App\\Support;\nfunction format_cents(int $cents): string { return '$' . $cents; }\n",
        )
        .unwrap();
        crate::search::invalidate_walk_cache_for_root(root);
        let (cfg2, tree2) = compute_php_stamps(root);
        assert_eq!(cfg1, cfg2);
        assert_ne!(tree1, tree2);
    }
}
