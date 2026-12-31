use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticIndexSnapshot};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::candidate_calls::CandidateSources;
use crate::search::WalkedFileEntry;
use crate::semantic_common::{
    LocalBindings, ResolutionScope, SemanticParsedFileCache, SyntaxGraph, SyntaxLanguage,
    cached_lookup, find_in_hierarchy, first_line_header, optional_file, read_config, recover_tree,
    relative_source_path,
};

pub const PHP_SEMANTIC_ANALYZER_VERSION: &str = "php-sem-v6";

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

pub(crate) const LANGUAGE: SyntaxLanguage = SyntaxLanguage {
    name: "php",
    version: PHP_SEMANTIC_ANALYZER_VERSION,
    is_source: is_php_source,
    is_config: is_php_config,
};

pub fn compute_php_stamps(root: &Path) -> (String, String) {
    LANGUAGE.stamps(root)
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
struct PhpMember {
    name: String,
    qualified_symbol: String,
    line: usize,
    signature: String,
    return_types: Vec<String>,
    is_private: bool,
}

impl PhpMember {
    fn find<'a>(members: &'a [Self], key: &str) -> Option<&'a Self> {
        let first = members.partition_point(|m| m.name.as_str() < key);
        members.get(first).filter(|m| m.name == key)
    }
}

#[derive(Debug, Clone, Default)]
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
    properties: HashMap<String, Vec<String>>,
    methods: Vec<PhpMember>,
    constants: Vec<PhpMember>,
}

impl PhpTypeInfo {
    fn location(&self) -> (&str, &str, usize) {
        (&self.file, &self.simple_name, self.line)
    }
}

#[derive(Debug, Clone)]
struct PhpFuncInfo {
    file: String,
    scope_idx: usize,
    simple_name: String,
    fqn: String,
    line: usize,
    signature: String,
    return_types: Vec<String>,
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
enum PhpReceiver {
    Unknown,
    This,
    ThisProp(String),
    Types(Vec<String>),
    // Earlier call in the same body, including a result assigned to a variable.
    Result(usize),
}

type Locals = LocalBindings<PhpReceiver>;

#[derive(Debug, Clone, Copy)]
enum Dispatch {
    Static,
    Instance,
    Array,
}

#[derive(Debug, Clone)]
enum PhpUse {
    Type(String, &'static str),
    Constant(String),
    Member(String, String),
    New(String),
    Function(String),
    Method(PhpReceiver, String, Dispatch),
}

#[derive(Debug, Clone)]
struct PhpBody {
    scope: usize,
    owner: Option<String>,
    symbol: String,
    uses: Vec<(usize, PhpUse)>,
}

impl PhpBody {
    fn new(scope: usize, owner: Option<&str>, symbol: &str) -> Self {
        Self {
            scope,
            owner: owner.map(str::to_owned),
            symbol: symbol.to_owned(),
            uses: Vec::new(),
        }
    }

    fn record(&mut self, node: Node<'_>, usage: PhpUse) -> PhpReceiver {
        let index = self.uses.len();
        self.uses.push((node.start_position().row + 1, usage));
        PhpReceiver::Result(index)
    }

    fn record_types(&mut self, node: Node<'_>, types: &[String], detail: &'static str) {
        for name in types {
            self.record(node, PhpUse::Type(name.clone(), detail));
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ParsedPhpFile {
    parse_issue: Option<String>,
    rel: String,
    scopes: Vec<PhpNamespaceScope>,
    imports: Vec<PhpImportLine>,
    file_includes: Vec<(String, usize)>,
    types: Vec<PhpTypeInfo>,
    functions: Vec<PhpFuncInfo>,
    top_consts: Vec<PhpTopConstInfo>,
    bodies: Vec<PhpBody>,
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

fn strip_phpdoc_type_tokens(tok: &str) -> Vec<String> {
    let cleaned = tok
        .trim()
        .trim_start_matches('?')
        .trim_matches(|c| matches!(c, '(' | ')' | ','));
    if cleaned.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in cleaned.split(['|', '&']) {
        let p = part.trim().trim_start_matches('?');
        // Skip collection types like `User[]`, `array<int, User>`, `list<User>` as direct receiver types
        if p.ends_with("[]") {
            continue;
        }
        let base = p.split('<').next().unwrap_or(p).trim();
        if !base.is_empty()
            && !is_php_builtin_type(base)
            && !out
                .iter()
                .any(|candidate: &String| candidate.eq_ignore_ascii_case(base))
        {
            out.push(base.to_string());
        }
    }
    out
}

#[derive(Default)]
struct PhpDocHints {
    var_type: Vec<String>,
    named_vars: HashMap<String, Vec<String>>,
    params: HashMap<String, Vec<String>>,
    return_types: Vec<String>,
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
            if toks.len() >= 2 {
                let types = strip_phpdoc_type_tokens(toks[0]);
                let var = toks[1].trim_start_matches('&').trim_start_matches("...");
                if let Some(name) = var.strip_prefix('$').filter(|name| !name.is_empty())
                    && !types.is_empty()
                {
                    hints.params.insert(name.to_string(), types);
                }
            }
        } else if let Some(rest) = line.strip_prefix("@return")
            && rest.starts_with(char::is_whitespace)
        {
            if let Some(tok) = rest.split_whitespace().next() {
                hints.return_types = strip_phpdoc_type_tokens(tok);
            }
        } else if let Some(rest) = line.strip_prefix("@var")
            && rest.starts_with(char::is_whitespace)
        {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(&first) = toks.first() {
                let types = strip_phpdoc_type_tokens(first);
                if !types.is_empty() {
                    if let Some(var) = toks.get(1).and_then(|v| v.strip_prefix('$'))
                        && !var.is_empty()
                    {
                        hints.named_vars.insert(var.to_string(), types.clone());
                    }
                    hints.var_type = types;
                }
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

    let (parent, prefix) = match node.child_by_field_name("body") {
        Some(group) => (group, prefix.as_str()),
        None => (node, ""),
    };
    let mut cursor = parent.walk();
    for clause in parent.named_children(&mut cursor) {
        if clause.kind() == "namespace_use_clause" {
            record_clause(clause, prefix);
        }
    }
}

struct PhpFileParser<'a> {
    source: &'a str,
    file: ParsedPhpFile,
}

fn is_php_name(node: Node<'_>) -> bool {
    matches!(node.kind(), "name" | "qualified_name" | "relative_name")
}

impl<'s> PhpFileParser<'s> {
    fn text(&self, node: Node<'_>) -> &'s str {
        self.source[node.byte_range()].trim()
    }

    fn name(&self, node: Node<'_>) -> Option<&'s str> {
        node.child_by_field_name("name")
            .map(|n| self.text(n))
            .filter(|n| !n.is_empty())
    }

    fn types(&self, node: Node<'_>, field: &str) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(ty) = node.child_by_field_name(field) {
            extract_php_type_names(ty, self.source, &mut names);
        }
        names
    }

    fn names<'t>(&self, node: Node<'t>) -> Vec<(Node<'t>, &'s str)> {
        let mut c = node.walk();
        node.named_children(&mut c)
            .filter(|&n| is_php_name(n))
            .map(|n| (n, self.text(n)))
            .filter(|(_, s)| !s.is_empty())
            .collect()
    }

    fn finish_body(&mut self, body: PhpBody) {
        if !body.uses.is_empty() {
            self.file.bodies.push(body);
        }
    }

    fn parse(&mut self, root: Node<'_>) {
        let mut top = PhpBody::new(0, None, "<file>");
        let mut locals = Locals::default();
        let mut c = root.walk();
        for child in root.named_children(&mut c) {
            if child.kind() != "namespace_definition" {
                self.top_level(child, &mut top, &mut locals);
                continue;
            }
            let scope = self.file.scopes.len();
            self.file.scopes.push(PhpNamespaceScope {
                namespace: self.name(child).map(normalize_fqn).unwrap_or_default(),
                ..Default::default()
            });
            let mut context = PhpBody::new(scope, None, "<file>");
            if let Some(block) = child.child_by_field_name("body") {
                let mut nested = Locals::default();
                let mut cursor = block.walk();
                for stmt in block.named_children(&mut cursor) {
                    self.top_level(stmt, &mut context, &mut nested);
                }
                self.finish_body(context);
            } else {
                self.finish_body(top);
                top = context;
                locals = Locals::default();
            }
        }
        self.finish_body(top);
    }

    fn top_level(&mut self, node: Node<'_>, top: &mut PhpBody, locals: &mut Locals) {
        let scope = top.scope;
        match node.kind() {
            "namespace_use_declaration" => parse_namespace_use_decl(
                node,
                self.source,
                &mut self.file.scopes[scope],
                &mut self.file.imports,
            ),
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => {
                self.parse_type_decl(node, scope);
            }
            "function_definition" => {
                let Some(name) = self.name(node) else { return };
                let return_types = self.callable(node, PhpBody::new(scope, None, name), None);
                self.file.functions.push(PhpFuncInfo {
                    file: self.file.rel.clone(),
                    scope_idx: scope,
                    simple_name: name.to_owned(),
                    fqn: join_ns(&self.file.scopes[scope].namespace, name),
                    line: node.start_position().row + 1,
                    signature: php_node_header(node, self.source),
                    return_types,
                });
            }
            "const_declaration" => self.constants(node, scope, None),
            _ => {
                self.walk(node, top, locals);
            }
        }
    }

    fn constants(&mut self, node: Node<'_>, scope: usize, mut owner: Option<&mut PhpTypeInfo>) {
        let signature = php_node_header(node, self.source);
        let private = has_private_modifier(node, self.source);
        let mut cursor = node.walk();
        for element in node
            .named_children(&mut cursor)
            .filter(|n| n.kind() == "const_element")
        {
            let Some((_, name)) = self.names(element).into_iter().next() else {
                continue;
            };
            let line = element.start_position().row + 1;
            if let Some(ty) = owner.as_deref_mut() {
                ty.constants.push(PhpMember {
                    name: name.into(),
                    qualified_symbol: format!("{}::{name}", ty.simple_name),
                    line,
                    signature: signature.clone(),
                    is_private: private,
                    return_types: Vec::new(),
                });
            } else {
                self.file.top_consts.push(PhpTopConstInfo {
                    file: self.file.rel.clone(),
                    fqn: join_ns(&self.file.scopes[scope].namespace, name),
                    simple_name: name.into(),
                    line,
                    signature: signature.clone(),
                });
            }
        }
    }

    fn attributes(&self, node: Node<'_>, body: &mut PhpBody) {
        let Some(list) = node.child_by_field_name("attributes") else {
            return;
        };
        crate::outline::walk_preorder(list, |attr, _| {
            if attr.kind() != "attribute" {
                return true;
            }
            if let Some((_, raw)) = self.names(attr).into_iter().next() {
                body.record(attr, PhpUse::Type(raw.into(), "php_attribute"));
                if attr.child_by_field_name("parameters").is_some() {
                    body.record(attr, PhpUse::New(raw.into()));
                }
            }
            false
        });
    }

    fn parse_type_decl(&mut self, node: Node<'_>, scope: usize) {
        let Some(name) = self.name(node) else { return };
        let mut ty = PhpTypeInfo {
            file: self.file.rel.clone(),
            scope_idx: scope,
            simple_name: name.into(),
            fqn: join_ns(&self.file.scopes[scope].namespace, name),
            kind: match node.kind() {
                "interface_declaration" => "interface",
                "trait_declaration" => "trait",
                "enum_declaration" => "enum",
                _ => "class",
            }
            .into(),
            line: node.start_position().row + 1,
            signature: php_node_header(node, self.source),
            ..Default::default()
        };
        let mut attrs = PhpBody::new(scope, Some(&ty.fqn), name);
        self.attributes(node, &mut attrs);
        self.finish_body(attrs);

        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            match child.kind() {
                "base_clause" => ty
                    .extends
                    .extend(self.names(child).into_iter().map(|(_, n)| n.into())),
                "class_interface_clause" => ty
                    .implements
                    .extend(self.names(child).into_iter().map(|(_, n)| n.into())),
                "declaration_list" | "enum_declaration_list" => {
                    let mut cursor = child.walk();
                    for member in child.named_children(&mut cursor) {
                        self.type_member(member, &mut ty);
                    }
                }
                _ => {}
            }
        }
        ty.methods.sort_by(|a, b| a.name.cmp(&b.name));
        ty.constants.sort_by(|a, b| a.name.cmp(&b.name));
        self.file.types.push(ty);
    }

    fn type_member(&mut self, member: Node<'_>, ty: &mut PhpTypeInfo) {
        let scope = ty.scope_idx;
        let name = &ty.simple_name;
        match member.kind() {
            "use_declaration" => ty
                .traits
                .extend(self.names(member).into_iter().map(|(_, n)| n.into())),
            "property_declaration" => {
                let doc = extract_preceding_phpdoc(member, self.source);
                let types = self.types(member, "type");
                let mut c = member.walk();
                for el in member
                    .named_children(&mut c)
                    .filter(|n| n.kind() == "property_element")
                {
                    let Some(prop) = self
                        .name(el)
                        .map(|s| s.trim_start_matches('$'))
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let receiver_types = if !types.is_empty() {
                        types.clone()
                    } else {
                        doc.named_vars
                            .get(prop)
                            .cloned()
                            .unwrap_or_else(|| doc.var_type.clone())
                    };
                    if !receiver_types.is_empty() {
                        ty.properties.insert(prop.into(), receiver_types);
                    }
                    let mut body = PhpBody::new(scope, Some(&ty.fqn), &format!("{name}::{prop}"));
                    body.record_types(el, &types, "php_prop_type");
                    self.finish_body(body);
                }
            }
            "const_declaration" => self.constants(member, scope, Some(ty)),
            "enum_case" | "method_declaration" => {
                let Some(bare) = self.name(member) else {
                    return;
                };
                let symbol = format!("{name}::{bare}");
                let method = member.kind() == "method_declaration";
                let return_types = if method {
                    self.callable(
                        member,
                        PhpBody::new(scope, Some(&ty.fqn), &symbol),
                        Some(&mut ty.properties),
                    )
                } else {
                    Vec::new()
                };
                let target = if method {
                    &mut ty.methods
                } else {
                    &mut ty.constants
                };
                target.push(PhpMember {
                    name: if method {
                        bare.to_ascii_lowercase()
                    } else {
                        bare.into()
                    },
                    qualified_symbol: symbol,
                    line: member.start_position().row + 1,
                    signature: php_node_header(member, self.source),
                    return_types,
                    is_private: method && has_private_modifier(member, self.source),
                });
            }
            _ => {}
        }
    }

    fn callable(
        &mut self,
        node: Node<'_>,
        mut body: PhpBody,
        properties: Option<&mut HashMap<String, Vec<String>>>,
    ) -> Vec<String> {
        let doc = extract_preceding_phpdoc(node, self.source);
        let results = self.types(node, "return_type");
        body.record_types(node, &results, "php_return_type");
        self.attributes(node, &mut body);
        let mut locals = Locals::default();
        self.parameters(node, &doc, &mut body, &mut locals, properties);
        if let Some(block) = node.child_by_field_name("body") {
            self.walk(block, &mut body, &mut locals);
        }
        self.finish_body(body);
        if results.is_empty() {
            doc.return_types
        } else {
            results
        }
    }

    fn parameters(
        &self,
        node: Node<'_>,
        doc: &PhpDocHints,
        body: &mut PhpBody,
        locals: &mut Locals,
        mut properties: Option<&mut HashMap<String, Vec<String>>>,
    ) {
        let Some(params) = node.child_by_field_name("parameters") else {
            return;
        };
        let mut c = params.walk();
        for param in params.named_children(&mut c) {
            if !matches!(
                param.kind(),
                "simple_parameter" | "property_promotion_parameter" | "variadic_parameter"
            ) {
                continue;
            }
            let types = self.types(param, "type");
            body.record_types(param, &types, "php_param_type");
            let Some(name) = self
                .name(param)
                .map(|s| s.trim_start_matches('&').trim_start_matches('$'))
                .filter(|n| !n.is_empty())
            else {
                continue;
            };
            let receiver_types = if !types.is_empty() {
                types
            } else {
                doc.params.get(name).cloned().unwrap_or_default()
            };
            if !receiver_types.is_empty() {
                if param.kind() == "property_promotion_parameter"
                    && let Some(props) = properties.as_deref_mut()
                {
                    props.insert(name.into(), receiver_types.clone());
                }
                locals.bind(name, Some(PhpReceiver::Types(receiver_types)));
            } else {
                locals.bind(name, None);
            }
        }
    }

    fn array_callable(&self, array: Node<'_>, body: &mut PhpBody, locals: &Locals) -> Option<()> {
        let mut cursor = array.walk();
        let mut elems = array
            .named_children(&mut cursor)
            .filter(|n| n.kind() == "array_element_initializer");
        let first = elems.next()?.named_child(0)?;
        let method = unquote_php_string(elems.next()?.named_child(0)?, self.source)?;
        if elems.next().is_some()
            || method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        let receiver = match first.kind() {
            "class_constant_access_expression"
                if self
                    .text(first.named_child(1)?)
                    .eq_ignore_ascii_case("class") =>
            {
                PhpReceiver::Types(vec![self.text(first.named_child(0)?).to_owned()])
            }
            "variable_name" => self.variable(first, locals)?,
            _ => return None,
        };
        body.record(array, PhpUse::Method(receiver, method, Dispatch::Array));
        Some(())
    }

    fn variable(&self, node: Node<'_>, locals: &Locals) -> Option<PhpReceiver> {
        match self.text(node).trim_start_matches('$') {
            "this" => Some(PhpReceiver::This),
            name => locals.get(name).cloned(),
        }
    }

    fn forget_bound_variables(&self, node: Node<'_>, locals: &mut Locals) {
        crate::outline::walk_preorder(node, |child, _| {
            if child.kind() == "variable_name" {
                locals.bind(self.text(child).trim_start_matches('$'), None);
                return false;
            }
            true
        });
    }

    // Visit each receiver once. In particular a long method chain does not
    // rebuild (or recursively clone) all its prefixes for every call.
    fn method_chain(
        &mut self,
        mut node: Node<'_>,
        body: &mut PhpBody,
        locals: &mut Locals,
    ) -> Option<PhpReceiver> {
        let mut chain = Vec::new();
        while matches!(
            node.kind(),
            "member_call_expression" | "nullsafe_member_call_expression"
        ) {
            let object = node.child_by_field_name("object")?;
            chain.push((node, object));
            node = object;
        }
        let mut value = self.walk(node, body, locals);
        for (call, object) in chain.into_iter().rev() {
            let method = call
                .child_by_field_name("name")
                .filter(|n| n.kind() == "name");
            value = method.map(|name| {
                let result = body.record(
                    call,
                    PhpUse::Method(
                        value.take().unwrap_or(PhpReceiver::Unknown),
                        self.text(name).into(),
                        Dispatch::Instance,
                    ),
                );
                self.service_token(call, self.text(name)).unwrap_or(result)
            });
            // 方法名已经处理过，再把它当常量检查会从语法树根部重新查找父节点。
            let mut cursor = call.walk();
            for child in call
                .named_children(&mut cursor)
                .filter(|n| *n != object && Some(*n) != method)
            {
                self.walk(child, body, locals);
            }
        }
        value
    }

    fn service_token(&self, call: Node<'_>, name: &str) -> Option<PhpReceiver> {
        if !matches!(
            name.trim_start_matches('\\'),
            "get" | "make" | "resolve" | "app" | "getInstance"
        ) {
            return None;
        }
        let token = call
            .child_by_field_name("arguments")?
            .named_child(0)?
            .named_child(0)?;
        if token.kind() != "class_constant_access_expression"
            || !self
                .text(token.named_child(1)?)
                .eq_ignore_ascii_case("class")
        {
            return None;
        }
        let class = token.named_child(0)?;
        is_php_name(class).then(|| PhpReceiver::Types(vec![self.text(class).into()]))
    }

    fn function_call(
        &mut self,
        node: Node<'_>,
        body: &mut PhpBody,
        locals: &Locals,
    ) -> Option<PhpReceiver> {
        let args = node.child_by_field_name("arguments");
        let name = node
            .child_by_field_name("function")
            .filter(|n| is_php_name(*n))
            .map(|n| self.text(n));
        let mut result = None;
        if let Some(name) = name.filter(|s| !s.is_empty()) {
            if name.eq_ignore_ascii_case("define")
                && body.owner.is_none()
                && body.symbol == "<file>"
                && let Some(expr) = args
                    .and_then(|a| a.named_child(0))
                    .and_then(|a| a.named_child(0))
                && let Some(constant) =
                    unquote_php_string(expr, self.source).filter(|s| !s.is_empty())
            {
                let fqn = normalize_fqn(&constant);
                self.file.top_consts.push(PhpTopConstInfo {
                    file: self.file.rel.clone(),
                    simple_name: php_simple_name(&fqn).to_string(),
                    fqn,
                    line: node.start_position().row + 1,
                    signature: first_line_header(node, self.source),
                });
            } else {
                let call = body.record(node, PhpUse::Function(name.into()));
                result = Some(self.service_token(node, name).unwrap_or(call));
            }
        }
        if let Some(args) = args {
            let mut cursor = args.walk();
            for arg in args.named_children(&mut cursor) {
                if let Some(inner) = arg
                    .named_child(0)
                    .filter(|n| n.kind() == "array_creation_expression")
                {
                    self.array_callable(inner, body, locals);
                }
            }
        }
        result
    }

    fn walk(
        &mut self,
        mut node: Node<'_>,
        body: &mut PhpBody,
        locals: &mut Locals,
    ) -> Option<PhpReceiver> {
        while node.kind() == "parenthesized_expression" {
            let mut cursor = node.walk();
            node = node.named_children(&mut cursor).find(|n| !n.is_extra())?;
        }
        let mut result = None;
        match node.kind() {
            "require_expression"
            | "require_once_expression"
            | "include_expression"
            | "include_once_expression" => {
                if let Some(path) = node
                    .named_child(0)
                    .and_then(|arg| extract_php_include_path(arg, self.source))
                {
                    self.file
                        .file_includes
                        .push((path, node.start_position().row + 1));
                }
            }
            "expression_statement" => {
                let doc = extract_preceding_phpdoc(node, self.source);
                for (name, ty) in doc.named_vars {
                    locals.bind(&name, Some(PhpReceiver::Types(ty)));
                }
            }
            "assignment_expression" | "reference_assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let value = self.walk(right, body, locals);
                    if left.kind() == "variable_name" {
                        let name = self.text(left).trim_start_matches('$');
                        if !name.is_empty() && name != "this" {
                            locals.bind(name, value.clone());
                        }
                    } else {
                        if left.kind() == "list_literal" {
                            self.forget_bound_variables(left, locals);
                        }
                        self.walk(left, body, locals);
                    }
                    return value;
                }
            }
            "foreach_statement" => {
                let block = node.child_by_field_name("body");
                let mut c = node.walk();
                for child in node
                    .named_children(&mut c)
                    .skip(1)
                    .filter(|&n| Some(n) != block)
                {
                    self.forget_bound_variables(child, locals);
                }
            }
            "name" | "qualified_name" => {
                let raw = self.text(node);
                if is_php_const_ref_context(node) && !raw.is_empty() {
                    body.record(node, PhpUse::Constant(raw.into()));
                }
                return None;
            }
            "catch_clause" | "anonymous_function" | "arrow_function" => {
                locals.nested(|inner| {
                    if node.kind() == "catch_clause" {
                        let types = self.types(node, "type");
                        body.record_types(node, &types, "php_catch_type");
                        if let Some(name) = self.name(node)
                            && !types.is_empty()
                        {
                            inner.bind(
                                name.trim_start_matches('$'),
                                Some(PhpReceiver::Types(types)),
                            );
                        }
                    } else {
                        let doc = extract_preceding_phpdoc(node, self.source);
                        self.parameters(node, &doc, body, inner, None);
                    }
                    if let Some(block) = node.child_by_field_name("body") {
                        self.walk(block, body, inner);
                    }
                });
                return None;
            }
            "binary_expression" => {
                if let Some(op) = node.child_by_field_name("operator")
                    && self.text(op).eq_ignore_ascii_case("instanceof")
                    && let Some(rhs) = node
                        .child_by_field_name("right")
                        .filter(|n| is_php_name(*n))
                {
                    body.record(node, PhpUse::Type(self.text(rhs).into(), "php_instanceof"));
                }
            }
            "object_creation_expression" => {
                if let Some((_, name)) = self.names(node).into_iter().next() {
                    body.record(node, PhpUse::New(name.into()));
                    result = Some(PhpReceiver::Types(vec![name.into()]));
                }
            }
            "variable_name" => return self.variable(node, locals),
            "member_access_expression" | "nullsafe_member_access_expression" => {
                if let Some(obj) = node.child_by_field_name("object")
                    && self.text(obj) == "$this"
                    && let Some(prop) = node
                        .child_by_field_name("name")
                        .filter(|n| n.kind() == "name")
                {
                    result = Some(PhpReceiver::ThisProp(self.text(prop).into()));
                }
            }
            "scoped_call_expression" => {
                if let Some(class) = node.child_by_field_name("scope")
                    && let Some(name) = node
                        .child_by_field_name("name")
                        .filter(|n| n.kind() == "name")
                {
                    let receiver = PhpReceiver::Types(vec![self.text(class).into()]);
                    result = Some(body.record(
                        node,
                        PhpUse::Method(receiver, self.text(name).into(), Dispatch::Static),
                    ));
                }
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                return self.method_chain(node, body, locals);
            }
            "function_call_expression" => result = self.function_call(node, body, locals),
            "class_constant_access_expression" | "scoped_property_access_expression" => {
                let property = node.kind() == "scoped_property_access_expression";
                let (scope, member) = if property {
                    (
                        node.child_by_field_name("scope"),
                        node.child_by_field_name("name"),
                    )
                } else {
                    (
                        node.named_child(0),
                        node.named_child(1).filter(|n| n.kind() == "name"),
                    )
                };
                if let (Some(scope), Some(member)) = (scope, member)
                    && (is_php_name(scope) || scope.kind() == "relative_scope")
                {
                    let class = self.text(scope);
                    let name = self.text(member).trim_start_matches('$');
                    if !property && name.eq_ignore_ascii_case("class") {
                        body.record(node, PhpUse::Type(class.into(), "php_class_literal"));
                    } else if !class.is_empty() && !name.is_empty() {
                        body.record(node, PhpUse::Member(class.into(), name.into()));
                    }
                }
            }
            "anonymous_class" => {
                let mut c = node.walk();
                for clause in node
                    .named_children(&mut c)
                    .filter(|ch| matches!(ch.kind(), "base_clause" | "class_interface_clause"))
                {
                    for (item, name) in self.names(clause) {
                        body.record(item, PhpUse::Type(name.into(), "php_anon_class_base"));
                    }
                }
            }
            _ => {}
        }
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            self.walk(child, body, locals);
        }
        result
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
    let mut parser = PhpFileParser {
        source,
        file: ParsedPhpFile {
            rel: rel.to_owned(),
            scopes: vec![PhpNamespaceScope::default()],
            ..Default::default()
        },
    };
    if let Some(tree) = recover_tree(rel, GrammarId::Php, source, &mut parser.file.parse_issue) {
        parser.parse(tree.root_node());
    }
    parser.file
}

#[derive(Default)]
struct ComposerPsr4Map {
    /// `(normalized_ns_prefix_lower, Vec<normalized_dir_prefix>)`
    mappings: Vec<(String, Vec<String>)>,
}

impl ComposerPsr4Map {
    fn load(root: &Path) -> Result<Self> {
        let mut out = Self::default();
        let composer = root.join("composer.json");
        if !optional_file(&composer)? {
            return Ok(out);
        }
        let raw = read_config(&composer)?;
        let val = match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(value) => value,
            Err(error) => {
                olem_proto::log_daemon_event(
                    "warn",
                    "composer_parse_failed",
                    &format!("path={} error={error}", composer.display()),
                );
                return Ok(out);
            }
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
        Ok(out)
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

pub fn index_php_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    static CACHE: LazyLock<SemanticParsedFileCache<ParsedPhpFile>> =
        LazyLock::new(SemanticParsedFileCache::default);
    LANGUAGE.index(root, worktree_id, &CACHE, parse_php_file, resolve)
}

pub(crate) fn candidate_calls(
    input: CandidateSources<'_>,
) -> Result<Vec<olem_proto::SemanticEdge>> {
    input.syntax(None, parse_php_file, resolve)
}

fn resolve(
    canon_root: &Path,
    _: &[WalkedFileEntry],
    parsed: &[Arc<ParsedPhpFile>],
    resolution: ResolutionScope,
) -> Result<SyntaxGraph> {
    let mut graph = SyntaxGraph::new(resolution);
    graph.parse_issue = parsed.iter().find_map(|f| f.parse_issue.clone());
    let complete = resolution == ResolutionScope::Worktree;

    let psr4 = ComposerPsr4Map::load(canon_root)?;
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

    for pf in parsed {
        for ty in &pf.types {
            types_by_fqn
                .entry(ty.fqn.to_ascii_lowercase())
                .or_default()
                .push(ty);
            types_by_simple
                .entry(ty.simple_name.to_ascii_lowercase())
                .or_default()
                .push(ty);
            graph.export(&ty.file, &ty.simple_name, &ty.kind, &ty.signature, ty.line);
            let constant = if ty.kind == "enum" { "case" } else { "const" };
            for (kind, members) in [("method", &ty.methods), (constant, &ty.constants)] {
                for m in members.iter().filter(|m| !m.is_private) {
                    graph.export(&ty.file, &m.qualified_symbol, kind, &m.signature, m.line);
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
            graph.export(&f.file, &f.simple_name, "function", &f.signature, f.line);
        }
        for c in &pf.top_consts {
            consts_by_fqn.entry(c.fqn.clone()).or_insert(c);
            graph.export(&c.file, &c.simple_name, "const", &c.signature, c.line);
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
        if complete {
            list.first().copied()
        } else {
            None
        }
    };

    let resolve_type = |pf: &ParsedPhpFile,
                        scope_idx: usize,
                        enclosing_fqn: Option<&str>,
                        raw: &str|
     -> Option<&PhpTypeInfo> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_php_builtin_type(trimmed) {
            return None;
        }
        let low = trimmed.to_ascii_lowercase();
        if matches!(low.as_str(), "self" | "static" | "$this") {
            return enclosing_fqn.and_then(&pick_type);
        }
        if low == "parent" {
            let cur = enclosing_fqn.and_then(&pick_type)?;
            let first_parent = cur.extends.first()?;
            let owner_pf = files_by_rel[cur.file.as_str()];
            let scope = owner_pf.scopes.get(cur.scope_idx)?;
            let parent_fqn = resolve_raw_in_scope(scope, first_parent, PhpUseKind::Type);
            return pick_type(&parent_fqn);
        }
        let scope = pf.scopes.get(scope_idx)?;
        let candidate = resolve_raw_in_scope(scope, trimmed, PhpUseKind::Type);
        if let Some(hit) = pick_type(&candidate) {
            return Some(hit);
        }
        if complete && !trimmed.starts_with('\\') && !trimmed.contains('\\') {
            if let Some(hit) = pick_type(trimmed) {
                return Some(hit);
            }
            if let Some(list) = types_by_simple.get(&low)
                && list.len() == 1
            {
                return Some(list[0]);
            }
        }
        None
    };

    // Build resolved inheritance + interface + trait graph per type FQN (lowercased key)
    let mut resolved_supers: HashMap<String, Vec<String>> = HashMap::new();
    for pf in parsed {
        for ty in &pf.types {
            let mut supers = Vec::new();
            for raw in ty
                .traits
                .iter()
                .chain(ty.extends.iter())
                .chain(ty.implements.iter())
            {
                if let Some(sup) = resolve_type(pf, ty.scope_idx, Some(&ty.fqn), raw)
                    && !sup.fqn.eq_ignore_ascii_case(&ty.fqn)
                    && !supers
                        .iter()
                        .any(|x: &String| x.eq_ignore_ascii_case(&sup.fqn))
                {
                    supers.push(sup.fqn.clone());
                }
            }
            resolved_supers.insert(ty.fqn.to_ascii_lowercase(), supers);
        }
    }

    let parents = |name: &str| {
        resolved_supers
            .get(&name.to_ascii_lowercase())
            .map(Vec::as_slice)
    };
    let sites = parsed
        .iter()
        .flat_map(|file| &file.bodies)
        .map(|body| body.uses.len())
        .sum();
    let mut find_member = cached_lookup(sites, |(owner, name, method): (&str, &str, bool)| {
        let lower = method.then(|| name.to_ascii_lowercase());
        find_in_hierarchy(owner, parents, |name_in_tree| {
            let ty = pick_type(name_in_tree)?;
            let member = if let Some(key) = &lower {
                PhpMember::find(&ty.methods, key)
            } else {
                PhpMember::find(&ty.constants, name)
            };
            Some((ty, member?))
        })
    });
    let mut find_prop = cached_lookup(sites, |(owner, prop): (&str, &str)| {
        find_in_hierarchy(owner, parents, |name_in_tree| {
            let ty = pick_type(name_in_tree)?;
            Some((ty, ty.properties.get(prop)?))
        })
    });
    let mut find_prop_type_on_type = |owner, prop| {
        let Some((ty, raw)) = find_prop((owner, prop)) else {
            return Vec::new();
        };
        let file = files_by_rel[ty.file.as_str()];
        raw.iter()
            .filter_map(|raw| resolve_type(file, ty.scope_idx, Some(&ty.fqn), raw))
            .collect()
    };

    let resolve_func = |pf: &ParsedPhpFile, scope_idx: usize, raw: &str| -> Option<&PhpFuncInfo> {
        let scope = pf.scopes.get(scope_idx)?;
        let candidate = resolve_raw_in_scope(scope, raw, PhpUseKind::Function);
        if let Some(list) = funcs_by_fqn.get(&candidate.to_ascii_lowercase()) {
            return (complete || list.len() == 1).then(|| list[0]);
        }
        // PHP unqualified function calls fall back to global namespace!
        if !raw.contains('\\') {
            let low = raw.trim().to_ascii_lowercase();
            if !complete && scope.func_uses.contains_key(&low) {
                return None;
            }
            if let Some(list) = funcs_by_fqn.get(&low) {
                return (complete || list.len() == 1).then(|| list[0]);
            }
            if complete
                && let Some(list) = funcs_by_simple.get(&low)
                && list.len() == 1
            {
                return Some(list[0]);
            }
        }
        None
    };

    for pf in parsed {
        // 1. Namespace `use` imports
        for imp in &pf.imports {
            let name = &imp.target_fqn;
            let target = match imp.kind {
                PhpUseKind::Type => {
                    pick_type(name).map(|t| (&t.file, &t.simple_name, t.line, "php_use"))
                }
                PhpUseKind::Function => funcs_by_fqn
                    .get(&name.to_ascii_lowercase())
                    .and_then(|list| list.first())
                    .map(|f| (&f.file, &f.simple_name, f.line, "php_use_function")),
                PhpUseKind::Const => consts_by_fqn
                    .get(name)
                    .map(|c| (&c.file, &c.simple_name, c.line, "php_use_const")),
            };
            if let Some((file, symbol, line, kind)) = target
                && file != &pf.rel
            {
                graph.link(
                    (&pf.rel, "<imports>", imp.line),
                    (file, symbol, line),
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("{kind}:{name}"),
                );
            }
        }

        // 2. `require` / `include` file imports
        for (inc_raw, line) in &pf.file_includes {
            if let Some(resolved) = relative_source_path(&pf.rel, inc_raw)
                && files_by_rel.contains_key(resolved.as_str())
                && resolved != pf.rel
            {
                graph.link(
                    (&pf.rel, "<imports>", *line),
                    (&resolved, "<file>", 1),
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
                graph.link(
                    (&ty.file, &ty.simple_name, ty.line),
                    (&sup.file, &sup.simple_name, sup.line),
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("php_inherit:{}->{}", ty.simple_name, sup.simple_name),
                );
                for m in &ty.methods {
                    if let Some(sm) = PhpMember::find(&sup.methods, &m.name) {
                        graph.link(
                            (&ty.file, &m.qualified_symbol, m.line),
                            (&sup.file, &sm.qualified_symbol, sm.line),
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

        for body in &pf.bodies {
            let enclosing = body.owner.as_deref();
            let class = |raw: &str| resolve_type(pf, body.scope, enclosing, raw);
            let mut results: Vec<Vec<&PhpTypeInfo>> = vec![Vec::new(); body.uses.len()];
            for (idx, (line, site)) in body.uses.iter().enumerate() {
                let origin = (pf.rel.as_str(), body.symbol.as_str(), *line);
                let source = EdgeSource::SyntaxInferred;
                if let PhpUse::Method(receiver, name, dispatch) = site {
                    let mut receiver_types: Vec<&PhpTypeInfo> = match receiver {
                        PhpReceiver::Unknown => Vec::new(),
                        PhpReceiver::Types(raw) => {
                            raw.iter().filter_map(|raw| class(raw)).collect()
                        }
                        PhpReceiver::This => enclosing.and_then(&pick_type).into_iter().collect(),
                        PhpReceiver::ThisProp(prop) => enclosing
                            .map(|owner| find_prop_type_on_type(owner, prop))
                            .unwrap_or_default(),
                        PhpReceiver::Result(prev) => results[*prev].clone(),
                    };
                    receiver_types.sort_by(|a, b| {
                        a.fqn.to_ascii_lowercase().cmp(&b.fqn.to_ascii_lowercase())
                    });
                    receiver_types.dedup_by(|a, b| a.fqn.eq_ignore_ascii_case(&b.fqn));
                    if receiver_types.is_empty() && matches!(dispatch, Dispatch::Instance) {
                        graph.link(
                            origin,
                            ("", name, 0),
                            EdgeKind::References,
                            EdgeSource::SyntaxInferred,
                            "unresolved:unknown_receiver_type".to_string(),
                        );
                    }
                    let dynamic_receiver = receiver_types.len() > 1
                        || matches!(receiver, PhpReceiver::Types(raw) if raw.len() > 1);
                    let mut result_types = Vec::new();
                    for ty in receiver_types {
                        let Some((owner, method)) = find_member((&ty.fqn, name, true)) else {
                            continue;
                        };
                        for raw in &method.return_types {
                            let candidate = if raw.eq_ignore_ascii_case("self")
                                || raw.eq_ignore_ascii_case("static")
                                || matches!(dispatch, Dispatch::Instance)
                                    && raw.eq_ignore_ascii_case("$this")
                            {
                                Some(ty)
                            } else {
                                resolve_type(
                                    files_by_rel[owner.file.as_str()],
                                    owner.scope_idx,
                                    Some(&owner.fqn),
                                    raw,
                                )
                            };
                            if let Some(candidate) = candidate
                                && !result_types.iter().any(|known: &&PhpTypeInfo| {
                                    known.fqn.eq_ignore_ascii_case(&candidate.fqn)
                                })
                            {
                                result_types.push(candidate);
                            }
                        }
                        let label = match dispatch {
                            Dispatch::Static => "php_static_call",
                            Dispatch::Instance => "php_method_call",
                            Dispatch::Array => "php_callable",
                        };
                        graph.link(
                            origin,
                            (&owner.file, &method.qualified_symbol, method.line),
                            EdgeKind::Calls,
                            if dynamic_receiver || matches!(dispatch, Dispatch::Array) {
                                EdgeSource::DynamicCandidate
                            } else {
                                EdgeSource::SyntaxInferred
                            },
                            format!("{label}:{}", method.qualified_symbol),
                        );
                    }
                    results[idx] = result_types;
                    continue;
                }
                let (target, kind, detail) = match site {
                    PhpUse::Type(name, label) => {
                        let Some(ty) = class(name) else { continue };
                        (
                            ty.location(),
                            EdgeKind::TypeRef,
                            format!("{label}:{}", ty.simple_name),
                        )
                    }
                    PhpUse::Constant(name) => {
                        let candidate =
                            resolve_raw_in_scope(&pf.scopes[body.scope], name, PhpUseKind::Const);
                        let Some(value) = consts_by_fqn.get(candidate.as_str()).or_else(|| {
                            (!name.contains('\\'))
                                .then(|| consts_by_fqn.get(name.trim()))
                                .flatten()
                        }) else {
                            continue;
                        };
                        graph.link(
                            origin,
                            (&value.file, &value.simple_name, value.line),
                            EdgeKind::References,
                            source,
                            format!("php_const_ref:{}", value.fqn),
                        );
                        continue;
                    }
                    PhpUse::Member(scope, name) => {
                        let Some(ty) = class(scope) else { continue };
                        if let Some((owner, value)) = find_member((&ty.fqn, name, false)) {
                            graph.link(
                                origin,
                                (&owner.file, &value.qualified_symbol, value.line),
                                EdgeKind::References,
                                source,
                                format!("php_const:{}", value.qualified_symbol),
                            );
                            continue;
                        }
                        (
                            ty.location(),
                            EdgeKind::References,
                            format!("php_member_ref:{}::{name}", ty.simple_name),
                        )
                    }
                    PhpUse::New(raw) => {
                        let Some(ty) = class(raw) else { continue };
                        let target = find_member((&ty.fqn, "__construct", true))
                            .map(|(owner, method)| {
                                (
                                    owner.file.as_str(),
                                    method.qualified_symbol.as_str(),
                                    method.line,
                                )
                            })
                            .unwrap_or_else(|| ty.location());
                        (
                            target,
                            EdgeKind::Calls,
                            format!("php_new:{}", ty.simple_name),
                        )
                    }
                    PhpUse::Function(raw) => {
                        let Some(f) = resolve_func(pf, body.scope, raw) else {
                            continue;
                        };
                        results[idx] = f
                            .return_types
                            .iter()
                            .filter_map(|raw| {
                                resolve_type(files_by_rel[f.file.as_str()], f.scope_idx, None, raw)
                            })
                            .collect();
                        (
                            (f.file.as_str(), f.simple_name.as_str(), f.line),
                            EdgeKind::Calls,
                            format!("php_func_call:{}", f.simple_name),
                        )
                    }
                    PhpUse::Method(_, _, _) => unreachable!("method sites are handled above"),
                };
                if target.0 != origin.0 || target.1 != origin.1 {
                    graph.link(origin, target, kind, source, detail);
                }
            }
        }
    }

    Ok(graph)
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
    use crate::test_project::write_file;
    use std::fs;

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
    fn php_parenthesized_receiver_preserves_the_inner_call_after_a_comment() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("factory.php"),
            r#"<?php
class Pipe { function send(): void {} }
function make(): Pipe { return new Pipe(); }
function invoke() { (/* factory */ make())->send(); }
"#,
        )
        .unwrap();
        let data = index_php_worktree(dir.path(), "factory").unwrap();
        let mut calls: Vec<_> = data
            .edges
            .iter()
            .filter(|edge| edge.from_symbol == "invoke" && edge.kind == EdgeKind::Calls)
            .map(|edge| edge.to_symbol.as_str())
            .collect();
        calls.sort();
        assert_eq!(calls, ["Pipe::send", "make"]);
    }

    #[test]
    fn closures_and_catch_blocks_shadow_receivers_without_changing_the_outer_scope() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            (
                "owner.php",
                "<?php class First { function hit($x = null) {} }\n\
                 class Second extends Exception { function hit() {} }\nfunction arg() {}",
            ),
            (
                "client.php",
                r#"<?php
function run(First $p) {
    $a = fn() => fn() => $p->hit(arg());
    $b = fn($p) => $p->hit();
    $c = function(Second $p) { $p->hit(); $p = unknown(); $p->hit(); };
    $d = function() use ($p) { $p = null; $p->hit(); };
    try { arg(); } catch (Second $p) { $p->hit(); }
    $p?->hit();
}
"#,
            ),
        ];
        let result = crate::resolve_candidate_calls(dir.path(), &files, &[]).unwrap();
        let mut calls: Vec<_> = result
            .edges
            .iter()
            .map(|e| (e.from_line, e.to_symbol.as_str()))
            .collect();
        calls.sort_unstable();
        assert_eq!(
            calls,
            [
                (3, "First::hit"),
                (3, "arg"),
                (5, "Second::hit"),
                (7, "Second::hit"),
                (7, "arg"),
                (8, "First::hit"),
            ]
        );
    }

    #[test]
    fn php_call_results_survive_long_chains_and_stop_after_reassignment() {
        let dir = tempfile::tempdir().unwrap();
        let body = format!(
            r#"<?php
class Pipe {{
    function next(): self {{ return $this; }}
    function send(): void {{}}
}}
function invoke(Pipe $p, $unknown) {{
    $p{}->send();
{}    $copy = $p;
    $p = $unknown;
    $copy->send();
    $p->send();
}}
"#,
            "->next()".repeat(12),
            "    $p = $p->next();\n".repeat(64)
        );
        fs::write(dir.path().join("pipe.php"), body).unwrap();
        let snap = index_php_worktree(dir.path(), "chain").unwrap();
        let lines: Vec<_> = snap
            .edges
            .iter()
            .filter(|e| e.to_symbol == "Pipe::send")
            .map(|e| e.from_line)
            .collect();
        assert_eq!(lines, [7, 74]);
        assert_eq!(
            snap.edges
                .iter()
                .filter(|e| e.to_symbol == "Pipe::next")
                .count(),
            65
        );
    }

    #[test]
    fn php_rebinding_clears_stale_local_types() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("A.php"),
            "<?php\nclass A { public function run(): void {} }\n",
        );
        write_file(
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
        );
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
        write_file(
            root.join("src/limits.php"),
            "<?php\nnamespace App;\n\nconst LIMIT = 3;\nconst OTHER = 4;\n",
        );
        write_file(
            root.join("src/global.php"),
            "<?php\ndefine('MAX_RETRY', 5);\n",
        );
        write_file(
            root.join("src/same_ns.php"),
            "<?php\nnamespace App;\n\nfunction cap(int $n): int {\n    return min($n, LIMIT);\n}\n",
        );
        write_file(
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
        );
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
            relative_source_path("app/Http/Kernel.php", "../../bootstrap/app.php").unwrap(),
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
        write_file(
            root.join("composer.json"),
            r#"{"autoload":{"psr-4":{"App\\":"src/"}}}"#,
        );
        write_file(
            root.join("src/Support/helpers.php"),
            r#"<?php
namespace App\Support;

function format_cents(int $cents): string {
    return (string) $cents;
}
"#,
        );
        write_file(
            root.join("src/Domain/OrderStatus.php"),
            r#"<?php
namespace App\Domain;

enum OrderStatus: string {
    case Pending = 'pending';
    case Paid = 'paid';
}
"#,
        );
        write_file(
            root.join("src/Domain/Auditable.php"),
            r#"<?php
namespace App\Domain;

trait Auditable {
    public function recordAudit(string $msg): void {}
}
"#,
        );
        write_file(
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
        );
        write_file(
            root.join("src/Repo/OrderRepoInterface.php"),
            r#"<?php
namespace App\Repo;

use App\Domain\Order;

interface OrderRepoInterface {
    public function find(int $id): ?Order;
    public function save(Order $order): void;
}
"#,
        );
        write_file(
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
        );
        write_file(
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
        );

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

    #[test]
    fn php_service_tokens_and_unknown_calls_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("services.php"),
            r#"<?php
namespace Sales;
class Payment { function pay() {} }
function run($container) {
    $a = $container->get(Payment::class);
    $a->pay();
    app(Payment::class)->pay();
    $container->get($runtime)->pay();
}"#,
        )
        .unwrap();
        let snap = index_php_worktree(dir.path(), "service-tokens").unwrap();
        assert_eq!(
            snap.edges
                .iter()
                .filter(|e| e.kind == EdgeKind::Calls && e.to_symbol == "Payment::pay")
                .count(),
            2,
            "{:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| e.from_line == 8
                && e.to_symbol == "pay"
                && e.unresolved_reason().is_some())
        );
    }

    #[test]
    fn php_union_receivers_keep_all_method_candidates_through_returns_and_promotion() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("payments.php"),
            r#"<?php
class ApplePay {
    function charge(): ApplePay { return $this; }
}
class BankPay {
    function charge(): BankPay { return $this; }
}
class Gateway {
    function create(): ApplePay|BankPay { return new ApplePay(); }
}
class Checkout {
    function __construct(public ApplePay|BankPay $payment) {}
    function send(): void { $this->payment->charge()->charge(); }
}
function apple_first(ApplePay|BankPay $payment): void { $payment->charge(); }
function bank_first(BankPay|ApplePay $payment): void { $payment->charge(); }
function returned(): ApplePay|BankPay { return new ApplePay(); }
function call_return(): void { returned()->charge(); }
function call_factory(): void { (new Gateway())->create()->charge(); }
function unknown_receiver($payment): void { $payment->charge(); }
"#,
        )
        .unwrap();

        let snap = index_php_worktree(dir.path(), "union-types").unwrap();
        let candidate_calls = |caller: &str| {
            let mut targets: Vec<_> = snap
                .edges
                .iter()
                .filter(|edge| {
                    edge.from_symbol == caller
                        && edge.kind == EdgeKind::Calls
                        && matches!(
                            edge.to_symbol.as_str(),
                            "ApplePay::charge" | "BankPay::charge"
                        )
                })
                .map(|edge| (edge.to_symbol.as_str(), edge.source))
                .collect();
            targets.sort_by_key(|(symbol, _)| *symbol);
            targets
        };
        for caller in [
            "Checkout::send",
            "apple_first",
            "bank_first",
            "call_return",
            "call_factory",
        ] {
            let calls = candidate_calls(caller);
            assert_eq!(
                calls.iter().map(|(symbol, _)| *symbol).collect::<Vec<_>>(),
                ["ApplePay::charge", "BankPay::charge"],
                "missing a union candidate for {caller}: {:#?}",
                snap.edges
            );
            assert!(
                calls
                    .iter()
                    .all(|(_, source)| *source == EdgeSource::DynamicCandidate)
            );
        }
        assert!(
            !snap.edges.iter().any(|edge| {
                edge.from_symbol == "unknown_receiver"
                    && edge.kind == EdgeKind::Calls
                    && matches!(
                        edge.to_symbol.as_str(),
                        "ApplePay::charge" | "BankPay::charge"
                    )
            }),
            "untyped receivers must not acquire unrelated class methods"
        );
    }
}
