use olem_proto::{FileOutline, GrammarId, SymbolEntry};
use std::borrow::Cow;
use tree_sitter::Node;
pub use tree_sitter::Tree;

use crate::grammars::parse_tree;

#[derive(Debug, Clone)]
pub struct SymbolSpan {
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
}

/// Extracts a flat symbol outline for a source file using its language grammar.
pub fn extract_outline(path: &str, grammar: GrammarId, source: &str) -> FileOutline {
    let tree = parse_tree(grammar, source);
    extract_outline_with_tree(path, grammar, source, tree.as_ref())
}

/// Extracts a flat symbol outline reusing a pre-parsed Tree-sitter `Tree`.
pub fn extract_outline_with_tree(
    path: &str,
    grammar: GrammarId,
    source: &str,
    tree: Option<&Tree>,
) -> FileOutline {
    let total_lines = if source.is_empty() {
        0
    } else {
        source.lines().count()
    };
    let spans = tree
        .map(|t| collect_symbol_spans_with_tree(grammar, source, t))
        .unwrap_or_default();
    extract_outline_from_spans(path, grammar, total_lines, &spans)
}

/// Builds a `FileOutline` from pre-collected `SymbolSpan`s and pre-computed `total_lines`.
pub fn extract_outline_from_spans(
    path: &str,
    grammar: GrammarId,
    total_lines: usize,
    spans: &[SymbolSpan],
) -> FileOutline {
    let symbols = spans
        .iter()
        .map(|s| SymbolEntry {
            name: s.qualified_name.clone(),
            kind: s.kind.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
            signature: s.signature.clone(),
        })
        .collect();

    FileOutline {
        path: path.to_string(),
        grammar,
        total_lines,
        symbols,
    }
}

/// Collects all symbol spans from a pre-parsed Tree-sitter `Tree`.
pub fn collect_symbol_spans_with_tree(
    grammar: GrammarId,
    source: &str,
    tree: &Tree,
) -> Vec<SymbolSpan> {
    let mut out = Vec::new();
    walk_node(tree.root_node(), grammar, source, None, &mut out);
    out
}

fn normalize_qualified_sep(sym: &str) -> Cow<'_, str> {
    if sym.contains('.') {
        Cow::Owned(sym.replace('.', "::"))
    } else {
        Cow::Borrowed(sym)
    }
}

/// Extracts the base receiver type name from a Go `method_declaration` node
/// (e.g. `func (s *Server) Close()` -> `"Server"`, `func (c *Cache[K, V]) Get()` -> `"Cache"`).
pub fn extract_go_receiver_type(node: Node<'_>, source: &str) -> Option<String> {
    fn unwrap_type_name(n: Node<'_>, source: &str) -> Option<String> {
        match n.kind() {
            "type_identifier" => {
                let s = node_text(n, source).trim();
                (!s.is_empty()).then(|| s.to_string())
            }
            "qualified_type" => n
                .child_by_field_name("name")
                .map(|c| node_text(c, source).trim().to_string())
                .filter(|s| !s.is_empty()),
            "generic_type" => n
                .child_by_field_name("type")
                .and_then(|c| unwrap_type_name(c, source))
                .or_else(|| {
                    let mut c = n.walk();
                    n.named_children(&mut c)
                        .find_map(|ch| unwrap_type_name(ch, source))
                }),
            "pointer_type" | "parenthesized_type" => {
                let mut c = n.walk();
                n.named_children(&mut c)
                    .find_map(|ch| unwrap_type_name(ch, source))
            }
            _ => {
                let mut c = n.walk();
                n.named_children(&mut c)
                    .find_map(|ch| unwrap_type_name(ch, source))
            }
        }
    }

    let recv = node.child_by_field_name("receiver")?;
    let mut c = recv.walk();
    for param in recv.named_children(&mut c) {
        if param.kind() == "parameter_declaration"
            && let Some(ty) = param.child_by_field_name("type")
            && let Some(name) = unwrap_type_name(ty, source)
        {
            return Some(name);
        }
    }
    unwrap_type_name(recv, source)
}

/// Filters pre-collected `SymbolSpan`s for `symbol` (exact qualified name first, normalized `.` <-> `::`, then simple name when unqualified).
pub fn find_symbol_spans_in(spans: &[SymbolSpan], symbol: &str) -> Vec<SymbolSpan> {
    let target = symbol.trim();
    if target.is_empty() {
        return Vec::new();
    }
    let has_qualifier = target.contains("::") || target.contains('.');
    let norm_target = normalize_qualified_sep(target);

    // First try exact qualified name match (normalizing `.` and `::`).
    let qualified: Vec<SymbolSpan> = spans
        .iter()
        .filter(|s| normalize_qualified_sep(&s.qualified_name) == norm_target)
        .cloned()
        .collect();
    if !qualified.is_empty() {
        return qualified;
    }

    // When the caller explicitly passed a qualifier (`Parent.method` or `Parent::method`),
    // allow nested suffix match (`Inner::run` matching `Outer::Inner::run`) but NEVER fall back
    // to matching an unrelated bare method name (`B::method`).
    if has_qualifier {
        let suffix = format!("::{norm_target}");
        return spans
            .iter()
            .filter(|s| normalize_qualified_sep(&s.qualified_name).ends_with(&suffix))
            .cloned()
            .collect();
    }

    spans
        .iter()
        .filter(|s| s.name == target)
        .cloned()
        .collect()
}

/// Finds all symbol byte ranges matching `symbol` (either simple name or qualified `Parent::name`).
pub fn find_symbol_spans(grammar: GrammarId, source: &str, symbol: &str) -> Vec<SymbolSpan> {
    let spans = collect_symbol_spans(grammar, source);
    find_symbol_spans_in(&spans, symbol)
}

/// Finds all symbol byte ranges matching `symbol` reusing a pre-parsed Tree-sitter `Tree`.
pub fn find_symbol_spans_with_tree(
    grammar: GrammarId,
    source: &str,
    tree: &Tree,
    symbol: &str,
) -> Vec<SymbolSpan> {
    let spans = collect_symbol_spans_with_tree(grammar, source, tree);
    find_symbol_spans_in(&spans, symbol)
}

/// Finds the contiguous top-of-file import block span for supported languages.
pub fn find_import_block_span(grammar: GrammarId, source: &str) -> Option<SymbolSpan> {
    let tree = parse_tree(grammar, source)?;
    find_import_block_span_with_tree(grammar, source, &tree)
}

/// Finds the contiguous top-of-file import block span reusing a pre-parsed Tree-sitter `Tree`.
pub fn find_import_block_span_with_tree(
    grammar: GrammarId,
    source: &str,
    tree: &Tree,
) -> Option<SymbolSpan> {
    let root = tree.root_node();
    let mut cursor = root.walk();

    let mut first: Option<(usize, usize)> = None;
    let mut last: Option<(usize, usize)> = None;
    let mut pending_attr_start: Option<(usize, usize)> = None;

    for child in root.named_children(&mut cursor) {
        let kind = child.kind();
        let is_import = match grammar {
            GrammarId::Rust => matches!(kind, "use_declaration" | "extern_crate_declaration"),
            GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript => {
                kind == "import_statement"
            }
            GrammarId::Python => matches!(kind, "import_statement" | "import_from_statement"),
            GrammarId::Go | GrammarId::Java => kind == "import_declaration",
            GrammarId::C | GrammarId::Cpp => kind == "preproc_include",
            GrammarId::Bash | GrammarId::PlainText => false,
        };

        if is_import {
            let start = pending_attr_start
                .take()
                .unwrap_or((child.start_byte(), child.start_position().row + 1));
            if first.is_none() {
                first = Some(start);
            }
            last = Some((child.end_byte(), child.end_position().row + 1));
            continue;
        }

        if grammar == GrammarId::Rust && kind == "attribute_item" {
            let text = &source[child.start_byte()..child.end_byte()];
            if !text.starts_with("#![") {
                if pending_attr_start.is_none() {
                    pending_attr_start = Some((child.start_byte(), child.start_position().row + 1));
                }
                continue;
            }
        }

        pending_attr_start = None;

        let is_trivially_skippable = matches!(
            kind,
            "line_comment"
                | "block_comment"
                | "comment"
                | "shebang"
                | "inner_attribute_item"
                | "package_clause"
                | "package_declaration"
        );
        if is_trivially_skippable {
            continue;
        }

        if first.is_some() {
            break;
        }
    }

    let ((start_byte, start_line), (end_byte, end_line)) = (first?, last?);
    let sig = source[start_byte..end_byte]
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();

    Some(SymbolSpan {
        name: "imports".to_string(),
        qualified_name: "imports".to_string(),
        kind: "imports".to_string(),
        start_byte,
        end_byte,
        start_line,
        end_line,
        signature: sig,
    })
}

/// Walks immediately preceding lines above `sym_start_byte` across contiguous attributes (`#[...]`),
/// decorators (`@...`), and doc-comments (`///`, `/** ... */`), stopping on blank or code lines.
/// Returns `(adjusted_start_byte, adjusted_1_based_line)`.
pub fn leading_attributed_start_byte(source: &str, sym_start_byte: usize) -> (usize, usize) {
    if source.is_empty() {
        return (0, 1);
    }
    let mut line_starts = vec![0usize];
    for (idx, b) in source.bytes().enumerate() {
        if b == b'\n' && idx + 1 < source.len() {
            line_starts.push(idx + 1);
        }
    }
    leading_attributed_start_byte_with_offsets(source, &line_starts, sym_start_byte)
}

/// Same as [`leading_attributed_start_byte`], reusing a pre-computed `line_offsets` table
/// (byte offset of the start of each 0-based line in `source`).
pub fn leading_attributed_start_byte_with_offsets(
    source: &str,
    line_offsets: &[usize],
    sym_start_byte: usize,
) -> (usize, usize) {
    if source.is_empty() || line_offsets.is_empty() {
        return (0, 1);
    }
    let clamped = sym_start_byte.min(source.len());
    let mut cur = line_offsets
        .partition_point(|&s| s <= clamped)
        .saturating_sub(1);

    let line_slice = |idx: usize| -> &str {
        let start = line_offsets[idx];
        let end = line_offsets.get(idx + 1).copied().unwrap_or(source.len());
        source[start..end].trim_end_matches(&['\r', '\n'][..])
    };

    let mut in_block_doc = false;
    while cur > 0 {
        let prev = line_slice(cur - 1).trim();
        if prev.is_empty() {
            break;
        }
        if in_block_doc {
            cur -= 1;
            if prev.starts_with("/**") || prev.starts_with("/*") {
                in_block_doc = false;
            }
            continue;
        }
        if (prev.starts_with("#[") && !prev.starts_with("#!["))
            || prev.starts_with('@')
            || prev.starts_with("///")
        {
            cur -= 1;
            continue;
        }
        if prev.starts_with("/**") && prev.ends_with("*/") {
            cur -= 1;
            continue;
        }
        if prev.ends_with("*/") {
            // Check upward whether this closes a `/**` doc comment block.
            let mut probe = cur - 1;
            let mut found_doc_open = false;
            loop {
                let p = line_slice(probe).trim();
                if p.starts_with("/**") {
                    found_doc_open = true;
                    break;
                }
                if p.starts_with("/*") {
                    break;
                }
                if probe == 0 {
                    break;
                }
                probe -= 1;
            }
            if found_doc_open {
                in_block_doc = true;
                cur -= 1;
                continue;
            }
        }
        break;
    }

    (line_offsets[cur], cur + 1)
}

fn collect_symbol_spans(grammar: GrammarId, source: &str) -> Vec<SymbolSpan> {
    let Some(tree) = parse_tree(grammar, source) else {
        return Vec::new();
    };
    collect_symbol_spans_with_tree(grammar, source, &tree)
}

fn first_line_signature(source: &str, node: Node<'_>) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let first = slice.lines().next().unwrap_or("").trim();
    if first.len() > 120 {
        let mut end = 120;
        while end > 0 && !first.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &first[..end])
    } else {
        first.to_string()
    }
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    &source[node.start_byte()..node.end_byte()]
}

fn child_by_field_text(node: Node<'_>, field: &str, source: &str) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| node_text(n, source).trim().to_string())
}

fn find_first_child_kind<'a>(node: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|&child| kinds.contains(&child.kind()))
}

fn extract_c_declarator_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut cur = node;
    for _ in 0..8 {
        match cur.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "destructor_name" => {
                return Some(node_text(cur, source).trim().to_string());
            }
            "qualified_identifier" => {
                return Some(node_text(cur, source).trim().to_string());
            }
            _ => {
                if let Some(next) = cur.child_by_field_name("declarator") {
                    cur = next;
                } else if let Some(next) = find_first_child_kind(
                    cur,
                    &[
                        "identifier",
                        "field_identifier",
                        "qualified_identifier",
                        "function_declarator",
                        "pointer_declarator",
                    ],
                ) {
                    cur = next;
                } else {
                    return None;
                }
            }
        }
    }
    None
}

fn classify_symbol(
    node: Node<'_>,
    grammar: GrammarId,
    source: &str,
) -> Option<(String, String, Option<String>)> {
    let kind = node.kind();
    match grammar {
        GrammarId::Rust => match kind {
            "function_item" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "fn".into(), None))
            }
            "struct_item" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "struct".into(), None))
            }
            "enum_item" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "enum".into(), None))
            }
            "trait_item" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "trait".into(), Some(name)))
            }
            "impl_item" => {
                let ty = child_by_field_text(node, "type", source)?;
                let trait_prefix = child_by_field_text(node, "trait", source);
                let label = match trait_prefix {
                    Some(tr) => format!("{tr} for {ty}"),
                    None => ty.clone(),
                };
                Some((label, "impl".into(), Some(ty)))
            }
            "mod_item" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "mod".into(), Some(name)))
            }
            "const_item" | "static_item" | "type_item" => {
                let name = child_by_field_text(node, "name", source)?;
                let k = kind.trim_end_matches("_item");
                Some((name, k.into(), None))
            }
            _ => None,
        },
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript => match kind {
            "function_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "function".into(), None))
            }
            "class_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "class".into(), Some(name)))
            }
            "interface_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "interface".into(), None))
            }
            "type_alias_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "type".into(), None))
            }
            "enum_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "enum".into(), None))
            }
            "method_definition" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "method".into(), None))
            }
            "variable_declarator" => {
                // Capture arrow functions / function expressions assigned to const/let/var
                let val = node.child_by_field_name("value")?;
                if matches!(
                    val.kind(),
                    "arrow_function" | "function_expression" | "function"
                ) {
                    let name = child_by_field_text(node, "name", source)?;
                    Some((name, "function".into(), None))
                } else {
                    None
                }
            }
            _ => None,
        },
        GrammarId::Python => match kind {
            "function_definition" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "def".into(), None))
            }
            "class_definition" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "class".into(), Some(name)))
            }
            _ => None,
        },
        GrammarId::Go => match kind {
            "function_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "func".into(), None))
            }
            "method_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "method".into(), None))
            }
            "type_spec" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "type".into(), None))
            }
            _ => None,
        },
        GrammarId::Java => match kind {
            "class_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "class".into(), Some(name)))
            }
            "interface_declaration" | "annotation_type_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "interface".into(), Some(name)))
            }
            "enum_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "enum".into(), Some(name)))
            }
            "record_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "record".into(), Some(name)))
            }
            "method_declaration" | "constructor_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "method".into(), None))
            }
            _ => None,
        },
        GrammarId::C | GrammarId::Cpp => match kind {
            "function_definition" => {
                let decl = node.child_by_field_name("declarator")?;
                let name = extract_c_declarator_name(decl, source)?;
                Some((name, "function".into(), None))
            }
            "struct_specifier" | "class_specifier" => {
                // Only record definitions with a body
                node.child_by_field_name("body")?;
                let name = child_by_field_text(node, "name", source)?;
                let k = if kind.starts_with("class") {
                    "class"
                } else {
                    "struct"
                };
                Some((name.clone(), k.into(), Some(name)))
            }
            _ => None,
        },
        GrammarId::Bash => match kind {
            "function_definition" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "function".into(), None))
            }
            _ => None,
        },
        GrammarId::PlainText => None,
    }
}

fn walk_node(
    node: Node<'_>,
    grammar: GrammarId,
    source: &str,
    scope: Option<&str>,
    out: &mut Vec<SymbolSpan>,
) {
    let mut next_scope_owned: Option<String> = None;
    if let Some((name, kind, child_scope)) = classify_symbol(node, grammar, source) {
        let explicit_parent = if grammar == GrammarId::Go && node.kind() == "method_declaration" {
            extract_go_receiver_type(node, source)
        } else {
            None
        };
        let parent_scope = explicit_parent.as_deref().or(scope);
        let qualified_name = match parent_scope {
            Some(parent) if kind != "impl" => format!("{parent}::{name}"),
            _ => name.clone(),
        };
        out.push(SymbolSpan {
            name,
            qualified_name,
            kind,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
            signature: first_line_signature(source, node),
        });
        next_scope_owned = child_scope;
    }

    let effective_scope = next_scope_owned.as_deref().or(scope);
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_node(child, grammar, source, effective_scope, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_import_block_and_leading_attributed_start() {
        let src = "// header\nuse std::fs;\nuse std::path::Path;\n\n/// Doc comment\n#[derive(Debug)]\npub struct Item {\n    pub id: u64,\n}\n";
        let imp = find_import_block_span(GrammarId::Rust, src).expect("imports expected");
        assert_eq!(imp.start_line, 2);
        assert_eq!(imp.end_line, 3);
        assert_eq!(
            &src[imp.start_byte..imp.end_byte],
            "use std::fs;\nuse std::path::Path;"
        );

        let spans = find_symbol_spans(GrammarId::Rust, src, "Item");
        assert_eq!(spans.len(), 1);
        let (adj_byte, adj_line) = leading_attributed_start_byte(src, spans[0].start_byte);
        assert_eq!(adj_line, 5);
        assert!(src[adj_byte..].starts_with("/// Doc comment"));
    }

    #[test]
    fn tree_and_line_offset_reusing_helpers_match_direct_apis() {
        let src = "use std::fs;\r\n\r\n/** Multi-line\r\n * doc\r\n */\r\n#[derive(Clone)]\r\npub struct Boxed;\r\nimpl Boxed {\r\n    pub fn run(&self) {}\r\n}\r\n";
        let tree = parse_tree(GrammarId::Rust, src).expect("tree expected");
        let base = src.as_ptr() as usize;
        let line_offsets: Vec<usize> = src
            .lines()
            .map(|l| l.as_ptr() as usize - base)
            .collect();

        let direct_outline = extract_outline("lib.rs", GrammarId::Rust, src);
        let reused_outline =
            extract_outline_with_tree("lib.rs", GrammarId::Rust, src, Some(&tree));
        assert_eq!(direct_outline.total_lines, reused_outline.total_lines);
        assert_eq!(direct_outline.symbols.len(), reused_outline.symbols.len());
        for (a, b) in direct_outline.symbols.iter().zip(&reused_outline.symbols) {
            assert_eq!(
                (&a.name, &a.kind, a.start_line, a.end_line, &a.signature),
                (&b.name, &b.kind, b.start_line, b.end_line, &b.signature)
            );
        }

        let direct_imp = find_import_block_span(GrammarId::Rust, src).unwrap();
        let reused_imp = find_import_block_span_with_tree(GrammarId::Rust, src, &tree).unwrap();
        assert_eq!(
            (direct_imp.start_byte, direct_imp.end_byte, direct_imp.start_line, direct_imp.end_line),
            (reused_imp.start_byte, reused_imp.end_byte, reused_imp.start_line, reused_imp.end_line)
        );

        let direct_sym = find_symbol_spans(GrammarId::Rust, src, "Boxed::run");
        let reused_sym = find_symbol_spans_with_tree(GrammarId::Rust, src, &tree, "Boxed::run");
        assert_eq!(direct_sym.len(), 1);
        assert_eq!(reused_sym.len(), 1);
        assert_eq!(direct_sym[0].start_byte, reused_sym[0].start_byte);

        let boxed = find_symbol_spans_with_tree(GrammarId::Rust, src, &tree, "Boxed");
        assert_eq!(
            leading_attributed_start_byte(src, boxed[0].start_byte),
            leading_attributed_start_byte_with_offsets(src, &line_offsets, boxed[0].start_byte)
        );
        assert_eq!(leading_attributed_start_byte_with_offsets("", &[], 0), (0, 1));
    }

    #[test]
    fn go_receiver_qualified_methods_and_java_record_dot_lookup() {
        let go_src = r#"package net

type Server struct{}
type Client struct{}
type Cache[K comparable, V any] struct{}

func (s *Server) Close() error { return nil }
func (c Client) Close() error { return nil }
func (c *Cache[K, V]) Get(k K) V { var zero V; return zero }
"#;
        let outline = extract_outline("net.go", GrammarId::Go, go_src);
        let names: Vec<&str> = outline.symbols.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"Server::Close"), "{names:?}");
        assert!(names.contains(&"Client::Close"), "{names:?}");
        assert!(names.contains(&"Cache::Get"), "{names:?}");

        // Both `::` and `.` qualified lookup work, and bare `Close` still finds both methods.
        let s_dot = find_symbol_spans(GrammarId::Go, go_src, "Server.Close");
        assert_eq!(s_dot.len(), 1);
        assert_eq!(s_dot[0].name, "Close");
        assert_eq!(s_dot[0].qualified_name, "Server::Close");

        let s_colon = find_symbol_spans(GrammarId::Go, go_src, "Client::Close");
        assert_eq!(s_colon.len(), 1);
        assert_eq!(s_colon[0].qualified_name, "Client::Close");

        let bare = find_symbol_spans(GrammarId::Go, go_src, "Close");
        assert_eq!(bare.len(), 2);

        // Non-existent qualified lookup must NEVER fall back to bare `Close`.
        let missing = find_symbol_spans(GrammarId::Go, go_src, "Other.Close");
        assert!(missing.is_empty(), "qualified miss must not fall back: {missing:?}");

        let java_src = r#"package demo;

public @interface Audited {}

public record Order(String id) {
    public String label() { return id; }
}
"#;
        let j_outline = extract_outline("Order.java", GrammarId::Java, java_src);
        let j_names: Vec<(&str, &str)> = j_outline
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.kind.as_str()))
            .collect();
        assert!(j_names.contains(&("Audited", "interface")), "{j_names:?}");
        assert!(j_names.contains(&("Order", "record")), "{j_names:?}");
        assert!(j_names.contains(&("Order::label", "method")), "{j_names:?}");

        let label = find_symbol_spans(GrammarId::Java, java_src, "Order.label");
        assert_eq!(label.len(), 1);
        assert_eq!(label[0].qualified_name, "Order::label");
    }
}
