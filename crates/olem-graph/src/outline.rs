use olem_proto::{FileOutline, GrammarId, SymbolEntry};
use std::borrow::Cow;
use tree_sitter::Node;
pub use tree_sitter::Tree;

use crate::grammars::parse_tree;

pub fn build_bounded_line_offsets(text: &str, max_doc_bytes: usize) -> anyhow::Result<Vec<usize>> {
    anyhow::ensure!(
        text.len() <= max_doc_bytes,
        "file line index exceeds explore execution byte limit"
    );
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let max_lines = (max_doc_bytes - text.len()) / std::mem::size_of::<usize>();
    anyhow::ensure!(
        max_lines >= 1,
        "file line index exceeds explore execution byte limit"
    );
    let bytes = text.as_bytes();
    let init_cap = (bytes.len() / 40 + 1).clamp(1, 65_536).min(max_lines);
    let mut offsets = Vec::with_capacity(init_cap);
    offsets.push(0);
    let scan_end = bytes.len() - 1;
    for newline in memchr::memchr_iter(b'\n', bytes) {
        if newline >= scan_end {
            break;
        }
        if offsets.len() == max_lines {
            anyhow::bail!("file line index exceeds explore execution byte limit");
        }
        offsets.push(newline + 1);
    }
    Ok(offsets)
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Embedded `<script>` block inside a Vue or Svelte single-file component.
#[derive(Debug, Clone)]
pub struct EmbeddedScriptBlock {
    pub grammar: GrammarId,
    pub body_start_byte: usize,
    pub body_end_byte: usize,
    /// 0-based line count before `body_start_byte` (add to 1-based inner line to get SFC line).
    pub start_line_offset: usize,
}

struct SfcSection {
    start: usize,
    body_start: usize,
    body_end: usize,
    end: usize,
}

fn sfc_sections<'a>(lower: &'a str, tag: &str) -> impl Iterator<Item = SfcSection> + use<'a> {
    let open = format!("<{tag}");
    let close = format!("</{tag}");
    let mut cursor = 0;
    std::iter::from_fn(move || {
        loop {
            let start = cursor + lower[cursor..].find(&open)?;
            cursor = start + open.len();
            if !matches!(
                lower.as_bytes().get(cursor),
                Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
            ) {
                continue;
            }
            cursor += lower[cursor..].find('>')? + 1;
            if lower[start..cursor].ends_with("/>") {
                continue;
            }
            let body_start = cursor;
            let body_end = body_start + lower[body_start..].find(&close)?;
            cursor = lower[body_end..]
                .find('>')
                .map_or(lower.len(), |off| body_end + off + 1);
            return Some(SfcSection {
                start,
                body_start,
                body_end,
                end: cursor,
            });
        }
    })
}

fn script_grammar(open_header: &str) -> GrammarId {
    if open_header.contains("lang=\"tsx\"") || open_header.contains("lang='tsx'") {
        GrammarId::Tsx
    } else if open_header.contains("lang=\"ts\"")
        || open_header.contains("lang='ts'")
        || open_header.contains("lang=\"typescript\"")
        || open_header.contains("lang='typescript'")
    {
        GrammarId::TypeScript
    } else {
        GrammarId::JavaScript
    }
}

/// Extracts `<script>` blocks from Vue / Svelte files, mapping `lang="ts|tsx"` to TS/TSX grammars.
pub fn extract_sfc_script_blocks(source: &str) -> Vec<EmbeddedScriptBlock> {
    let lower = source.to_ascii_lowercase();
    let mut previous = 0;
    let mut start_line_offset = 0;
    sfc_sections(&lower, "script")
        .map(|section| {
            start_line_offset +=
                memchr::memchr_iter(b'\n', &source.as_bytes()[previous..section.body_start])
                    .count();
            previous = section.body_start;
            EmbeddedScriptBlock {
                grammar: script_grammar(&lower[section.start..section.body_start]),
                body_start_byte: section.body_start,
                body_end_byte: section.body_end,
                start_line_offset,
            }
        })
        .collect()
}

/// Extracts a flat symbol outline for a source file using its language grammar.
pub fn extract_outline(path: &str, grammar: GrammarId, source: &str) -> FileOutline {
    extract_outline_with_tree(path, grammar, source, None)
}

/// Extracts a flat symbol outline reusing a pre-parsed Tree-sitter `Tree`.
pub fn extract_outline_with_tree(
    path: &str,
    grammar: GrammarId,
    source: &str,
    tree: Option<&Tree>,
) -> FileOutline {
    let total_lines = memchr::memchr_iter(b'\n', source.as_bytes()).count()
        + usize::from(!source.is_empty() && !source.ends_with('\n'));
    let spans = match tree {
        Some(t) => collect_symbol_spans_with_tree(grammar, source, t),
        None => collect_symbol_spans(grammar, source),
    };
    let symbols = spans
        .into_iter()
        .map(|s| SymbolEntry {
            name: s.qualified_name,
            kind: s.kind,
            start_line: s.start_line,
            end_line: s.end_line,
            signature: s.signature,
        })
        .collect();

    FileOutline {
        path: path.to_string(),
        grammar,
        total_lines,
        symbols,
    }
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
    collect_tree_symbols(grammar, source, tree, None::<std::iter::Empty<usize>>)
}

/// Visit just the enclosing declarations for byte offsets in ascending order.
pub fn symbol_spans_at_offsets(
    grammar: GrammarId,
    source: &str,
    tree: &Tree,
    offsets: impl Iterator<Item = usize>,
) -> Vec<SymbolSpan> {
    collect_tree_symbols(grammar, source, tree, Some(offsets))
}

fn collect_tree_symbols(
    grammar: GrammarId,
    source: &str,
    tree: &Tree,
    offsets: Option<impl Iterator<Item = usize>>,
) -> Vec<SymbolSpan> {
    let mut out = Vec::new();
    let mut scopes: Vec<(u32, &str)> = Vec::new();
    let visit = |node: Node<'_>, depth| {
        if !node.is_named() {
            return false;
        }
        while scopes.last().is_some_and(|(level, _)| *level >= depth) {
            scopes.pop();
        }
        let scope = scopes.last().map(|&(_, name)| name);
        if let Some(name) = push_symbol(node, grammar, source, scope, &mut out) {
            scopes.push((depth, name));
        }
        true
    };
    if let Some(offsets) = offsets {
        walk_at_offsets(tree.root_node(), offsets, visit);
    } else {
        walk_preorder(tree.root_node(), visit);
    }
    out
}

pub(crate) fn walk_at_offsets<'tree>(
    root: Node<'tree>,
    offsets: impl IntoIterator<Item = usize>,
    mut visit: impl FnMut(Node<'tree>, u32) -> bool,
) {
    // Matches are in source order. Keep the common ancestors on the
    // cursor so each enclosing declaration is visited at most once.
    let mut cursor = root.walk();
    let mut skip_to = 0;
    for offset in offsets {
        if offset < skip_to {
            continue;
        }
        while cursor.node().end_byte() <= offset && cursor.goto_parent() {}
        while cursor.goto_first_child_for_byte(offset).is_some() {
            let node = cursor.node();
            if node.start_byte() > offset {
                cursor.goto_parent();
                break;
            }
            if !visit(node, cursor.depth()) {
                skip_to = node.end_byte();
                break;
            }
        }
    }
}

pub fn walk_preorder<'tree>(
    root: Node<'tree>,
    mut visit_children: impl FnMut(Node<'tree>, u32) -> bool,
) {
    let mut cursor = root.walk();
    let mut depth = 0u32;
    loop {
        if visit_children(cursor.node(), depth) && cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
            depth -= 1;
        }
    }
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

    spans.iter().filter(|s| s.name == target).cloned().collect()
}

/// Finds all symbol byte ranges matching `symbol` (either simple name or qualified `Parent::name`).
pub fn find_symbol_spans(grammar: GrammarId, source: &str, symbol: &str) -> Vec<SymbolSpan> {
    match parse_tree(grammar, source) {
        Some(tree) => find_symbol_spans_with_tree(grammar, source, &tree, symbol),
        None => find_symbol_spans_in(&fallback_spans(grammar, source), symbol),
    }
}

/// Finds all symbol byte ranges matching `symbol` reusing a pre-parsed Tree-sitter `Tree`.
pub fn find_symbol_spans_with_tree(
    grammar: GrammarId,
    source: &str,
    tree: &Tree,
    symbol: &str,
) -> Vec<SymbolSpan> {
    let leaf = symbol.trim().rsplit(['.', ':']).next().unwrap();
    // Generated names such as Rust trait impls need not appear verbatim.
    let needle =
        (leaf.len() >= 2 && leaf.chars().all(|c| c == '_' || c.is_alphanumeric())).then_some(leaf);
    let offsets = needle.map(|text| source.match_indices(text).map(|(offset, _)| offset));
    let spans = collect_tree_symbols(grammar, source, tree, offsets);
    let matches = find_symbol_spans_in(&spans, symbol);
    #[cfg(debug_assertions)]
    if needle.is_some() && source.len() <= 16_384 {
        let all = collect_symbol_spans_with_tree(grammar, source, tree);
        debug_assert_eq!(matches, find_symbol_spans_in(&all, symbol));
    }
    matches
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
            GrammarId::Gdscript => {
                let text = source[child.byte_range()].trim_start();
                matches!(
                    kind,
                    "tool_statement" | "class_name_statement" | "extends_statement"
                ) || (kind == "annotation"
                    && (text.starts_with("@tool") || text.starts_with("@icon")))
                    || (kind == "const_statement"
                        && (text.contains("preload(") || text.contains("load(")))
            }
            GrammarId::Php => {
                kind == "namespace_use_declaration"
                    || (kind == "expression_statement"
                        && child.named_child(0).is_some_and(|inner| {
                            matches!(
                                inner.kind(),
                                "require_expression"
                                    | "require_once_expression"
                                    | "include_expression"
                                    | "include_once_expression"
                            )
                        }))
            }
            GrammarId::Bash
            | GrammarId::Vue
            | GrammarId::Svelte
            | GrammarId::CSharp
            | GrammarId::Kotlin
            | GrammarId::Swift
            | GrammarId::Ruby
            | GrammarId::Markdown
            | GrammarId::Json
            | GrammarId::Yaml
            | GrammarId::Toml
            | GrammarId::Sql
            | GrammarId::PlainText => false,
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
        ) || (grammar == GrammarId::Php
            && (matches!(kind, "php_tag" | "declare_statement")
                || (kind == "namespace_definition"
                    && child.child_by_field_name("body").is_none())
                || (kind == "text" && source[child.byte_range()].trim().is_empty())));
        if is_trivially_skippable {
            continue;
        }

        // Braced PHP namespace (`namespace App { use Foo\Bar; ... }`): scan its leading use block
        // if no top-level imports have been seen yet.
        if grammar == GrammarId::Php
            && first.is_none()
            && kind == "namespace_definition"
            && let Some(ns_body) = child.child_by_field_name("body")
        {
            let mut nsc = ns_body.walk();
            for ns_child in ns_body.named_children(&mut nsc) {
                let nkind = ns_child.kind();
                if nkind == "namespace_use_declaration" {
                    let s = (ns_child.start_byte(), ns_child.start_position().row + 1);
                    if first.is_none() {
                        first = Some(s);
                    }
                    last = Some((ns_child.end_byte(), ns_child.end_position().row + 1));
                } else if matches!(nkind, "comment" | "line_comment" | "block_comment") {
                    continue;
                } else {
                    break;
                }
            }
            if first.is_some() {
                break;
            }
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
            || (prev.starts_with('@') && !prev.starts_with("@tool") && !prev.starts_with("@icon"))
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

/// Collects all symbol spans for any supported grammar (Tree-sitter AST or lightweight pure-Rust).
pub fn collect_symbol_spans(grammar: GrammarId, source: &str) -> Vec<SymbolSpan> {
    if let Some(tree) = parse_tree(grammar, source) {
        return collect_symbol_spans_with_tree(grammar, source, &tree);
    }
    fallback_spans(grammar, source)
}

fn fallback_spans(grammar: GrammarId, source: &str) -> Vec<SymbolSpan> {
    match grammar {
        GrammarId::Vue | GrammarId::Svelte => collect_sfc_spans(source),
        GrammarId::Markdown => collect_markdown_spans(source),
        GrammarId::CSharp
        | GrammarId::Kotlin
        | GrammarId::Swift
        | GrammarId::Ruby
        | GrammarId::Json
        | GrammarId::Toml
        | GrammarId::Yaml
        | GrammarId::Sql => collect_line_spans(grammar, source),
        _ => Vec::new(),
    }
}

// These grammars start a new section at each recognized line. Track offsets
// while scanning, so the line table and a second pass over declarations are unnecessary.
fn collect_line_spans(grammar: GrammarId, source: &str) -> Vec<SymbolSpan> {
    let mut out: Vec<SymbolSpan> = Vec::new();
    let mut json = JsonDepth::default();
    let mut open = false;
    let mut offset = 0;
    for (idx, raw) in source.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim();
        let item = match grammar {
            GrammarId::Json => json.key(line).map(|key| ("key", key)),
            GrammarId::Yaml => yaml_key(line).map(|key| ("key", key)),
            GrammarId::Toml => toml_item(trimmed, out.is_empty()),
            GrammarId::Sql if open => None,
            GrammarId::Sql => sql_declaration(trimmed),
            _ => code_declaration(trimmed),
        };
        if let Some((kind, name)) = item {
            let bare = if grammar == GrammarId::Sql {
                name.rsplit('.').next().unwrap_or(name)
            } else {
                name
            };
            out.push(SymbolSpan {
                name: bare.into(),
                qualified_name: name.into(),
                kind: kind.into(),
                start_byte: start,
                end_byte: offset,
                start_line: idx + 1,
                end_line: idx + 1,
                signature: clip_sig(trimmed),
            });
            open = grammar != GrammarId::Toml || kind != "key";
        } else if open {
            let last = out.last_mut().unwrap();
            last.end_line = idx + 1;
            last.end_byte = offset;
        }
        if grammar == GrammarId::Sql && line.contains(';') {
            open = false;
        }
    }
    out
}

/// Fallback for C#, Kotlin, Swift and Ruby without an installed grammar.
fn code_declaration(trimmed: &str) -> Option<(&'static str, &str)> {
    const MODIFIERS: &[&str] = &[
        "public",
        "private",
        "protected",
        "internal",
        "fileprivate",
        "open",
        "static",
        "final",
        "abstract",
        "sealed",
        "override",
        "virtual",
        "async",
        "suspend",
        "inline",
        "data",
        "partial",
        "readonly",
        "export",
    ];
    let mut tokens = trimmed
        .split_whitespace()
        .skip_while(|token| MODIFIERS.contains(token));
    let kw = tokens.next()?;
    let kind = match kw {
        "class" | "record" | "actor" => "class",
        "interface" | "protocol" => "interface",
        "struct" => "struct",
        "enum" => "enum",
        "trait" => "trait",
        "module" | "namespace" => "module",
        "object" => "object",
        "func" | "fun" | "def" | "function" => "function",
        _ => return None,
    };
    let name = tokens
        .next()?
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '$' | '.' | ':'))
        .next()?
        .trim_matches(['.', ':']);
    (!name.is_empty()).then_some((kind, name))
}

fn line_starts_table(source: &str) -> Vec<usize> {
    let bytes = source.as_bytes();
    let mut starts = Vec::with_capacity(bytes.len() / 40 + 2);
    starts.push(0);
    for i in memchr::memchr_iter(b'\n', bytes) {
        if i + 1 < bytes.len() {
            starts.push(i + 1);
        }
    }
    starts
}

fn byte_to_line_1based(starts: &[usize], offset: usize) -> usize {
    starts.partition_point(|&s| s <= offset).max(1)
}

fn clip_sig(s: &str) -> String {
    let t = s.trim();
    if t.len() <= 120 {
        return t.to_string();
    }
    format!("{}...", &t[..t.floor_char_boundary(120)])
}

fn collect_sfc_spans(source: &str) -> Vec<SymbolSpan> {
    let mut out = Vec::new();
    let lower = source.to_ascii_lowercase();
    let starts = line_starts_table(source);
    for tag in ["template", "script", "style"] {
        for section in sfc_sections(&lower, tag) {
            let SfcSection {
                start,
                body_start,
                body_end,
                end,
            } = section;
            out.push(SymbolSpan {
                name: tag.into(),
                qualified_name: tag.into(),
                kind: "section".into(),
                start_byte: start,
                end_byte: end,
                start_line: byte_to_line_1based(&starts, start),
                end_line: byte_to_line_1based(&starts, end - 1),
                signature: clip_sig(&source[start..body_start]),
            });
            if tag != "script" {
                continue;
            }
            let grammar = script_grammar(&lower[start..body_start]);
            let body = &source[body_start..body_end];
            if let Some(tree) = parse_tree(grammar, body) {
                let offset = byte_to_line_1based(&starts, body_start) - 1;
                for mut symbol in collect_symbol_spans_with_tree(grammar, body, &tree) {
                    symbol.start_byte += body_start;
                    symbol.end_byte += body_start;
                    symbol.start_line += offset;
                    symbol.end_line += offset;
                    out.push(symbol);
                }
            }
        }
    }
    out.sort_by_key(|s| (s.start_line, s.start_byte));
    out
}

fn collect_markdown_spans(source: &str) -> Vec<SymbolSpan> {
    let mut out: Vec<SymbolSpan> = Vec::new();
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut fence = None;
    let mut offset = 0;
    for (idx, raw) in source.split_inclusive('\n').enumerate() {
        let trimmed = raw.trim_start();
        if trimmed.starts_with("~~~") || trimmed.starts_with("```") {
            let mark = trimmed.as_bytes()[0];
            if fence.is_none() {
                fence = Some(mark);
            } else if fence == Some(mark) {
                fence = None;
            }
        } else if fence.is_none() {
            let level = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=4).contains(&level) && trimmed.as_bytes().get(level) == Some(&b' ') {
                let title = trimmed[level + 1..].trim().trim_end_matches('#').trim();
                if !title.is_empty() {
                    while open.last().is_some_and(|(prev, _)| *prev >= level) {
                        open.pop();
                    }
                    open.push((level, out.len()));
                    out.push(SymbolSpan {
                        name: title.into(),
                        qualified_name: title.into(),
                        kind: format!("h{level}"),
                        start_byte: offset,
                        end_byte: offset + raw.len(),
                        start_line: idx + 1,
                        end_line: idx + 1,
                        signature: clip_sig(trimmed),
                    });
                }
            }
        }
        offset += raw.len();
        for &(_, index) in &open {
            out[index].end_line = idx + 1;
            out[index].end_byte = offset;
        }
    }
    out
}

#[derive(Default)]
struct JsonDepth {
    depth: usize,
    quoted: bool,
    escaped: bool,
}

impl JsonDepth {
    fn key<'a>(&mut self, line: &'a str) -> Option<&'a str> {
        let top_level = self.depth == 1;
        for b in line.bytes() {
            match b {
                _ if self.escaped => self.escaped = false,
                b'\\' if self.quoted => self.escaped = true,
                b'"' => self.quoted = !self.quoted,
                b'{' | b'[' if !self.quoted => self.depth += 1,
                b'}' | b']' if !self.quoted => self.depth = self.depth.saturating_sub(1),
                _ => {}
            }
        }
        if !top_level {
            return None;
        }
        let (key, rest) = line.trim_start().strip_prefix('"')?.split_once('"')?;
        (!key.is_empty() && rest.trim_start().starts_with(':')).then_some(key)
    }
}

fn toml_item(line: &str, first: bool) -> Option<(&'static str, &str)> {
    let (kind, name) =
        if let Some((name, _)) = line.strip_prefix("[[").and_then(|s| s.split_once("]]")) {
            ("array_table", name.trim())
        } else if let Some((name, _)) = line.strip_prefix('[').and_then(|s| s.split_once(']')) {
            ("table", name.trim())
        } else if first && !line.starts_with('#') {
            (
                "key",
                line.split_once('=')?.0.trim().trim_matches(['"', '\'']),
            )
        } else {
            return None;
        };
    (!name.is_empty()).then_some((kind, name))
}

fn yaml_key(line: &str) -> Option<&str> {
    if line.starts_with([' ', '\t', '#', '-', '.']) {
        return None;
    }
    let key = line.split_once(':')?.0.trim().trim_matches(['"', '\'']);
    (!key.is_empty() && !key.contains(' ')).then_some(key)
}

fn sql_declaration(line: &str) -> Option<(&'static str, &str)> {
    if !line
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("CREATE "))
        && !line
            .get(..12)
            .is_some_and(|s| s.eq_ignore_ascii_case("ALTER TABLE "))
    {
        return None;
    }
    let mut tokens = line.split_whitespace().skip(1);
    let kind = loop {
        match tokens.next()?.to_ascii_uppercase().as_str() {
            "OR" | "REPLACE" | "TEMP" | "TEMPORARY" | "UNIQUE" | "MATERIALIZED" | "RECURSIVE" => {
                continue;
            }
            "TABLE" => break "table",
            "VIEW" => break "view",
            "FUNCTION" => break "function",
            "PROCEDURE" => break "procedure",
            "INDEX" => break "index",
            "TYPE" => break "type",
            "TRIGGER" => break "trigger",
            _ => return None,
        }
    };
    let mut name = tokens.next()?;
    if name.eq_ignore_ascii_case("CONCURRENTLY")
        || (name.eq_ignore_ascii_case("IF")
            && tokens.next().is_some_and(|t| t.eq_ignore_ascii_case("NOT"))
            && tokens
                .next()
                .is_some_and(|t| t.eq_ignore_ascii_case("EXISTS")))
    {
        name = tokens.next()?;
    }
    let name = name
        .split('(')
        .next()?
        .trim_matches(['"', '`', '[', ']', ';']);
    (!name.is_empty()).then_some((kind, name))
}

pub(crate) fn declaration_line<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    let decl_start = node
        .named_child(0)
        .filter(|c| matches!(c.kind(), "annotations" | "attribute_list"))
        .and_then(|ann| {
            let after = source.get(ann.end_byte()..node.end_byte())?;
            after
                .trim_start_matches([' ', '\t'])
                .starts_with(['\r', '\n'])
                .then(|| {
                    let trimmed = after.trim_start_matches([' ', '\t', '\r', '\n']);
                    node.end_byte() - trimmed.len()
                })
        })
        .unwrap_or_else(|| node.start_byte());
    let slice = &source[decl_start..node.end_byte()];
    let raw_first = match memchr::memchr(b'\n', slice.as_bytes()) {
        Some(nl) => &slice[..nl],
        None => slice,
    };
    raw_first.trim()
}

fn first_line_signature(source: &str, node: Node<'_>) -> String {
    clip_sig(declaration_line(source, node))
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    &source[node.start_byte()..node.end_byte()]
}

pub(crate) fn c_declarator_name<'a>(mut node: Node<'_>, source: &'a str) -> Option<&'a str> {
    loop {
        if matches!(
            node.kind(),
            "identifier"
                | "field_identifier"
                | "type_identifier"
                | "destructor_name"
                | "qualified_identifier"
        ) {
            let name = node_text(node, source).trim();
            return (!name.is_empty()).then_some(name);
        }
        node = node.child_by_field_name("declarator").or_else(|| {
            let mut cursor = node.walk();
            node.named_children(&mut cursor).find(|child| {
                matches!(
                    child.kind(),
                    "identifier"
                        | "field_identifier"
                        | "qualified_identifier"
                        | "function_declarator"
                        | "pointer_declarator"
                        | "reference_declarator"
                )
            })
        })?;
    }
}

pub(crate) fn c_parameter_list(declarator: Node<'_>) -> Option<Node<'_>> {
    let mut stack = vec![declarator];
    while let Some(node) = stack.pop() {
        if node.kind() == "parameter_list" {
            return Some(node);
        }
        stack.extend(node.named_children(&mut node.walk()));
    }
    None
}

pub(crate) fn gdscript_symbol_kind(node: Node<'_>) -> Option<&'static str> {
    Some(match node.kind() {
        "function_definition" | "constructor_definition" => "func",
        "class_definition" => "class",
        "class_name_statement" => "class_name",
        "signal_statement" => "signal",
        "enum_definition" => "enum",
        "const_statement" => "const",
        "variable_statement" => "var",
        _ => return None,
    })
}

pub(crate) fn gdscript_symbol_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() == "constructor_definition" {
        return Some("_init");
    }
    let mut cursor = node.walk();
    node.child_by_field_name("name")
        .into_iter()
        .chain(
            node.named_children(&mut cursor)
                .filter(|ch| matches!(ch.kind(), "name" | "identifier")),
        )
        .map(|child| node_text(child, source).trim())
        .find(|name| !name.is_empty())
}

fn is_gdscript_class_scope_member(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| {
        matches!(p.kind(), "source" | "class_body")
            || (p.kind() == "body" && p.parent().is_some_and(|gp| gp.kind() == "class_definition"))
    })
}

// A single property or constant uses the entire declaration span. When the
// declaration is shared, use the span of each element. Two elements suffice
// to distinguish these cases, regardless of the total number of siblings.
fn php_member_name<'a>(node: Node<'_>, source: &'a str, kind: &str) -> Option<&'a str> {
    let (declaration, element) = if kind == "const" {
        ("const_declaration", "const_element")
    } else {
        ("property_declaration", "property_element")
    };
    let whole = node.kind() == declaration;
    let parent = if whole {
        node
    } else {
        node.parent().filter(|p| p.kind() == declaration)?
    };
    let mut cursor = parent.walk();
    let mut elements = parent
        .named_children(&mut cursor)
        .filter(|child| child.kind() == element);
    let first = elements.next()?;
    if whole != elements.next().is_none() {
        return None;
    }
    let item = if whole { first } else { node };
    let name = if kind == "const" {
        let ident = item
            .named_children(&mut item.walk())
            .find(|child| child.kind() == "name")?;
        node_text(ident, source).trim()
    } else {
        node_text(item.child_by_field_name("name")?, source)
            .trim()
            .trim_start_matches('$')
    };
    (!name.is_empty()).then_some(name)
}

fn push_symbol<'a>(
    node: Node<'_>,
    grammar: GrammarId,
    source: &'a str,
    scope: Option<&str>,
    out: &mut Vec<SymbolSpan>,
) -> Option<&'a str> {
    use GrammarId::*;
    let (kind, opens_scope) = match (grammar, node.kind()) {
        (Rust, "function_item") => ("fn", false),
        (Rust, "struct_item") => ("struct", false),
        (Rust, "enum_item") => ("enum", false),
        (Rust, "trait_item") | (Php, "trait_declaration") => ("trait", true),
        (Rust, "impl_item") => ("impl", true),
        (Rust, "mod_item") => ("mod", true),
        (Rust, "const_item" | "static_item" | "type_item") => {
            (node.kind().trim_end_matches("_item"), false)
        }

        (TypeScript | Tsx | JavaScript, "function_declaration") => ("function", false),
        (TypeScript | Tsx | JavaScript, "variable_declarator")
            if matches!(
                node.child_by_field_name("value")?.kind(),
                "arrow_function" | "function_expression" | "function"
            ) =>
        {
            ("function", false)
        }
        (TypeScript | Tsx | JavaScript, "interface_declaration") => ("interface", false),
        (TypeScript | Tsx | JavaScript, "type_alias_declaration") | (Go, "type_spec") => {
            ("type", false)
        }
        (TypeScript | Tsx | JavaScript, "enum_declaration") => ("enum", false),
        (TypeScript | Tsx | JavaScript, "method_definition")
        | (Go | Java | Php, "method_declaration")
        | (Java, "constructor_declaration") => ("method", false),

        (TypeScript | Tsx | JavaScript | Java | Php, "class_declaration")
        | (Python, "class_definition") => ("class", true),
        (Java | Php, "interface_declaration") | (Java, "annotation_type_declaration") => {
            ("interface", true)
        }
        (Java | Php, "enum_declaration") => ("enum", true),
        (Java, "record_declaration") => ("record", true),
        (Python, "function_definition") => ("def", false),
        (Go, "function_declaration") => ("func", false),
        (C | Cpp | Bash | Php, "function_definition") => ("function", false),
        (C | Cpp, "struct_specifier" | "class_specifier") => {
            node.child_by_field_name("body")?;
            (node.kind().trim_end_matches("_specifier"), true)
        }

        (Gdscript, _) => {
            let kind = gdscript_symbol_kind(node)?;
            if matches!(kind, "const" | "var") && !is_gdscript_class_scope_member(node) {
                return None;
            }
            (kind, kind == "class")
        }

        (Php, "enum_case") => ("case", false),
        (Php, "const_declaration" | "const_element") => ("const", false),
        (Php, "property_declaration" | "property_element") => ("property", false),
        _ => return None,
    };
    let short = match (grammar, kind) {
        (Rust, "impl") => node_text(node.child_by_field_name("type")?, source).trim(),
        (C | Cpp, "function") => {
            c_declarator_name(node.child_by_field_name("declarator")?, source)?
        }
        (Gdscript, _) => gdscript_symbol_name(node, source)?,
        (Php, "property" | "const") => php_member_name(node, source, kind)?,
        _ => node_text(node.child_by_field_name("name")?, source).trim(),
    };
    let name = if kind == "impl"
        && let Some(tr) = node.child_by_field_name("trait")
    {
        format!("{} for {short}", node_text(tr, source).trim())
    } else {
        short.to_owned()
    };
    let receiver = if grammar == Go && kind == "method" {
        extract_go_receiver_type(node, source)
    } else {
        None
    };
    let qualified_name = match receiver.as_deref().or(scope) {
        Some(parent) if kind != "impl" => format!("{parent}::{name}"),
        _ => name.clone(),
    };
    out.push(SymbolSpan {
        name,
        qualified_name,
        kind: kind.into(),
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row + 1,
        end_line: node.end_position().row + 1,
        signature: first_line_signature(source, node),
    });
    opens_scope.then_some(short)
}

#[cfg(test)]
mod p1_outline_tests {
    use super::*;

    #[test]
    fn offset_lookup_keeps_enclosing_declarations_without_unrelated_siblings() {
        let source = "struct Cart; impl Cart { fn skip() {} fn total(x: u32) -> u32 { (x + 1) * 2 } }\nfn fee(x: u32) -> u32 { x - 1 }";
        let tree = parse_tree(GrammarId::Rust, source).unwrap();
        let offsets = source
            .match_indices(['+', '*', '-'])
            .filter(|&(i, _)| !source[i..].starts_with("->"))
            .map(|(i, _)| i);
        let found = symbol_spans_at_offsets(GrammarId::Rust, source, &tree, offsets);
        let names: Vec<_> = found.iter().map(|s| s.qualified_name.as_str()).collect();
        assert_eq!(names, ["Cart", "Cart::total", "fee"]);
    }

    #[test]
    fn vue_svelte_md_json_toml_yaml_sql_outlines_work() {
        let vue = "<template>\n  <div>{{ count }}</div>\n</template>\n<script setup lang=\"ts\">\nexport function increment(v: number): number {\n  return v + 1;\n}\n</script>\n";
        let vue_out = extract_outline("App.vue", GrammarId::Vue, vue);
        let inc = vue_out
            .symbols
            .iter()
            .find(|s| s.name == "increment")
            .expect("increment symbol");
        assert_eq!(inc.start_line, 5);
        assert!(vue_out.symbols.iter().any(|s| s.name == "template"));

        let md = "# Intro\nHello\n```md\n# FakeHeading\n```\n## Usage\nRun olem\n";
        let md_out = extract_outline("README.md", GrammarId::Markdown, md);
        assert!(
            md_out
                .symbols
                .iter()
                .any(|s| s.name == "Intro" && s.start_line == 1)
        );
        assert!(
            md_out
                .symbols
                .iter()
                .any(|s| s.name == "Usage" && s.start_line == 6)
        );
        assert!(!md_out.symbols.iter().any(|s| s.name == "FakeHeading"));

        let json_src =
            "{\n  \"name\": \"olem\",\n  \"scripts\": {\n    \"dev\": \"vite\"\n  }\n}\n";
        let json_out = extract_outline("package.json", GrammarId::Json, json_src);
        assert!(
            json_out
                .symbols
                .iter()
                .any(|s| s.name == "scripts" && s.start_line == 3)
        );

        let toml_src = "[workspace]\nmembers = []\n\n[profile.release]\nlto = \"fat\"\n";
        let toml_out = extract_outline("Cargo.toml", GrammarId::Toml, toml_src);
        assert!(
            toml_out
                .symbols
                .iter()
                .any(|s| s.name == "workspace" && s.start_line == 1)
        );
        assert!(
            toml_out
                .symbols
                .iter()
                .any(|s| s.name == "profile.release" && s.start_line == 4)
        );

        let yaml_src = "services:\n  api:\n    image: app\nvolumes:\n  data: {}\n";
        let yaml_out = extract_outline("compose.yaml", GrammarId::Yaml, yaml_src);
        assert!(
            yaml_out
                .symbols
                .iter()
                .any(|s| s.name == "services" && s.start_line == 1)
        );
        assert!(
            yaml_out
                .symbols
                .iter()
                .any(|s| s.name == "volumes" && s.start_line == 4)
        );

        let sql_src = "CREATE TABLE IF NOT EXISTS settlements (\n  id BIGINT PRIMARY KEY\n);\nCREATE OR REPLACE FUNCTION calc_fee(x INT) RETURNS INT AS $$\n  SELECT x;\n$$ LANGUAGE sql;\n";
        let sql_out = extract_outline("001.sql", GrammarId::Sql, sql_src);
        assert!(
            sql_out
                .symbols
                .iter()
                .any(|s| s.name == "settlements" && s.start_line == 1 && s.end_line == 3)
        );
        assert!(
            sql_out
                .symbols
                .iter()
                .any(|s| s.name == "calc_fee" && s.start_line == 4)
        );
    }

    #[test]
    fn walk_preorder_depth_matches_parent_hops() {
        let src = "mod a {\n    mod b {\n        mod c {\n            mod d {\n                pub fn deep() -> u8 { 1 }\n            }\n            fn sibling() {}\n        }\n        impl S { fn m(&self) { let x = [1, 2]; } }\n    }\n    fn top() {}\n}\nfn last() {}\n";
        let tree = crate::grammars::parse_tree(GrammarId::Rust, src).expect("parse");
        let mut visited = 0usize;
        let mut max_depth = 0u32;
        walk_preorder(tree.root_node(), |node, depth| {
            let mut hops = 0u32;
            let mut cur = node;
            while let Some(parent) = cur.parent() {
                hops += 1;
                cur = parent;
            }
            assert_eq!(depth, hops, "node kind {}", node.kind());
            visited += 1;
            max_depth = max_depth.max(depth);
            true
        });
        assert!(visited > 50);
        assert!(max_depth >= 8);
    }

    #[test]
    fn gdscript_outline_import_block_and_multiline_annotations_work() {
        let gd_src = r#"@tool
class_name PlayerController
extends CharacterBody2D

const BulletScene = preload("res://scenes/bullet.tscn")
signal health_changed(current: int, maximum: int)
enum State { IDLE, RUNNING }
@export var move_speed: float = 240.0

func _init(initial_hp: int = 100) -> void:
	var local_only := initial_hp

@rpc("any_peer", "call_local")
func sync_motion(vel: Vector2) -> void:
	var step := vel * move_speed
	velocity = step

class Stats:
	const MAX_LEVEL = 99
	var level: int = 1
	func next_xp() -> int:
		var base := 100
		return level * base
"#;
        let out = extract_outline("player.gd", GrammarId::Gdscript, gd_src);
        assert_eq!(out.grammar, GrammarId::Gdscript);
        let names: Vec<(&str, &str)> = out
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.kind.as_str()))
            .collect();
        assert!(
            names.contains(&("PlayerController", "class_name")),
            "{names:?}"
        );
        assert!(names.contains(&("BulletScene", "const")), "{names:?}");
        assert!(names.contains(&("health_changed", "signal")), "{names:?}");
        assert!(names.contains(&("State", "enum")), "{names:?}");
        assert!(names.contains(&("move_speed", "var")), "{names:?}");
        assert!(names.contains(&("_init", "func")), "{names:?}");
        assert!(names.contains(&("sync_motion", "func")), "{names:?}");
        assert!(names.contains(&("Stats", "class")), "{names:?}");
        assert!(names.contains(&("Stats::MAX_LEVEL", "const")), "{names:?}");
        assert!(names.contains(&("Stats::level", "var")), "{names:?}");
        assert!(names.contains(&("Stats::next_xp", "func")), "{names:?}");
        assert!(
            !out.symbols.iter().any(|s| s.name.contains("local_only")
                || s.name.contains("step")
                || s.name.contains("base")),
            "function-local vars must not pollute file outline: {names:?}"
        );

        let sync_sym = out
            .symbols
            .iter()
            .find(|s| s.name == "sync_motion")
            .unwrap();
        assert!(
            sync_sym.signature.starts_with("func sync_motion("),
            "multiline @rpc annotation must not hide func signature, got: {}",
            sync_sym.signature
        );

        let imp =
            find_import_block_span(GrammarId::Gdscript, gd_src).expect("gdscript header span");
        assert_eq!(imp.start_line, 1);
        assert_eq!(imp.end_line, 5);
    }

    #[test]
    fn php_outline_extracts_types_methods_enums_attributes_and_imports() {
        let php_src = r#"<?php

declare(strict_types=1);

namespace App\Http;

use App\Models\User;
use App\Services\{AuthService, BillingService as Billing};
use function App\Helpers\format_money;

interface Payable
{
    public function charge(int $cents): bool;
}

trait Auditable
{
    public function audit(): void {}
}

enum OrderStatus: string
{
    case Pending = 'pending';
    case Paid = 'paid';
}

class OrderController implements Payable
{
    use Auditable;

    public const VERSION = 1;
    private int $retries = 3;

    #[Route('/orders')]
    public function charge(int $cents): bool
    {
        return $cents > 0;
    }
}

function boot_http(): void {}
"#;
        let out = extract_outline("OrderController.php", GrammarId::Php, php_src);
        assert_eq!(out.grammar, GrammarId::Php);
        let names: Vec<(&str, &str)> = out
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.kind.as_str()))
            .collect();
        assert!(names.contains(&("Payable", "interface")), "{names:?}");
        assert!(names.contains(&("Payable::charge", "method")), "{names:?}");
        assert!(names.contains(&("Auditable", "trait")), "{names:?}");
        assert!(names.contains(&("Auditable::audit", "method")), "{names:?}");
        assert!(names.contains(&("OrderStatus", "enum")), "{names:?}");
        assert!(
            names.contains(&("OrderStatus::Pending", "case")),
            "{names:?}"
        );
        assert!(names.contains(&("OrderStatus::Paid", "case")), "{names:?}");
        assert!(names.contains(&("OrderController", "class")), "{names:?}");
        assert!(
            names.contains(&("OrderController::VERSION", "const")),
            "{names:?}"
        );
        assert!(
            names.contains(&("OrderController::retries", "property")),
            "{names:?}"
        );
        assert!(
            names.contains(&("OrderController::charge", "method")),
            "{names:?}"
        );
        assert!(names.contains(&("boot_http", "function")), "{names:?}");

        let charge = out
            .symbols
            .iter()
            .find(|s| s.name == "OrderController::charge")
            .unwrap();
        assert!(
            charge.signature.starts_with("public function charge("),
            "multiline #[Route] attribute must not hide method signature, got: {}",
            charge.signature
        );

        let imp = find_import_block_span(GrammarId::Php, php_src).expect("php import block");
        assert_eq!(imp.start_line, 7);
        assert_eq!(imp.end_line, 9);

        let braced =
            "<?php\nnamespace App {\n    use Foo\\Bar;\n    use Foo\\Baz;\n    class X {}\n}\n";
        let braced_imp =
            find_import_block_span(GrammarId::Php, braced).expect("braced namespace import block");
        assert_eq!(braced_imp.start_line, 3);
        assert_eq!(braced_imp.end_line, 4);
    }
}
