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

/// Embedded `<script>` block inside a Vue or Svelte single-file component.
#[derive(Debug, Clone)]
pub struct EmbeddedScriptBlock {
    pub grammar: GrammarId,
    pub body_start_byte: usize,
    pub body_end_byte: usize,
    /// 0-based line count before `body_start_byte` (add to 1-based inner line to get SFC line).
    pub start_line_offset: usize,
}

/// Extracts `<script>` blocks from Vue / Svelte files, mapping `lang="ts|tsx"` to TS/TSX grammars.
pub fn extract_sfc_script_blocks(source: &str) -> Vec<EmbeddedScriptBlock> {
    let lower = source.to_ascii_lowercase();
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_open) = lower[cursor..].find("<script") {
        let open_pos = cursor + rel_open;
        let after_tag = open_pos + "<script".len();
        let next_ch = lower.as_bytes().get(after_tag).copied();
        if !matches!(next_ch, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            cursor = after_tag;
            continue;
        }
        let Some(rel_gt) = lower[after_tag..].find('>') else {
            break;
        };
        let tag_end = after_tag + rel_gt;
        let open_header = &lower[open_pos..=tag_end];
        if open_header.ends_with("/>") {
            cursor = tag_end + 1;
            continue;
        }
        let body_start = tag_end + 1;
        let Some(rel_close) = lower[body_start..].find("</script") else {
            break;
        };
        let body_end = body_start + rel_close;
        let grammar = if open_header.contains("lang=\"tsx\"") || open_header.contains("lang='tsx'")
        {
            GrammarId::Tsx
        } else if open_header.contains("lang=\"ts\"")
            || open_header.contains("lang='ts'")
            || open_header.contains("lang=\"typescript\"")
            || open_header.contains("lang='typescript'")
        {
            GrammarId::TypeScript
        } else {
            GrammarId::JavaScript
        };
        let start_line_offset = source[..body_start].bytes().filter(|&b| b == b'\n').count();
        blocks.push(EmbeddedScriptBlock {
            grammar,
            body_start_byte: body_start,
            body_end_byte: body_end,
            start_line_offset,
        });
        cursor = body_end + "</script".len();
    }
    blocks
}

#[inline]
fn count_source_lines(source: &str) -> usize {
    let bytes = source.as_bytes();
    if bytes.is_empty() {
        return 0;
    }
    let nl = memchr::memchr_iter(b'\n', bytes).count();
    if *bytes.last().unwrap() == b'\n' {
        nl
    } else {
        nl + 1
    }
}

/// Extracts a flat symbol outline for a source file using its language grammar.
pub fn extract_outline(path: &str, grammar: GrammarId, source: &str) -> FileOutline {
    let total_lines = count_source_lines(source);
    let spans = collect_symbol_spans(grammar, source);
    extract_outline_from_spans_owned(path, grammar, total_lines, spans)
}

/// Extracts a flat symbol outline reusing a pre-parsed Tree-sitter `Tree`.
pub fn extract_outline_with_tree(
    path: &str,
    grammar: GrammarId,
    source: &str,
    tree: Option<&Tree>,
) -> FileOutline {
    let total_lines = count_source_lines(source);
    let spans = match tree {
        Some(t) => collect_symbol_spans_with_tree(grammar, source, t),
        None => collect_symbol_spans(grammar, source),
    };
    extract_outline_from_spans_owned(path, grammar, total_lines, spans)
}

fn extract_outline_from_spans_owned(
    path: &str,
    grammar: GrammarId,
    total_lines: usize,
    spans: Vec<SymbolSpan>,
) -> FileOutline {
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
    let mut out = Vec::new();
    let mut scopes: Vec<(u32, String)> = Vec::new();
    walk_preorder(tree.root_node(), |node, depth| {
        if !node.is_named() {
            return false;
        }
        while scopes.last().is_some_and(|(level, _)| *level >= depth) {
            scopes.pop();
        }
        let scope = scopes.last().map(|(_, name)| name.as_str());
        if let Some(name) = push_symbol(node, grammar, source, scope, &mut out) {
            scopes.push((depth, name));
        }
        true
    });
    out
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
                || (kind == "namespace_definition" && child.child_by_field_name("body").is_none())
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
            || (prev.starts_with('@')
                && !prev.starts_with("@tool")
                && !prev.starts_with("@icon"))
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
    match grammar {
        GrammarId::Vue | GrammarId::Svelte => collect_sfc_spans(source),
        GrammarId::CSharp | GrammarId::Kotlin | GrammarId::Swift | GrammarId::Ruby => {
            collect_generic_code_spans(source)
        }
        GrammarId::Markdown => collect_markdown_spans(source),
        GrammarId::Json => collect_json_spans(source),
        GrammarId::Toml => collect_toml_spans(source),
        GrammarId::Yaml => collect_yaml_spans(source),
        GrammarId::Sql => collect_sql_spans(source),
        _ => Vec::new(),
    }
}

/// Pure-Rust structural symbol extractor for dynamically-loaded languages (`C#`, `Kotlin`, `Swift`,
/// `Ruby`) when no external Tree-sitter shared library is installed.
fn collect_generic_code_spans(source: &str) -> Vec<SymbolSpan> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let starts = line_starts_table(source);
    let mut decls: Vec<(usize, String, String, String)> = Vec::new();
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
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let mut tokens = trimmed.split_whitespace().peekable();
        while let Some(&tok) = tokens.peek() {
            if MODIFIERS.contains(&tok) {
                tokens.next();
            } else {
                break;
            }
        }
        let Some(kw) = tokens.next() else { continue };
        let kind = match kw {
            "class" | "record" | "actor" => "class",
            "interface" | "protocol" => "interface",
            "struct" => "struct",
            "enum" => "enum",
            "trait" => "trait",
            "module" | "namespace" => "module",
            "object" => "object",
            "func" | "fun" | "def" | "function" => "function",
            _ => continue,
        };
        let Some(raw_name) = tokens.next() else {
            continue;
        };
        let name: String = raw_name
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | ':'))
            .collect();
        let name = name.trim_matches(['.', ':']).to_string();
        if !name.is_empty() {
            decls.push((idx + 1, name, kind.to_string(), clip_sig(trimmed)));
        }
    }
    let total = lines.len();
    let mut out = Vec::with_capacity(decls.len());
    for (i, (line_no, name, kind, sig)) in decls.iter().enumerate() {
        let end_line = decls
            .get(i + 1)
            .map_or(total, |(nl, _, _, _)| nl.saturating_sub(1).max(*line_no));
        out.push(SymbolSpan {
            name: name.clone(),
            qualified_name: name.clone(),
            kind: kind.clone(),
            start_byte: starts[line_no - 1],
            end_byte: line_end_byte(source, &starts, end_line),
            start_line: *line_no,
            end_line,
            signature: sig.clone(),
        });
    }
    out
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

fn line_end_byte(source: &str, starts: &[usize], line_1based: usize) -> usize {
    starts.get(line_1based).copied().unwrap_or(source.len())
}

fn clip_sig(s: &str) -> String {
    let t = s.trim();
    if t.len() <= 120 {
        return t.to_string();
    }
    let mut cut = 120;
    while cut > 0 && !t.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...", &t[..cut])
}

fn collect_sfc_spans(source: &str) -> Vec<SymbolSpan> {
    let mut out = Vec::new();
    let lower = source.to_ascii_lowercase();
    let starts = line_starts_table(source);
    for tag in ["template", "script", "style"] {
        let open_pat = format!("<{tag}");
        let close_pat = format!("</{tag}");
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(&open_pat) {
            let open_pos = cursor + rel;
            let after = open_pos + open_pat.len();
            if !matches!(
                lower.as_bytes().get(after).copied(),
                Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
            ) {
                cursor = after;
                continue;
            }
            let Some(gt) = lower[after..].find('>') else {
                break;
            };
            let tag_end = after + gt;
            if lower[open_pos..=tag_end].ends_with("/>") {
                cursor = tag_end + 1;
                continue;
            }
            let Some(cl_rel) = lower[tag_end + 1..].find(&close_pat) else {
                break;
            };
            let close_pos = tag_end + 1 + cl_rel;
            let end_byte = lower[close_pos..]
                .find('>')
                .map_or(source.len(), |off| close_pos + off + 1);
            let start_line = byte_to_line_1based(&starts, open_pos);
            let end_line = byte_to_line_1based(&starts, end_byte.saturating_sub(1));
            out.push(SymbolSpan {
                name: tag.to_string(),
                qualified_name: tag.to_string(),
                kind: "section".to_string(),
                start_byte: open_pos,
                end_byte,
                start_line,
                end_line,
                signature: clip_sig(&source[open_pos..=tag_end]),
            });
            cursor = end_byte;
        }
    }
    for blk in extract_sfc_script_blocks(source) {
        let body = &source[blk.body_start_byte..blk.body_end_byte];
        if let Some(tree) = parse_tree(blk.grammar, body) {
            for mut sp in collect_symbol_spans_with_tree(blk.grammar, body, &tree) {
                sp.start_byte += blk.body_start_byte;
                sp.end_byte += blk.body_start_byte;
                sp.start_line += blk.start_line_offset;
                sp.end_line += blk.start_line_offset;
                out.push(sp);
            }
        }
    }
    out.sort_by_key(|s| (s.start_line, s.start_byte));
    out
}

fn collect_markdown_spans(source: &str) -> Vec<SymbolSpan> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let starts = line_starts_table(source);
    let mut headings: Vec<(usize, usize, String, String)> = Vec::new();
    let mut in_fence: Option<char> = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = if in_fence == Some('`') {
                None
            } else if in_fence.is_none() {
                Some('`')
            } else {
                in_fence
            };
            continue;
        }
        if trimmed.starts_with("~~~") {
            in_fence = if in_fence == Some('~') {
                None
            } else if in_fence.is_none() {
                Some('~')
            } else {
                in_fence
            };
            continue;
        }
        if in_fence.is_some() {
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=4).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            let title = trimmed[hashes + 1..].trim().trim_end_matches('#').trim();
            if !title.is_empty() {
                headings.push((idx + 1, hashes, title.to_string(), clip_sig(trimmed)));
            }
        }
    }
    let total = lines.len();
    let mut out = Vec::with_capacity(headings.len());
    for (i, (line_no, level, title, sig)) in headings.iter().enumerate() {
        let mut end_line = total;
        for (next_line, next_level, _, _) in &headings[i + 1..] {
            if next_level <= level {
                end_line = next_line.saturating_sub(1).max(*line_no);
                break;
            }
        }
        let start_byte = starts[line_no - 1];
        let end_byte = line_end_byte(source, &starts, end_line);
        out.push(SymbolSpan {
            name: title.clone(),
            qualified_name: title.clone(),
            kind: format!("h{level}"),
            start_byte,
            end_byte,
            start_line: *line_no,
            end_line,
            signature: sig.clone(),
        });
    }
    out
}

fn collect_json_spans(source: &str) -> Vec<SymbolSpan> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let starts = line_starts_table(source);
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut keys: Vec<(usize, String, String)> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let start_depth = depth;
        let trimmed = line.trim();
        if start_depth == 1
            && let Some(after_q) = trimmed.strip_prefix('"')
            && let Some(end_q) = after_q.find('"')
            && after_q[end_q + 1..].trim_start().starts_with(':')
        {
            let key = &after_q[..end_q];
            if !key.is_empty() {
                keys.push((idx + 1, key.to_string(), clip_sig(trimmed)));
            }
        }
        for b in line.bytes() {
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
    }
    let total = lines.len();
    let mut out = Vec::with_capacity(keys.len());
    for (i, (line_no, key, sig)) in keys.iter().enumerate() {
        let end_line = keys
            .get(i + 1)
            .map_or(total, |(nl, _, _)| nl.saturating_sub(1).max(*line_no));
        out.push(SymbolSpan {
            name: key.clone(),
            qualified_name: key.clone(),
            kind: "key".to_string(),
            start_byte: starts[line_no - 1],
            end_byte: line_end_byte(source, &starts, end_line),
            start_line: *line_no,
            end_line,
            signature: sig.clone(),
        });
    }
    out
}

fn collect_toml_spans(source: &str) -> Vec<SymbolSpan> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let starts = line_starts_table(source);
    let mut sections: Vec<(usize, String, String, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[[")
            && let Some(end) = rest.find("]]")
        {
            let name = rest[..end].trim();
            if !name.is_empty() {
                sections.push((
                    idx + 1,
                    name.to_string(),
                    "array_table".into(),
                    clip_sig(trimmed),
                ));
            }
        } else if let Some(rest) = trimmed.strip_prefix('[')
            && let Some(end) = rest.find(']')
        {
            let name = rest[..end].trim();
            if !name.is_empty() {
                sections.push((idx + 1, name.to_string(), "table".into(), clip_sig(trimmed)));
            }
        } else if sections.is_empty()
            && let Some((k, _)) = trimmed.split_once('=')
        {
            let key = k.trim().trim_matches(['"', '\'']);
            if !key.is_empty() {
                sections.push((idx + 1, key.to_string(), "key".into(), clip_sig(trimmed)));
            }
        }
    }
    let total = lines.len();
    let mut out = Vec::with_capacity(sections.len());
    for (i, (line_no, name, kind, sig)) in sections.iter().enumerate() {
        let end_line = if kind == "key" {
            *line_no
        } else {
            sections
                .get(i + 1)
                .map_or(total, |(nl, _, _, _)| nl.saturating_sub(1).max(*line_no))
        };
        out.push(SymbolSpan {
            name: name.clone(),
            qualified_name: name.clone(),
            kind: kind.clone(),
            start_byte: starts[line_no - 1],
            end_byte: line_end_byte(source, &starts, end_line),
            start_line: *line_no,
            end_line,
            signature: sig.clone(),
        });
    }
    out
}

fn collect_yaml_spans(source: &str) -> Vec<SymbolSpan> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let starts = line_starts_table(source);
    let mut keys: Vec<(usize, String, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if line.is_empty()
            || line.starts_with([' ', '\t', '#', '-', '.'])
            || line.starts_with("---")
        {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            let key = k.trim().trim_matches(['"', '\'']);
            if !key.is_empty() && !key.contains(' ') {
                keys.push((idx + 1, key.to_string(), clip_sig(line)));
            }
        }
    }
    let total = lines.len();
    let mut out = Vec::with_capacity(keys.len());
    for (i, (line_no, key, sig)) in keys.iter().enumerate() {
        let end_line = keys
            .get(i + 1)
            .map_or(total, |(nl, _, _)| nl.saturating_sub(1).max(*line_no));
        out.push(SymbolSpan {
            name: key.clone(),
            qualified_name: key.clone(),
            kind: "key".to_string(),
            start_byte: starts[line_no - 1],
            end_byte: line_end_byte(source, &starts, end_line),
            start_line: *line_no,
            end_line,
            signature: sig.clone(),
        });
    }
    out
}

fn collect_sql_spans(source: &str) -> Vec<SymbolSpan> {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let starts = line_starts_table(source);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("CREATE ") || upper.starts_with("ALTER TABLE ") {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            let mut kind_str = "stmt";
            let mut name = None;
            let mut ti = 1usize;
            while ti < tokens.len() {
                let tu = tokens[ti].to_ascii_uppercase();
                if matches!(
                    tu.as_str(),
                    "OR" | "REPLACE"
                        | "TEMP"
                        | "TEMPORARY"
                        | "UNIQUE"
                        | "MATERIALIZED"
                        | "RECURSIVE"
                ) {
                    ti += 1;
                    continue;
                }
                if matches!(
                    tu.as_str(),
                    "TABLE" | "VIEW" | "FUNCTION" | "PROCEDURE" | "INDEX" | "TYPE" | "TRIGGER"
                ) {
                    kind_str = match tu.as_str() {
                        "TABLE" => "table",
                        "VIEW" => "view",
                        "FUNCTION" => "function",
                        "PROCEDURE" => "procedure",
                        "INDEX" => "index",
                        "TYPE" => "type",
                        "TRIGGER" => "trigger",
                        _ => "stmt",
                    };
                    ti += 1;
                    if ti + 2 < tokens.len()
                        && tokens[ti].eq_ignore_ascii_case("IF")
                        && tokens[ti + 1].eq_ignore_ascii_case("NOT")
                        && tokens[ti + 2].eq_ignore_ascii_case("EXISTS")
                    {
                        ti += 3;
                    } else if ti < tokens.len() && tokens[ti].eq_ignore_ascii_case("CONCURRENTLY") {
                        ti += 1;
                    }
                    if let Some(raw_name) = tokens.get(ti) {
                        let cleaned = raw_name
                            .split('(')
                            .next()
                            .unwrap_or(raw_name)
                            .trim_matches(['"', '`', '[', ']', ';'])
                            .to_string();
                        if !cleaned.is_empty() {
                            name = Some(cleaned);
                        }
                    }
                    break;
                }
                break;
            }
            if let Some(sym_name) = name {
                let start_line = i + 1;
                let mut end_idx = i;
                while end_idx < lines.len() {
                    if lines[end_idx].contains(';') {
                        break;
                    }
                    end_idx += 1;
                }
                let end_line = (end_idx + 1).min(lines.len());
                let bare = sym_name.rsplit('.').next().unwrap_or(&sym_name).to_string();
                out.push(SymbolSpan {
                    name: bare,
                    qualified_name: sym_name,
                    kind: kind_str.to_string(),
                    start_byte: starts[start_line - 1],
                    end_byte: line_end_byte(source, &starts, end_line),
                    start_line,
                    end_line,
                    signature: clip_sig(trimmed),
                });
                i = end_line;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn first_line_signature(source: &str, node: Node<'_>) -> String {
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
    let first = raw_first.trim();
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

fn extract_gdscript_symbol_name(node: Node<'_>, source: &str) -> Option<String> {
    if let Some(name) = child_by_field_text(node, "name", source)
        && !name.is_empty()
    {
        return Some(name);
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if matches!(ch.kind(), "name" | "identifier") {
            let s = node_text(ch, source).trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn is_gdscript_class_scope_member(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| {
        matches!(p.kind(), "source" | "class_body")
            || (p.kind() == "body"
                && p.parent().is_some_and(|gp| gp.kind() == "class_definition"))
    })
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
        GrammarId::Gdscript => match kind {
            "function_definition" => {
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name, "func".into(), None))
            }
            "constructor_definition" => Some(("_init".into(), "func".into(), None)),
            "class_definition" => {
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name.clone(), "class".into(), Some(name)))
            }
            "class_name_statement" => {
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name, "class_name".into(), None))
            }
            "signal_statement" => {
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name, "signal".into(), None))
            }
            "enum_definition" => {
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name, "enum".into(), None))
            }
            "const_statement" => {
                if !is_gdscript_class_scope_member(node) {
                    return None;
                }
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name, "const".into(), None))
            }
            "variable_statement" => {
                if !is_gdscript_class_scope_member(node) {
                    return None;
                }
                let name = extract_gdscript_symbol_name(node, source)?;
                Some((name, "var".into(), None))
            }
            _ => None,
        },
        GrammarId::Php => match kind {
            "class_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "class".into(), Some(name)))
            }
            "interface_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "interface".into(), Some(name)))
            }
            "trait_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "trait".into(), Some(name)))
            }
            "enum_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name.clone(), "enum".into(), Some(name)))
            }
            "function_definition" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "function".into(), None))
            }
            "method_declaration" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "method".into(), None))
            }
            "enum_case" => {
                let name = child_by_field_text(node, "name", source)?;
                Some((name, "case".into(), None))
            }
            "const_declaration" => {
                let mut c = node.walk();
                let mut elems = node
                    .named_children(&mut c)
                    .filter(|ch| ch.kind() == "const_element");
                let first = elems.next()?;
                if elems.next().is_some() {
                    return None;
                }
                let mut ec = first.walk();
                let name_node = first.named_children(&mut ec).find(|ch| ch.kind() == "name")?;
                let name = node_text(name_node, source).trim();
                (!name.is_empty()).then(|| (name.to_string(), "const".into(), None))
            }
            "const_element" => {
                let parent = node.parent().filter(|p| p.kind() == "const_declaration")?;
                let mut c = parent.walk();
                let count = parent
                    .named_children(&mut c)
                    .filter(|ch| ch.kind() == "const_element")
                    .count();
                if count <= 1 {
                    return None;
                }
                let mut ec = node.walk();
                let name_node = node.named_children(&mut ec).find(|ch| ch.kind() == "name")?;
                let name = node_text(name_node, source).trim();
                (!name.is_empty()).then(|| (name.to_string(), "const".into(), None))
            }
            "property_declaration" => {
                let mut c = node.walk();
                let mut elems = node
                    .named_children(&mut c)
                    .filter(|ch| ch.kind() == "property_element");
                let first = elems.next()?;
                if elems.next().is_some() {
                    return None;
                }
                let var = first.child_by_field_name("name")?;
                let name = node_text(var, source).trim().trim_start_matches('$');
                (!name.is_empty()).then(|| (name.to_string(), "property".into(), None))
            }
            "property_element" => {
                let parent = node.parent().filter(|p| p.kind() == "property_declaration")?;
                let mut c = parent.walk();
                let count = parent
                    .named_children(&mut c)
                    .filter(|ch| ch.kind() == "property_element")
                    .count();
                if count <= 1 {
                    return None;
                }
                let var = node.child_by_field_name("name")?;
                let name = node_text(var, source).trim().trim_start_matches('$');
                (!name.is_empty()).then(|| (name.to_string(), "property".into(), None))
            }
            _ => None,
        },
        GrammarId::Vue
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
        | GrammarId::PlainText => None,
    }
}

fn push_symbol(
    node: Node<'_>,
    grammar: GrammarId,
    source: &str,
    scope: Option<&str>,
    out: &mut Vec<SymbolSpan>,
) -> Option<String> {
    let (name, kind, child_scope) = classify_symbol(node, grammar, source)?;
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
    child_scope
}

#[cfg(test)]
mod p1_outline_tests {
    use super::*;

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
        assert!(names.contains(&("PlayerController", "class_name")), "{names:?}");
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
            !out.symbols.iter().any(|s| s.name.contains("local_only") || s.name.contains("step") || s.name.contains("base")),
            "function-local vars must not pollute file outline: {names:?}"
        );

        let sync_sym = out.symbols.iter().find(|s| s.name == "sync_motion").unwrap();
        assert!(
            sync_sym.signature.starts_with("func sync_motion("),
            "multiline @rpc annotation must not hide func signature, got: {}",
            sync_sym.signature
        );

        let imp = find_import_block_span(GrammarId::Gdscript, gd_src).expect("gdscript header span");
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
        assert!(names.contains(&("OrderStatus::Pending", "case")), "{names:?}");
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

        let braced = "<?php\nnamespace App {\n    use Foo\\Bar;\n    use Foo\\Baz;\n    class X {}\n}\n";
        let braced_imp =
            find_import_block_span(GrammarId::Php, braced).expect("braced namespace import block");
        assert_eq!(braced_imp.start_line, 3);
        assert_eq!(braced_imp.end_line, 4);
    }
}
