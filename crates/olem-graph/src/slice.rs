use anyhow::{Context, Result};
use olem_proto::{GrammarId, ProgramSlice, SliceReason, SlicedLine, UncertaintyNote};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;
use tree_sitter::Node;

use crate::grammars::parse_tree;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct VarKey<'a> {
    name: &'a str,
    binding: usize,
}

// Only the nearest control dependency is needed. It links to the rest of the
// chain. Two statements can reach each other across iterations exactly when
// they belong to the same outermost loop.
#[derive(Clone, Copy, Default)]
struct Flow {
    control: Option<usize>,
    outer_loop: Option<usize>,
    try_owner: Option<usize>,
}

impl Flow {
    fn under(self, parent: usize) -> Self {
        Self {
            control: Some(parent),
            ..self
        }
    }
}

#[derive(Default)]
struct StmtRecord<'a> {
    start_line: usize,
    end_line: usize,
    flow: Flow,
    defs: Vec<VarKey<'a>>,
    uses: Vec<VarKey<'a>>,
    uncertainties: Vec<UncertaintyNote>,
    may_throw: bool,
    guard_exit_stmts: Vec<usize>,
    catch_for_try: Option<usize>,
}

#[derive(Default)]
struct ScopeTracker<'a> {
    next_binding: usize,
    current: HashMap<&'a str, usize>,
    undo: Vec<(&'a str, Option<usize>)>,
    marks: Vec<usize>,
    mut_aliases: HashMap<VarKey<'a>, VarKey<'a>>,
    mut_params: HashSet<VarKey<'a>>,
}

impl<'a> ScopeTracker<'a> {
    fn push_scope(&mut self) {
        self.marks.push(self.undo.len());
    }

    fn pop_scope(&mut self) {
        let mark = self.marks.pop().expect("unbalanced slice scope");
        for (name, previous) in self.undo.drain(mark..).rev() {
            if let Some(binding) = previous {
                self.current.insert(name, binding);
            } else {
                self.current.remove(name);
            }
        }
    }

    fn declare(&mut self, name: &'a str) -> VarKey<'a> {
        self.next_binding += 1;
        let binding = self.next_binding;
        let previous = self.current.insert(name, binding);
        if !self.marks.is_empty() {
            self.undo.push((name, previous));
        }
        VarKey { name, binding }
    }

    fn resolve(&self, name: &'a str) -> VarKey<'a> {
        VarKey {
            name,
            binding: self.current.get(name).copied().unwrap_or(0),
        }
    }

    // A reference declaration points to one earlier binding. Walk this chain
    // only when the reference is written or passed to a mutating call.
    fn mutation_targets(&self, key: VarKey<'a>) -> impl Iterator<Item = VarKey<'a>> + '_ {
        std::iter::successors(Some(key), |key| self.mut_aliases.get(key).copied())
    }
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn is_keyword_or_primitive(name: &str) -> bool {
    const IGNORED: &[&str] = &[
        "self",
        "Self",
        "super",
        "crate",
        "true",
        "false",
        "null",
        "undefined",
        "this",
        "None",
        "Some",
        "Ok",
        "Err",
        "Error",
        "Math",
        "Number",
        "String",
        "Boolean",
        "Object",
        "Array",
        "JSON",
        "Promise",
        "Date",
        "RegExp",
        "Map",
        "Set",
        "console",
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
        "f32",
        "f64",
        "bool",
        "str",
        "char",
        "Vec",
        "Option",
        "Result",
        "Box",
        "Arc",
        "Rc",
    ];
    IGNORED.contains(&name)
}

fn is_function_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "anonymous_function"
            | "function_expression"
            | "function_definition"
            | "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "constructor_definition"
            | "lambda"
    )
}

fn extract_function_name(node: Node<'_>, source: &str) -> Option<String> {
    let src = source.as_bytes();
    if let Some(n) = node.child_by_field_name("name") {
        let name = node_text(n, src).trim().to_string();
        if !name.is_empty() {
            // Go `func (s *Server) Handle()` -> `Server::Handle`
            if node.kind() == "method_declaration"
                && node.child_by_field_name("receiver").is_some()
                && let Some(recv) = crate::outline::extract_go_receiver_type(node, source)
            {
                return Some(format!("{recv}::{name}"));
            }
            // Check enclosing impl_item / class / record / interface for qualified symbol
            let mut p = node.parent();
            while let Some(anc) = p {
                match anc.kind() {
                    "impl_item" => {
                        if let Some(ty) = anc.child_by_field_name("type") {
                            let ty_name = node_text(ty, src).trim();
                            if !ty_name.is_empty() {
                                return Some(format!("{ty_name}::{name}"));
                            }
                        }
                    }
                    "class_declaration"
                    | "class"
                    | "interface_declaration"
                    | "trait_declaration"
                    | "enum_declaration"
                    | "record_declaration"
                    | "class_definition"
                    | "class_specifier"
                    | "struct_specifier" => {
                        if let Some(cn) = anc.child_by_field_name("name") {
                            let cname = node_text(cn, src).trim();
                            if !cname.is_empty() {
                                return Some(format!("{cname}.{name}"));
                            }
                        }
                    }
                    _ => {}
                }
                p = anc.parent();
            }
            return Some(name);
        }
    }
    // GDScript `func _init(...)` uses `constructor_definition` without a `name` field
    if node.kind() == "constructor_definition" {
        let mut p = node.parent();
        while let Some(anc) = p {
            if anc.kind() == "class_definition"
                && let Some(cn) = anc.child_by_field_name("name")
            {
                let cname = node_text(cn, src).trim();
                if !cname.is_empty() {
                    return Some(format!("{cname}._init"));
                }
            }
            p = anc.parent();
        }
        return Some("_init".to_string());
    }
    // C / C++ `function_definition` name lives inside `declarator`
    if node.kind() == "function_definition"
        && let Some(decl) = node.child_by_field_name("declarator")
        && let Some(cname) = crate::outline::c_declarator_name(decl, source)
    {
        return Some(cname.to_owned());
    }
    // Arrow function assigned to `const foo = (...) => ...`
    if let Some(p) = node.parent()
        && p.kind() == "variable_declarator"
        && let Some(n) = p.child_by_field_name("name")
    {
        let s = node_text(n, src).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn find_enclosing_function<'a>(root: Node<'a>, target_row: usize) -> Option<Node<'a>> {
    let mut best: Option<Node<'a>> = None;
    crate::outline::walk_preorder(root, |node, _| {
        if node.start_position().row > target_row || node.end_position().row < target_row {
            return false;
        }
        if is_function_kind(node.kind())
            && best.is_none_or(|current| node.byte_range().len() < current.byte_range().len())
        {
            best = Some(node);
        }
        node.is_named()
    });
    best
}

fn is_type_node(kind: &str) -> bool {
    matches!(
        kind,
        "type_identifier"
            | "scoped_type_identifier"
            | "primitive_type"
            | "integral_type"
            | "floating_point_type"
            | "boolean_type"
            | "generic_type"
            | "type_annotation"
            | "named_type"
            | "optional_type"
            | "union_type"
            | "intersection_type"
            | "disjunctive_normal_form_type"
            | "type_list"
    )
}

fn variable_name<'a>(node: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    let raw = node_text(node, src).trim();
    let name = if node.kind() == "variable_name" {
        raw.trim_start_matches('$')
    } else {
        raw
    };
    (!name.is_empty() && !is_keyword_or_primitive(name)).then_some(name)
}

fn receiver(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("value")
        .or_else(|| node.child_by_field_name("object"))
        .or_else(|| node.child_by_field_name("operand"))
        .or_else(|| node.child_by_field_name("argument"))
        .or_else(|| {
            (node.kind() == "attribute")
                .then(|| node.named_child(0))
                .flatten()
        })
}

/// Follow the binding side of a pattern. Names in a default value are reads.
fn collect_pattern<'a>(
    node: Node<'_>,
    src: &'a [u8],
    bindings: &mut Vec<&'a str>,
    defaults: &mut Vec<&'a str>,
) {
    let kind = node.kind();
    let field = |key| node.child_by_field_name(key);
    let mut bind = |child| collect_pattern(child, src, bindings, defaults);
    let mut cursor = node.walk();
    match kind {
        "identifier" | "shorthand_property_identifier_pattern" | "variable_name" | "name"
            if kind != "name" || node.named_child_count() == 0 =>
        {
            bindings.extend(variable_name(node, src).filter(|&n| n != "_"));
        }
        "simple_parameter"
        | "property_promotion_parameter"
        | "variadic_parameter"
        | "object_assignment_pattern"
        | "assignment_pattern" => {
            let (left, right) =
                if matches!(kind, "assignment_pattern" | "object_assignment_pattern") {
                    ("left", "right")
                } else {
                    ("name", "default_value")
                };
            if let Some(name) = field(left) {
                bind(name);
            }
            if let Some(value) = field(right) {
                collect_expr_reads(value, src, defaults);
            }
        }
        "pair_pattern" => {
            if let Some(value) = field("value") {
                bind(value);
            }
        }
        "field_pattern" => {
            if let Some(name) = field("pattern").or_else(|| field("name")) {
                bind(name);
            }
        }
        "required_parameter" | "optional_parameter" | "parameter" => {
            let pattern = field("pattern").or_else(|| {
                node.named_children(&mut cursor).find(|child| {
                    !matches!(
                        child.kind(),
                        "type_annotation" | "type_identifier" | "reference_type"
                    )
                })
            });
            if let Some(pattern) = pattern {
                bind(pattern);
            }
            if let Some(value) = field("value") {
                collect_expr_reads(value, src, defaults);
            }
        }
        "parameter_declaration" | "variadic_parameter_declaration" => {
            if let Some(decl) = field("declarator") {
                bind(decl);
            } else {
                // Go can group several names before a shared type.
                let ty = field("type");
                node.named_children(&mut cursor)
                    .filter(|ch| Some(*ch) != ty && ch.kind() == "identifier")
                    .for_each(bind);
            }
        }
        "formal_parameter" | "spread_parameter" => {
            if let Some(name) = field("name") {
                bind(name);
            } else {
                node.named_children(&mut cursor)
                    .filter(|ch| ch.kind() == "variable_declarator")
                    .filter_map(|ch| ch.child_by_field_name("name"))
                    .for_each(bind);
            }
        }
        "typed_parameter" | "default_parameter" | "typed_default_parameter" => {
            let has_default = kind != "typed_parameter";
            let value = has_default.then(|| field("value")).flatten();
            if has_default && let Some(name) = field("name") {
                bind(name);
            } else {
                let ty = field("type");
                node.named_children(&mut cursor)
                    .filter(|ch| Some(*ch) != ty && Some(*ch) != value)
                    .for_each(bind);
            }
            if let Some(value) = value {
                collect_expr_reads(value, src, defaults);
            }
        }
        "type" => {}
        _ if is_type_node(kind) => {}
        _ => {
            // In Some(x) and Point { x, y }, the type path is not a binding.
            let tuple_type = (kind == "tuple_struct_pattern")
                .then(|| field("type"))
                .flatten();
            let destructure = matches!(
                kind,
                "tuple_struct_pattern"
                    | "struct_pattern"
                    | "tuple_pattern"
                    | "slice_pattern"
                    | "object_pattern"
                    | "array_pattern"
            );
            for child in node.named_children(&mut cursor) {
                if Some(child) != tuple_type
                    && !(destructure && child.kind() == "scoped_identifier")
                {
                    bind(child);
                }
            }
        }
    }
}

fn collect_expr_reads<'a>(node: Node<'_>, src: &'a [u8], reads: &mut Vec<&'a str>) {
    let kind = node.kind();
    let mut read = |child| collect_expr_reads(child, src, reads);
    match kind {
        "type_arguments"
        | "type_parameters"
        | "property_identifier"
        | "field_identifier"
        | "string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "nowdoc"
        | "number"
        | "integer_literal"
        | "int_literal"
        | "decimal_integer_literal"
        | "float_literal"
        | "comment"
        | "line_comment"
        | "block_comment"
        | "scoped_identifier" => {}
        _ if is_type_node(kind) => {}
        "template_string" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|child| child.kind() == "template_substitution")
                .for_each(read);
        }
        "variable_name" | "identifier" => {
            reads.extend(variable_name(node, src).filter(|&n| n != "_"))
        }
        "shorthand_field_initializer" | "shorthand_property_identifier" => {
            reads.extend(variable_name(node, src))
        }
        "field_expression"
        | "member_expression"
        | "member_access_expression"
        | "nullsafe_member_access_expression"
        | "selector_expression"
        | "attribute"
        | "field_access" => {
            if let Some(object) = receiver(node) {
                read(object);
            }
            // In PHP a dynamic property name is itself a variable read.
            if matches!(
                kind,
                "member_access_expression" | "nullsafe_member_access_expression"
            ) && let Some(property) = node.child_by_field_name("name")
                && matches!(property.kind(), "variable_name" | "dynamic_variable_name")
            {
                read(property);
            }
        }
        "call_expression"
        | "call"
        | "function_call_expression"
        | "method_invocation"
        | "member_call_expression"
        | "nullsafe_member_call_expression"
        | "scoped_call_expression" => {
            // Closures and dispatch tables are reads, unlike statically qualified callees.
            let callee = match kind {
                "scoped_call_expression" => node.child_by_field_name("scope").filter(|s| {
                    !matches!(
                        s.kind(),
                        "name" | "qualified_name" | "relative_name" | "relative_scope"
                    )
                }),
                "call_expression" | "call" | "function_call_expression" => {
                    node.child_by_field_name("function").filter(|f| {
                        !matches!(
                            f.kind(),
                            "scoped_identifier" | "qualified_name" | "relative_name" | "name"
                        )
                    })
                }
                _ => node.child_by_field_name("object"),
            };
            if let Some(callee) = callee {
                read(callee);
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                read(args);
            }
        }
        "pair" | "field_initializer" => {
            if let Some(value) = node.child_by_field_name("value") {
                read(value);
            }
        }
        "macro_invocation" => {
            let mut cursor = node.walk();
            if let Some(tokens) = node
                .named_children(&mut cursor)
                .find(|n| n.kind() == "token_tree")
            {
                crate::outline::walk_preorder(tokens, |n, _| {
                    if n.kind() == "identifier" {
                        reads.extend(variable_name(n, src));
                    }
                    n.is_named()
                });
            }
        }
        _ => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor).for_each(read);
        }
    }
}

/// Extracts root variable name from an LHS assignment target (`x`, `*r`, `a.b`, `arr[i]`).
fn extract_lhs_root_var<'a>(node: Node<'_>, src: &'a [u8]) -> (Option<&'a str>, bool) {
    let mut current = node;
    let mut indirect = false;
    loop {
        let next = match current.kind() {
            "identifier" | "variable_name" => return (variable_name(current, src), indirect),
            "unary_expression" | "pointer_expression" => {
                indirect |= node_text(current, src).trim().starts_with('*');
                current
                    .child_by_field_name("value")
                    .or_else(|| current.child_by_field_name("operand"))
                    .or_else(|| current.child_by_field_name("argument"))
                    .or_else(|| {
                        current
                            .named_children(&mut current.walk())
                            .find(|n| !n.is_extra())
                    })
            }
            "field_expression"
            | "member_expression"
            | "member_access_expression"
            | "nullsafe_member_access_expression"
            | "selector_expression"
            | "attribute"
            | "field_access" => {
                indirect = true;
                receiver(current)
            }
            "index_expression" | "subscript_expression" | "subscript" => {
                indirect = true;
                current.named_child(0)
            }
            "parenthesized_expression" => current.named_child(0),
            _ => None,
        };
        let Some(next) = next else {
            return (None, false);
        };
        current = next;
    }
}

/// Checks if a Rust expression is `&mut target` (returning `Some("target")`) or a call returning a mutable alias.
fn extract_mut_borrow_target<'a>(expr: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    match expr.kind() {
        "reference_expression" => {
            let mut has_mut = false;
            let mut c = expr.walk();
            for ch in expr.children(&mut c) {
                if ch.kind() == "mutable_specifier" || node_text(ch, src).trim() == "mut" {
                    has_mut = true;
                }
            }
            if has_mut && let Some(val) = expr.child_by_field_name("value") {
                let (root, _) = extract_lhs_root_var(val, src);
                return root;
            }
            None
        }
        "parenthesized_expression" => expr
            .named_child(0)
            .and_then(|inner| extract_mut_borrow_target(inner, src)),
        _ => None,
    }
}

/// Returns true if an expression contains an early exit (`return`, `?`, `throw`, `panic!`, `bail!`, `break`, `continue`).
fn subtree_contains_early_exit(node: Node<'_>, src: &[u8]) -> bool {
    match node.kind() {
        "return_expression"
        | "return_statement"
        | "throw_statement"
        | "throw_expression"
        | "raise_statement"
        | "exit_statement"
        | "try_expression"
        | "break_expression"
        | "break_statement"
        | "continue_expression"
        | "continue_statement" => return true,
        "call_expression" | "call" => {
            if let Some(f) = node.child_by_field_name("function") {
                let name = node_text(f, src).trim();
                if matches!(
                    name,
                    "panic" | "abort" | "exit" | "std::abort" | "std::exit"
                ) {
                    return true;
                }
            }
        }
        "macro_invocation" => {
            if let Some(m) = node.child_by_field_name("macro") {
                let name = node_text(m, src).trim();
                if matches!(
                    name,
                    "panic" | "bail" | "ensure" | "unreachable" | "todo" | "unimplemented"
                ) {
                    return true;
                }
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if subtree_contains_early_exit(ch, src) {
            return true;
        }
    }
    false
}

fn declaration_sides(node: Node<'_>) -> (Option<Node<'_>>, Option<Node<'_>>) {
    (
        node.child_by_field_name("left")
            .or_else(|| node.child_by_field_name("name")),
        node.child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value")),
    )
}

struct Builder<'a> {
    grammar: GrammarId,
    src: &'a [u8],
    stmts: Vec<StmtRecord<'a>>,
    tracker: ScopeTracker<'a>,
    target_line: usize,
    target_var: Option<&'a str>,
    seed: Option<(usize, Option<VarKey<'a>>)>,
}

impl<'a> Builder<'a> {
    fn alloc_stmt(&mut self, stmt: StmtRecord<'a>) -> usize {
        let id = self.stmts.len();
        // Capture the binding while the innermost matching scope is active.
        // Searching previous declarations by name can select a closed branch.
        if (stmt.start_line..=stmt.end_line).contains(&self.target_line)
            && self.seed.is_none_or(|(prev, _)| {
                let prior = &self.stmts[prev];
                stmt.end_line - stmt.start_line < prior.end_line - prior.start_line
            })
        {
            self.seed = Some((id, self.target_var.map(|name| self.tracker.resolve(name))));
        }
        self.stmts.push(stmt);
        id
    }

    fn make_stmt(
        flow: Flow,
        start_line: usize,
        end_line: usize,
        defs: Vec<VarKey<'a>>,
        uses: Vec<VarKey<'a>>,
    ) -> StmtRecord<'a> {
        StmtRecord {
            start_line,
            end_line,
            flow,
            defs,
            uses,
            ..Default::default()
        }
    }

    fn resolve_names(&self, names: Vec<&'a str>) -> Vec<VarKey<'a>> {
        names.into_iter().map(|n| self.tracker.resolve(n)).collect()
    }

    fn declare_names(&mut self, names: Vec<&'a str>) -> Vec<VarKey<'a>> {
        names.into_iter().map(|n| self.tracker.declare(n)).collect()
    }

    fn register_param_list(&mut self, params: Node<'_>) {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            let raw = node_text(ch, self.src);
            let mut binds = Vec::new();
            let mut defaults = Vec::new();
            collect_pattern(ch, self.src, &mut binds, &mut defaults);
            let is_mut_ref = raw.contains("&mut ") || raw.contains("&mut\t");
            for b in binds {
                let key = self.tracker.declare(b);
                if is_mut_ref {
                    self.tracker.mut_params.insert(key);
                }
            }
        }
    }

    fn register_params(&mut self, func_node: Node<'_>) {
        if let Some(recv) = func_node.child_by_field_name("receiver") {
            self.register_param_list(recv);
        }
        if let Some(params) = func_node.child_by_field_name("parameters").or_else(|| {
            func_node
                .child_by_field_name("declarator")
                .and_then(crate::outline::c_parameter_list)
        }) {
            self.register_param_list(params);
        }
    }

    // Return the last early exit in the block. Each exit already depends on
    // the preceding one, so even a long sequence of guards takes linear space.
    fn walk_block(&mut self, block: Node<'_>, mut flow: Flow) -> Option<usize> {
        self.tracker.push_scope();
        let mut exit = None;
        let mut cursor = block.walk();
        for child in block.named_children(&mut cursor) {
            if matches!(child.kind(), "line_comment" | "block_comment" | "comment") {
                continue;
            }
            if let Some(id) = self.walk_stmt(child, flow) {
                exit = Some(id);
                flow.control = exit;
            }
        }
        self.tracker.pop_scope();
        exit
    }

    fn walk_stmt(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        match node.kind() {
            "block" | "body" | "match_body" | "statement_block" | "compound_statement"
            | "colon_block" | "constructor_body" | "statement_list" => self.walk_block(node, flow),
            "if_expression" | "if_statement" => self.walk_if(node, flow),
            "while_expression"
            | "while_statement"
            | "do_statement"
            | "for_expression"
            | "for_statement"
            | "foreach_statement"
            | "for_in_statement"
            | "enhanced_for_statement"
            | "for_range_loop"
            | "loop_expression" => self.walk_loop(node, flow),
            "match_expression"
            | "match_statement"
            | "switch_statement"
            | "switch_expression"
            | "expression_switch_statement"
            | "type_switch_statement" => self.walk_match_or_switch(node, flow),
            "try_statement" | "try_with_resources_statement" => self.walk_try(node, flow),
            "with_statement" => self.walk_with(node, flow),
            "let_declaration"
            | "lexical_declaration"
            | "variable_declaration"
            | "local_variable_declaration"
            | "short_var_declaration"
            | "var_declaration"
            | "var_spec"
            | "declaration"
            | "variable_statement"
            | "const_statement" => self.record_var_decl(node, flow),
            "expression_statement"
                if let Some(inner) = node.named_child(0)
                    && matches!(
                        inner.kind(),
                        "block"
                            | "if_expression"
                            | "match_expression"
                            | "while_expression"
                            | "for_expression"
                            | "loop_expression"
                    ) =>
            {
                self.walk_stmt(inner, flow)
            }
            _ => self.record_expr_or_assign_stmt(node, flow),
        }
    }

    fn walk_if(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let start_line = node.start_position().row + 1;
        let cond_node = node.child_by_field_name("condition").or_else(|| {
            matches!(node.kind(), "if_statement" | "elif_clause")
                .then(|| {
                    node.named_child(0).filter(|c| {
                        !matches!(
                            c.kind(),
                            "body" | "elif_clause" | "else_clause" | "annotations"
                        )
                    })
                })
                .flatten()
        });
        let cond_end_line = cond_node
            .map(|c| c.end_position().row + 1)
            .unwrap_or(start_line);

        let init_node = node.child_by_field_name("initializer");
        if init_node.is_some() {
            self.tracker.push_scope();
        }
        let mut init_defs = Vec::new();
        let mut cond_reads = Vec::new();
        if let Some(init) = init_node {
            if let Some(r) = init.child_by_field_name("right") {
                collect_expr_reads(r, self.src, &mut cond_reads);
            } else {
                collect_expr_reads(init, self.src, &mut cond_reads);
            }
            if let Some(l) = init.child_by_field_name("left") {
                let mut binds = Vec::new();
                collect_pattern(l, self.src, &mut binds, &mut cond_reads);
                init_defs.extend(self.declare_names(binds));
            }
        }
        if let Some(c) = cond_node {
            collect_expr_reads(c, self.src, &mut cond_reads);
        }
        let uses = self.resolve_names(cond_reads);
        let header_id = self.alloc_stmt(Self::make_stmt(
            flow,
            start_line,
            cond_end_line,
            init_defs,
            uses,
        ));

        let nested = flow.under(header_id);
        let mut exits = Vec::new();
        if let Some(body) = node
            .child_by_field_name("consequence")
            .or_else(|| node.child_by_field_name("body"))
        {
            exits.extend(self.walk_stmt(body, nested));
        }

        let alternative = node.child_by_field_name("alternative");
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "elif_clause" | "else_if_clause" => exits.extend(self.walk_if(child, nested)),
                "else_clause" => {
                    let mut children = child.walk();
                    for sub in child.named_children(&mut children) {
                        exits.extend(self.walk_stmt(sub, nested));
                    }
                }
                _ if Some(child) == alternative => exits.extend(self.walk_stmt(child, nested)),
                _ => {}
            }
        }
        if init_node.is_some() {
            self.tracker.pop_scope();
        }
        if exits.is_empty() {
            return None;
        }
        self.stmts[header_id].guard_exit_stmts = exits;
        Some(header_id)
    }

    fn walk_loop(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let start_line = node.start_position().row + 1;
        let body = node.child_by_field_name("body");
        let header_end = body
            .map(|b| b.start_position().row + 1)
            .unwrap_or(start_line)
            .max(start_line);

        let mut reads = Vec::new();
        let mut defs_names = Vec::new();
        for field in [
            "condition",
            "value",
            "right",
            "initializer",
            "initialize",
            "increment",
            "update",
        ] {
            if let Some(f) = node.child_by_field_name(field) {
                collect_expr_reads(f, self.src, &mut reads);
            }
        }
        for field in ["pattern", "left", "name", "declarator"] {
            if let Some(p) = node.child_by_field_name(field) {
                collect_pattern(p, self.src, &mut defs_names, &mut reads);
            }
        }
        if node.kind() == "foreach_statement" {
            let body_id = body.map(|b| b.id());
            let mut fc = node.walk();
            let mut saw_iterable = false;
            for ch in node.named_children(&mut fc) {
                if Some(ch.id()) == body_id {
                    continue;
                }
                if !saw_iterable {
                    collect_expr_reads(ch, self.src, &mut reads);
                    saw_iterable = true;
                } else if ch.kind() == "pair" {
                    let mut pc = ch.walk();
                    for sub in ch.named_children(&mut pc) {
                        collect_pattern(sub, self.src, &mut defs_names, &mut reads);
                    }
                } else {
                    collect_pattern(ch, self.src, &mut defs_names, &mut reads);
                }
            }
        }
        let mut lc = node.walk();
        for ch in node.named_children(&mut lc) {
            if ch.kind() == "range_clause" {
                if let Some(r) = ch.child_by_field_name("right") {
                    collect_expr_reads(r, self.src, &mut reads);
                }
                if let Some(l) = ch.child_by_field_name("left") {
                    collect_pattern(l, self.src, &mut defs_names, &mut reads);
                }
            } else if ch.kind() == "for_clause" {
                for field in ["condition", "update"] {
                    if let Some(f) = ch.child_by_field_name(field) {
                        collect_expr_reads(f, self.src, &mut reads);
                    }
                }
                if let Some(init) = ch.child_by_field_name("initializer") {
                    if let Some(r) = init.child_by_field_name("right") {
                        collect_expr_reads(r, self.src, &mut reads);
                    }
                    if let Some(l) = init.child_by_field_name("left") {
                        collect_pattern(l, self.src, &mut defs_names, &mut reads);
                    }
                }
            }
        }

        let uses = self.resolve_names(reads);
        self.tracker.push_scope();
        // Python and PHP assign the iteration variable in the surrounding scope.
        // In JavaScript only let/const introduce a binding local to a for-in/of loop.
        let local = match self.grammar {
            GrammarId::Python | GrammarId::Php => false,
            GrammarId::JavaScript | GrammarId::TypeScript | GrammarId::Tsx
                if node.kind() == "for_in_statement" =>
            {
                node.children(&mut node.walk())
                    .any(|token| matches!(token.kind(), "let" | "const"))
            }
            _ => true,
        };
        let defs = if local {
            self.declare_names(defs_names)
        } else {
            self.resolve_names(defs_names)
        };

        let flow = Flow {
            outer_loop: flow.outer_loop.or(Some(self.stmts.len())),
            ..flow
        };
        let header_id = self.alloc_stmt(Self::make_stmt(flow, start_line, header_end, defs, uses));

        let nested = flow.under(header_id);
        if let Some(b) = body {
            self.walk_stmt(b, nested);
        }
        self.tracker.pop_scope();
        None
    }

    fn walk_match_or_switch(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let start_line = node.start_position().row + 1;
        let mut reads = Vec::new();
        if let Some(v) = node
            .child_by_field_name("value")
            .or_else(|| node.child_by_field_name("condition"))
        {
            collect_expr_reads(v, self.src, &mut reads);
        }
        let uses = self.resolve_names(reads);
        let header_id =
            self.alloc_stmt(Self::make_stmt(flow, start_line, start_line, vec![], uses));

        let nested = flow.under(header_id);
        if let Some(body) = node.child_by_field_name("body") {
            let mut c = body.walk();
            for arm in body.named_children(&mut c) {
                let arm_line = arm.start_position().row + 1;
                self.tracker.push_scope();
                let (mut arm_defs, mut arm_reads) = (Vec::new(), Vec::new());
                if let Some(pat) = arm.child_by_field_name("pattern") {
                    collect_pattern(pat, self.src, &mut arm_defs, &mut arm_reads);
                }
                let arm_uses = self.resolve_names(arm_reads);
                let arm_def_keys = self.declare_names(arm_defs);
                let arm_id = self.alloc_stmt(Self::make_stmt(
                    nested,
                    arm_line,
                    arm_line,
                    arm_def_keys,
                    arm_uses,
                ));
                let arm_flow = nested.under(arm_id);
                if let Some(val) = arm.child_by_field_name("value") {
                    self.walk_stmt(val, arm_flow);
                } else {
                    let mut ac = arm.walk();
                    for ch in arm.named_children(&mut ac) {
                        if ch.kind() != "match_pattern" {
                            self.walk_stmt(ch, arm_flow);
                        }
                    }
                }
                self.tracker.pop_scope();
            }
        }
        None
    }

    fn walk_try(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let start_line = node.start_position().row + 1;
        let (mut try_defs, mut try_reads) = (Vec::new(), Vec::new());
        if let Some(res_spec) = node.child_by_field_name("resources") {
            let mut rc = res_spec.walk();
            for res in res_spec
                .named_children(&mut rc)
                .filter(|r| r.kind() == "resource")
            {
                if let Some(v) = res.child_by_field_name("value") {
                    collect_expr_reads(v, self.src, &mut try_reads);
                }
                if let Some(n) = res.child_by_field_name("name") {
                    collect_pattern(n, self.src, &mut try_defs, &mut try_reads);
                }
            }
        }
        let try_use_keys = self.resolve_names(try_reads);
        let has_res_scope = !try_defs.is_empty();
        if has_res_scope {
            self.tracker.push_scope();
        }
        let try_def_keys = self.declare_names(try_defs);
        let try_id = self.alloc_stmt(Self::make_stmt(
            flow,
            start_line,
            start_line,
            try_def_keys,
            try_use_keys,
        ));

        let try_flow = Flow {
            try_owner: None,
            ..flow.under(try_id)
        };
        if let Some(body) = node.child_by_field_name("body") {
            self.walk_block(
                body,
                Flow {
                    try_owner: Some(try_id),
                    ..try_flow
                },
            );
        }

        let first = node.child_by_field_name("handler");
        let mut cursor = node.walk();
        let handlers = first
            .into_iter()
            .chain(node.named_children(&mut cursor).filter(|child| {
                matches!(child.kind(), "catch_clause" | "except_clause") && Some(*child) != first
            }));
        for handler in handlers {
            let catch_line = handler.start_position().row + 1;
            self.tracker.push_scope();
            let (mut param_defs, mut param_reads) = (Vec::new(), Vec::new());
            if let Some(param) = handler
                .child_by_field_name("parameter")
                .or_else(|| handler.child_by_field_name("name"))
            {
                collect_pattern(param, self.src, &mut param_defs, &mut param_reads);
            } else {
                let mut pc = handler.walk();
                for sub in handler.named_children(&mut pc) {
                    if let Some(p) = (sub.kind() == "catch_formal_parameter")
                        .then(|| sub.child_by_field_name("name"))
                        .or_else(|| {
                            (sub.kind() == "as_pattern").then(|| sub.child_by_field_name("alias"))
                        })
                        .flatten()
                    {
                        collect_pattern(p, self.src, &mut param_defs, &mut param_reads);
                    }
                }
            }
            let defs = if self.grammar == GrammarId::Php {
                self.resolve_names(param_defs)
            } else {
                self.declare_names(param_defs)
            };
            let mut rec = Self::make_stmt(try_flow, catch_line, catch_line, defs, vec![]);
            rec.catch_for_try = Some(try_id);
            let catch_id = self.alloc_stmt(rec);
            if let Some(cbody) = handler.child_by_field_name("body").or_else(|| {
                let mut bc = handler.walk();
                handler.named_children(&mut bc).find(|n| {
                    matches!(n.kind(), "block" | "statement_block" | "compound_statement")
                })
            }) {
                self.walk_block(cbody, try_flow.under(catch_id));
            }
            self.tracker.pop_scope();
        }

        let finalizer = node.child_by_field_name("finalizer").or_else(|| {
            let mut fc = node.walk();
            node.named_children(&mut fc)
                .find(|n| n.kind() == "finally_clause")
        });
        if let Some(finalizer) = finalizer {
            let fin_line = finalizer.start_position().row + 1;
            let fin_id = self.alloc_stmt(Self::make_stmt(
                try_flow,
                fin_line,
                fin_line,
                vec![],
                vec![],
            ));
            if let Some(fbody) = finalizer.child_by_field_name("body").or_else(|| {
                let mut bc = finalizer.walk();
                finalizer
                    .named_children(&mut bc)
                    .find(|n| matches!(n.kind(), "block" | "statement_block"))
            }) {
                self.walk_block(fbody, try_flow.under(fin_id));
            }
        }
        if has_res_scope {
            self.tracker.pop_scope();
        }
        None
    }

    fn walk_with(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let start_line = node.start_position().row + 1;
        let (mut raw_reads, mut raw_defs) = (Vec::new(), Vec::new());
        let mut c = node.walk();
        for ch in node
            .named_children(&mut c)
            .filter(|n| n.kind() == "with_clause")
        {
            let mut wc = ch.walk();
            for item in ch
                .named_children(&mut wc)
                .filter(|n| n.kind() == "with_item")
            {
                if let Some(val) = item.child_by_field_name("value") {
                    if val.kind() == "as_pattern" {
                        if let Some(expr) = val.named_child(0) {
                            collect_expr_reads(expr, self.src, &mut raw_reads);
                        }
                        if let Some(alias) = val.child_by_field_name("alias") {
                            collect_pattern(alias, self.src, &mut raw_defs, &mut raw_reads);
                        }
                    } else {
                        collect_expr_reads(val, self.src, &mut raw_reads);
                    }
                }
            }
        }
        let uses = self.resolve_names(raw_reads);
        let defs = self.resolve_names(raw_defs);
        let header_id = self.alloc_stmt(Self::make_stmt(flow, start_line, start_line, defs, uses));
        let nested = flow.under(header_id);
        if let Some(body) = node.child_by_field_name("body") {
            self.walk_block(body, nested);
        }
        None
    }

    fn analyze_calls(&self, expr: Node<'_>, standalone: bool, stmt: &mut StmtRecord<'a>) {
        crate::outline::walk_preorder(expr, |node, depth| {
            if matches!(
                node.kind(),
                "call_expression" | "call" | "method_invocation"
            ) {
                self.record_call(node, standalone && depth == 0, stmt);
            }
            node.is_named()
        });
    }

    fn record_call(&self, node: Node<'_>, standalone: bool, stmt: &mut StmtRecord<'a>) {
        let method = node.kind() == "method_invocation";
        let callee = node.child_by_field_name(if method { "name" } else { "function" });
        let name = callee.map_or("", |n| node_text(n, self.src).trim());
        let line = node.start_position().row + 1;
        let mut note = |reason| {
            stmt.uncertainties.push(UncertaintyNote {
                line,
                symbol: name.to_owned(),
                reason,
            })
        };
        if stmt.flow.try_owner.is_some() && !name.is_empty() {
            stmt.may_throw = true;
            note(format!(
                "call `{name}` inside try block may throw and transfer control to catch handler"
            ));
        }

        // A standalone method call can mutate its receiver.
        if standalone {
            let object = if method {
                node.child_by_field_name("object")
            } else {
                callee
                    .filter(|n| {
                        matches!(
                            n.kind(),
                            "field_expression"
                                | "member_expression"
                                | "selector_expression"
                                | "attribute"
                        )
                    })
                    .and_then(receiver)
            };
            if let Some(root) = object.and_then(|obj| extract_lhs_root_var(obj, self.src).0) {
                stmt.defs
                    .extend(self.tracker.mutation_targets(self.tracker.resolve(root)));
            }
        }

        let Some(args) = node.child_by_field_name("arguments") else {
            return;
        };
        let mut cursor = args.walk();
        for arg in args.named_children(&mut cursor) {
            let borrowed = extract_mut_borrow_target(arg, self.src);
            let key = if let Some(target) = borrowed {
                self.tracker.resolve(target)
            } else if arg.kind() == "identifier" {
                let key = self.tracker.resolve(node_text(arg, self.src).trim());
                if !self.tracker.mut_aliases.contains_key(&key)
                    && !self.tracker.mut_params.contains(&key)
                {
                    continue;
                }
                key
            } else {
                continue;
            };
            stmt.uses.push(key);
            stmt.defs.extend(self.tracker.mutation_targets(key));
            if !name.is_empty() {
                let variable = key.name;
                note(if borrowed.is_some() {
                    format!(
                        "unresolved external call `{name}` takes `&mut {variable}` and may mutate or retain an alias"
                    )
                } else {
                    format!(
                        "unresolved external call `{name}` receives mutable alias/ref `{variable}` and may mutate underlying state"
                    )
                });
            }
        }
    }

    fn record_var_decl(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let mut stmt = Self::make_stmt(
            flow,
            node.start_position().row + 1,
            node.end_position().row + 1,
            Vec::new(),
            Vec::new(),
        );
        let mut uses = Vec::new();
        let mut defs = Vec::new();
        let mut declare = |lhs: Option<Node<'_>>, rhs: Option<Node<'_>>| {
            let mut reads = Vec::new();
            let mut binds = Vec::new();
            if let Some(rhs) = rhs {
                collect_expr_reads(rhs, self.src, &mut reads);
                self.analyze_calls(rhs, false, &mut stmt);
            }
            if let Some(lhs) = lhs {
                collect_pattern(lhs, self.src, &mut binds, &mut reads);
            }
            // Resolve the initializer before installing any shadowing bindings.
            uses.extend(self.resolve_names(reads));
            let borrow = rhs
                .filter(|_| node.kind() == "let_declaration")
                .and_then(|expr| extract_mut_borrow_target(expr, self.src))
                .map(|name| self.tracker.resolve(name));
            let declared = if node.kind() == "variable_declaration"
                && matches!(
                    self.grammar,
                    GrammarId::JavaScript | GrammarId::TypeScript | GrammarId::Tsx
                ) {
                self.resolve_names(binds)
            } else {
                self.declare_names(binds)
            };
            if let (Some(&alias), Some(target)) = (declared.first(), borrow) {
                self.tracker.mut_aliases.insert(alias, target);
            }
            defs.extend(declared);
        };

        let mut cursor = node.walk();
        match node.kind() {
            "let_declaration" => declare(
                node.child_by_field_name("pattern"),
                node.child_by_field_name("value"),
            ),
            "declaration" => {
                let ty = node.child_by_field_name("type");
                for child in node.named_children(&mut cursor).filter(|n| Some(*n) != ty) {
                    match child.kind() {
                        "init_declarator" => declare(
                            child.child_by_field_name("declarator"),
                            child.child_by_field_name("value"),
                        ),
                        "identifier"
                        | "pointer_declarator"
                        | "reference_declarator"
                        | "structured_binding_declarator" => declare(Some(child), None),
                        _ => {}
                    }
                }
            }
            "lexical_declaration"
            | "variable_declaration"
            | "local_variable_declaration"
            | "var_declaration" => {
                let kind = if node.kind() == "var_declaration" {
                    "var_spec"
                } else {
                    "variable_declarator"
                };
                for child in node
                    .named_children(&mut cursor)
                    .filter(|n| n.kind() == kind)
                {
                    let (lhs, rhs) = declaration_sides(child);
                    declare(lhs, rhs);
                }
            }
            _ => {
                let (lhs, rhs) = declaration_sides(node);
                declare(lhs, rhs);
            }
        }
        // Keep explicit declarations and reads ahead of inferred call effects.
        uses.append(&mut stmt.uses);
        defs.append(&mut stmt.defs);
        let id = self.alloc_stmt(StmtRecord { defs, uses, ..stmt });
        subtree_contains_early_exit(node, self.src).then_some(id)
    }

    fn expression_reads(&self, node: Node<'_>) -> Vec<VarKey<'a>> {
        let mut reads = Vec::new();
        collect_expr_reads(node, self.src, &mut reads);
        self.resolve_names(reads)
    }

    fn record_expr_or_assign_stmt(&mut self, node: Node<'_>, flow: Flow) -> Option<usize> {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let inner = if node.kind() == "expression_statement" {
            node.named_child(0).unwrap_or(node)
        } else {
            node
        };
        let mut stmt = Self::make_stmt(flow, start_line, end_line, Vec::new(), Vec::new());

        if matches!(
            inner.kind(),
            "assignment_expression"
                | "compound_assignment_expr"
                | "augmented_assignment_expression"
                | "assignment"
                | "augmented_assignment"
                | "assignment_statement"
        ) {
            let is_compound = matches!(
                inner.kind(),
                "compound_assignment_expr"
                    | "augmented_assignment_expression"
                    | "augmented_assignment"
            );
            if let Some(right) = inner.child_by_field_name("right") {
                stmt.uses = self.expression_reads(right);
                self.analyze_calls(right, false, &mut stmt);
            }
            if let Some(left) = inner.child_by_field_name("left") {
                let (root_opt, is_deref_or_field) = extract_lhs_root_var(left, self.src);
                if let Some(root_name) = root_opt {
                    let key = self.tracker.resolve(root_name);
                    if is_deref_or_field || is_compound {
                        stmt.uses.push(key);
                        stmt.defs.extend(self.tracker.mutation_targets(key));
                    } else {
                        stmt.defs.push(key);
                    }
                    if matches!(
                        left.kind(),
                        "index_expression" | "subscript_expression" | "subscript"
                    ) && let Some(idx) = left.named_child(1)
                    {
                        stmt.uses.extend(self.expression_reads(idx));
                    }
                } else {
                    let (mut binds, mut default_r) = (Vec::new(), Vec::new());
                    collect_pattern(left, self.src, &mut binds, &mut default_r);
                    stmt.defs.extend(self.resolve_names(binds));
                    stmt.uses.extend(self.resolve_names(default_r));
                }
            }
        } else {
            stmt.uses = self.expression_reads(inner);
            if matches!(
                inner.kind(),
                "inc_statement" | "dec_statement" | "update_expression"
            ) {
                stmt.defs.extend_from_slice(&stmt.uses);
            } else {
                self.analyze_calls(inner, true, &mut stmt);
            }
        }
        stmt.may_throw |= matches!(
            inner.kind(),
            "throw_statement" | "throw_expression" | "raise_statement"
        );
        let id = self.alloc_stmt(stmt);
        subtree_contains_early_exit(inner, self.src).then_some(id)
    }
}

fn trace_dependencies<'a>(
    stmts: &[StmtRecord<'a>],
    seed: usize,
    selected: &[VarKey<'a>],
    included: &mut [Option<SliceReason>],
) {
    let mut definitions: HashMap<&VarKey, VecDeque<usize>> = HashMap::new();
    let mut throws: HashMap<usize, Vec<usize>> = HashMap::new();
    for (id, stmt) in stmts.iter().enumerate() {
        for key in &stmt.defs {
            definitions.entry(key).or_default().push_back(id);
        }
        if let Some(owner) = stmt.flow.try_owner
            && stmt.may_throw
        {
            throws.entry(owner).or_default().push(id);
        }
    }

    let mut pending = vec![(seed, SliceReason::Target)];
    while let Some((id, reason)) = pending.pop() {
        let previous = included[id];
        included[id] = Some(merge_reason(previous, reason));
        if previous.is_some() {
            continue;
        }
        let stmt = &stmts[id];
        let mut control = |&parent: &usize| pending.push((parent, SliceReason::ControlDep));
        if let Some(parent) = stmt.flow.control {
            control(&parent);
        }
        if id != seed {
            stmt.guard_exit_stmts.iter().for_each(&mut control);
            if let Some(raised) = stmt.catch_for_try.and_then(|owner| throws.remove(&owner)) {
                raised.iter().for_each(control);
            }
        }

        // Statements in one outer loop form a contiguous range. A read reaches
        // all earlier writes and the remaining writes in that loop. Every
        // reachable prefix can be consumed once, even for thousands of x += y.
        let outer = stmt.flow.outer_loop;
        let reads = if id == seed { selected } else { &stmt.uses };
        for key in reads {
            let Some(ids) = definitions.get_mut(key) else {
                continue;
            };
            while let Some(&next) = ids.front() {
                if next >= id && (outer.is_none() || stmts[next].flow.outer_loop != outer) {
                    break;
                }
                ids.pop_front();
                pending.push((next, SliceReason::DataDep));
            }
        }
    }
}

fn merge_reason(existing: Option<SliceReason>, incoming: SliceReason) -> SliceReason {
    fn rank(r: SliceReason) -> u8 {
        match r {
            SliceReason::Target => 4,
            SliceReason::Signature => 3,
            SliceReason::DataDep => 2,
            SliceReason::ControlDep => 1,
        }
    }
    match existing {
        Some(prev) if rank(prev) >= rank(incoming) => prev,
        _ => incoming,
    }
}

/// Computes an intra-procedural backward program slice from `(target_line, target_var)`
/// using lexical-scope def-use chains (supporting Rust shadowing, `&mut` borrow aliasing,
/// early-return control dependence, TS/JS destructuring, and `try/catch/throw/finally`
/// exception control dependence).
pub fn backward_slice(
    path: &str,
    grammar: GrammarId,
    source: &str,
    target_line: usize,
    target_var: Option<&str>,
) -> Result<ProgramSlice> {
    let t0 = Instant::now();
    let all_lines: Vec<&str> = source.lines().collect();
    if target_line == 0 || target_line > all_lines.len() {
        anyhow::bail!(
            "target line {target_line} out of bounds for `{path}` ({} lines)",
            all_lines.len()
        );
    }

    let tree = parse_tree(grammar, source)
        .with_context(|| format!("failed to parse `{path}` with grammar {grammar:?}"))?;
    let root = tree.root_node();
    let src_bytes = source.as_bytes();
    let target_row = target_line - 1;

    let Some(func_node) = find_enclosing_function(root, target_row) else {
        // Fallback: no enclosing function (top-level line) -> return just the target line
        return Ok(ProgramSlice {
            path: path.to_string(),
            enclosing_symbol: None,
            target_line,
            criterion_vars: target_var.map(|v| vec![v.to_string()]).unwrap_or_default(),
            lines: vec![SlicedLine {
                line: target_line,
                reason: SliceReason::Target,
                text: all_lines[target_row].to_string(),
            }],
            uncertainties: vec![],
            rev: None,
            total_lines: Some(all_lines.len()),
            duration_us: t0.elapsed().as_micros() as u64,
        });
    };

    let enclosing_symbol = extract_function_name(func_node, source);
    let func_start_line = func_node.start_position().row + 1;
    let body_node = func_node.child_by_field_name("body");
    let sig_end_line = match body_node {
        Some(b) if matches!(grammar, GrammarId::Python | GrammarId::Gdscript) => {
            b.start_position().row.max(func_start_line)
        }
        Some(b) => (b.start_position().row + 1).max(func_start_line),
        None => func_start_line,
    };

    let mut builder = Builder {
        grammar,
        src: src_bytes,
        target_line,
        target_var: target_var.map(|name| match grammar {
            GrammarId::Php => name.strip_prefix('$').unwrap_or(name),
            _ => name,
        }),
        tracker: ScopeTracker::default(),
        stmts: Vec::new(),
        seed: None,
    };
    builder.register_params(func_node);
    if let Some(body) = body_node {
        builder.walk_stmt(body, Flow::default());
    }

    let stmts = builder.stmts;
    let mut included = vec![None; stmts.len()];
    let mut criterion_vars = Vec::new();
    if let Some((seed, requested)) = builder.seed {
        let target = &stmts[seed];
        let mut matching = Vec::new();
        let selected = if let Some(key) = requested {
            matching.extend(
                target
                    .uses
                    .iter()
                    .chain(&target.defs)
                    .filter(|k| k.name == key.name)
                    .copied(),
            );
            if matching.is_empty() {
                matching.push(key);
            }
            &matching
        } else if target.uses.is_empty() {
            &target.defs
        } else {
            &target.uses
        };
        let mut seen = HashSet::new();
        for key in selected {
            if seen.insert(key.name) {
                criterion_vars.push(key.name.to_owned());
            }
        }
        trace_dependencies(&stmts, seed, selected, &mut included);
    }

    let mut reasons = vec![None; func_node.end_position().row + 2 - func_start_line];
    reasons[..=sig_end_line - func_start_line].fill(Some(SliceReason::Signature));
    reasons[target_line - func_start_line] = Some(SliceReason::Target);
    let mut uncertainties = Vec::new();
    for (stmt, reason) in stmts.into_iter().zip(included) {
        let Some(reason) = reason else { continue };
        uncertainties.extend(stmt.uncertainties);
        for slot in
            &mut reasons[stmt.start_line - func_start_line..=stmt.end_line - func_start_line]
        {
            *slot = Some(merge_reason(*slot, reason));
        }
    }

    let lines = reasons
        .into_iter()
        .zip(&all_lines[func_start_line - 1..])
        .enumerate()
        .filter_map(|(offset, (reason, &text))| {
            Some(SlicedLine {
                line: func_start_line + offset,
                reason: reason?,
                text: text.to_owned(),
            })
        })
        .collect();
    uncertainties.sort_unstable_by(|a, b| {
        (a.line, &a.symbol, &a.reason).cmp(&(b.line, &b.symbol, &b.reason))
    });
    uncertainties.dedup();

    Ok(ProgramSlice {
        path: path.to_string(),
        enclosing_symbol,
        target_line,
        criterion_vars,
        lines,
        uncertainties,
        rev: None,
        total_lines: Some(all_lines.len()),
        duration_us: t0.elapsed().as_micros() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loop_and_function_bindings_respect_language_scope() {
        for (path, code) in [
            (
                "keep.py",
                "def last(items):\n    for value in items:\n        use(value)\n    return value\n",
            ),
            (
                "keep.php",
                "<?php function last($items) {\n    foreach ($items as $value) {\n        use_value($value); }\n    return $value;\n}",
            ),
            (
                "keep.js",
                "function last(items) {\n    if (items) { var value = items[0];\n    }\n    return value;\n}",
            ),
        ] {
            let grammar = GrammarId::from_path(std::path::Path::new(path));
            let result = backward_slice(path, grammar, code, 4, Some("value")).unwrap();
            assert!(
                result
                    .lines
                    .iter()
                    .any(|l| l.line == 2 && l.reason == SliceReason::DataDep),
                "{path}: {result:?}"
            );
        }
    }

    #[test]
    fn standalone_rust_block_does_not_hide_its_local_definition() {
        let code =
            "fn choose() {\n    let x = 1;\n    {\n        let x = 2;\n        log(x);\n    }\n}";
        let result = backward_slice("choose.rs", GrammarId::Rust, code, 5, Some("x")).unwrap();
        assert_eq!(
            result.lines.iter().map(|l| l.line).collect::<Vec<_>>(),
            [1, 4, 5]
        );
    }

    #[test]
    fn criterion_at_an_unrelated_statement_uses_the_visible_binding() {
        let source = "fn choose(flag: bool) -> i32 {\n    let x = 1;\n    if flag {\n        let x = 2;\n        inspect(x);\n    }\n    checkpoint();\n    x\n}\n";
        let slice = backward_slice("choose.rs", GrammarId::Rust, source, 7, Some("x")).unwrap();
        assert_eq!(
            slice.lines.iter().map(|line| line.line).collect::<Vec<_>>(),
            [1, 2, 7]
        );
    }

    #[test]
    fn writes_through_reborrowed_references_reach_the_original_binding() {
        let source = "fn update() -> i32 {\n    let mut x = 1;\n    let a = &mut x;\n    let b = &mut *a;\n    *b += 2;\n    x\n}\n";
        let slice = backward_slice("update.rs", GrammarId::Rust, source, 6, Some("x")).unwrap();
        assert_eq!(
            slice.lines.iter().map(|line| line.line).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6]
        );
    }

    #[test]
    fn macro_reads_include_nested_arguments_without_the_macro_name() {
        let source =
            "fn log(n: u32) {\n    let send = 0;\n    let x = n + 1;\n    send!(Some(x));\n}\n";
        let slice = backward_slice("log.rs", GrammarId::Rust, source, 4, None).unwrap();
        assert_eq!(
            slice.lines.iter().map(|line| line.line).collect::<Vec<_>>(),
            [1, 3, 4]
        );
        assert!(!slice.criterion_vars.iter().any(|name| name == "send"));
    }

    #[test]
    fn shadowing_a_mutable_parameter_does_not_turn_value_reads_into_writes() {
        let source = "fn choose(x: &mut i32) -> i32 {\n    let x = 2;\n    observe(x);\n    x\n}\n";
        let slice = backward_slice("choose.rs", GrammarId::Rust, source, 4, Some("x")).unwrap();
        assert_eq!(
            slice.lines.iter().map(|line| line.line).collect::<Vec<_>>(),
            [1, 2, 4]
        );
        assert!(slice.uncertainties.is_empty());
    }

    #[test]
    fn loop_carried_definitions_stop_at_the_outer_loop_boundary() {
        let source = "fn step(mut x: i32) {\n    for _ in 0..5 {\n        while x > 0 {\n            observe(x);\n        }\n        x += 2;\n    }\n    for _ in 0..2 {\n        x += 3;\n    }\n}\n";
        let slice = backward_slice("step.rs", GrammarId::Rust, source, 4, Some("x")).unwrap();
        assert!(
            slice
                .lines
                .iter()
                .any(|line| line.line == 6 && line.reason == SliceReason::DataDep)
        );
        assert!(!slice.lines.iter().any(|line| line.line >= 8));
    }

    #[test]
    fn test_backward_slice_preserves_loop_termination_and_closure_callees() {
        // 1. Top-level loop: slicing `acc += items[i]` MUST retain `i += step;` and `step`!
        let loop_src = r#"fn sum_strided(items: &[i64], n: usize, step: usize) -> i64 {
    let dead = 999;
    let mut i = 0usize;
    let mut acc = 0i64;
    while i < n {
        acc += items[i];
        i += step;
    }
    acc
}
"#;
        let sl = backward_slice("loop.rs", GrammarId::Rust, loop_src, 6, Some("acc")).unwrap();
        let kept: HashSet<usize> = sl.lines.iter().map(|l| l.line).collect();
        for req in [1, 3, 4, 5, 6, 7] {
            assert!(
                kept.contains(&req),
                "loop slice dropped critical line {req}: {:?}",
                sl.lines
            );
        }
        assert!(!kept.contains(&2), "dead line 2 should be excluded");

        // 2. Local closure callee & dispatch table callee in TypeScript
        let closure_src = r#"function compute(v: number, rate: number, idx: number): number {
    const unused = 123;
    const scale = (x: number) => x * rate;
    const fns = [scale];
    const out = fns[idx](v);
    return out;
}
"#;
        let cl_sl = backward_slice(
            "closure.ts",
            GrammarId::TypeScript,
            closure_src,
            6,
            Some("out"),
        )
        .unwrap();
        let cl_kept: HashSet<usize> = cl_sl.lines.iter().map(|l| l.line).collect();
        for req in [1, 3, 4, 5, 6] {
            assert!(
                cl_kept.contains(&req),
                "closure/table slice dropped line {req}: {:?}",
                cl_sl.lines
            );
        }
        assert!(!cl_kept.contains(&2), "dead line 2 should be excluded");
    }

    #[test]
    fn test_backward_slice_php_variables_foreach_and_throw() {
        let php_src = r#"<?php
class Invoice {
    public function computeTotal(array $items, float $taxRate): float {
        $unused = 'ignore me';
        if (empty($items)) {
            throw new \InvalidArgumentException('empty');
        }
        $subtotal = 0.0;
        foreach ($items as $idx => $item) {
            $subtotal += $item?->price ?? 0.0;
        }
        $total = $subtotal * (1.0 + $taxRate);
        return $total;
    }
}
"#;
        // Both `$total` and `total` must resolve identically.
        let sl =
            backward_slice("Invoice.php", GrammarId::Php, php_src, 13, Some("$total")).unwrap();
        assert_eq!(sl.enclosing_symbol.as_deref(), Some("Invoice.computeTotal"));
        let kept: HashSet<usize> = sl.lines.iter().map(|l| l.line).collect();
        for req in [3, 5, 6, 8, 9, 10, 12, 13] {
            assert!(
                kept.contains(&req),
                "PHP slice dropped critical line {req}: {:?}",
                sl.lines
            );
        }
        assert!(
            !kept.contains(&4),
            "dead line 4 should be excluded: {:?}",
            sl.lines
        );

        let sl_bare =
            backward_slice("Invoice.php", GrammarId::Php, php_src, 13, Some("total")).unwrap();
        assert_eq!(
            sl_bare.lines.iter().map(|l| l.line).collect::<Vec<_>>(),
            sl.lines.iter().map(|l| l.line).collect::<Vec<_>>()
        );
    }
}
