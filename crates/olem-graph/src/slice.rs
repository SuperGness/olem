use anyhow::{Context, Result};
use olem_proto::{GrammarId, ProgramSlice, SliceReason, SlicedLine, UncertaintyNote};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Instant;
use tree_sitter::Node;

use crate::grammars::parse_tree;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VarKey {
    name: String,
    epoch: usize,
}

#[derive(Debug, Clone)]
struct StmtRecord {
    id: usize,
    start_line: usize,
    end_line: usize,
    /// Lines representing this statement's own header/tokens (for compound blocks like `if`, `try`, `catch`, `finally`, `for`, `while`, `match`, only the header lines; for leaf statements, start_line..=end_line).
    own_lines: Vec<usize>,
    control_parents: Vec<usize>,
    loop_ancestors: Vec<usize>,
    defs: Vec<VarKey>,
    uses: Vec<VarKey>,
    uncertainties: Vec<UncertaintyNote>,
    is_early_exit: bool,
    is_throw: bool,
    is_try_call: bool,
    try_owner: Option<usize>,
    /// For `if`/`match` guards that exit early, child statement IDs of the early-exit path.
    guard_exit_stmts: Vec<usize>,
    /// For `catch` clauses, the owning `try` statement ID so slicing into `catch` pulls throws/calls in `try`.
    catch_for_try: Option<usize>,
}

struct ScopeTracker {
    next_epoch: HashMap<String, usize>,
    current: HashMap<String, usize>,
    undo_trail: Vec<(String, Option<usize>)>,
    marks: Vec<usize>,
    /// Maps mutable alias `(alias_name, alias_epoch)` -> underlying target `(target_name, target_epoch)`.
    mut_aliases: HashMap<VarKey, Vec<VarKey>>,
    /// Parameters known to be `&mut` references (or mutable object refs).
    mut_params: HashSet<String>,
}

impl ScopeTracker {
    fn new() -> Self {
        Self {
            next_epoch: HashMap::new(),
            current: HashMap::new(),
            undo_trail: Vec::new(),
            marks: Vec::new(),
            mut_aliases: HashMap::new(),
            mut_params: HashSet::new(),
        }
    }

    #[inline]
    fn push_scope(&mut self) {
        self.marks.push(self.undo_trail.len());
    }

    #[inline]
    fn pop_scope(&mut self) {
        if let Some(mark) = self.marks.pop() {
            while self.undo_trail.len() > mark {
                let (name, prev) = self.undo_trail.pop().unwrap();
                match prev {
                    Some(ep) => {
                        self.current.insert(name, ep);
                    }
                    None => {
                        self.current.remove(&name);
                    }
                }
            }
        }
    }

    /// Declares a brand-new binding (`let x = ...` or `const/let/var x = ...`), allocating a fresh shadowing epoch.
    fn declare(&mut self, name: &str) -> VarKey {
        let ep = self.next_epoch.entry(name.to_string()).or_insert(0);
        *ep += 1;
        let epoch = *ep;
        let prev = self.current.insert(name.to_string(), epoch);
        if !self.marks.is_empty() {
            self.undo_trail.push((name.to_string(), prev));
        }
        VarKey {
            name: name.to_string(),
            epoch,
        }
    }

    /// Resolves a variable reference against the current lexical scope (or epoch 0 if free/parameter/global).
    fn resolve(&self, name: &str) -> VarKey {
        let epoch = self.current.get(name).copied().unwrap_or(0);
        VarKey {
            name: name.to_string(),
            epoch,
        }
    }

    fn record_mut_alias(&mut self, alias: VarKey, target: VarKey) {
        let entry = self.mut_aliases.entry(alias).or_default();
        if !entry.contains(&target) {
            entry.push(target);
        }
    }

    fn transitive_alias_targets(&self, start: &VarKey) -> Vec<VarKey> {
        let mut out = Vec::new();
        let mut visited = HashSet::new();
        let mut q = VecDeque::new();
        q.push_back(start.clone());
        visited.insert(start.clone());
        while let Some(cur) = q.pop_front() {
            if let Some(targets) = self.mut_aliases.get(&cur) {
                for t in targets {
                    if visited.insert(t.clone()) {
                        out.push(t.clone());
                        q.push_back(t.clone());
                    }
                }
            }
        }
        out
    }
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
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

fn extract_cpp_fn_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    let mut cur = node.child_by_field_name("declarator")?;
    for _ in 0..8 {
        match cur.kind() {
            "identifier" | "field_identifier" | "qualified_identifier" | "destructor_name" => {
                let s = node_text(cur, src).trim();
                return (!s.is_empty()).then(|| s.to_string());
            }
            _ => {
                if let Some(next) = cur.child_by_field_name("declarator") {
                    cur = next;
                } else {
                    let mut c = cur.walk();
                    cur = cur.named_children(&mut c).find(|n| {
                        matches!(
                            n.kind(),
                            "identifier"
                                | "field_identifier"
                                | "qualified_identifier"
                                | "function_declarator"
                                | "pointer_declarator"
                                | "reference_declarator"
                        )
                    })?;
                }
            }
        }
    }
    None
}

fn extract_function_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let name = node_text(n, src).trim().to_string();
        if !name.is_empty() {
            // Go `func (s *Server) Handle()` -> `Server::Handle`
            if node.kind() == "method_declaration"
                && node.child_by_field_name("receiver").is_some()
                && let Ok(src_str) = std::str::from_utf8(src)
                && let Some(recv) = crate::outline::extract_go_receiver_type(node, src_str)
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
        && let Some(cname) = extract_cpp_fn_name(node, src)
    {
        return Some(cname);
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
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let start = node.start_position().row;
        let end = node.end_position().row;
        if target_row < start || target_row > end {
            continue;
        }
        if is_function_kind(node.kind()) {
            let take = match best {
                None => true,
                Some(prev) => {
                    let prev_span = prev.end_byte().saturating_sub(prev.start_byte());
                    let cur_span = node.end_byte().saturating_sub(node.start_byte());
                    cur_span <= prev_span
                }
            };
            if take {
                best = Some(node);
            }
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
    best
}

/// Extracts bound variable names AND default-value expression reads from any Rust or TS/JS pattern
/// (identifiers, tuples, structs, object/array destructuring, rest patterns, defaults).
fn extract_pattern_bindings_and_defaults(
    node: Node<'_>,
    src: &[u8],
    bindings: &mut Vec<String>,
    default_reads: &mut Vec<String>,
) {
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && name != "_" && !is_keyword_or_primitive(name) {
                bindings.push(name.to_string());
            }
        }
        "variable_name" => {
            let name = node_text(node, src).trim().trim_start_matches('$');
            if !name.is_empty() && name != "_" && !is_keyword_or_primitive(name) {
                bindings.push(name.to_string());
            }
        }
        "name" if node.named_child_count() == 0 => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && name != "_" && !is_keyword_or_primitive(name) {
                bindings.push(name.to_string());
            }
        }
        "simple_parameter" | "property_promotion_parameter" | "variadic_parameter" => {
            if let Some(name) = node.child_by_field_name("name") {
                extract_pattern_bindings_and_defaults(name, src, bindings, default_reads);
            }
            if let Some(val) = node.child_by_field_name("default_value") {
                collect_expr_reads(val, src, default_reads);
            }
        }
        "list_literal" | "by_ref" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
            }
        }
        "mut_pattern" | "ref_pattern" | "rest_pattern" | "captured_pattern" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
            }
        }
        "pair_pattern" => {
            // `{ key: alias }` or `{ nested: { c } = def }` — ONLY `value` is bound, NOT `key`!
            if let Some(val) = node.child_by_field_name("value") {
                extract_pattern_bindings_and_defaults(val, src, bindings, default_reads);
            }
        }
        "object_assignment_pattern" | "assignment_pattern" => {
            // `{ a = fallback }` or `[x = def]` -> left is bound, right is read!
            if let Some(left) = node.child_by_field_name("left") {
                extract_pattern_bindings_and_defaults(left, src, bindings, default_reads);
            }
            if let Some(right) = node.child_by_field_name("right") {
                collect_expr_reads(right, src, default_reads);
            }
        }
        "field_pattern" => {
            // Rust `Foo { a, b: alias }`
            if let Some(pat) = node.child_by_field_name("pattern") {
                extract_pattern_bindings_and_defaults(pat, src, bindings, default_reads);
            } else if let Some(name) = node.child_by_field_name("name") {
                extract_pattern_bindings_and_defaults(name, src, bindings, default_reads);
            }
        }
        "tuple_struct_pattern"
        | "struct_pattern"
        | "tuple_pattern"
        | "slice_pattern"
        | "object_pattern"
        | "array_pattern" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                // Skip type path name in Rust `Some(x)` / `Point { x, y }`
                if matches!(
                    ch.kind(),
                    "type_identifier" | "scoped_type_identifier" | "scoped_identifier"
                ) {
                    continue;
                }
                if node.kind() == "tuple_struct_pattern"
                    && node
                        .child_by_field_name("type")
                        .is_some_and(|t| t.id() == ch.id())
                {
                    continue;
                }
                extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
            }
        }
        "required_parameter" | "optional_parameter" | "parameter" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                extract_pattern_bindings_and_defaults(pat, src, bindings, default_reads);
            } else {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if !matches!(
                        ch.kind(),
                        "type_annotation" | "type_identifier" | "reference_type"
                    ) {
                        extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
                        break;
                    }
                }
            }
            if let Some(val) = node.child_by_field_name("value") {
                collect_expr_reads(val, src, default_reads);
            }
        }
        "parameter_declaration" | "variadic_parameter_declaration" => {
            // Covers Go (`a, b int`) and C/C++ (`const Foo* p`)
            if let Some(decl) = node.child_by_field_name("declarator") {
                extract_pattern_bindings_and_defaults(decl, src, bindings, default_reads);
            } else {
                let ty_id = node.child_by_field_name("type").map(|t| t.id());
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if Some(ch.id()) == ty_id {
                        continue;
                    }
                    if ch.kind() == "identifier" {
                        extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
                    }
                }
            }
        }
        "formal_parameter" | "spread_parameter" => {
            // Java parameter (`final Order req`)
            if let Some(name) = node.child_by_field_name("name") {
                extract_pattern_bindings_and_defaults(name, src, bindings, default_reads);
            } else {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "variable_declarator"
                        && let Some(n) = ch.child_by_field_name("name")
                    {
                        extract_pattern_bindings_and_defaults(n, src, bindings, default_reads);
                    }
                }
            }
        }
        "typed_parameter" => {
            // Python `x: int`
            let ty_id = node.child_by_field_name("type").map(|t| t.id());
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if Some(ch.id()) != ty_id {
                    extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
                }
            }
        }
        "default_parameter" | "typed_default_parameter" => {
            // Python `x: int = expr` (`name` field) and GDScript `x: int = expr` (unnamed identifier child)
            let val_opt = node.child_by_field_name("value");
            if let Some(name) = node.child_by_field_name("name") {
                extract_pattern_bindings_and_defaults(name, src, bindings, default_reads);
            } else {
                let ty_id = node.child_by_field_name("type").map(|t| t.id());
                let val_id = val_opt.map(|v| v.id());
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if Some(ch.id()) != ty_id && Some(ch.id()) != val_id {
                        extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
                    }
                }
            }
            if let Some(val) = val_opt {
                collect_expr_reads(val, src, default_reads);
            }
        }
        "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "pattern_list"
        | "expression_list"
        | "structured_binding_declarator"
        | "pointer_declarator"
        | "reference_declarator" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
            }
        }
        "as_pattern_target" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
            }
        }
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
        | "type" => {}
        _ => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                extract_pattern_bindings_and_defaults(ch, src, bindings, default_reads);
            }
        }
    }
}

/// Collects all identifier reads in an expression subtree (excluding field property names,
/// type annotations, and call function identifiers unless they are local variables).
fn collect_expr_reads(node: Node<'_>, src: &[u8], reads: &mut Vec<String>) {
    match node.kind() {
        "type_annotation"
        | "type_arguments"
        | "type_parameters"
        | "type_identifier"
        | "scoped_type_identifier"
        | "generic_type"
        | "primitive_type"
        | "integral_type"
        | "floating_point_type"
        | "boolean_type"
        | "named_type"
        | "optional_type"
        | "union_type"
        | "intersection_type"
        | "disjunctive_normal_form_type"
        | "type_list"
        | "property_identifier"
        | "field_identifier"
        | "string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "nowdoc"
        | "template_string"
        | "number"
        | "integer_literal"
        | "int_literal"
        | "decimal_integer_literal"
        | "float_literal"
        | "comment"
        | "line_comment"
        | "block_comment" => {
            // For template_string, still inspect template_substitution children!
            if node.kind() == "template_string" {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "template_substitution" {
                        collect_expr_reads(ch, src, reads);
                    }
                }
            }
            return;
        }
        "variable_name" => {
            let name = node_text(node, src).trim().trim_start_matches('$');
            if !name.is_empty() && name != "_" && !is_keyword_or_primitive(name) {
                reads.push(name.to_string());
            }
            return;
        }
        "identifier" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && name != "_" && !is_keyword_or_primitive(name) {
                reads.push(name.to_string());
            }
            return;
        }
        "field_expression"
        | "member_expression"
        | "member_access_expression"
        | "nullsafe_member_access_expression"
        | "selector_expression"
        | "attribute"
        | "field_access" => {
            // Only the base object is a variable read (`order.items` / `$p->items` reads `order` / `p`, not `items`).
            if let Some(obj) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("object"))
                .or_else(|| node.child_by_field_name("operand"))
                .or_else(|| node.child_by_field_name("argument"))
                .or_else(|| (node.kind() == "attribute").then(|| node.named_child(0)).flatten())
            {
                collect_expr_reads(obj, src, reads);
            }
            // PHP dynamic property access `$obj->$prop` also reads `$prop`
            if matches!(
                node.kind(),
                "member_access_expression" | "nullsafe_member_access_expression"
            ) && let Some(prop) = node.child_by_field_name("name")
                && matches!(prop.kind(), "variable_name" | "dynamic_variable_name")
            {
                collect_expr_reads(prop, src, reads);
            }
            return;
        }
        "call_expression" | "call" | "function_call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                // Collect receiver for method calls (`a.foo(...)`) AND callee reads for local
                // closures (`f(v)` / `$fn($v)`), dispatch tables (`fns[idx](v)`), or dynamic expressions.
                if !matches!(
                    func.kind(),
                    "scoped_identifier" | "qualified_name" | "relative_name" | "name"
                ) {
                    collect_expr_reads(func, src, reads);
                }
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                collect_expr_reads(args, src, reads);
            }
            return;
        }
        "method_invocation" | "member_call_expression" | "nullsafe_member_call_expression" => {
            // Java `obj.method(a, b)` / PHP `$obj->method($a, $b)` / `$obj?->method($a)`
            if let Some(obj) = node.child_by_field_name("object") {
                collect_expr_reads(obj, src, reads);
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                collect_expr_reads(args, src, reads);
            }
            return;
        }
        "scoped_call_expression" => {
            // PHP `Foo::bar($x)` or `$cls::bar($x)`
            if let Some(scope) = node.child_by_field_name("scope")
                && !matches!(
                    scope.kind(),
                    "name" | "qualified_name" | "relative_name" | "relative_scope"
                )
            {
                collect_expr_reads(scope, src, reads);
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                collect_expr_reads(args, src, reads);
            }
            return;
        }
        "scoped_identifier" => {
            // `crate::foo::bar` or `Enum::Variant` -> skip static path items
            return;
        }
        "pair" => {
            // JS/TS object literal `{ key: val }` -> only `value` is read!
            if let Some(v) = node.child_by_field_name("value") {
                collect_expr_reads(v, src, reads);
            }
            return;
        }
        "shorthand_property_identifier" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && !is_keyword_or_primitive(name) {
                reads.push(name.to_string());
            }
            return;
        }
        "field_initializer" => {
            // Rust struct literal `Foo { field: expr }`
            if let Some(v) = node.child_by_field_name("value") {
                collect_expr_reads(v, src, reads);
            }
            return;
        }
        "shorthand_field_initializer" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && !is_keyword_or_primitive(name) {
                reads.push(name.to_string());
            }
            return;
        }
        "macro_invocation" => {
            if let Some(tt) = node.child_by_field_name("token_tree") {
                collect_token_tree_idents(tt, src, reads);
            }
            return;
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_expr_reads(ch, src, reads);
    }
}

fn collect_token_tree_idents(node: Node<'_>, src: &[u8], reads: &mut Vec<String>) {
    if node.kind() == "identifier" {
        let name = node_text(node, src).trim();
        if !name.is_empty() && !is_keyword_or_primitive(name) {
            reads.push(name.to_string());
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_token_tree_idents(ch, src, reads);
    }
}

/// Extracts root variable name from an LHS assignment target (`x`, `*r`, `a.b`, `arr[i]`).
fn extract_lhs_root_var(node: Node<'_>, src: &[u8]) -> (Option<String>, bool) {
    match node.kind() {
        "variable_name" => {
            let name = node_text(node, src).trim().trim_start_matches('$');
            if !name.is_empty() && !is_keyword_or_primitive(name) {
                (Some(name.to_string()), false)
            } else {
                (None, false)
            }
        }
        "identifier" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && !is_keyword_or_primitive(name) {
                (Some(name.to_string()), false)
            } else {
                (None, false)
            }
        }
        "unary_expression" | "pointer_expression" => {
            // Rust/Go/C++ `*r = ...`
            let text = node_text(node, src).trim();
            let is_deref = text.starts_with('*');
            if let Some(val) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("operand"))
                .or_else(|| node.child_by_field_name("argument"))
            {
                let (inner, inner_deref) = extract_lhs_root_var(val, src);
                (inner, is_deref || inner_deref)
            } else {
                (None, is_deref)
            }
        }
        "field_expression"
        | "member_expression"
        | "member_access_expression"
        | "nullsafe_member_access_expression"
        | "selector_expression"
        | "attribute"
        | "field_access" => {
            if let Some(obj) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("object"))
                .or_else(|| node.child_by_field_name("operand"))
                .or_else(|| node.child_by_field_name("argument"))
                .or_else(|| (node.kind() == "attribute").then(|| node.named_child(0)).flatten())
            {
                let (inner, _) = extract_lhs_root_var(obj, src);
                (inner, true) // field write mutates object/borrowed ref
            } else {
                (None, false)
            }
        }
        "index_expression" | "subscript_expression" | "subscript" => {
            if let Some(obj) = node.named_child(0) {
                let (inner, _) = extract_lhs_root_var(obj, src);
                (inner, true)
            } else {
                (None, false)
            }
        }
        "parenthesized_expression" => {
            if let Some(inner) = node.named_child(0) {
                extract_lhs_root_var(inner, src)
            } else {
                (None, false)
            }
        }
        _ => (None, false),
    }
}

/// Checks if a Rust expression is `&mut target` (returning `Some("target")`) or a call returning a mutable alias.
fn extract_mut_borrow_target(expr: Node<'_>, src: &[u8]) -> Option<String> {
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

/// Inspects calls inside a statement for:
/// 1) Mutable reference arguments (`&mut x`, or passing a known `&mut` alias / `&mut` parameter) -> marks target as mutated + records uncertainty note!
/// 2) Method calls as expression statements (`x.mutate(...)`) -> marks receiver as mutated.
/// 3) Calls inside a `try` block -> records potentially-throwing calls for exception-branch slicing & uncertainty notes.
#[allow(clippy::too_many_arguments)]
fn analyze_calls_in_node(
    node: Node<'_>,
    src: &[u8],
    is_expr_stmt: bool,
    in_try_block: bool,
    tracker: &ScopeTracker,
    mutated_vars: &mut Vec<VarKey>,
    extra_reads: &mut Vec<VarKey>,
    uncertainties: &mut Vec<UncertaintyNote>,
    saw_try_call: &mut bool,
) {
    if matches!(
        node.kind(),
        "call_expression" | "call" | "method_invocation"
    ) {
        let line = node.start_position().row + 1;
        let callee_text = if node.kind() == "method_invocation" {
            node.child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .unwrap_or_default()
        } else {
            node.child_by_field_name("function")
                .map(|f| node_text(f, src).trim().to_string())
                .unwrap_or_default()
        };

        if in_try_block && !callee_text.is_empty() {
            *saw_try_call = true;
            uncertainties.push(UncertaintyNote {
                line,
                symbol: callee_text.clone(),
                reason: format!(
                    "call `{callee_text}` inside try block may throw and transfer control to catch handler"
                ),
            });
        }

        // Check method call receiver on statement-level expression (`vec.push(v);`, `list.add(x);`, `items.append(x)`)
        if is_expr_stmt {
            let obj_opt = if node.kind() == "method_invocation" {
                node.child_by_field_name("object")
            } else {
                node.child_by_field_name("function").and_then(|func| {
                    matches!(
                        func.kind(),
                        "field_expression"
                            | "member_expression"
                            | "selector_expression"
                            | "attribute"
                    )
                    .then(|| {
                        func.child_by_field_name("value")
                            .or_else(|| func.child_by_field_name("object"))
                            .or_else(|| func.child_by_field_name("operand"))
                            .or_else(|| func.child_by_field_name("argument"))
                    })
                    .flatten()
                })
            };
            if let Some(obj) = obj_opt {
                let (root_opt, _) = extract_lhs_root_var(obj, src);
                if let Some(rname) = root_opt {
                    let rk = tracker.resolve(&rname);
                    mutated_vars.push(rk.clone());
                    for t in tracker.transitive_alias_targets(&rk) {
                        mutated_vars.push(t);
                    }
                }
            }
        }

        // Check arguments for `&mut x`, known mutable alias `r`, or `&mut` function parameter
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut ac = args.walk();
            for arg in args.named_children(&mut ac) {
                if let Some(mut_target) = extract_mut_borrow_target(arg, src) {
                    let tk = tracker.resolve(&mut_target);
                    extra_reads.push(tk.clone());
                    mutated_vars.push(tk.clone());
                    for t in tracker.transitive_alias_targets(&tk) {
                        mutated_vars.push(t);
                    }
                    if !callee_text.is_empty() {
                        uncertainties.push(UncertaintyNote {
                            line,
                            symbol: callee_text.clone(),
                            reason: format!(
                                "unresolved external call `{callee_text}` takes `&mut {mut_target}` and may mutate or retain an alias"
                            ),
                        });
                    }
                } else if arg.kind() == "identifier" {
                    let aname = node_text(arg, src).trim();
                    let ak = tracker.resolve(aname);
                    let targets = tracker.transitive_alias_targets(&ak);
                    if !targets.is_empty() || tracker.mut_params.contains(aname) {
                        extra_reads.push(ak.clone());
                        mutated_vars.push(ak);
                        for t in targets {
                            mutated_vars.push(t);
                        }
                        if !callee_text.is_empty() {
                            uncertainties.push(UncertaintyNote {
                                line,
                                symbol: callee_text.clone(),
                                reason: format!(
                                    "unresolved external call `{callee_text}` receives mutable alias/ref `{aname}` and may mutate underlying state"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        analyze_calls_in_node(
            ch,
            src,
            false,
            in_try_block,
            tracker,
            mutated_vars,
            extra_reads,
            uncertainties,
            saw_try_call,
        );
    }
}

struct Builder<'a> {
    src: &'a [u8],
    stmts: Vec<StmtRecord>,
    tracker: ScopeTracker,
}

impl<'a> Builder<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            stmts: Vec::new(),
            tracker: ScopeTracker::new(),
        }
    }

    fn alloc_stmt(&mut self, mut r: StmtRecord) -> usize {
        let id = self.stmts.len();
        r.id = id;
        self.stmts.push(r);
        id
    }

    fn make_stmt(
        start_line: usize,
        end_line: usize,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        defs: Vec<VarKey>,
        uses: Vec<VarKey>,
        try_owner: Option<usize>,
    ) -> StmtRecord {
        StmtRecord {
            id: 0,
            start_line,
            end_line,
            own_lines: (start_line..=end_line).collect(),
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs,
            uses,
            uncertainties: vec![],
            is_early_exit: false,
            is_throw: false,
            is_try_call: false,
            try_owner,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        }
    }

    fn resolve_names(&self, names: Vec<String>) -> Vec<VarKey> {
        names
            .into_iter()
            .map(|n| self.tracker.resolve(&n))
            .collect()
    }

    fn declare_names(&mut self, names: Vec<String>) -> Vec<VarKey> {
        names
            .into_iter()
            .map(|n| self.tracker.declare(&n))
            .collect()
    }

    fn register_param_list(&mut self, params: Node<'_>) {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            let raw = node_text(ch, self.src);
            let mut binds = Vec::new();
            let mut defaults = Vec::new();
            extract_pattern_bindings_and_defaults(ch, self.src, &mut binds, &mut defaults);
            let is_mut_ref = raw.contains("&mut ") || raw.contains("&mut\t");
            for b in binds {
                self.tracker.declare(&b);
                if is_mut_ref {
                    self.tracker.mut_params.insert(b);
                }
            }
        }
    }

    fn register_params(&mut self, func_node: Node<'_>) {
        if let Some(recv) = func_node.child_by_field_name("receiver") {
            self.register_param_list(recv);
        }
        if let Some(params) = func_node.child_by_field_name("parameters") {
            self.register_param_list(params);
            return;
        }
        // C / C++ `function_definition` stores `parameter_list` inside `declarator`
        if let Some(decl) = func_node.child_by_field_name("declarator") {
            let mut stack = vec![decl];
            while let Some(n) = stack.pop() {
                if n.kind() == "parameter_list" {
                    self.register_param_list(n);
                    return;
                }
                let mut c = n.walk();
                for ch in n.named_children(&mut c) {
                    stack.push(ch);
                }
            }
        }
    }

    fn walk_block(
        &mut self,
        block: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> Vec<usize> {
        self.tracker.push_scope();
        let mut active_controls: Vec<usize> = control_parents.to_vec();
        let mut created_ids = Vec::new();

        let mut c = block.walk();
        for ch in block.named_children(&mut c) {
            if matches!(ch.kind(), "line_comment" | "block_comment" | "comment") {
                continue;
            }
            let stmt_ids = self.walk_stmt(ch, &active_controls, loop_ancestors, try_owner);
            // If this statement is an early-exit guard (e.g. `if cond { return ...; }` or `let v = foo()?;`),
            // all subsequent statements in this block are control-dependent on it!
            for &sid in &stmt_ids {
                if self.stmts[sid].is_early_exit && !active_controls.contains(&sid) {
                    active_controls.push(sid);
                }
            }
            created_ids.extend(stmt_ids);
        }

        self.tracker.pop_scope();
        created_ids
    }

    fn walk_stmt(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> Vec<usize> {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;

        match node.kind() {
            "block"
            | "body"
            | "match_body"
            | "statement_block"
            | "compound_statement"
            | "colon_block"
            | "constructor_body"
            | "statement_list" => self.walk_block(node, control_parents, loop_ancestors, try_owner),
            "if_expression" | "if_statement" => {
                self.walk_if(node, control_parents, loop_ancestors, try_owner)
            }
            "while_expression"
            | "while_statement"
            | "do_statement"
            | "for_expression"
            | "for_statement"
            | "foreach_statement"
            | "for_in_statement"
            | "enhanced_for_statement"
            | "for_range_loop"
            | "loop_expression" => self.walk_loop(node, control_parents, loop_ancestors, try_owner),
            "match_expression"
            | "match_statement"
            | "switch_statement"
            | "switch_expression"
            | "expression_switch_statement"
            | "type_switch_statement" => {
                self.walk_match_or_switch(node, control_parents, loop_ancestors, try_owner)
            }
            "try_statement" | "try_with_resources_statement" => {
                self.walk_try(node, control_parents, loop_ancestors)
            }
            "with_statement" => self.walk_with(node, control_parents, loop_ancestors, try_owner),
            "let_declaration"
            | "lexical_declaration"
            | "variable_declaration"
            | "local_variable_declaration"
            | "short_var_declaration"
            | "var_declaration"
            | "var_spec"
            | "declaration"
            | "variable_statement"
            | "const_statement" => {
                vec![self.record_var_decl(node, control_parents, loop_ancestors, try_owner)]
            }
            "expression_statement" => {
                if let Some(inner) = node.named_child(0)
                    && matches!(
                        inner.kind(),
                        "if_expression"
                            | "match_expression"
                            | "while_expression"
                            | "for_expression"
                            | "loop_expression"
                    )
                {
                    return self.walk_stmt(inner, control_parents, loop_ancestors, try_owner);
                }
                vec![self.record_expr_or_assign_stmt(
                    node,
                    control_parents,
                    loop_ancestors,
                    try_owner,
                )]
            }
            "return_statement" | "return_expression" | "throw_statement" | "raise_statement" => {
                let mut raw_reads = Vec::new();
                collect_expr_reads(node, self.src, &mut raw_reads);
                let mut uses = self.resolve_names(raw_reads);
                let (mut defs, mut uncertainties, mut saw_try_call) =
                    (Vec::new(), Vec::new(), false);
                analyze_calls_in_node(
                    node,
                    self.src,
                    false,
                    try_owner.is_some(),
                    &self.tracker,
                    &mut defs,
                    &mut uses,
                    &mut uncertainties,
                    &mut saw_try_call,
                );
                let mut rec = Self::make_stmt(
                    start_line,
                    end_line,
                    control_parents,
                    loop_ancestors,
                    defs,
                    uses,
                    try_owner,
                );
                rec.uncertainties = uncertainties;
                rec.is_early_exit = true;
                rec.is_throw = matches!(node.kind(), "throw_statement" | "raise_statement");
                rec.is_try_call = saw_try_call;
                vec![self.alloc_stmt(rec)]
            }
            _ => vec![self.record_expr_or_assign_stmt(
                node,
                control_parents,
                loop_ancestors,
                try_owner,
            )],
        }
    }

    fn walk_if(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> Vec<usize> {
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
                extract_pattern_bindings_and_defaults(l, self.src, &mut binds, &mut cond_reads);
                init_defs.extend(self.declare_names(binds));
            }
        }
        if let Some(c) = cond_node {
            collect_expr_reads(c, self.src, &mut cond_reads);
        }
        let uses = self.resolve_names(cond_reads);
        let header_id = self.alloc_stmt(Self::make_stmt(
            start_line,
            cond_end_line,
            control_parents,
            loop_ancestors,
            init_defs,
            uses,
            try_owner,
        ));

        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);
        let mut exit_children = Vec::new();
        let collect_exits = |ids: Vec<usize>, stmts: &[StmtRecord], out: &mut Vec<usize>| {
            out.extend(ids.into_iter().filter(|&sid| stmts[sid].is_early_exit));
        };

        if let Some(conseq) = node
            .child_by_field_name("consequence")
            .or_else(|| node.child_by_field_name("body"))
        {
            let ids = self.walk_stmt(conseq, &nested_ctrl, loop_ancestors, try_owner);
            collect_exits(ids, &self.stmts, &mut exit_children);
        }

        let mut handled_alts = HashSet::new();
        let mut nc = node.walk();
        for ch in node.named_children(&mut nc) {
            if matches!(ch.kind(), "elif_clause" | "else_if_clause") {
                handled_alts.insert(ch.id());
                let ids = self.walk_if(ch, &nested_ctrl, loop_ancestors, try_owner);
                collect_exits(ids, &self.stmts, &mut exit_children);
            } else if ch.kind() == "else_clause" {
                handled_alts.insert(ch.id());
                let mut ac = ch.walk();
                for sub in ch.named_children(&mut ac) {
                    let ids = self.walk_stmt(sub, &nested_ctrl, loop_ancestors, try_owner);
                    collect_exits(ids, &self.stmts, &mut exit_children);
                }
            }
        }
        if let Some(alt) = node.child_by_field_name("alternative")
            && !handled_alts.contains(&alt.id())
        {
            if alt.kind() == "else_clause" {
                let mut ac = alt.walk();
                for ch in alt.named_children(&mut ac) {
                    let ids = self.walk_stmt(ch, &nested_ctrl, loop_ancestors, try_owner);
                    collect_exits(ids, &self.stmts, &mut exit_children);
                }
            } else {
                let ids = self.walk_stmt(alt, &nested_ctrl, loop_ancestors, try_owner);
                collect_exits(ids, &self.stmts, &mut exit_children);
            }
        }

        if init_node.is_some() {
            self.tracker.pop_scope();
        }
        if !exit_children.is_empty() {
            self.stmts[header_id].is_early_exit = true;
            self.stmts[header_id].guard_exit_stmts = exit_children;
        }
        vec![header_id]
    }

    fn walk_loop(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> Vec<usize> {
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
                extract_pattern_bindings_and_defaults(p, self.src, &mut defs_names, &mut reads);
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
                        extract_pattern_bindings_and_defaults(
                            sub,
                            self.src,
                            &mut defs_names,
                            &mut reads,
                        );
                    }
                } else {
                    extract_pattern_bindings_and_defaults(ch, self.src, &mut defs_names, &mut reads);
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
                    extract_pattern_bindings_and_defaults(l, self.src, &mut defs_names, &mut reads);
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
                        extract_pattern_bindings_and_defaults(
                            l,
                            self.src,
                            &mut defs_names,
                            &mut reads,
                        );
                    }
                }
            }
        }

        let uses = self.resolve_names(reads);
        self.tracker.push_scope();
        let defs = self.declare_names(defs_names);

        let mut nested_loops = loop_ancestors.to_vec();
        nested_loops.push(self.stmts.len());
        let header_id = self.alloc_stmt(Self::make_stmt(
            start_line,
            header_end,
            control_parents,
            &nested_loops,
            defs,
            uses,
            try_owner,
        ));

        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);
        if let Some(b) = body {
            self.walk_stmt(b, &nested_ctrl, &nested_loops, try_owner);
        }
        self.tracker.pop_scope();
        vec![header_id]
    }

    fn walk_match_or_switch(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> Vec<usize> {
        let start_line = node.start_position().row + 1;
        let mut reads = Vec::new();
        if let Some(v) = node
            .child_by_field_name("value")
            .or_else(|| node.child_by_field_name("condition"))
        {
            collect_expr_reads(v, self.src, &mut reads);
        }
        let uses = self.resolve_names(reads);
        let header_id = self.alloc_stmt(Self::make_stmt(
            start_line,
            start_line,
            control_parents,
            loop_ancestors,
            vec![],
            uses,
            try_owner,
        ));

        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);
        if let Some(body) = node.child_by_field_name("body") {
            let mut c = body.walk();
            for arm in body.named_children(&mut c) {
                let arm_line = arm.start_position().row + 1;
                self.tracker.push_scope();
                let (mut arm_defs, mut arm_reads) = (Vec::new(), Vec::new());
                if let Some(pat) = arm.child_by_field_name("pattern") {
                    extract_pattern_bindings_and_defaults(
                        pat,
                        self.src,
                        &mut arm_defs,
                        &mut arm_reads,
                    );
                }
                let arm_uses = self.resolve_names(arm_reads);
                let arm_def_keys = self.declare_names(arm_defs);
                let arm_id = self.alloc_stmt(Self::make_stmt(
                    arm_line,
                    arm_line,
                    &nested_ctrl,
                    loop_ancestors,
                    arm_def_keys,
                    arm_uses,
                    try_owner,
                ));
                let mut arm_ctrl = nested_ctrl.clone();
                arm_ctrl.push(arm_id);
                if let Some(val) = arm.child_by_field_name("value") {
                    self.walk_stmt(val, &arm_ctrl, loop_ancestors, try_owner);
                } else {
                    let mut ac = arm.walk();
                    for ch in arm.named_children(&mut ac) {
                        if ch.kind() != "match_pattern" {
                            self.walk_stmt(ch, &arm_ctrl, loop_ancestors, try_owner);
                        }
                    }
                }
                self.tracker.pop_scope();
            }
        }
        vec![header_id]
    }

    fn walk_try(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
    ) -> Vec<usize> {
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
                    extract_pattern_bindings_and_defaults(
                        n,
                        self.src,
                        &mut try_defs,
                        &mut try_reads,
                    );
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
            start_line,
            start_line,
            control_parents,
            loop_ancestors,
            try_def_keys,
            try_use_keys,
            None,
        ));

        let mut try_ctrl = control_parents.to_vec();
        try_ctrl.push(try_id);
        if let Some(body) = node.child_by_field_name("body") {
            self.walk_block(body, &try_ctrl, loop_ancestors, Some(try_id));
        }

        let mut handlers = Vec::new();
        let mut seen_handlers = HashSet::new();
        if let Some(h) = node.child_by_field_name("handler")
            && seen_handlers.insert(h.id())
        {
            handlers.push(h);
        }
        let mut hc = node.walk();
        for ch in node.named_children(&mut hc) {
            if matches!(ch.kind(), "catch_clause" | "except_clause")
                && seen_handlers.insert(ch.id())
            {
                handlers.push(ch);
            }
        }
        for handler in handlers {
            let catch_line = handler.start_position().row + 1;
            self.tracker.push_scope();
            let (mut param_defs, mut param_reads) = (Vec::new(), Vec::new());
            if let Some(param) = handler
                .child_by_field_name("parameter")
                .or_else(|| handler.child_by_field_name("name"))
            {
                extract_pattern_bindings_and_defaults(
                    param,
                    self.src,
                    &mut param_defs,
                    &mut param_reads,
                );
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
                        extract_pattern_bindings_and_defaults(
                            p,
                            self.src,
                            &mut param_defs,
                            &mut param_reads,
                        );
                    }
                }
            }
            let defs = self.declare_names(param_defs);
            let mut rec = Self::make_stmt(
                catch_line,
                catch_line,
                &try_ctrl,
                loop_ancestors,
                defs,
                vec![],
                None,
            );
            rec.catch_for_try = Some(try_id);
            let catch_id = self.alloc_stmt(rec);
            let mut catch_ctrl = try_ctrl.clone();
            catch_ctrl.push(catch_id);
            if let Some(cbody) = handler.child_by_field_name("body").or_else(|| {
                let mut bc = handler.walk();
                handler.named_children(&mut bc).find(|n| {
                    matches!(n.kind(), "block" | "statement_block" | "compound_statement")
                })
            }) {
                self.walk_block(cbody, &catch_ctrl, loop_ancestors, None);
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
                fin_line,
                fin_line,
                &try_ctrl,
                loop_ancestors,
                vec![],
                vec![],
                None,
            ));
            let mut fin_ctrl = try_ctrl;
            fin_ctrl.push(fin_id);
            if let Some(fbody) = finalizer.child_by_field_name("body").or_else(|| {
                let mut bc = finalizer.walk();
                finalizer
                    .named_children(&mut bc)
                    .find(|n| matches!(n.kind(), "block" | "statement_block"))
            }) {
                self.walk_block(fbody, &fin_ctrl, loop_ancestors, None);
            }
        }
        if has_res_scope {
            self.tracker.pop_scope();
        }
        vec![try_id]
    }

    fn walk_with(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> Vec<usize> {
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
                            extract_pattern_bindings_and_defaults(
                                alias,
                                self.src,
                                &mut raw_defs,
                                &mut raw_reads,
                            );
                        }
                    } else {
                        collect_expr_reads(val, self.src, &mut raw_reads);
                    }
                }
            }
        }
        let uses = self.resolve_names(raw_reads);
        let defs = self.declare_names(raw_defs);
        let header_id = self.alloc_stmt(Self::make_stmt(
            start_line,
            start_line,
            control_parents,
            loop_ancestors,
            defs,
            uses,
            try_owner,
        ));
        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);
        if let Some(body) = node.child_by_field_name("body") {
            self.walk_block(body, &nested_ctrl, loop_ancestors, try_owner);
        }
        vec![header_id]
    }

    fn record_var_decl(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> usize {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let mut uses = Vec::new();
        let mut defs = Vec::new();
        let mut mutated_vars = Vec::new();
        let mut extra_reads = Vec::new();
        let mut uncertainties = Vec::new();
        let mut saw_try_call = false;
        let mut mut_borrow_target: Option<VarKey> = None;

        // Collect (lhs_node, rhs_node) declarator pairs uniformly across Rust, TS/JS/Java, Go, C/C++.
        let mut pairs: Vec<(Option<Node<'_>>, Option<Node<'_>>)> = Vec::new();
        match node.kind() {
            "let_declaration" => {
                pairs.push((
                    node.child_by_field_name("pattern"),
                    node.child_by_field_name("value"),
                ));
            }
            "lexical_declaration" | "variable_declaration" | "local_variable_declaration" => {
                let mut c = node.walk();
                for decl in node
                    .named_children(&mut c)
                    .filter(|d| d.kind() == "variable_declarator")
                {
                    pairs.push((
                        decl.child_by_field_name("name"),
                        decl.child_by_field_name("value"),
                    ));
                }
            }
            "var_declaration" => {
                let mut c = node.walk();
                for ch in node
                    .named_children(&mut c)
                    .filter(|d| d.kind() == "var_spec")
                {
                    pairs.push((
                        ch.child_by_field_name("left")
                            .or_else(|| ch.child_by_field_name("name")),
                        ch.child_by_field_name("right")
                            .or_else(|| ch.child_by_field_name("value")),
                    ));
                }
            }
            "short_var_declaration" | "var_spec" | "variable_statement" | "const_statement" => {
                pairs.push((
                    node.child_by_field_name("left")
                        .or_else(|| node.child_by_field_name("name")),
                    node.child_by_field_name("right")
                        .or_else(|| node.child_by_field_name("value")),
                ));
            }
            "declaration" => {
                let ty_id = node.child_by_field_name("type").map(|t| t.id());
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if Some(ch.id()) == ty_id {
                        continue;
                    }
                    if ch.kind() == "init_declarator" {
                        pairs.push((
                            ch.child_by_field_name("declarator"),
                            ch.child_by_field_name("value"),
                        ));
                    } else if matches!(
                        ch.kind(),
                        "identifier"
                            | "pointer_declarator"
                            | "reference_declarator"
                            | "structured_binding_declarator"
                    ) {
                        pairs.push((Some(ch), None));
                    }
                }
            }
            _ => {}
        }

        let is_rust_let = node.kind() == "let_declaration";
        for (lhs_opt, rhs_opt) in pairs {
            let mut raw_reads = Vec::new();
            let mut raw_binds = Vec::new();
            if let Some(rhs) = rhs_opt {
                collect_expr_reads(rhs, self.src, &mut raw_reads);
                if is_rust_let && let Some(tname) = extract_mut_borrow_target(rhs, self.src) {
                    mut_borrow_target = Some(self.tracker.resolve(&tname));
                }
                analyze_calls_in_node(
                    rhs,
                    self.src,
                    false,
                    try_owner.is_some(),
                    &self.tracker,
                    &mut mutated_vars,
                    &mut extra_reads,
                    &mut uncertainties,
                    &mut saw_try_call,
                );
            }
            if let Some(lhs) = lhs_opt {
                extract_pattern_bindings_and_defaults(
                    lhs,
                    self.src,
                    &mut raw_binds,
                    &mut raw_reads,
                );
            }
            uses.extend(self.resolve_names(raw_reads));
            defs.extend(self.declare_names(raw_binds));
        }

        if let Some(target_key) = mut_borrow_target
            && let Some(alias_key) = defs.first()
        {
            self.tracker
                .record_mut_alias(alias_key.clone(), target_key.clone());
            for trans in self.tracker.transitive_alias_targets(&target_key) {
                self.tracker.record_mut_alias(alias_key.clone(), trans);
            }
        }
        uses.extend(extra_reads);
        defs.extend(mutated_vars);

        let mut rec = Self::make_stmt(
            start_line,
            end_line,
            control_parents,
            loop_ancestors,
            defs,
            uses,
            try_owner,
        );
        rec.uncertainties = uncertainties;
        rec.is_early_exit = subtree_contains_early_exit(node, self.src);
        rec.is_try_call = saw_try_call;
        self.alloc_stmt(rec)
    }

    fn record_expr_or_assign_stmt(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> usize {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let inner = if node.kind() == "expression_statement" {
            node.named_child(0).unwrap_or(node)
        } else {
            node
        };
        let (mut defs, mut uses, mut uncertainties, mut saw_try_call) =
            (Vec::new(), Vec::new(), Vec::new(), false);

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
                let mut rhs_reads = Vec::new();
                collect_expr_reads(right, self.src, &mut rhs_reads);
                uses.extend(self.resolve_names(rhs_reads));
                analyze_calls_in_node(
                    right,
                    self.src,
                    false,
                    try_owner.is_some(),
                    &self.tracker,
                    &mut defs,
                    &mut uses,
                    &mut uncertainties,
                    &mut saw_try_call,
                );
            }
            if let Some(left) = inner.child_by_field_name("left") {
                let (root_opt, is_deref_or_field) = extract_lhs_root_var(left, self.src);
                if let Some(root_name) = root_opt {
                    let rk = self.tracker.resolve(&root_name);
                    defs.push(rk.clone());
                    if is_deref_or_field || is_compound {
                        uses.push(rk.clone());
                        defs.extend(self.tracker.transitive_alias_targets(&rk));
                    }
                    if matches!(
                        left.kind(),
                        "index_expression" | "subscript_expression" | "subscript"
                    ) && let Some(idx) = left.named_child(1)
                    {
                        let mut idx_reads = Vec::new();
                        collect_expr_reads(idx, self.src, &mut idx_reads);
                        uses.extend(self.resolve_names(idx_reads));
                    }
                } else {
                    let (mut binds, mut default_r) = (Vec::new(), Vec::new());
                    extract_pattern_bindings_and_defaults(
                        left,
                        self.src,
                        &mut binds,
                        &mut default_r,
                    );
                    defs.extend(self.resolve_names(binds));
                    uses.extend(self.resolve_names(default_r));
                }
            }
        } else if matches!(
            inner.kind(),
            "inc_statement" | "dec_statement" | "update_expression"
        ) {
            let mut raw_reads = Vec::new();
            collect_expr_reads(inner, self.src, &mut raw_reads);
            for k in self.resolve_names(raw_reads) {
                uses.push(k.clone());
                defs.push(k);
            }
        } else {
            let mut raw_reads = Vec::new();
            collect_expr_reads(inner, self.src, &mut raw_reads);
            uses.extend(self.resolve_names(raw_reads));
            analyze_calls_in_node(
                inner,
                self.src,
                true,
                try_owner.is_some(),
                &self.tracker,
                &mut defs,
                &mut uses,
                &mut uncertainties,
                &mut saw_try_call,
            );
        }

        let mut rec = Self::make_stmt(
            start_line,
            end_line,
            control_parents,
            loop_ancestors,
            defs,
            uses,
            try_owner,
        );
        rec.uncertainties = uncertainties;
        rec.is_early_exit = subtree_contains_early_exit(inner, self.src);
        rec.is_throw = matches!(inner.kind(), "throw_statement" | "throw_expression");
        rec.is_try_call = saw_try_call;
        self.alloc_stmt(rec)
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

    let enclosing_symbol = extract_function_name(func_node, src_bytes);
    let func_start_line = func_node.start_position().row + 1;
    let body_node = func_node.child_by_field_name("body");
    let sig_end_line = match body_node {
        Some(b) if matches!(grammar, GrammarId::Python | GrammarId::Gdscript) => {
            b.start_position().row.max(func_start_line)
        }
        Some(b) => (b.start_position().row + 1).max(func_start_line),
        None => func_start_line,
    };

    let mut builder = Builder::new(src_bytes);
    builder.register_params(func_node);
    if let Some(body) = body_node {
        builder.walk_stmt(body, &[], &[], None);
    }

    let stmts = builder.stmts;

    // Locate seed statement(s) containing `target_line` (prefer innermost statement covering `target_line`)
    let mut seed_ids: Vec<usize> = stmts
        .iter()
        .filter(|s| s.own_lines.contains(&target_line))
        .map(|s| s.id)
        .collect();
    if seed_ids.is_empty() {
        seed_ids = stmts
            .iter()
            .filter(|s| s.start_line <= target_line && target_line <= s.end_line)
            .map(|s| s.id)
            .collect();
    }
    if let Some(&deepest) = seed_ids
        .iter()
        .min_by_key(|&&id| stmts[id].end_line.saturating_sub(stmts[id].start_line))
    {
        seed_ids = vec![deepest];
    }

    let mut included_stmts: HashMap<usize, SliceReason> = HashMap::new();
    let mut stmt_queue: VecDeque<usize> = VecDeque::new();
    let mut var_queue: VecDeque<(usize, VarKey)> = VecDeque::new();
    let mut seen_var_queries: HashSet<(usize, VarKey)> = HashSet::new();
    let mut criterion_vars: Vec<String> = Vec::new();
    let mut collected_uncertainties: Vec<UncertaintyNote> = Vec::new();

    // Seed criterion variables and target statements
    for &sid in &seed_ids {
        included_stmts.insert(sid, SliceReason::Target);
        let st = &stmts[sid];

        // Control parents of the target statement ALWAYS enter the slice
        for &cp in &st.control_parents {
            if let std::collections::hash_map::Entry::Vacant(e) = included_stmts.entry(cp) {
                e.insert(SliceReason::ControlDep);
                stmt_queue.push_back(cp);
            }
        }
        collected_uncertainties.extend(st.uncertainties.clone());

        if let Some(req_var_raw) = target_var {
            let req_var = if grammar == GrammarId::Php {
                req_var_raw.strip_prefix('$').unwrap_or(req_var_raw)
            } else {
                req_var_raw
            };
            criterion_vars.push(req_var.to_string());
            // Match exact epoch used or defined at the target statement, or latest prior def
            let matched_keys: Vec<VarKey> = st
                .uses
                .iter()
                .chain(st.defs.iter())
                .filter(|k| k.name == req_var)
                .cloned()
                .collect();
            if !matched_keys.is_empty() {
                for k in matched_keys {
                    if seen_var_queries.insert((sid, k.clone())) {
                        var_queue.push_back((sid, k));
                    }
                }
            } else {
                // Find most recent prior statement defining `req_var`
                if let Some(latest_key) = stmts[..sid]
                    .iter()
                    .rev()
                    .find_map(|p| p.defs.iter().find(|k| k.name == req_var).cloned())
                    && seen_var_queries.insert((sid, latest_key.clone()))
                {
                    var_queue.push_back((sid, latest_key));
                }
            }
        } else {
            // Slice on all variables read (or defined, if no reads) by the target statement
            let keys: Vec<VarKey> = if !st.uses.is_empty() {
                st.uses.clone()
            } else {
                st.defs.clone()
            };
            for k in keys {
                if !criterion_vars.contains(&k.name) {
                    criterion_vars.push(k.name.clone());
                }
                if seen_var_queries.insert((sid, k.clone())) {
                    var_queue.push_back((sid, k));
                }
            }
        }
    }

    // Pre-index variable definitions and try-block throws in O(S + D) so the worklist
    // resolves reaching definitions in O(deg) instead of scanning all S statements every pop.
    let mut defs_by_var: HashMap<VarKey, Vec<usize>> = HashMap::new();
    let mut try_throws_by_owner: HashMap<usize, Vec<usize>> = HashMap::new();
    for st in &stmts {
        for d in &st.defs {
            defs_by_var.entry(d.clone()).or_default().push(st.id);
        }
        if let Some(try_id) = st.try_owner
            && (st.is_throw || st.is_try_call)
        {
            try_throws_by_owner.entry(try_id).or_default().push(st.id);
        }
    }

    // Worklist fixpoint: propagate data deps, control deps, guard early exits, and try/catch deps
    let enqueue_stmt = |id: usize,
                        reason: SliceReason,
                        included: &mut HashMap<usize, SliceReason>,
                        q: &mut VecDeque<usize>| {
        let prev = included.get(&id).copied();
        let next = merge_reason(prev, reason);
        if prev != Some(next) {
            included.insert(id, next);
            q.push_back(id);
        }
    };
    let mut uncertainty_recorded = vec![false; stmts.len()];
    loop {
        let mut progressed = false;
        while let Some(sid) = stmt_queue.pop_front() {
            progressed = true;
            let st = &stmts[sid];
            if !uncertainty_recorded[sid] {
                uncertainty_recorded[sid] = true;
                collected_uncertainties.extend(st.uncertainties.iter().cloned());
            }
            for u in &st.uses {
                if seen_var_queries.insert((sid, u.clone())) {
                    var_queue.push_back((sid, u.clone()));
                }
            }
            for &id in st.control_parents.iter().chain(&st.guard_exit_stmts) {
                enqueue_stmt(
                    id,
                    SliceReason::ControlDep,
                    &mut included_stmts,
                    &mut stmt_queue,
                );
            }
            if let Some(try_id) = st.catch_for_try
                && let Some(throw_ids) = try_throws_by_owner.get(&try_id)
            {
                for &cand_id in throw_ids {
                    enqueue_stmt(
                        cand_id,
                        SliceReason::ControlDep,
                        &mut included_stmts,
                        &mut stmt_queue,
                    );
                }
            }
        }
        while let Some((before_id, vkey)) = var_queue.pop_front() {
            progressed = true;
            let cur_loops = &stmts[before_id].loop_ancestors;
            let Some(def_stmt_ids) = defs_by_var.get(&vkey) else {
                continue;
            };
            for &cand_id in def_stmt_ids {
                let is_loop_carried = cand_id >= before_id
                    && !cur_loops.is_empty()
                    && stmts[cand_id]
                        .loop_ancestors
                        .iter()
                        .any(|l| cur_loops.contains(l));
                if cand_id < before_id || is_loop_carried {
                    enqueue_stmt(
                        cand_id,
                        SliceReason::DataDep,
                        &mut included_stmts,
                        &mut stmt_queue,
                    );
                }
            }
        }
        if !progressed {
            break;
        }
    }

    // Assemble sorted unique lines with highest-priority SliceReason
    let mut line_reasons: BTreeMap<usize, SliceReason> = BTreeMap::new();
    for ln in func_start_line..=sig_end_line {
        line_reasons.insert(ln, SliceReason::Signature);
    }
    line_reasons.insert(target_line, SliceReason::Target);

    for (sid, reason) in included_stmts {
        for &ln in &stmts[sid].own_lines {
            let merged = merge_reason(line_reasons.get(&ln).copied(), reason);
            line_reasons.insert(ln, merged);
        }
    }

    let lines: Vec<SlicedLine> = line_reasons
        .into_iter()
        .filter_map(|(ln, reason)| {
            all_lines.get(ln - 1).map(|text| SlicedLine {
                line: ln,
                reason,
                text: (*text).to_string(),
            })
        })
        .collect();

    // Deduplicate & sort uncertainty notes
    let mut seen_unc = BTreeSet::new();
    let mut uncertainties = Vec::new();
    collected_uncertainties
        .sort_by(|a, b| (a.line, &a.symbol, &a.reason).cmp(&(b.line, &b.symbol, &b.reason)));
    for u in collected_uncertainties {
        if seen_unc.insert((u.line, u.symbol.clone(), u.reason.clone())) {
            uncertainties.push(u);
        }
    }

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
        let sl = backward_slice("Invoice.php", GrammarId::Php, php_src, 13, Some("$total"))
            .unwrap();
        assert_eq!(sl.enclosing_symbol.as_deref(), Some("Invoice.computeTotal"));
        let kept: HashSet<usize> = sl.lines.iter().map(|l| l.line).collect();
        for req in [3, 5, 6, 8, 9, 10, 12, 13] {
            assert!(
                kept.contains(&req),
                "PHP slice dropped critical line {req}: {:?}",
                sl.lines
            );
        }
        assert!(!kept.contains(&4), "dead line 4 should be excluded: {:?}", sl.lines);

        let sl_bare =
            backward_slice("Invoice.php", GrammarId::Php, php_src, 13, Some("total")).unwrap();
        assert_eq!(
            sl_bare.lines.iter().map(|l| l.line).collect::<Vec<_>>(),
            sl.lines.iter().map(|l| l.line).collect::<Vec<_>>()
        );
    }
}
