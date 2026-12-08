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
    scopes: Vec<HashMap<String, usize>>,
    /// Maps mutable alias `(alias_name, alias_epoch)` -> underlying target `(target_name, target_epoch)`.
    mut_aliases: HashMap<VarKey, Vec<VarKey>>,
    /// Parameters known to be `&mut` references (or mutable object refs).
    mut_params: HashSet<String>,
}

impl ScopeTracker {
    fn new() -> Self {
        Self {
            next_epoch: HashMap::new(),
            scopes: vec![HashMap::new()],
            mut_aliases: HashMap::new(),
            mut_params: HashSet::new(),
        }
    }

    fn push_scope(&mut self) {
        let top = self.scopes.last().cloned().unwrap_or_default();
        self.scopes.push(top);
    }

    fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    /// Declares a brand-new binding (`let x = ...` or `const/let/var x = ...`), allocating a fresh shadowing epoch.
    fn declare(&mut self, name: &str) -> VarKey {
        let ep = self.next_epoch.entry(name.to_string()).or_insert(0);
        *ep += 1;
        let epoch = *ep;
        if let Some(cur) = self.scopes.last_mut() {
            cur.insert(name.to_string(), epoch);
        }
        VarKey {
            name: name.to_string(),
            epoch,
        }
    }

    /// Resolves a variable reference against the current lexical scope (or epoch 0 if free/parameter/global).
    fn resolve(&self, name: &str) -> VarKey {
        let epoch = self
            .scopes
            .last()
            .and_then(|s| s.get(name).copied())
            .unwrap_or(0);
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
    matches!(
        name,
        "self"
            | "Self"
            | "super"
            | "crate"
            | "true"
            | "false"
            | "null"
            | "undefined"
            | "this"
            | "None"
            | "Some"
            | "Ok"
            | "Err"
            | "Error"
            | "Math"
            | "Number"
            | "String"
            | "Boolean"
            | "Object"
            | "Array"
            | "JSON"
            | "Promise"
            | "Date"
            | "RegExp"
            | "Map"
            | "Set"
            | "console"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "bool"
            | "str"
            | "char"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "Arc"
            | "Rc"
    )
}

fn is_function_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "function_definition"
            | "method_declaration"
    )
}

fn extract_function_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let name = node_text(n, src).trim().to_string();
        if !name.is_empty() {
            // Check enclosing impl_item / class_declaration for qualified symbol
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
                    "class_declaration" | "class" => {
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
        | "primitive_type"
        | "property_identifier"
        | "field_identifier"
        | "string"
        | "string_literal"
        | "raw_string_literal"
        | "template_string"
        | "number"
        | "integer_literal"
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
        "identifier" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && name != "_" && !is_keyword_or_primitive(name) {
                reads.push(name.to_string());
            }
            return;
        }
        "field_expression" | "member_expression" => {
            // Only the base object is a variable read (`order.items` reads `order`, not `items`).
            if let Some(obj) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("object"))
            {
                collect_expr_reads(obj, src, reads);
            }
            return;
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                // If it's a method call (`a.foo(...)`), collect receiver `a`.
                if matches!(func.kind(), "field_expression" | "member_expression") {
                    collect_expr_reads(func, src, reads);
                }
                // For plain function call `foo(x)`, we still record `foo` only if it could be a local closure var;
                // harmless because undefined free identifiers won't match any def!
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
        "identifier" => {
            let name = node_text(node, src).trim();
            if !name.is_empty() && !is_keyword_or_primitive(name) {
                (Some(name.to_string()), false)
            } else {
                (None, false)
            }
        }
        "unary_expression" => {
            // Rust `*r = ...`
            let text = node_text(node, src).trim();
            let is_deref = text.starts_with('*');
            if let Some(val) = node.child_by_field_name("value") {
                let (inner, inner_deref) = extract_lhs_root_var(val, src);
                (inner, is_deref || inner_deref)
            } else {
                (None, is_deref)
            }
        }
        "field_expression" | "member_expression" => {
            if let Some(obj) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("object"))
            {
                let (inner, _) = extract_lhs_root_var(obj, src);
                (inner, true) // field write mutates object/borrowed ref
            } else {
                (None, false)
            }
        }
        "index_expression" | "subscript_expression" => {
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
        | "try_expression"
        | "break_expression"
        | "break_statement"
        | "continue_expression"
        | "continue_statement" => return true,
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
    if node.kind() == "call_expression" {
        let line = node.start_position().row + 1;
        let callee_text = node
            .child_by_field_name("function")
            .map(|f| node_text(f, src).trim().to_string())
            .unwrap_or_default();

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

        // Check method call receiver on statement-level expression (`vec.push(v);` or `state.update(k);`)
        if is_expr_stmt
            && let Some(func) = node.child_by_field_name("function")
            && matches!(func.kind(), "field_expression" | "member_expression")
            && let Some(obj) = func
                .child_by_field_name("value")
                .or_else(|| func.child_by_field_name("object"))
        {
            let (root_opt, _) = extract_lhs_root_var(obj, src);
            if let Some(rname) = root_opt {
                let rk = tracker.resolve(&rname);
                mutated_vars.push(rk.clone());
                for t in tracker.transitive_alias_targets(&rk) {
                    mutated_vars.push(t);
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

    fn alloc_stmt(&mut self, rec: StmtRecord) -> usize {
        let id = self.stmts.len();
        let mut r = rec;
        r.id = id;
        self.stmts.push(r);
        id
    }

    fn register_params(&mut self, func_node: Node<'_>) {
        if let Some(params) = func_node.child_by_field_name("parameters") {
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
            "block" | "statement_block" => {
                self.walk_block(node, control_parents, loop_ancestors, try_owner)
            }
            "if_expression" | "if_statement" => {
                self.walk_if(node, control_parents, loop_ancestors, try_owner)
            }
            "while_expression" | "while_statement" | "for_expression" | "for_statement"
            | "for_in_statement" | "loop_expression" => {
                self.walk_loop(node, control_parents, loop_ancestors, try_owner)
            }
            "match_expression" | "switch_statement" => {
                self.walk_match_or_switch(node, control_parents, loop_ancestors, try_owner)
            }
            "try_statement" => self.walk_try(node, control_parents, loop_ancestors),
            "let_declaration" => {
                vec![self.record_rust_let(node, control_parents, loop_ancestors, try_owner)]
            }
            "lexical_declaration" | "variable_declaration" => {
                vec![self.record_ts_var_decl(node, control_parents, loop_ancestors, try_owner)]
            }
            "expression_statement" => {
                // Unwrap inner compound expressions (e.g. Rust `if ... {}` wrapped in expression_statement)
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
            "assignment_expression"
            | "compound_assignment_expr"
            | "augmented_assignment_expression" => {
                vec![self.record_expr_or_assign_stmt(
                    node,
                    control_parents,
                    loop_ancestors,
                    try_owner,
                )]
            }
            "return_statement" | "return_expression" | "throw_statement" => {
                let mut raw_reads = Vec::new();
                collect_expr_reads(node, self.src, &mut raw_reads);
                let mut uses: Vec<VarKey> = raw_reads
                    .into_iter()
                    .map(|n| self.tracker.resolve(&n))
                    .collect();
                let mut defs = Vec::new();
                let mut uncertainties = Vec::new();
                let mut saw_try_call = false;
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
                let id = self.alloc_stmt(StmtRecord {
                    id: 0,
                    start_line,
                    end_line,
                    own_lines: (start_line..=end_line).collect(),
                    control_parents: control_parents.to_vec(),
                    loop_ancestors: loop_ancestors.to_vec(),
                    defs,
                    uses,
                    uncertainties,
                    is_early_exit: true,
                    is_throw: node.kind() == "throw_statement",
                    is_try_call: saw_try_call,
                    try_owner,
                    guard_exit_stmts: vec![],
                    catch_for_try: None,
                });
                vec![id]
            }
            _ => {
                // Tail expression in Rust block or other leaf statement
                vec![self.record_expr_or_assign_stmt(
                    node,
                    control_parents,
                    loop_ancestors,
                    try_owner,
                )]
            }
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
        let cond_node = node.child_by_field_name("condition");
        let cond_end_line = cond_node
            .map(|c| c.end_position().row + 1)
            .unwrap_or(start_line);

        let mut cond_reads = Vec::new();
        if let Some(c) = cond_node {
            collect_expr_reads(c, self.src, &mut cond_reads);
        }
        let uses: Vec<VarKey> = cond_reads
            .into_iter()
            .map(|n| self.tracker.resolve(&n))
            .collect();

        let header_id = self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line: cond_end_line,
            own_lines: (start_line..=cond_end_line).collect(),
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs: vec![],
            uses,
            uncertainties: vec![],
            is_early_exit: false,
            is_throw: false,
            is_try_call: false,
            try_owner,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        });

        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);

        let mut exit_children = Vec::new();
        if let Some(conseq) = node.child_by_field_name("consequence") {
            let ids = self.walk_stmt(conseq, &nested_ctrl, loop_ancestors, try_owner);
            for sid in ids {
                if self.stmts[sid].is_early_exit {
                    exit_children.push(sid);
                }
            }
        }
        if let Some(alt) = node.child_by_field_name("alternative") {
            // `else_clause` wraps a block or nested `if`
            let mut ac = alt.walk();
            for ch in alt.named_children(&mut ac) {
                let ids = self.walk_stmt(ch, &nested_ctrl, loop_ancestors, try_owner);
                for sid in ids {
                    if self.stmts[sid].is_early_exit {
                        exit_children.push(sid);
                    }
                }
            }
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
        for field in ["condition", "value", "right", "initializer", "increment"] {
            if let Some(f) = node.child_by_field_name(field) {
                collect_expr_reads(f, self.src, &mut reads);
            }
        }
        for field in ["pattern", "left"] {
            if let Some(p) = node.child_by_field_name(field) {
                extract_pattern_bindings_and_defaults(p, self.src, &mut defs_names, &mut reads);
            }
        }

        let uses: Vec<VarKey> = reads
            .into_iter()
            .map(|n| self.tracker.resolve(&n))
            .collect();
        self.tracker.push_scope();
        let defs: Vec<VarKey> = defs_names
            .into_iter()
            .map(|n| self.tracker.declare(&n))
            .collect();

        let header_id = self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line: header_end,
            own_lines: (start_line..=header_end).collect(),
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
        });

        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);
        let mut nested_loops = loop_ancestors.to_vec();
        nested_loops.push(header_id);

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
        let scrutinee = node.child_by_field_name("value");
        let mut reads = Vec::new();
        if let Some(v) = scrutinee {
            collect_expr_reads(v, self.src, &mut reads);
        }
        let uses: Vec<VarKey> = reads
            .into_iter()
            .map(|n| self.tracker.resolve(&n))
            .collect();
        let header_id = self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line: start_line,
            own_lines: vec![start_line],
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs: vec![],
            uses,
            uncertainties: vec![],
            is_early_exit: false,
            is_throw: false,
            is_try_call: false,
            try_owner,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        });

        let mut nested_ctrl = control_parents.to_vec();
        nested_ctrl.push(header_id);

        if let Some(body) = node.child_by_field_name("body") {
            let mut c = body.walk();
            for arm in body.named_children(&mut c) {
                let arm_line = arm.start_position().row + 1;
                self.tracker.push_scope();
                let mut arm_defs = Vec::new();
                let mut arm_reads = Vec::new();
                if let Some(pat) = arm.child_by_field_name("pattern") {
                    extract_pattern_bindings_and_defaults(
                        pat,
                        self.src,
                        &mut arm_defs,
                        &mut arm_reads,
                    );
                }
                let arm_uses: Vec<VarKey> = arm_reads
                    .into_iter()
                    .map(|n| self.tracker.resolve(&n))
                    .collect();
                let arm_def_keys: Vec<VarKey> = arm_defs
                    .into_iter()
                    .map(|n| self.tracker.declare(&n))
                    .collect();
                let arm_id = self.alloc_stmt(StmtRecord {
                    id: 0,
                    start_line: arm_line,
                    end_line: arm_line,
                    own_lines: vec![arm_line],
                    control_parents: nested_ctrl.clone(),
                    loop_ancestors: loop_ancestors.to_vec(),
                    defs: arm_def_keys,
                    uses: arm_uses,
                    uncertainties: vec![],
                    is_early_exit: false,
                    is_throw: false,
                    is_try_call: false,
                    try_owner,
                    guard_exit_stmts: vec![],
                    catch_for_try: None,
                });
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
        let try_id = self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line: start_line,
            own_lines: vec![start_line],
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs: vec![],
            uses: vec![],
            uncertainties: vec![],
            is_early_exit: false,
            is_throw: false,
            is_try_call: false,
            try_owner: None,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        });

        let mut try_ctrl = control_parents.to_vec();
        try_ctrl.push(try_id);

        if let Some(body) = node.child_by_field_name("body") {
            self.walk_block(body, &try_ctrl, loop_ancestors, Some(try_id));
        }

        if let Some(handler) = node.child_by_field_name("handler") {
            let catch_line = handler.start_position().row + 1;
            self.tracker.push_scope();
            let mut param_defs = Vec::new();
            let mut param_reads = Vec::new();
            if let Some(param) = handler.child_by_field_name("parameter") {
                extract_pattern_bindings_and_defaults(
                    param,
                    self.src,
                    &mut param_defs,
                    &mut param_reads,
                );
            }
            let defs: Vec<VarKey> = param_defs
                .into_iter()
                .map(|n| self.tracker.declare(&n))
                .collect();
            let catch_id = self.alloc_stmt(StmtRecord {
                id: 0,
                start_line: catch_line,
                end_line: catch_line,
                own_lines: vec![catch_line],
                control_parents: try_ctrl.clone(),
                loop_ancestors: loop_ancestors.to_vec(),
                defs,
                uses: vec![],
                uncertainties: vec![],
                is_early_exit: false,
                is_throw: false,
                is_try_call: false,
                try_owner: None,
                guard_exit_stmts: vec![],
                catch_for_try: Some(try_id),
            });
            let mut catch_ctrl = try_ctrl.clone();
            catch_ctrl.push(catch_id);
            if let Some(cbody) = handler.child_by_field_name("body") {
                self.walk_block(cbody, &catch_ctrl, loop_ancestors, None);
            }
            self.tracker.pop_scope();
        }

        if let Some(finalizer) = node.child_by_field_name("finalizer") {
            let fin_line = finalizer.start_position().row + 1;
            let fin_id = self.alloc_stmt(StmtRecord {
                id: 0,
                start_line: fin_line,
                end_line: fin_line,
                own_lines: vec![fin_line],
                control_parents: try_ctrl.clone(),
                loop_ancestors: loop_ancestors.to_vec(),
                defs: vec![],
                uses: vec![],
                uncertainties: vec![],
                is_early_exit: false,
                is_throw: false,
                is_try_call: false,
                try_owner: None,
                guard_exit_stmts: vec![],
                catch_for_try: None,
            });
            let mut fin_ctrl = try_ctrl;
            fin_ctrl.push(fin_id);
            if let Some(fbody) = finalizer.child_by_field_name("body") {
                self.walk_block(fbody, &fin_ctrl, loop_ancestors, None);
            }
        }

        vec![try_id]
    }

    fn record_rust_let(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> usize {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;

        // 1. Resolve RHS reads BEFORE declaring LHS bindings so `let x = x + 1;` reads old epoch
        //    and `let x = fresh;` cleanly disconnects from old epoch (Rust shadowing!).
        let mut raw_reads = Vec::new();
        let mut mutated_vars = Vec::new();
        let mut extra_reads = Vec::new();
        let mut uncertainties = Vec::new();
        let mut saw_try_call = false;
        let mut mut_borrow_target: Option<VarKey> = None;

        if let Some(val) = node.child_by_field_name("value") {
            collect_expr_reads(val, self.src, &mut raw_reads);
            if let Some(tname) = extract_mut_borrow_target(val, self.src) {
                mut_borrow_target = Some(self.tracker.resolve(&tname));
            }
            analyze_calls_in_node(
                val,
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

        let mut pat_binds = Vec::new();
        let mut pat_defaults = Vec::new();
        if let Some(pat) = node.child_by_field_name("pattern") {
            extract_pattern_bindings_and_defaults(pat, self.src, &mut pat_binds, &mut pat_defaults);
        }
        raw_reads.extend(pat_defaults);

        let mut uses: Vec<VarKey> = raw_reads
            .into_iter()
            .map(|n| self.tracker.resolve(&n))
            .collect();
        uses.extend(extra_reads);

        // 2. Declare fresh shadowing epochs for LHS bindings!
        let mut defs: Vec<VarKey> = pat_binds
            .into_iter()
            .map(|n| self.tracker.declare(&n))
            .collect();

        if let Some(target_key) = mut_borrow_target
            && let Some(alias_key) = defs.first()
        {
            self.tracker
                .record_mut_alias(alias_key.clone(), target_key.clone());
            // Also propagate transitive alias if borrowing another alias
            for trans in self.tracker.transitive_alias_targets(&target_key) {
                self.tracker.record_mut_alias(alias_key.clone(), trans);
            }
        }
        defs.extend(mutated_vars);

        let is_early_exit = subtree_contains_early_exit(node, self.src);
        self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line,
            own_lines: (start_line..=end_line).collect(),
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs,
            uses,
            uncertainties,
            is_early_exit,
            is_throw: false,
            is_try_call: saw_try_call,
            try_owner,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        })
    }

    fn record_ts_var_decl(
        &mut self,
        node: Node<'_>,
        control_parents: &[usize],
        loop_ancestors: &[usize],
        try_owner: Option<usize>,
    ) -> usize {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;

        let mut all_reads = Vec::new();
        let mut all_defs = Vec::new();
        let mut mutated_vars = Vec::new();
        let mut extra_reads = Vec::new();
        let mut uncertainties = Vec::new();
        let mut saw_try_call = false;

        let mut c = node.walk();
        for decl in node.named_children(&mut c) {
            if decl.kind() == "variable_declarator" {
                let mut lhs_binds = Vec::new();
                let mut lhs_defaults = Vec::new();
                if let Some(name_node) = decl.child_by_field_name("name") {
                    extract_pattern_bindings_and_defaults(
                        name_node,
                        self.src,
                        &mut lhs_binds,
                        &mut lhs_defaults,
                    );
                }
                let mut rhs_reads = Vec::new();
                if let Some(val) = decl.child_by_field_name("value") {
                    collect_expr_reads(val, self.src, &mut rhs_reads);
                    analyze_calls_in_node(
                        val,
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
                for r in rhs_reads.into_iter().chain(lhs_defaults) {
                    all_reads.push(self.tracker.resolve(&r));
                }
                for b in lhs_binds {
                    all_defs.push(self.tracker.declare(&b));
                }
            }
        }
        all_reads.extend(extra_reads);
        all_defs.extend(mutated_vars);

        self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line,
            own_lines: (start_line..=end_line).collect(),
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs: all_defs,
            uses: all_reads,
            uncertainties,
            is_early_exit: subtree_contains_early_exit(node, self.src),
            is_throw: false,
            is_try_call: saw_try_call,
            try_owner,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        })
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

        let mut defs = Vec::new();
        let mut uses = Vec::new();
        let mut uncertainties = Vec::new();
        let mut saw_try_call = false;

        if matches!(
            inner.kind(),
            "assignment_expression"
                | "compound_assignment_expr"
                | "augmented_assignment_expression"
        ) {
            let is_compound = inner.kind() != "assignment_expression";
            if let Some(left) = inner.child_by_field_name("left") {
                let (root_opt, is_deref_or_field) = extract_lhs_root_var(left, self.src);
                if let Some(root_name) = root_opt {
                    let rk = self.tracker.resolve(&root_name);
                    defs.push(rk.clone());
                    // Deref write (`*r = ...`), field write (`a.b = ...`), or compound assign (`x += 1`)
                    // also reads the base/alias variable AND mutates all transitive alias targets!
                    if is_deref_or_field || is_compound {
                        uses.push(rk.clone());
                        for t in self.tracker.transitive_alias_targets(&rk) {
                            defs.push(t);
                        }
                    }
                    // Also collect index expressions in `arr[idx] = val`
                    if matches!(left.kind(), "index_expression" | "subscript_expression") {
                        let mut idx_reads = Vec::new();
                        if let Some(idx) = left.named_child(1) {
                            collect_expr_reads(idx, self.src, &mut idx_reads);
                        }
                        uses.extend(idx_reads.into_iter().map(|n| self.tracker.resolve(&n)));
                    }
                } else {
                    // Destructuring assignment in JS/TS `({ a, b } = obj)`
                    let mut binds = Vec::new();
                    let mut default_r = Vec::new();
                    extract_pattern_bindings_and_defaults(
                        left,
                        self.src,
                        &mut binds,
                        &mut default_r,
                    );
                    for b in binds {
                        defs.push(self.tracker.resolve(&b));
                    }
                    for r in default_r {
                        uses.push(self.tracker.resolve(&r));
                    }
                }
            }
            if let Some(right) = inner.child_by_field_name("right") {
                let mut rhs_reads = Vec::new();
                collect_expr_reads(right, self.src, &mut rhs_reads);
                uses.extend(rhs_reads.into_iter().map(|n| self.tracker.resolve(&n)));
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
        } else {
            let mut raw_reads = Vec::new();
            collect_expr_reads(inner, self.src, &mut raw_reads);
            uses.extend(raw_reads.into_iter().map(|n| self.tracker.resolve(&n)));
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

        self.alloc_stmt(StmtRecord {
            id: 0,
            start_line,
            end_line,
            own_lines: (start_line..=end_line).collect(),
            control_parents: control_parents.to_vec(),
            loop_ancestors: loop_ancestors.to_vec(),
            defs,
            uses,
            uncertainties,
            is_early_exit: subtree_contains_early_exit(inner, self.src),
            is_throw: inner.kind() == "throw_statement",
            is_try_call: saw_try_call,
            try_owner,
            guard_exit_stmts: vec![],
            catch_for_try: None,
        })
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
            duration_us: t0.elapsed().as_micros() as u64,
        });
    };

    let enclosing_symbol = extract_function_name(func_node, src_bytes);
    let func_start_line = func_node.start_position().row + 1;
    let body_node = func_node.child_by_field_name("body");
    let sig_end_line = body_node
        .map(|b| b.start_position().row + 1)
        .unwrap_or(func_start_line)
        .max(func_start_line);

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

        if let Some(req_var) = target_var {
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

    // Worklist fixpoint: propagate data deps, control deps, guard early exits, and try/catch deps
    loop {
        let mut progressed = false;

        while let Some(sid) = stmt_queue.pop_front() {
            progressed = true;
            let st = &stmts[sid];
            collected_uncertainties.extend(st.uncertainties.clone());

            for u in &st.uses {
                if seen_var_queries.insert((sid, u.clone())) {
                    var_queue.push_back((sid, u.clone()));
                }
            }
            for &cp in &st.control_parents {
                let prev = included_stmts.get(&cp).copied();
                let next = merge_reason(prev, SliceReason::ControlDep);
                if prev != Some(next) {
                    included_stmts.insert(cp, next);
                    stmt_queue.push_back(cp);
                }
            }
            // If an early-exit guard `if cond { return ...; }` entered the slice, include its early-exit body statement(s) too!
            for &ex_id in &st.guard_exit_stmts {
                let prev = included_stmts.get(&ex_id).copied();
                let next = merge_reason(prev, SliceReason::ControlDep);
                if prev != Some(next) {
                    included_stmts.insert(ex_id, next);
                    stmt_queue.push_back(ex_id);
                }
            }
            // If a `catch` handler entered the slice, pull all `throw` statements & throwing calls in the matching `try` block!
            if let Some(try_id) = st.catch_for_try {
                for cand in &stmts {
                    if cand.try_owner == Some(try_id) && (cand.is_throw || cand.is_try_call) {
                        let prev = included_stmts.get(&cand.id).copied();
                        let next = merge_reason(prev, SliceReason::ControlDep);
                        if prev != Some(next) {
                            included_stmts.insert(cand.id, next);
                            stmt_queue.push_back(cand.id);
                        }
                    }
                }
            }
        }

        while let Some((before_id, vkey)) = var_queue.pop_front() {
            progressed = true;
            let cur_loops: HashSet<usize> =
                stmts[before_id].loop_ancestors.iter().copied().collect();

            for cand in &stmts {
                let is_prior = cand.id < before_id;
                let is_loop_carried = !is_prior
                    && !cur_loops.is_empty()
                    && cand.loop_ancestors.iter().any(|l| cur_loops.contains(l));
                if !is_prior && !is_loop_carried {
                    continue;
                }
                if cand.defs.iter().any(|d| d == &vkey) {
                    let prev = included_stmts.get(&cand.id).copied();
                    let next = merge_reason(prev, SliceReason::DataDep);
                    if prev != Some(next) {
                        included_stmts.insert(cand.id, next);
                        stmt_queue.push_back(cand.id);
                    }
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
        duration_us: t0.elapsed().as_micros() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_slice_handles_early_return_shadowing_mut_borrow_and_external_alias_uncertainty() {
        let src = r#"pub fn compute_payout(input: i64, fee: i64, cfg: &mut Config) -> Result<i64, &'static str> {
    if input < 0 {
        return Err("negative");
    }
    let amount = 9999; // dead shadowed binding
    let unrelated_noise = 12345;
    let mut amount = input * 10;
    let alias = &mut amount;
    *alias -= fee;
    external_adjust(alias, cfg);
    Ok(amount)
}
"#;
        // Line 11 is `    Ok(amount)`
        let slice = backward_slice("src/payout.rs", GrammarId::Rust, src, 11, Some("amount"))
            .expect("slice succeeds");

        let line_nums: HashSet<usize> = slice.lines.iter().map(|l| l.line).collect();
        assert_eq!(slice.enclosing_symbol.as_deref(), Some("compute_payout"));

        // Must preserve: signature (1), early return guard (2, 3), live `let mut amount` (7),
        // mutable borrow `let alias = &mut amount` (8), deref write `*alias -= fee` (9),
        // external mut-alias call `external_adjust(alias, cfg)` (10), and target `Ok(amount)` (11)!
        for must_keep in [1, 2, 3, 7, 8, 9, 10, 11] {
            assert!(
                line_nums.contains(&must_keep),
                "expected line {must_keep} in slice, got lines: {:?}",
                slice.lines
            );
        }
        // Must EXCLUDE: shadowed dead `let amount = 9999;` (5) and `unrelated_noise` (6)!
        assert!(
            !line_nums.contains(&5),
            "shadowed dead `let amount = 9999` on line 5 MUST be excluded! Slice: {:?}",
            slice.lines
        );
        assert!(
            !line_nums.contains(&6),
            "unrelated line 6 MUST be excluded! Slice: {:?}",
            slice.lines
        );

        // Must emit an explicit UncertaintyNote for unresolved external call taking mutable alias!
        assert!(
            slice
                .uncertainties
                .iter()
                .any(|u| u.line == 10 && u.symbol == "external_adjust"),
            "expected uncertainty note for external_adjust on line 10, got: {:?}",
            slice.uncertainties
        );
    }

    #[test]
    fn typescript_slice_handles_destructuring_and_try_catch_finally_branches() {
        let src = r#"export function settleOrder(order: Order, defaults: Config): number {
    const { subtotal, tax: taxAmt = defaults.tax } = order;
    const [firstItem, ...restItems] = order.items;
    const deadBanner = "ignore-me";
    let total = subtotal + taxAmt + firstItem.price;
    try {
        const adjusted = externalFee(total);
        if (adjusted < 0) {
            throw new Error("invalid fee");
        }
        total = adjusted;
    } catch (err) {
        total = defaults.fallback;
    } finally {
        total = clampTotal(total);
    }
    return total;
}
"#;
        // Line 17 is `    return total;`
        let slice = backward_slice(
            "src/settle.ts",
            GrammarId::TypeScript,
            src,
            17,
            Some("total"),
        )
        .expect("ts slice succeeds");

        let line_nums: HashSet<usize> = slice.lines.iter().map(|l| l.line).collect();
        assert_eq!(slice.enclosing_symbol.as_deref(), Some("settleOrder"));

        // Must preserve: signature (1), object destructuring (2), array destructuring (3),
        // `let total = ...` (5), try/adjusted/if/throw/assign (6, 7, 8, 9, 11),
        // catch branch (12, 13), finally branch (14, 15), and return target (17)!
        for must_keep in [1, 2, 3, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 17] {
            assert!(
                line_nums.contains(&must_keep),
                "expected TS line {must_keep} in slice, got lines: {:?}",
                slice.lines
            );
        }
        // Must EXCLUDE unrelated `deadBanner` (line 4)!
        assert!(
            !line_nums.contains(&4),
            "unrelated `deadBanner` on line 4 MUST be excluded! Slice: {:?}",
            slice.lines
        );
        // Must note throwing call inside try block
        assert!(
            slice
                .uncertainties
                .iter()
                .any(|u| u.line == 7 && u.symbol == "externalFee"),
            "expected try-call uncertainty note for externalFee, got: {:?}",
            slice.uncertainties
        );
    }
}
