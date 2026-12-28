use anyhow::{Result, bail};
use olem_proto::GrammarId;
use tree_sitter::Node;

const SYNC_AWAIT_ERROR: &str =
    "olem_code_mode is synchronous (remove 'await'); all olem.* methods return results directly";

/// Transpiles TypeScript code into executable JavaScript by erasing type-only syntax in place
/// (positions and line numbers are preserved) on top of the bundled tree-sitter TypeScript grammar,
/// lowering the few runtime TS constructs (`enum`, `namespace`, constructor parameter properties).
/// Supports BOTH expression-completion scripts (`const x: number = 1; x + 2`) and
/// top-level `return` scripts (`const x: number = 1; return x + 2;`).
pub fn transpile_typescript(source: &str) -> Result<String> {
    Ok(transpile_with_diagnostics(source)?.0)
}

pub(crate) fn transpile_with_diagnostics(source: &str) -> Result<(String, Vec<String>)> {
    if source.trim().is_empty() {
        return Ok(("undefined;".to_string(), Vec::new()));
    }
    let Some(tree) = olem_graph::parse_tree(GrammarId::TypeScript, source) else {
        bail!("TypeScript parse error: parser unavailable");
    };
    let root = tree.root_node();
    if root.has_error() {
        let pos = first_error(root).map_or(root.start_position(), |n| n.start_position());
        bail!(
            "TypeScript parse error: unexpected syntax at line {}, column {}",
            pos.row + 1,
            pos.column + 1
        );
    }
    let mut s = Stripper {
        src: source,
        edits: Vec::new(),
        warnings: Vec::new(),
        top_level_return: false,
        sync_await: false,
    };
    s.visit(root, false, false);
    if s.sync_await {
        bail!(SYNC_AWAIT_ERROR);
    }
    let js = s.apply();
    let js = if s.top_level_return {
        format!("(function() {{\n{js}\n}})();")
    } else {
        js
    };
    Ok((js, s.warnings))
}

fn first_error(node: Node) -> Option<Node> {
    if node.is_error() || node.is_missing() {
        return Some(node);
    }
    let mut cur = node.walk();
    node.children(&mut cur)
        .filter(|c| c.has_error())
        .find_map(first_error)
}

fn is_function(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "generator_function"
            | "generator_function_declaration"
            | "arrow_function"
            | "method_definition"
    )
}

fn child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cur = node.walk();
    node.children(&mut cur).find(|c| c.kind() == kind)
}

struct Stripper<'s> {
    src: &'s str,
    edits: Vec<(usize, usize, String)>,
    warnings: Vec<String>,
    top_level_return: bool,
    sync_await: bool,
}

impl<'s> Stripper<'s> {
    fn text(&self, n: Node) -> &'s str {
        &self.src[n.byte_range()]
    }

    fn replace(&mut self, start: usize, end: usize, with: String) {
        self.edits.push((start, end, with));
    }

    fn blank_range(&mut self, start: usize, end: usize) {
        let blank = self.src[start..end]
            .bytes()
            .map(|b| {
                if b == b'\n' || b == b'\r' {
                    b as char
                } else {
                    ' '
                }
            })
            .collect();
        self.replace(start, end, blank);
    }

    fn blank(&mut self, n: Node) {
        self.blank_range(n.start_byte(), n.end_byte());
    }

    /// Replaces a whole statement/class member with `;` so removal never joins its neighbors.
    fn drop_stmt(&mut self, n: Node) {
        self.blank(n);
        if let Some(last) = self.edits.last_mut() {
            last.2.replace_range(0..1, ";");
        }
    }

    /// Replaces a node with generated code, keeping its line count stable.
    fn lower(&mut self, n: Node, mut code: String) {
        code.extend(std::iter::repeat_n(
            '\n',
            self.text(n).matches('\n').count(),
        ));
        self.replace(n.start_byte(), n.end_byte(), code);
    }

    fn blank_children(&mut self, n: Node, kinds: &[&str]) {
        let mut cur = n.walk();
        if cur.goto_first_child() {
            loop {
                let child = cur.node();
                if kinds.contains(&child.kind()) {
                    self.blank(child);
                }
                if !cur.goto_next_sibling() {
                    break;
                }
            }
        }
    }

    fn visit_children(&mut self, n: Node, in_fn: bool, in_async: bool) {
        let mut cur = n.walk();
        if cur.goto_first_child() {
            loop {
                self.visit(cur.node(), in_fn, in_async);
                if !cur.goto_next_sibling() {
                    break;
                }
            }
        }
    }

    fn check_regex_literal(&mut self, object: Node) {
        let mut pattern = None;
        let mut regex = false;
        let mut cursor = object.walk();
        for pair in object.named_children(&mut cursor) {
            let (Some(key), Some(value)) = (
                pair.child_by_field_name("key"),
                pair.child_by_field_name("value"),
            ) else {
                continue;
            };
            match self.text(key).trim_matches(['\'', '"']) {
                "kind" => regex = self.text(value).trim_matches(['\'', '"']) == "regex",
                "pattern" if matches!(value.kind(), "string" | "template_string") => {
                    pattern = Some(value)
                }
                _ => {}
            }
        }
        if regex && let Some(literal) = pattern {
            let mut cursor = literal.walk();
            // Tree-sitter separates escaped backslashes from JS identity escapes.
            for escape in literal
                .named_children(&mut cursor)
                .filter(|n| n.kind() == "escape_sequence")
            {
                let raw = self.text(escape);
                if raw.len() == 2 && "wWdDsSbB()[]{}.+*?$^|".contains(raw.as_bytes()[1] as char) {
                    let pos = escape.start_position();
                    self.warnings.push(format!("regex at {}:{}: JS interprets {raw} in this string. Use String.raw`...` or double the backslash.", pos.row + 1, pos.column + 1));
                    break;
                }
            }
        }
    }

    fn visit(&mut self, n: Node, in_fn: bool, in_async: bool) {
        if n.kind() == "object" && self.warnings.len() < 3 {
            self.check_regex_literal(n);
        }
        match n.kind() {
            "interface_declaration"
            | "type_alias_declaration"
            | "ambient_declaration"
            | "function_signature"
            | "abstract_method_signature"
            | "method_signature"
            | "index_signature" => self.drop_stmt(n),
            "type_annotation"
            | "type_arguments"
            | "type_parameters"
            | "asserts_annotation"
            | "type_predicate_annotation"
            | "implements_clause"
            | "accessibility_modifier"
            | "override_modifier" => self.blank(n),
            "import_statement" if child_of_kind(n, "type").is_some() => self.drop_stmt(n),
            "export_statement"
                if child_of_kind(n, "type").is_some()
                    || n.child_by_field_name("declaration").is_some_and(|d| {
                        matches!(
                            d.kind(),
                            "interface_declaration"
                                | "type_alias_declaration"
                                | "ambient_declaration"
                                | "function_signature"
                        )
                    }) =>
            {
                self.drop_stmt(n)
            }
            "public_field_definition"
                if child_of_kind(n, "declare").is_some()
                    || child_of_kind(n, "abstract").is_some() =>
            {
                self.drop_stmt(n)
            }
            "as_expression" | "satisfies_expression" => {
                if let Some(expr) = n.named_child(0) {
                    self.blank_range(expr.end_byte(), n.end_byte());
                    self.visit(expr, in_fn, in_async);
                }
            }
            "non_null_expression" => {
                self.blank_range(n.end_byte() - 1, n.end_byte());
                self.visit_children(n, in_fn, in_async);
            }
            "required_parameter" | "optional_parameter"
                if n.child_by_field_name("pattern")
                    .is_some_and(|p| p.kind() == "this") =>
            {
                let end = n
                    .next_sibling()
                    .filter(|s| s.kind() == ",")
                    .map_or(n.end_byte(), |s| s.end_byte());
                self.blank_range(n.start_byte(), end);
            }
            "required_parameter"
            | "optional_parameter"
            | "public_field_definition"
            | "variable_declarator"
            | "abstract_class_declaration" => {
                self.blank_children(n, &["readonly", "?", "!", "abstract"]);
                self.visit_children(n, in_fn, in_async);
            }
            "method_definition" => {
                self.blank_children(n, &["?"]);
                self.constructor_parameter_properties(n);
                self.visit_children(n, true, child_of_kind(n, "async").is_some());
            }
            "enum_declaration" => self.lower_enum(n),
            "internal_module" | "module" => self.lower_namespace(n, in_fn, in_async),
            "return_statement" => {
                self.top_level_return |= !in_fn;
                self.visit_children(n, in_fn, in_async);
            }
            "await_expression" => {
                self.sync_await |= !in_async;
                self.visit_children(n, in_fn, in_async);
            }
            k if is_function(k) => {
                self.visit_children(n, true, child_of_kind(n, "async").is_some())
            }
            _ => self.visit_children(n, in_fn, in_async),
        }
    }

    /// `constructor(private x: T)` -> `constructor(x) { this.x = x; ... }`, inserted after
    /// `super(...)` in derived classes.
    fn constructor_parameter_properties(&mut self, method: Node) {
        let (Some(name), Some(params), Some(body)) = (
            method.child_by_field_name("name"),
            method.child_by_field_name("parameters"),
            method.child_by_field_name("body"),
        ) else {
            return;
        };
        if self.text(name) != "constructor" {
            return;
        }
        let mut cur = params.walk();
        let assigns: String = params
            .named_children(&mut cur)
            .filter(|p| {
                child_of_kind(*p, "accessibility_modifier").is_some()
                    || child_of_kind(*p, "readonly").is_some()
                    || child_of_kind(*p, "override_modifier").is_some()
            })
            .filter_map(|p| p.child_by_field_name("pattern"))
            .filter(|p| p.kind() == "identifier")
            .map(|p| format!(" this.{0} = {0};", self.text(p)))
            .collect();
        if assigns.is_empty() {
            return;
        }
        let mut cur = body.walk();
        let after_super = body
            .named_children(&mut cur)
            .find(|s| {
                s.kind() == "expression_statement"
                    && s.named_child(0).is_some_and(|c| {
                        c.kind() == "call_expression"
                            && c.child_by_field_name("function")
                                .is_some_and(|f| f.kind() == "super")
                    })
            })
            .map_or(body.start_byte() + 1, |s| s.end_byte());
        self.replace(after_super, after_super, assigns);
    }

    fn lower_enum(&mut self, n: Node) {
        let (Some(name), Some(body)) =
            (n.child_by_field_name("name"), n.child_by_field_name("body"))
        else {
            return;
        };
        let e = self.text(name);
        let mut out = format!("var {e}; (function ({e}) {{");
        let mut next = Some("0".to_string());
        let mut cur = body.walk();
        for m in body.named_children(&mut cur) {
            let (key_node, value) = match m.kind() {
                "enum_assignment" => (
                    m.child_by_field_name("name"),
                    m.child_by_field_name("value"),
                ),
                "comment" => continue,
                _ => (Some(m), None),
            };
            let Some(key_node) = key_node else { continue };
            let key = match key_node.kind() {
                "string" | "number" => self.text(key_node).to_string(),
                _ => format!("\"{}\"", self.text(key_node)),
            };
            match value {
                Some(v) if matches!(v.kind(), "string" | "template_string") => {
                    out.push_str(&format!(" {e}[{key}] = {};", self.text(v)));
                    next = None;
                }
                _ => {
                    let v = value.map_or_else(
                        || next.clone().unwrap_or_else(|| "undefined".into()),
                        |v| self.text(v).to_string(),
                    );
                    out.push_str(&format!(" {e}[{e}[{key}] = {v}] = {key};"));
                    next = Some(format!("{e}[{key}] + 1"));
                }
            }
            if key_node.kind() == "property_identifier" {
                out.push_str(&format!(" var {} = {e}[{key}];", self.text(key_node)));
            }
        }
        out.push_str(&format!(" }})({e} || ({e} = {{}}));"));
        self.lower(n, out);
    }

    /// `namespace N { export const x = 1; }` -> `var N; (function (N) { const x = 1; N.x = x; })(N || (N = {}));`
    fn lower_namespace(&mut self, n: Node, in_fn: bool, in_async: bool) {
        let (Some(name), Some(body)) =
            (n.child_by_field_name("name"), n.child_by_field_name("body"))
        else {
            return self.drop_stmt(n);
        };
        if name.kind() == "string" {
            return self.drop_stmt(n);
        }
        // `namespace A.B {}` nests one IIFE per segment, as `tsc` emits it.
        let parts: Vec<&str> = self.text(name).split('.').map(str::trim).collect();
        let mut open = String::new();
        let mut close = String::new();
        for (i, p) in parts.iter().enumerate() {
            if i == 0 {
                open.push_str(&format!("var {p}; (function ({p}) {{"));
                close = format!("}})({p} || ({p} = {{}}));");
            } else {
                let parent = parts[i - 1];
                open.push_str(&format!(" let {p}; (function ({p}) {{"));
                close = format!("}})({p} = {parent}.{p} || ({parent}.{p} = {{}})); {close}");
            }
        }
        let ns = parts[parts.len() - 1];
        self.replace(n.start_byte(), body.start_byte() + 1, open);
        let mut cur = body.walk();
        let stmts: Vec<Node> = body.named_children(&mut cur).collect();
        for stmt in stmts {
            let Some(decl) = stmt
                .child_by_field_name("declaration")
                .filter(|_| stmt.kind() == "export_statement")
            else {
                self.visit(stmt, in_fn, in_async);
                continue;
            };
            let names: Vec<&str> = match decl.kind() {
                "lexical_declaration" | "variable_declaration" => {
                    let mut c = decl.walk();
                    decl.named_children(&mut c)
                        .filter_map(|d| d.child_by_field_name("name"))
                        .filter(|d| d.kind() == "identifier")
                        .map(|d| self.text(d))
                        .collect()
                }
                "expression_statement" => decl
                    .named_child(0)
                    .and_then(|m| m.child_by_field_name("name"))
                    .map(|d| self.text(d))
                    .into_iter()
                    .collect(),
                _ => decl
                    .child_by_field_name("name")
                    .map(|d| self.text(d))
                    .into_iter()
                    .collect(),
            };
            self.visit(stmt, in_fn, in_async);
            if names.is_empty() || self.edits.last().is_some_and(|e| e.0 == stmt.start_byte()) {
                continue;
            }
            self.blank_range(stmt.start_byte(), decl.start_byte());
            let exports: String = names.iter().map(|x| format!(" {ns}.{x} = {x};")).collect();
            self.replace(stmt.end_byte(), stmt.end_byte(), exports);
        }
        self.replace(body.end_byte() - 1, n.end_byte(), close);
    }

    fn apply(&mut self) -> String {
        self.edits.sort_by_key(|e| (e.0, e.1));
        let mut out = String::with_capacity(self.src.len() + 64);
        let mut pos = 0;
        for (start, end, with) in &self.edits {
            if *start < pos {
                continue;
            }
            out.push_str(&self.src[pos..*start]);
            out.push_str(with);
            pos = *end;
        }
        out.push_str(&self.src[pos..]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpiles_typed_typescript_expressions_and_top_level_return() {
        let ts_expr = r#"
            interface Item { name: string; count: number }
            const items: Item[] = [{ name: "a", count: 3 }];
            items.map((x: Item) => x.count * 2)
        "#;
        let js = transpile_typescript(ts_expr).expect("expr transpiles");
        assert!(!js.contains("interface Item"));
        assert!(js.contains("items.map"));

        let ts_ret = r#"
            const base: number = 21;
            return base * 2;
        "#;
        let js_ret = transpile_typescript(ts_ret).expect("top-level return transpiles");
        assert!(js_ret.contains("return base * 2"));

        assert!(transpile_typescript("const broken: = ;;;").is_err());

        let await_err = transpile_typescript("const r = await olem.search('foo'); return r;")
            .unwrap_err()
            .to_string();
        assert!(
            await_err.contains("synchronous") && await_err.contains("await"),
            "{await_err}"
        );
        let await_expr_err = transpile_typescript("const r = await olem.explore({queries:[]}); r;")
            .unwrap_err()
            .to_string();
        assert!(await_expr_err.contains("synchronous"), "{await_expr_err}");
        assert!(transpile_typescript("const f = async () => await g(); f").is_ok());

        let ident_js =
            transpile_typescript("const awaitingResult: number = 7; awaitingResult + 1").unwrap();
        assert!(ident_js.contains("awaitingResult"));
    }

    fn squash(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn warns_only_for_js_escapes_in_regex_patterns() {
        let code = r#"return [{kind:'regex',pattern:'(login\(|other)'},{pattern:'VITE_\S+',kind:'regex'},
            {kind:'regex',pattern:String.raw`login\(`},{kind:'regex',pattern:'VITE_\\w+'},
            {kind:'lexical',pattern:'x\w'}, {kind:'regex',pattern:`\d+`}];"#;
        let (js, warnings) = transpile_with_diagnostics(code).unwrap();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings.iter().all(|w| w.contains("String.raw")));
        assert!(
            js.contains(code),
            "keep the JavaScript string semantics intact"
        );
    }

    #[test]
    fn erases_type_only_syntax() {
        let cases = [
            ("let v!: number; v = 1", "let v ; v = 1"),
            ("f<T>(x as any)!; y satisfies Z", "f (x ) ; y"),
            (
                "function g(this: X, a?: number): void {}",
                "function g( a ) {}",
            ),
            ("type A = string; interface B {} 1", "; ; 1"),
            ("export type { A }; import type { B } from 'b'; 1", "; ; 1"),
            (
                "abstract class C<T> implements D { abstract m(): void; declare z: string; private readonly y?: number = 1; o?() {} }",
                "class C { ; ; ; ; y = 1; o () {} }",
            ),
            ("const n = <number>x;", "const n = x;"),
        ];
        for (ts, want) in cases {
            assert_eq!(squash(&transpile_typescript(ts).unwrap()), want, "{ts}");
        }
    }

    #[test]
    fn lowers_runtime_typescript_constructs() {
        let js = transpile_typescript(
            "class A extends B { constructor(public x: number, readonly y, z) { super(); } }",
        )
        .unwrap();
        assert_eq!(
            squash(&js),
            "class A extends B { constructor( x , y, z) { super(); this.x = x; this.y = y; } }"
        );
        let js = transpile_typescript("class A { constructor(private x) {} }").unwrap();
        assert_eq!(squash(&js), "class A { constructor( x) { this.x = x;} }");

        let js = transpile_typescript("enum E { A, B = 5, C, D = 'd' }").unwrap();
        assert_eq!(
            squash(&js),
            r#"var E; (function (E) { E[E["A"] = 0] = "A"; var A = E["A"]; E[E["B"] = 5] = "B"; var B = E["B"]; E[E["C"] = E["B"] + 1] = "C"; var C = E["C"]; E["D"] = 'd'; var D = E["D"]; })(E || (E = {}));"#
        );

        let js = transpile_typescript(
            "namespace N { export const x: number = 1, y = 2; export function f() { return x; } const p = 3; }\nN.f()",
        )
        .unwrap();
        assert_eq!(
            squash(&js),
            "var N; (function (N) { const x = 1, y = 2; N.x = x; N.y = y; function f() { return x; } N.f = f; const p = 3; })(N || (N = {})); N.f()"
        );
    }

    #[test]
    fn lowered_output_runs_in_quickjs() {
        let ts = r#"
            enum Color { Red, Green = 4, Blue }
            namespace Geo { export const k: number = 10; export function area(r: number): number { return r * k; } }
            namespace Outer.Inner { export const deep = 7; }
            class P { constructor(public x: number, private y: number) {} sum(): number { return this.x + this.y; } }
            const p = new P(1, 2) as P;
            return [Color.Blue, Color[4], Geo.area(3), p!.sum(), Outer.Inner.deep].join(",");
        "#;
        let js = transpile_typescript(ts).unwrap();
        let rt = rquickjs::Runtime::new().unwrap();
        let ctx = rquickjs::Context::full(&rt).unwrap();
        let out: String = ctx.with(|ctx| ctx.eval(js.as_str())).unwrap();
        assert_eq!(out, "5,Green,30,3,7");
    }
}
