//! Bounded evaluation of literal call targets in the candidate syntax tree.
//! No user code runs. Every possible key or conditional arm must be known.
use super::{CallBindings, StaticBinding};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

const MAX_STEPS: usize = 32;
const MAX_KEYS: usize = 8;
const MAX_NAME: usize = 512;
const MAX_ENTRIES: usize = 64;

fn alternatives(node: Node<'_>) -> Option<[Node<'_>; 2]> {
    match node.kind() {
        "conditional_expression" => {
            let mut cursor = node.walk();
            let mut parts = node.named_children(&mut cursor).filter(|n| !n.is_extra());
            Some([parts.next()?, parts.nth(1)?])
        }
        "ternary_expression" => Some([
            node.child_by_field_name("consequence")?,
            node.child_by_field_name("alternative")?,
        ]),
        _ => None,
    }
}

fn string_literal<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    let raw = &source[node.byte_range()];
    let quote = match node.kind() {
        "string" => raw.chars().next().filter(|c| matches!(c, '\'' | '"'))?,
        "template_string" if !raw.contains("${") => '`',
        _ => return None,
    };
    let value = raw.strip_prefix(quote)?.strip_suffix(quote)?;
    (!value.contains(['\\', quote])).then_some(value)
}

fn consensus<T: PartialEq>(mut items: impl Iterator<Item = Option<T>>) -> Option<T> {
    let first = items.next()??;
    items
        .all(|item| item.as_ref() == Some(&first))
        .then_some(first)
}

fn literal_key<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    match node.kind() {
        "property_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern" => Some(&source[node.byte_range()]),
        _ => string_literal(node, source),
    }
}

// Only plain data properties. A spread, computed property, getter or duplicate
// could change the selected value, even if a matching key occurs first.
fn property<'t>(object: Node<'t>, source: &str, key: &str) -> Option<Node<'t>> {
    if object.named_child_count() > MAX_ENTRIES || key == "__proto__" {
        return None;
    }
    let mut found = None;
    for item in object
        .named_children(&mut object.walk())
        .filter(|n| !n.is_extra())
    {
        let (name, value) = match item.kind() {
            "pair" => (
                literal_key(item.child_by_field_name("key")?, source)?,
                item.child_by_field_name("value")?,
            ),
            "shorthand_property_identifier" => (literal_key(item, source)?, item),
            _ => return None,
        };
        if name == key && found.replace(value).is_some() {
            return None;
        }
    }
    found
}

fn bare(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "as_expression"
            | "satisfies_expression"
            | "parenthesized_expression"
            | "non_null_expression"
    ) {
        node = node.named_child(0)?;
    }
    Some(node)
}

pub(super) fn table(node: Node<'_>) -> Option<Node<'_>> {
    bare(node).filter(|n| matches!(n.kind(), "dictionary" | "object"))
}

impl<'tree, 's, Owner> CallBindings<'tree, 's, Owner> {
    // Match positions only when both sides are explicit and complete. A
    // default, hole, spread or rest binding changes the correspondence.
    pub fn unpack(&mut self, scope: usize, pattern: Node<'tree>, value: Node<'tree>) -> Option<()> {
        let object = bare(value)?;
        let mut pairs = Vec::new();
        if pattern.named_child_count() > MAX_ENTRIES {
            return None;
        }
        if pattern.kind() == "object_pattern" {
            for field in pattern
                .named_children(&mut pattern.walk())
                .filter(|n| !n.is_extra())
            {
                let (key, name) = match field.kind() {
                    "shorthand_property_identifier_pattern" => (field, field),
                    "pair_pattern" => (
                        field.child_by_field_name("key")?,
                        field.child_by_field_name("value")?,
                    ),
                    _ => return None,
                };
                if !matches!(
                    name.kind(),
                    "identifier" | "shorthand_property_identifier_pattern"
                ) {
                    return None;
                }
                let prop = literal_key(key, self.source)?;
                let binding = match object.kind() {
                    "object" => StaticBinding::Value(property(object, self.source, prop)?),
                    "identifier" => StaticBinding::Member { object, key },
                    _ => return None,
                };
                pairs.push((name, binding));
            }
        } else {
            if !matches!(
                pattern.kind(),
                "pattern_list" | "tuple_pattern" | "list_pattern" | "array_pattern"
            ) || !matches!(
                object.kind(),
                "expression_list" | "tuple" | "list" | "array"
            ) {
                return None;
            }
            let keys = sequence(pattern)?;
            let fields = sequence(object)?;
            if keys.len() != fields.len() || keys.iter().any(|n| n.kind() != "identifier") {
                return None;
            }
            pairs.extend(
                keys.into_iter()
                    .zip(fields)
                    .map(|(key, value)| (key, StaticBinding::Value(value))),
            );
        }
        for (name, binding) in pairs {
            self.bind(scope, &self.source[name.byte_range()], binding);
        }
        Some(())
    }

    pub fn member_name(&self, scope: usize, node: Node<'tree>) -> Option<String> {
        let (scope, node) = self.value(scope, node)?;
        if let Some(name) = string_literal(node, self.source) {
            return (!name.is_empty()).then(|| name.to_owned());
        }
        let mut steps = MAX_STEPS;
        consensus(self.keys(scope, node, &mut steps)?.into_iter().map(Some))
            .filter(|n| !n.is_empty())
    }

    fn keys(&self, scope: usize, node: Node<'tree>, steps: &mut usize) -> Option<Vec<String>> {
        *steps = steps.checked_sub(1)?;
        let (scope, node) = self.value(scope, node)?;
        if let Some(value) = string_literal(node, self.source) {
            return (value.len() <= MAX_NAME).then(|| vec![value.to_owned()]);
        }
        if let Some([a, b]) = alternatives(node) {
            let mut values = self.keys(scope, a, steps)?;
            for key in self.keys(scope, b, steps)? {
                if !values.contains(&key) {
                    values.push(key);
                }
            }
            return (values.len() <= MAX_KEYS).then_some(values);
        }
        if node.kind() == "concatenated_string" {
            let mut key = String::new();
            for item in node
                .named_children(&mut node.walk())
                .filter(|n| !n.is_extra())
            {
                *steps = steps.checked_sub(1)?;
                let part = string_literal(item, self.source)?;
                if key.len() + part.len() > MAX_NAME {
                    return None;
                }
                key.push_str(part);
            }
            return Some(vec![key]);
        }
        if !matches!(node.kind(), "binary_operator" | "binary_expression")
            || node.child_by_field_name("operator")?.kind() != "+"
        {
            return None;
        }
        let a = self.keys(scope, node.child_by_field_name("left")?, steps)?;
        let b = self.keys(scope, node.child_by_field_name("right")?, steps)?;
        if a.len() * b.len() > MAX_KEYS {
            return None;
        }
        let mut values = Vec::new();
        for left in a {
            for right in &b {
                if left.len() + right.len() > MAX_NAME {
                    return None;
                }
                values.push(format!("{left}{right}"));
            }
        }
        Some(values)
    }

    // Resolve only actual call expressions. Ordinary function names stay on
    // the language-specific fast path, with no table scan or key allocation.
    pub fn dispatch<T: PartialEq>(
        &self,
        scope: usize,
        func: Node<'tree>,
        target: impl Fn(usize, Node<'tree>) -> Option<T>,
    ) -> Option<T> {
        let mut steps = MAX_STEPS;
        self.select(scope, func, &target, &mut steps)
    }

    fn select<T: PartialEq>(
        &self,
        scope: usize,
        func: Node<'tree>,
        target: &impl Fn(usize, Node<'tree>) -> Option<T>,
        steps: &mut usize,
    ) -> Option<T> {
        *steps = steps.checked_sub(1)?;
        if let Some(arms) = alternatives(func) {
            return consensus(arms.into_iter().map(|arm| {
                let (scope, value) = self.value(scope, arm)?;
                self.select(scope, value, target, steps)
            }));
        }
        let (binding_scope, base, index) = match func.kind() {
            "identifier" if self.has_named_table => {
                let Some((owner, StaticBinding::Member { object, key })) =
                    self.lookup(scope, &self.source[func.byte_range()])
                else {
                    return target(scope, func);
                };
                if object.end_byte() > func.start_byte() {
                    return None;
                }
                (owner, object, key)
            }
            "subscript" => {
                // In Python even a trailing comma constructs a tuple key.
                if func.children(&mut func.walk()).any(|n| n.kind() == ",") {
                    return None;
                }
                (
                    scope,
                    func.child_by_field_name("value")?,
                    func.child_by_field_name("subscript")?,
                )
            }
            "subscript_expression" | "member_expression" => (
                scope,
                func.child_by_field_name("object")?,
                func.child_by_field_name(if func.kind() == "member_expression" {
                    "property"
                } else {
                    "index"
                })?,
            ),
            _ => return target(scope, func),
        };
        if !self.has_named_table && base.kind() == "identifier" {
            return target(scope, func);
        }
        let (owner, object) = self.value(binding_scope, base)?;
        if !matches!(object.kind(), "object" | "dictionary") {
            return target(scope, func);
        }
        if bare(base)? != object
            && !self
                .readonly_tables
                .get_or_init(|| self.readonly(object))
                .contains(&object.id())
        {
            return None;
        }
        let keys = if matches!(
            index.kind(),
            "property_identifier" | "shorthand_property_identifier_pattern"
        ) {
            vec![literal_key(index, self.source)?.into()]
        } else {
            self.keys(scope, index, steps)?
        };
        consensus(keys.into_iter().map(|key| {
            let field = property(object, self.source, &key)?;
            let (scope, value) = self.value(owner, field)?;
            self.select(scope, value, target, steps)
        }))
    }

    // Lazily check named literal tables once per parsed file. Aliasing, writes,
    // passing the table to another function, or ambiguous ownership disqualify
    // a table. Copying out a single function does not expose the table.
    fn readonly(&self, mut root: Node<'tree>) -> HashSet<usize> {
        let mut names = HashMap::new();
        for (&(_, name), binding) in &self.names {
            let StaticBinding::Value(value) = binding else {
                continue;
            };
            let Some(table) = table(*value) else {
                continue;
            };
            names
                .entry(name)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(table.id()));
        }
        while let Some(parent) = root.parent() {
            root = parent;
        }
        crate::outline::walk_preorder(root, |node, _| {
            if !node.is_named() || names.is_empty() {
                return false;
            }
            if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
                let name = &self.source[node.byte_range()];
                if names.contains_key(name) && !readonly_use(node) {
                    names.remove(name);
                }
            }
            true
        });
        names.into_values().flatten().collect()
    }
}

fn sequence(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    if node.named_child_count() > MAX_ENTRIES {
        return None;
    }
    let mut items = Vec::new();
    let mut expect_item = true;
    for child in node.children(&mut node.walk()).filter(|n| !n.is_extra()) {
        match child.kind() {
            "[" | "]" | "(" | ")" => (),
            "spread_element" | "list_splat" | "rest_pattern" | "list_splat_pattern" => return None,
            "," if !expect_item => expect_item = true,
            _ if child.is_named() && expect_item => {
                items.push(child);
                expect_item = false;
            }
            _ => return None,
        }
    }
    Some(items)
}

fn readonly_use(id: Node<'_>) -> bool {
    let Some(parent) = id.parent() else {
        return false;
    };
    match parent.kind() {
        "assignment" => parent.child_by_field_name("left") == Some(id),
        "variable_declarator" => {
            if parent.child_by_field_name("value") == Some(id) {
                return parent
                    .child_by_field_name("name")
                    .is_some_and(|pattern| pattern.kind() == "object_pattern");
            }
            parent.child_by_field_name("name") == Some(id)
                && parent
                    .parent()
                    .and_then(|n| n.parent())
                    .is_none_or(|n| n.kind() != "export_statement")
        }
        "member_expression" | "subscript_expression" | "subscript" => {
            (parent.child_by_field_name("object") == Some(id)
                || parent.child_by_field_name("value") == Some(id))
                && parent.parent().is_some_and(|use_site| {
                    let field = match use_site.kind() {
                        "assignment" => "right",
                        "variable_declarator" => "value",
                        "call" | "call_expression" => "function",
                        _ => return false,
                    };
                    use_site.child_by_field_name(field) == Some(parent)
                })
        }
        _ => false,
    }
}
