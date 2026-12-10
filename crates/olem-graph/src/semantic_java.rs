use anyhow::Result;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge, SemanticIndexSnapshot,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    StampLookupMode, dedup_edges, dedup_exports, first_line_header, get_or_compute_lang_stamps,
    load_matching_sources, make_export_sig,
};

pub const JAVA_SEMANTIC_ANALYZER_VERSION: &str = "java-sem-v1";

fn is_java_source(rel: &str) -> bool {
    rel.ends_with(".java")
}

fn is_java_config(rel: &str) -> bool {
    rel == "pom.xml"
        || rel.ends_with("/pom.xml")
        || rel == "build.gradle"
        || rel.ends_with("/build.gradle")
        || rel == "build.gradle.kts"
        || rel.ends_with("/build.gradle.kts")
}

pub fn compute_java_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            JAVA_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_java_source,
            is_java_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone)]
struct JavaMethodInfo {
    name: String,
    qualified_symbol: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
struct JavaTypeInfo {
    file: String,
    package: String,
    simple_name: String,
    fqn: String,
    kind: String,
    line: usize,
    signature: String,
    supertypes: Vec<String>,
    methods: Vec<JavaMethodInfo>,
}

#[derive(Debug, Clone)]
struct JavaCallSite {
    enclosing_type_fqn: String,
    from_symbol: String,
    line: usize,
    /// `None` for bare call `foo()`, `Some("this")`, `Some("super")`, `Some("userClient")`, `Some("Checks")`.
    receiver: Option<String>,
    method_name: String,
    is_ctor: bool,
    local_types: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct ParsedJavaFile {
    rel: String,
    package: String,
    explicit_imports: HashMap<String, String>,       // SimpleName -> fqn
    wildcard_imports: Vec<String>,                   // pkg prefixes
    static_imports: HashMap<String, (String, String)>, // member -> (owner_fqn, member)
    static_wildcards: Vec<String>,                   // owner_fqn
    import_lines: Vec<(String, usize)>,              // (fqn, line)
    types: Vec<JavaTypeInfo>,
    calls: Vec<JavaCallSite>,
}

fn strip_java_type_name(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() || s == "void" || s == "var" {
        return None;
    }
    // Strip array brackets and varargs
    s = s.trim_end_matches("...").trim();
    while let Some(prefix) = s.strip_suffix("[]") {
        s = prefix.trim();
    }
    // Strip generic `<...>`
    if let Some(idx) = s.find('<') {
        s = s[..idx].trim();
    }
    // Strip annotations if any leaked
    if let Some(last) = s.split_whitespace().last() {
        s = last;
    }
    // Primitive types aren't workspace classes
    if matches!(
        s,
        "boolean" | "byte" | "short" | "int" | "long" | "float" | "double" | "char"
    ) {
        return None;
    }
    (!s.is_empty()).then(|| s.to_string())
}

fn extract_java_supertypes(type_node: Node<'_>, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut c = type_node.walk();
    for ch in type_node.named_children(&mut c) {
        if matches!(
            ch.kind(),
            "superclass" | "super_interfaces" | "extends_interfaces"
        ) {
            let mut stack = vec![ch];
            while let Some(n) = stack.pop() {
                match n.kind() {
                    "type_identifier" | "scoped_type_identifier" => {
                        if let Some(t) = strip_java_type_name(&source[n.byte_range()]) {
                            out.push(t);
                        }
                    }
                    "generic_type" => {
                        if let Some(first) = n.named_child(0)
                            && let Some(t) = strip_java_type_name(&source[first.byte_range()])
                        {
                            out.push(t);
                        }
                    }
                    _ => {
                        let mut nc = n.walk();
                        for sub in n.named_children(&mut nc) {
                            stack.push(sub);
                        }
                    }
                }
            }
        }
    }
    out
}

fn extract_java_params(node: Node<'_>, source: &str, out: &mut HashMap<String, String>) {
    let Some(params) = node.child_by_field_name("parameters") else {
        return;
    };
    let mut c = params.walk();
    for ch in params.named_children(&mut c) {
        if matches!(ch.kind(), "formal_parameter" | "spread_parameter") {
            let ty = ch
                .child_by_field_name("type")
                .and_then(|t| strip_java_type_name(&source[t.byte_range()]));
            let name = ch
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .or_else(|| {
                    let mut sc = ch.walk();
                    ch.named_children(&mut sc)
                        .find(|n| n.kind() == "variable_declarator")
                        .and_then(|vd| vd.child_by_field_name("name"))
                        .map(|n| source[n.byte_range()].trim().to_string())
                });
            if let (Some(t), Some(n)) = (ty, name)
                && !n.is_empty()
            {
                out.insert(n, t);
            }
        }
    }
}

fn walk_java_method_body(
    node: Node<'_>,
    source: &str,
    enclosing_type_fqn: &str,
    from_symbol: &str,
    local_types: &mut HashMap<String, String>,
    calls: &mut Vec<JavaCallSite>,
) {
    match node.kind() {
        "local_variable_declaration" => {
            let decl_ty = node
                .child_by_field_name("type")
                .and_then(|t| strip_java_type_name(&source[t.byte_range()]));
            let mut vc = node.walk();
            for ch in node.named_children(&mut vc) {
                if ch.kind() == "variable_declarator"
                    && let Some(name_n) = ch.child_by_field_name("name")
                {
                    let vname = source[name_n.byte_range()].trim().to_string();
                    if vname.is_empty() {
                        continue;
                    }
                    let inferred = decl_ty.clone().or_else(|| {
                        let val = ch.child_by_field_name("value")?;
                        if val.kind() == "object_creation_expression" {
                            val.child_by_field_name("type")
                                .and_then(|t| strip_java_type_name(&source[t.byte_range()]))
                        } else {
                            None
                        }
                    });
                    if let Some(t) = inferred {
                        local_types.insert(vname, t);
                    }
                }
            }
        }
        "enhanced_for_statement" => {
            if let (Some(ty_n), Some(name_n)) = (
                node.child_by_field_name("type"),
                node.child_by_field_name("name"),
            ) && let Some(ty) = strip_java_type_name(&source[ty_n.byte_range()])
            {
                let vname = source[name_n.byte_range()].trim().to_string();
                if !vname.is_empty() {
                    local_types.insert(vname, ty);
                }
            }
        }
        "method_invocation" => {
            if let Some(name_n) = node.child_by_field_name("name") {
                let mname = source[name_n.byte_range()].trim().to_string();
                if !mname.is_empty() {
                    let receiver = node
                        .child_by_field_name("object")
                        .map(|obj| {
                            let raw = source[obj.byte_range()].trim();
                            // Handle `this.userClient` -> `userClient`
                            raw.strip_prefix("this.").unwrap_or(raw).to_string()
                        })
                        .filter(|s| !s.is_empty());
                    calls.push(JavaCallSite {
                        enclosing_type_fqn: enclosing_type_fqn.to_string(),
                        from_symbol: from_symbol.to_string(),
                        line: node.start_position().row + 1,
                        receiver,
                        method_name: mname,
                        is_ctor: false,
                        local_types: local_types.clone(),
                    });
                }
            }
        }
        "object_creation_expression" => {
            if let Some(ty_n) = node.child_by_field_name("type")
                && let Some(ty) = strip_java_type_name(&source[ty_n.byte_range()])
            {
                let simple = ty.rsplit('.').next().unwrap_or(&ty).to_string();
                calls.push(JavaCallSite {
                    enclosing_type_fqn: enclosing_type_fqn.to_string(),
                    from_symbol: from_symbol.to_string(),
                    line: node.start_position().row + 1,
                    receiver: Some(ty),
                    method_name: simple,
                    is_ctor: true,
                    local_types: local_types.clone(),
                });
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        // Don't descend into nested type declarations here; they are visited as their own types.
        if matches!(
            ch.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ) {
            continue;
        }
        walk_java_method_body(
            ch,
            source,
            enclosing_type_fqn,
            from_symbol,
            local_types,
            calls,
        );
    }
}

fn collect_java_type_decl(
    node: Node<'_>,
    rel: &str,
    package: &str,
    enclosing_prefix: Option<&str>,
    source: &str,
    parsed: &mut ParsedJavaFile,
) {
    let kind = match node.kind() {
        "class_declaration" => "class",
        "interface_declaration" | "annotation_type_declaration" => "interface",
        "enum_declaration" => "enum",
        "record_declaration" => "record",
        _ => return,
    };
    let Some(name_n) = node.child_by_field_name("name") else {
        return;
    };
    let simple = source[name_n.byte_range()].trim().to_string();
    if simple.is_empty() {
        return;
    }
    let qualified_type = match enclosing_prefix {
        Some(p) => format!("{p}.{simple}"),
        None => simple.clone(),
    };
    let fqn = if package.is_empty() {
        qualified_type.clone()
    } else {
        format!("{package}.{qualified_type}")
    };

    let mut fields = HashMap::new();
    // Record components act as fields on the record type
    if node.kind() == "record_declaration" {
        extract_java_params(node, source, &mut fields);
    }

    let mut methods = Vec::new();
    let supertypes = extract_java_supertypes(node, source);
    let body_opt = node.child_by_field_name("body");

    // Pass 1 over class body: fields & nested types & method headers
    let mut method_nodes = Vec::new();
    if let Some(body) = body_opt {
        let mut bc = body.walk();
        for member in body.named_children(&mut bc) {
            match member.kind() {
                "field_declaration" => {
                    if let Some(ty_n) = member.child_by_field_name("type")
                        && let Some(ty) = strip_java_type_name(&source[ty_n.byte_range()])
                    {
                        let mut fc = member.walk();
                        for sub in member.named_children(&mut fc) {
                            if sub.kind() == "variable_declarator"
                                && let Some(vn) = sub.child_by_field_name("name")
                            {
                                let vname = source[vn.byte_range()].trim();
                                if !vname.is_empty() {
                                    fields.insert(vname.to_string(), ty.clone());
                                }
                            }
                        }
                    }
                }
                "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration" => {
                    if let Some(mn) = member.child_by_field_name("name") {
                        let mname = source[mn.byte_range()].trim().to_string();
                        if !mname.is_empty() {
                            let qsym = format!("{simple}::{mname}");
                            methods.push(JavaMethodInfo {
                                name: mname,
                                qualified_symbol: qsym.clone(),
                                line: member.start_position().row + 1,
                                signature: first_line_header(member, source),
                            });
                            method_nodes.push((member, qsym));
                        }
                    }
                }
                "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration" => {
                    collect_java_type_decl(
                        member,
                        rel,
                        package,
                        Some(&qualified_type),
                        source,
                        parsed,
                    );
                }
                _ => {}
            }
        }
    }

    // Pass 2: walk method bodies with class fields + params in scope
    for (mnode, qsym) in method_nodes {
        let mut local_types = fields.clone();
        extract_java_params(mnode, source, &mut local_types);
        if let Some(mbody) = mnode.child_by_field_name("body") {
            walk_java_method_body(
                mbody,
                source,
                &fqn,
                &qsym,
                &mut local_types,
                &mut parsed.calls,
            );
        }
    }

    parsed.types.push(JavaTypeInfo {
        file: rel.to_string(),
        package: package.to_string(),
        simple_name: simple,
        fqn,
        kind: kind.to_string(),
        line: node.start_position().row + 1,
        signature: first_line_header(node, source),
        supertypes,
        methods,
    });
}

fn parse_java_file(rel: &str, source: &str) -> ParsedJavaFile {
    let mut parsed = ParsedJavaFile {
        rel: rel.to_string(),
        package: String::new(),
        explicit_imports: HashMap::new(),
        wildcard_imports: Vec::new(),
        static_imports: HashMap::new(),
        static_wildcards: Vec::new(),
        import_lines: Vec::new(),
        types: Vec::new(),
        calls: Vec::new(),
    };

    let Some(tree) = parse_tree(GrammarId::Java, source) else {
        return parsed;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();

    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "package_declaration" => {
                let raw = source[child.byte_range()]
                    .trim()
                    .trim_start_matches("package")
                    .trim_end_matches(';')
                    .trim();
                parsed.package = raw.to_string();
            }
            "import_declaration" => {
                let line = child.start_position().row + 1;
                let raw = source[child.byte_range()]
                    .trim()
                    .trim_start_matches("import")
                    .trim_end_matches(';')
                    .trim();
                let is_static = raw.starts_with("static ");
                let spec = if is_static {
                    raw.trim_start_matches("static").trim()
                } else {
                    raw
                };
                if spec.is_empty() {
                    continue;
                }
                if is_static {
                    if let Some(owner) = spec.strip_suffix(".*") {
                        parsed.static_wildcards.push(owner.to_string());
                        parsed.import_lines.push((owner.to_string(), line));
                    } else if let Some((owner, member)) = spec.rsplit_once('.') {
                        parsed
                            .static_imports
                            .insert(member.to_string(), (owner.to_string(), member.to_string()));
                        parsed.import_lines.push((owner.to_string(), line));
                    }
                } else if let Some(pkg) = spec.strip_suffix(".*") {
                    parsed.wildcard_imports.push(pkg.to_string());
                } else if let Some((_, simple)) = spec.rsplit_once('.') {
                    parsed
                        .explicit_imports
                        .insert(simple.to_string(), spec.to_string());
                    parsed.import_lines.push((spec.to_string(), line));
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                let pkg = parsed.package.clone();
                collect_java_type_decl(child, rel, &pkg, None, source, &mut parsed);
            }
            _ => {}
        }
    }

    parsed
}

pub fn index_java_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_java_worktree_inner(root, worktree_id))
}

fn index_java_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (_canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        JAVA_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_java_source,
        is_java_config,
    );

    let sources = load_matching_sources(&walked, is_java_source);
    if sources.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.to_string(),
            lang: "java".to_string(),
            config_hash,
            tree_stamp,
            edges: Vec::new(),
            exports: Vec::new(),
        });
    }

    let parsed_files: Vec<ParsedJavaFile> = sources
        .par_iter()
        .map(|(rel, src)| parse_java_file(rel, src))
        .collect();

    // Workspace type indices
    let mut by_fqn: HashMap<String, &JavaTypeInfo> = HashMap::new();
    let mut by_pkg_simple: HashMap<(String, String), String> = HashMap::new();
    let mut by_simple: HashMap<String, Vec<String>> = HashMap::new();
    let mut exports: Vec<ExportedSymbolSig> = Vec::new();

    for pf in &parsed_files {
        let is_test_file = pf.rel.contains("/src/test/")
            || pf.rel.starts_with("src/test/")
            || pf.rel.ends_with("Test.java")
            || pf.rel.ends_with("Tests.java");
        for ty in &pf.types {
            by_fqn.insert(ty.fqn.clone(), ty);
            by_pkg_simple.insert((ty.package.clone(), ty.simple_name.clone()), ty.fqn.clone());
            by_simple
                .entry(ty.simple_name.clone())
                .or_default()
                .push(ty.fqn.clone());
            if !is_test_file {
                exports.push(make_export_sig(
                    &ty.file,
                    &ty.simple_name,
                    &ty.kind,
                    ty.signature.clone(),
                    ty.line,
                ));
                for m in &ty.methods {
                    exports.push(make_export_sig(
                        &ty.file,
                        &m.qualified_symbol,
                        "method",
                        m.signature.clone(),
                        m.line,
                    ));
                }
            }
        }
    }

    let resolve_type_fqn = |pf: &ParsedJavaFile, raw_name: &str| -> Option<String> {
        let name = raw_name.trim();
        if name.is_empty() {
            return None;
        }
        if by_fqn.contains_key(name) {
            return Some(name.to_string());
        }
        if let Some(fqn) = pf.explicit_imports.get(name)
            && by_fqn.contains_key(fqn)
        {
            return Some(fqn.clone());
        }
        if let Some(fqn) = by_pkg_simple.get(&(pf.package.clone(), name.to_string())) {
            return Some(fqn.clone());
        }
        for wpkg in &pf.wildcard_imports {
            if let Some(fqn) = by_pkg_simple.get(&(wpkg.clone(), name.to_string())) {
                return Some(fqn.clone());
            }
        }
        if let Some(cands) = by_simple.get(name)
            && cands.len() == 1
        {
            return Some(cands[0].clone());
        }
        None
    };

    // Pre-resolve supertype FQNs for inheritance walking
    let mut resolved_supers: HashMap<String, Vec<String>> = HashMap::new();
    for pf in &parsed_files {
        for ty in &pf.types {
            let supers: Vec<String> = ty
                .supertypes
                .iter()
                .filter_map(|s| resolve_type_fqn(pf, s))
                .collect();
            if !supers.is_empty() {
                resolved_supers.insert(ty.fqn.clone(), supers);
            }
        }
    }

    // Helper: find a method on `fqn` or its supertypes (BFS up to depth 5)
    let find_method_on_type = |start_fqn: &str, mname: &str| -> Option<(&JavaTypeInfo, &JavaMethodInfo)> {
        let mut queue = std::collections::VecDeque::new();
        let mut visited = HashSet::new();
        queue.push_back((start_fqn.to_string(), 0usize));
        while let Some((cur, depth)) = queue.pop_front() {
            if depth > 5 || !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(ty) = by_fqn.get(&cur)
                && let Some(m) = ty.methods.iter().find(|m| m.name == mname)
            {
                return Some((*ty, m));
            }
            if let Some(supers) = resolved_supers.get(&cur) {
                for s in supers {
                    queue.push_back((s.clone(), depth + 1));
                }
            }
        }
        None
    };

    let mut edges: Vec<SemanticEdge> = Vec::new();

    for pf in &parsed_files {
        // 1. Import edges
        for (fqn, line) in &pf.import_lines {
            if let Some(target) = by_fqn.get(fqn) {
                edges.push(SemanticEdge {
                    from_file: pf.rel.clone(),
                    from_symbol: "<module>".to_string(),
                    from_line: *line,
                    to_file: target.file.clone(),
                    to_symbol: target.simple_name.clone(),
                    to_line: target.line,
                    kind: EdgeKind::Imports,
                    source: EdgeSource::SyntaxInferred,
                    detail: format!("java_import:{fqn}"),
                });
            }
        }

        // 2. Inheritance / Interface implementation (`DynamicCandidate`)
        for ty in &pf.types {
            if let Some(supers) = resolved_supers.get(&ty.fqn) {
                for sup_fqn in supers {
                    let Some(sup) = by_fqn.get(sup_fqn) else {
                        continue;
                    };
                    edges.push(SemanticEdge {
                        from_file: ty.file.clone(),
                        from_symbol: ty.simple_name.clone(),
                        from_line: ty.line,
                        to_file: sup.file.clone(),
                        to_symbol: sup.simple_name.clone(),
                        to_line: sup.line,
                        kind: EdgeKind::ImplementsTrait,
                        source: EdgeSource::DynamicCandidate,
                        detail: format!("java_impl:{}->{}", ty.simple_name, sup.simple_name),
                    });
                    for m in &ty.methods {
                        if let Some(sm) = sup.methods.iter().find(|sm| sm.name == m.name) {
                            edges.push(SemanticEdge {
                                from_file: ty.file.clone(),
                                from_symbol: m.qualified_symbol.clone(),
                                from_line: m.line,
                                to_file: sup.file.clone(),
                                to_symbol: sm.qualified_symbol.clone(),
                                to_line: sm.line,
                                kind: EdgeKind::ImplementsTrait,
                                source: EdgeSource::DynamicCandidate,
                                detail: format!(
                                    "java_override:{}->{}",
                                    m.qualified_symbol, sm.qualified_symbol
                                ),
                            });
                        }
                    }
                }
            }
        }

        // 3. Method invocations & constructor calls
        for call in &pf.calls {
            if call.is_ctor {
                if let Some(ref ty_raw) = call.receiver
                    && let Some(target_fqn) = resolve_type_fqn(pf, ty_raw)
                    && let Some(target_ty) = by_fqn.get(&target_fqn)
                {
                    let (to_sym, to_line) = target_ty
                        .methods
                        .iter()
                        .find(|m| m.name == target_ty.simple_name)
                        .map(|m| (m.qualified_symbol.clone(), m.line))
                        .unwrap_or_else(|| (target_ty.simple_name.clone(), target_ty.line));
                    edges.push(SemanticEdge {
                        from_file: pf.rel.clone(),
                        from_symbol: call.from_symbol.clone(),
                        from_line: call.line,
                        to_file: target_ty.file.clone(),
                        to_symbol: to_sym,
                        to_line,
                        kind: EdgeKind::Calls,
                        source: EdgeSource::SyntaxInferred,
                        detail: format!("java_new:{}", target_ty.simple_name),
                    });
                }
                continue;
            }

            let target_match: Option<(&JavaTypeInfo, &JavaMethodInfo, String)> = match call.receiver.as_deref() {
                None | Some("this") => {
                    // Check enclosing class & supertypes first, then static imports
                    find_method_on_type(&call.enclosing_type_fqn, &call.method_name)
                        .map(|(t, m)| (t, m, format!("java_this_call:{}", m.qualified_symbol)))
                        .or_else(|| {
                            if let Some((owner_fqn, mem)) = pf.static_imports.get(&call.method_name) {
                                return find_method_on_type(owner_fqn, mem).map(|(t, m)| {
                                    (t, m, format!("java_static_import:{}", m.qualified_symbol))
                                });
                            }
                            for owner_fqn in &pf.static_wildcards {
                                if let Some((t, m)) =
                                    find_method_on_type(owner_fqn, &call.method_name)
                                {
                                    return Some((
                                        t,
                                        m,
                                        format!("java_static_wildcard:{}", m.qualified_symbol),
                                    ));
                                }
                            }
                            None
                        })
                }
                Some("super") => resolved_supers
                    .get(&call.enclosing_type_fqn)
                    .and_then(|supers| {
                        supers.iter().find_map(|sf| {
                            find_method_on_type(sf, &call.method_name).map(|(t, m)| {
                                (t, m, format!("java_super_call:{}", m.qualified_symbol))
                            })
                        })
                    }),
                Some(recv) => {
                    // 1. Variable/field/param type lookup
                    let recv_type_fqn = call
                        .local_types
                        .get(recv)
                        .and_then(|ty_name| resolve_type_fqn(pf, ty_name))
                        // 2. Direct static class call `Checks.notNull(...)`
                        .or_else(|| resolve_type_fqn(pf, recv));

                    recv_type_fqn.and_then(|tfqn| {
                        find_method_on_type(&tfqn, &call.method_name)
                            .map(|(t, m)| (t, m, format!("java_call:{recv}.{}", call.method_name)))
                    })
                }
            };

            if let Some((target_ty, target_m, detail)) = target_match
                && !(target_ty.file == pf.rel && target_m.qualified_symbol == call.from_symbol)
            {
                edges.push(SemanticEdge {
                    from_file: pf.rel.clone(),
                    from_symbol: call.from_symbol.clone(),
                    from_line: call.line,
                    to_file: target_ty.file.clone(),
                    to_symbol: target_m.qualified_symbol.clone(),
                    to_line: target_m.line,
                    kind: EdgeKind::Calls,
                    source: EdgeSource::SyntaxInferred,
                    detail,
                });
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "java".to_string(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn indexes_java_di_field_calls_interface_impl_and_static_imports() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let base = root.join("src/main/java/com/acme");
        fs::create_dir_all(base.join("service")).unwrap();
        fs::create_dir_all(base.join("web")).unwrap();
        fs::create_dir_all(base.join("util")).unwrap();

        fs::write(
            base.join("util/Checks.java"),
            r#"package com.acme.util;

public class Checks {
    public static void requirePositive(int v) {
        if (v <= 0) throw new IllegalArgumentException();
    }
}
"#,
        )
        .unwrap();

        fs::write(
            base.join("service/OrderService.java"),
            r#"package com.acme.service;

public interface OrderService {
    String createOrder(int amount);
}
"#,
        )
        .unwrap();

        fs::write(
            base.join("service/OrderServiceImpl.java"),
            r#"package com.acme.service;

import static com.acme.util.Checks.requirePositive;

public class OrderServiceImpl implements OrderService {
    @Override
    public String createOrder(int amount) {
        requirePositive(amount);
        return "ok";
    }
}
"#,
        )
        .unwrap();

        fs::write(
            base.join("web/OrderController.java"),
            r#"package com.acme.web;

import com.acme.service.OrderService;

public class OrderController {
    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    public String submit(int amount) {
        return orderService.createOrder(amount);
    }
}
"#,
        )
        .unwrap();

        let snap = index_java_worktree(root, "wt-java").unwrap();
        assert_eq!(snap.lang, "java");

        // Controller DI field call -> OrderService::createOrder
        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "OrderController::submit"
                && e.to_symbol == "OrderService::createOrder"
                && e.kind == EdgeKind::Calls
                && e.source == EdgeSource::SyntaxInferred
        }), "{:#?}", snap.edges);

        // Static import call -> Checks::requirePositive
        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "OrderServiceImpl::createOrder"
                && e.to_symbol == "Checks::requirePositive"
                && e.kind == EdgeKind::Calls
        }), "{:#?}", snap.edges);

        // Interface override dynamic candidate -> OrderServiceImpl::createOrder -> OrderService::createOrder
        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "OrderServiceImpl::createOrder"
                && e.to_symbol == "OrderService::createOrder"
                && e.kind == EdgeKind::ImplementsTrait
                && e.source == EdgeSource::DynamicCandidate
        }), "{:#?}", snap.edges);
    }
}
