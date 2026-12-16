use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::semantic_common::{
    SemanticParsedFileCache, StampLookupMode, dedup_edges, dedup_exports, first_line_header,
    get_or_compute_lang_stamps, load_or_parse_sources, make_export_sig,
};

pub const JAVA_SEMANTIC_ANALYZER_VERSION: &str = "java-sem-v1";

fn is_java_source(rel: &str) -> bool {
    rel.ends_with(".java")
}
fn is_java_config(rel: &str) -> bool {
    matches!(rel, "pom.xml" | "build.gradle" | "build.gradle.kts")
        || ["/pom.xml", "/build.gradle", "/build.gradle.kts"]
            .iter()
            .any(|s| rel.ends_with(s))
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
    receiver: Option<String>,
    resolved_receiver_type: Option<String>,
    method_name: String,
    is_ctor: bool,
}

#[derive(Debug, Clone)]
struct ParsedJavaFile {
    rel: String,
    package: String,
    explicit_imports: HashMap<String, String>,
    wildcard_imports: Vec<String>,
    static_imports: HashMap<String, (String, String)>,
    static_wildcards: Vec<String>,
    import_lines: Vec<(String, usize)>,
    types: Vec<JavaTypeInfo>,
    calls: Vec<JavaCallSite>,
}

fn strip_java_type_name(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_end_matches("...").trim();
    if matches!(s, "" | "void" | "var") {
        return None;
    }
    while let Some(p) = s.strip_suffix("[]") {
        s = p.trim();
    }
    if let Some(i) = s.find('<') {
        s = s[..i].trim();
    }
    if let Some(last) = s.split_whitespace().last() {
        s = last;
    }
    (!s.is_empty()
        && !matches!(
            s,
            "boolean" | "byte" | "short" | "int" | "long" | "float" | "double" | "char"
        ))
    .then(|| s.into())
}

fn extract_java_supertypes(type_node: Node<'_>, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut c = type_node.walk();
    for ch in type_node.named_children(&mut c).filter(|n| {
        matches!(
            n.kind(),
            "superclass" | "super_interfaces" | "extends_interfaces"
        )
    }) {
        let mut stack = vec![ch];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "type_identifier" | "scoped_type_identifier" => {
                    if let Some(t) = strip_java_type_name(&source[n.byte_range()]) {
                        out.push(t);
                    }
                }
                "generic_type" => {
                    if let Some(t) = n
                        .named_child(0)
                        .and_then(|f| strip_java_type_name(&source[f.byte_range()]))
                    {
                        out.push(t);
                    }
                }
                _ => {
                    let mut nc = n.walk();
                    stack.extend(n.named_children(&mut nc));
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
    for ch in params
        .named_children(&mut c)
        .filter(|n| matches!(n.kind(), "formal_parameter" | "spread_parameter"))
    {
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
            for ch in node
                .named_children(&mut vc)
                .filter(|n| n.kind() == "variable_declarator")
            {
                if let Some(nn) = ch.child_by_field_name("name") {
                    let vn = source[nn.byte_range()].trim().to_string();
                    if vn.is_empty() {
                        continue;
                    }
                    let inferred = decl_ty.clone().or_else(|| {
                        ch.child_by_field_name("value")
                            .filter(|v| v.kind() == "object_creation_expression")
                            .and_then(|v| v.child_by_field_name("type"))
                            .and_then(|t| strip_java_type_name(&source[t.byte_range()]))
                    });
                    if let Some(t) = inferred {
                        local_types.insert(vn, t);
                    }
                }
            }
        }
        "enhanced_for_statement" => {
            if let (Some(tn), Some(nn)) = (
                node.child_by_field_name("type"),
                node.child_by_field_name("name"),
            ) && let Some(ty) = strip_java_type_name(&source[tn.byte_range()])
            {
                let vn = source[nn.byte_range()].trim().to_string();
                if !vn.is_empty() {
                    local_types.insert(vn, ty);
                }
            }
        }
        "method_invocation" => {
            if let Some(nn) = node.child_by_field_name("name") {
                let mname = source[nn.byte_range()].trim().to_string();
                if !mname.is_empty() {
                    let receiver = node
                        .child_by_field_name("object")
                        .map(|o| {
                            let r = source[o.byte_range()].trim();
                            r.strip_prefix("this.").unwrap_or(r).to_string()
                        })
                        .filter(|s| !s.is_empty());
                    let resolved = receiver
                        .as_deref()
                        .and_then(|r| local_types.get(r).cloned());
                    calls.push(JavaCallSite {
                        enclosing_type_fqn: enclosing_type_fqn.into(),
                        from_symbol: from_symbol.into(),
                        line: node.start_position().row + 1,
                        receiver,
                        resolved_receiver_type: resolved,
                        method_name: mname,
                        is_ctor: false,
                    });
                }
            }
        }
        "object_creation_expression" => {
            if let Some(ty) = node
                .child_by_field_name("type")
                .and_then(|t| strip_java_type_name(&source[t.byte_range()]))
            {
                let simple = ty.rsplit('.').next().unwrap_or(&ty).to_string();
                calls.push(JavaCallSite {
                    enclosing_type_fqn: enclosing_type_fqn.into(),
                    from_symbol: from_symbol.into(),
                    line: node.start_position().row + 1,
                    receiver: Some(ty),
                    resolved_receiver_type: None,
                    method_name: simple,
                    is_ctor: true,
                });
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if !matches!(
            ch.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ) {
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
    let Some(simple) = node
        .child_by_field_name("name")
        .map(|n| source[n.byte_range()].trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let qualified_type =
        enclosing_prefix.map_or_else(|| simple.clone(), |p| format!("{p}.{simple}"));
    let fqn = if package.is_empty() {
        qualified_type.clone()
    } else {
        format!("{package}.{qualified_type}")
    };
    let mut fields = HashMap::new();
    if node.kind() == "record_declaration" {
        extract_java_params(node, source, &mut fields);
    }
    let (mut methods, mut method_nodes, supertypes) = (
        Vec::new(),
        Vec::new(),
        extract_java_supertypes(node, source),
    );
    if let Some(body) = node.child_by_field_name("body") {
        let mut bc = body.walk();
        for member in body.named_children(&mut bc) {
            match member.kind() {
                "field_declaration" => {
                    if let Some(ty) = member
                        .child_by_field_name("type")
                        .and_then(|t| strip_java_type_name(&source[t.byte_range()]))
                    {
                        let mut fc = member.walk();
                        for sub in member
                            .named_children(&mut fc)
                            .filter(|n| n.kind() == "variable_declarator")
                        {
                            if let Some(vn) = sub.child_by_field_name("name") {
                                let name = source[vn.byte_range()].trim();
                                if !name.is_empty() {
                                    fields.insert(name.into(), ty.clone());
                                }
                            }
                        }
                    }
                }
                "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration" => {
                    if let Some(mname) = member
                        .child_by_field_name("name")
                        .map(|n| source[n.byte_range()].trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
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
        file: rel.into(),
        package: package.into(),
        simple_name: simple,
        fqn,
        kind: kind.into(),
        line: node.start_position().row + 1,
        signature: first_line_header(node, source),
        supertypes,
        methods,
    });
}

fn parse_java_file(rel: &str, source: &str) -> ParsedJavaFile {
    let mut parsed = ParsedJavaFile {
        rel: rel.into(),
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
                parsed.package = source[child.byte_range()]
                    .trim()
                    .trim_start_matches("package")
                    .trim_end_matches(';')
                    .trim()
                    .into();
            }
            "import_declaration" => {
                let line = child.start_position().row + 1;
                let raw = source[child.byte_range()]
                    .trim()
                    .trim_start_matches("import")
                    .trim_end_matches(';')
                    .trim();
                let (is_static, spec) = raw
                    .strip_prefix("static ")
                    .map_or((false, raw), |r| (true, r.trim()));
                if spec.is_empty() {
                    continue;
                }
                if is_static {
                    if let Some(owner) = spec.strip_suffix(".*") {
                        parsed.static_wildcards.push(owner.into());
                        parsed.import_lines.push((owner.into(), line));
                    } else if let Some((owner, member)) = spec.rsplit_once('.') {
                        parsed
                            .static_imports
                            .insert(member.into(), (owner.into(), member.into()));
                        parsed.import_lines.push((owner.into(), line));
                    }
                } else if let Some(pkg) = spec.strip_suffix(".*") {
                    parsed.wildcard_imports.push(pkg.into());
                } else if let Some((_, simple)) = spec.rsplit_once('.') {
                    parsed.explicit_imports.insert(simple.into(), spec.into());
                    parsed.import_lines.push((spec.into(), line));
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

fn java_parsed_file_cache() -> &'static SemanticParsedFileCache<ParsedJavaFile> {
    static CACHE: OnceLock<SemanticParsedFileCache<ParsedJavaFile>> = OnceLock::new();
    CACHE.get_or_init(SemanticParsedFileCache::default)
}

fn index_java_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        JAVA_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_java_source,
        is_java_config,
    );
    let parsed_files = load_or_parse_sources(
        java_parsed_file_cache(),
        &canon_root,
        &walked,
        is_java_source,
        parse_java_file,
    );
    if parsed_files.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: "java".into(),
            config_hash,
            tree_stamp,
            edges: vec![],
            exports: vec![],
        });
    }
    let (mut by_fqn, mut by_pkg_simple, mut by_simple) = (
        HashMap::<String, &JavaTypeInfo>::new(),
        HashMap::<(String, String), String>::new(),
        HashMap::<String, Vec<String>>::new(),
    );
    let mut exports = Vec::new();
    for pf in &parsed_files {
        let is_test = pf.rel.contains("/src/test/")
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
            if !is_test {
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
            return Some(name.into());
        }
        if let Some(fqn) = pf
            .explicit_imports
            .get(name)
            .filter(|f| by_fqn.contains_key(*f))
        {
            return Some(fqn.clone());
        }
        if let Some(fqn) = by_pkg_simple.get(&(pf.package.clone(), name.into())) {
            return Some(fqn.clone());
        }
        if let Some(fqn) = pf
            .wildcard_imports
            .iter()
            .find_map(|wp| by_pkg_simple.get(&(wp.clone(), name.into())))
        {
            return Some(fqn.clone());
        }
        by_simple
            .get(name)
            .filter(|c| c.len() == 1)
            .map(|c| c[0].clone())
    };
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
    let find_method_on_type =
        |start_fqn: &str, mname: &str| -> Option<(&JavaTypeInfo, &JavaMethodInfo)> {
            let (mut queue, mut visited) = (
                std::collections::VecDeque::from([(start_fqn.to_string(), 0usize)]),
                HashSet::new(),
            );
            while let Some((cur, depth)) = queue.pop_front() {
                if depth > 5 || !visited.insert(cur.clone()) {
                    continue;
                }
                if let Some(ty) = by_fqn.get(&cur)
                    && let Some(m) = ty.methods.iter().find(|m| m.name == mname)
                {
                    return Some((*ty, m));
                }
                for s in resolved_supers.get(&cur).into_iter().flatten() {
                    queue.push_back((s.clone(), depth + 1));
                }
            }
            None
        };

    let mut edges = Vec::new();
    let mut push_edge = |ff: &str, fs: &str, fl, tf: &str, ts: &str, tl, kind, source, detail| {
        edges.push(SemanticEdge {
            from_file: ff.into(),
            from_symbol: fs.into(),
            from_line: fl,
            to_file: tf.into(),
            to_symbol: ts.into(),
            to_line: tl,
            kind,
            source,
            detail,
        });
    };
    for pf in &parsed_files {
        for (fqn, line) in &pf.import_lines {
            if let Some(t) = by_fqn.get(fqn) {
                push_edge(
                    &pf.rel,
                    "<module>",
                    *line,
                    &t.file,
                    &t.simple_name,
                    t.line,
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("java_import:{fqn}"),
                );
            }
        }
        for ty in &pf.types {
            for sup_fqn in resolved_supers.get(&ty.fqn).into_iter().flatten() {
                let Some(sup) = by_fqn.get(sup_fqn) else {
                    continue;
                };
                push_edge(
                    &ty.file,
                    &ty.simple_name,
                    ty.line,
                    &sup.file,
                    &sup.simple_name,
                    sup.line,
                    EdgeKind::ImplementsTrait,
                    EdgeSource::DynamicCandidate,
                    format!("java_impl:{}->{}", ty.simple_name, sup.simple_name),
                );
                for m in &ty.methods {
                    if let Some(sm) = sup.methods.iter().find(|sm| sm.name == m.name) {
                        push_edge(
                            &ty.file,
                            &m.qualified_symbol,
                            m.line,
                            &sup.file,
                            &sm.qualified_symbol,
                            sm.line,
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!(
                                "java_override:{}->{}",
                                m.qualified_symbol, sm.qualified_symbol
                            ),
                        );
                    }
                }
            }
        }
        for call in &pf.calls {
            if call.is_ctor {
                if let Some(ty_raw) = call.receiver.as_deref()
                    && let Some(tfqn) = resolve_type_fqn(pf, ty_raw)
                    && let Some(tt) = by_fqn.get(&tfqn)
                {
                    let (ts, tl) = tt
                        .methods
                        .iter()
                        .find(|m| m.name == tt.simple_name)
                        .map(|m| (m.qualified_symbol.as_str(), m.line))
                        .unwrap_or((tt.simple_name.as_str(), tt.line));
                    push_edge(
                        &pf.rel,
                        &call.from_symbol,
                        call.line,
                        &tt.file,
                        ts,
                        tl,
                        EdgeKind::Calls,
                        EdgeSource::SyntaxInferred,
                        format!("java_new:{}", tt.simple_name),
                    );
                }
                continue;
            }
            let target = match call.receiver.as_deref() {
                None | Some("this") => {
                    find_method_on_type(&call.enclosing_type_fqn, &call.method_name)
                        .map(|(t, m)| (t, m, format!("java_this_call:{}", m.qualified_symbol)))
                        .or_else(|| {
                            if let Some((owner, mem)) = pf.static_imports.get(&call.method_name) {
                                return find_method_on_type(owner, mem).map(|(t, m)| {
                                    (t, m, format!("java_static_import:{}", m.qualified_symbol))
                                });
                            }
                            pf.static_wildcards.iter().find_map(|o| {
                                find_method_on_type(o, &call.method_name).map(|(t, m)| {
                                    (t, m, format!("java_static_wildcard:{}", m.qualified_symbol))
                                })
                            })
                        })
                }
                Some("super") => resolved_supers
                    .get(&call.enclosing_type_fqn)
                    .and_then(|ss| {
                        ss.iter().find_map(|sf| {
                            find_method_on_type(sf, &call.method_name).map(|(t, m)| {
                                (t, m, format!("java_super_call:{}", m.qualified_symbol))
                            })
                        })
                    }),
                Some(recv) => call
                    .resolved_receiver_type
                    .as_deref()
                    .and_then(|tn| resolve_type_fqn(pf, tn))
                    .or_else(|| resolve_type_fqn(pf, recv))
                    .and_then(|tfqn| {
                        find_method_on_type(&tfqn, &call.method_name)
                            .map(|(t, m)| (t, m, format!("java_call:{recv}.{}", call.method_name)))
                    }),
            };
            if let Some((tt, tm, detail)) = target
                && !(tt.file == pf.rel && tm.qualified_symbol == call.from_symbol)
            {
                push_edge(
                    &pf.rel,
                    &call.from_symbol,
                    call.line,
                    &tt.file,
                    &tm.qualified_symbol,
                    tm.line,
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    detail,
                );
            }
        }
    }
    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "java".into(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}
