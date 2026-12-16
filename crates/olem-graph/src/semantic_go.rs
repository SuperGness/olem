use anyhow::Result;
use olem_proto::{EdgeKind, EdgeSource, GrammarId, SemanticEdge, SemanticIndexSnapshot};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::outline::extract_go_receiver_type;
use crate::semantic_common::{
    SemanticParsedFileCache, StampLookupMode, dedup_edges, dedup_exports, first_line_header,
    get_or_compute_lang_stamps, load_or_parse_sources, make_export_sig,
};

pub const GO_SEMANTIC_ANALYZER_VERSION: &str = "go-sem-v1";
const MAX_DYNAMIC_IMPLS_PER_IFACE: usize = 32;

fn is_go_source(rel: &str) -> bool {
    rel.ends_with(".go")
}
fn is_go_config(rel: &str) -> bool {
    matches!(rel, "go.mod" | "go.work") || rel.ends_with("/go.mod") || rel.ends_with("/go.work")
}

pub fn compute_go_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let (_, _, cfg, tree) = get_or_compute_lang_stamps(
            root,
            GO_SEMANTIC_ANALYZER_VERSION,
            StampLookupMode::ComputeStamps,
            is_go_source,
            is_go_config,
        );
        (cfg, tree)
    })
}

#[derive(Debug, Clone)]
struct GoImport {
    alias: Option<String>,
    path: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct GoDecl {
    file: String,
    symbol: String,
    bare_name: String,
    receiver: Option<String>,
    kind: String,
    line: usize,
    signature: String,
    return_type: Option<(String, String)>,
}

#[derive(Debug, Clone)]
struct GoCallSite {
    from_symbol: String,
    line: usize,
    segments: Vec<String>,
    resolved_first_type: Option<(String, String)>,
    resolved_first_ctor: Option<(String, String)>,
}

#[derive(Debug, Clone)]
struct ParsedGoFile {
    rel: String,
    pkg_dir: String,
    pkg_name: String,
    is_test: bool,
    imports: Vec<GoImport>,
    decls: Vec<GoDecl>,
    struct_fields: HashMap<String, HashMap<String, (String, String)>>,
    interfaces: HashMap<String, (usize, HashSet<String>)>,
    calls: Vec<GoCallSite>,
}

fn rel_parent_dir(rel: &str) -> String {
    rel.rsplit_once('/')
        .map_or_else(String::new, |(d, _)| d.into())
}

fn unquote_go_string(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].into()
    } else {
        t.into()
    }
}

fn extract_go_type_ref(node: Node<'_>, source: &str) -> Option<(String, String)> {
    match node.kind() {
        "type_identifier" => {
            let t = source[node.byte_range()].trim();
            (!t.is_empty()).then(|| (String::new(), t.into()))
        }
        "qualified_type" => {
            let pkg = node
                .child_by_field_name("package")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            let name = node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            (!name.is_empty()).then_some((pkg, name))
        }
        "pointer_type" | "slice_type" | "array_type" | "parenthesized_type" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .find_map(|ch| extract_go_type_ref(ch, source))
        }
        "generic_type" => node
            .child_by_field_name("type")
            .and_then(|t| extract_go_type_ref(t, source)),
        _ => None,
    }
}

fn extract_go_return_type(node: Node<'_>, source: &str) -> Option<(String, String)> {
    let res = node.child_by_field_name("result")?;
    if res.kind() == "parameter_list" {
        let mut c = res.walk();
        res.named_children(&mut c)
            .filter(|ch| ch.kind() == "parameter_declaration")
            .find_map(|ch| {
                ch.child_by_field_name("type")
                    .and_then(|t| extract_go_type_ref(t, source))
                    .filter(|tr| tr.1 != "error")
            })
    } else {
        extract_go_type_ref(res, source).filter(|(_, t)| t != "error")
    }
}

fn collect_go_params_types(
    params_node: Node<'_>,
    source: &str,
    out: &mut HashMap<String, (String, String)>,
) {
    let mut c = params_node.walk();
    for ch in params_node.named_children(&mut c).filter(|n| {
        matches!(
            n.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        )
    }) {
        let Some(ty_ref) = ch
            .child_by_field_name("type")
            .and_then(|t| extract_go_type_ref(t, source))
        else {
            continue;
        };
        let mut pc = ch.walk();
        for sub in ch
            .named_children(&mut pc)
            .filter(|s| s.kind() == "identifier")
        {
            let name = source[sub.byte_range()].trim();
            if !name.is_empty() && name != "_" {
                out.insert(name.into(), ty_ref.clone());
            }
        }
    }
}

fn split_selector_chain(mut cur: Node<'_>, source: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for _ in 0..6 {
        match cur.kind() {
            "identifier" | "field_identifier" | "package_identifier" => {
                let s = source[cur.byte_range()].trim();
                if !s.is_empty() {
                    parts.push(s.into());
                }
                break;
            }
            "selector_expression" => {
                if let Some(f) = cur.child_by_field_name("field") {
                    let s = source[f.byte_range()].trim();
                    if !s.is_empty() {
                        parts.push(s.into());
                    }
                }
                let Some(op) = cur.child_by_field_name("operand") else {
                    break;
                };
                cur = op;
            }
            "parenthesized_expression" => {
                let Some(inner) = cur.named_child(0) else {
                    break;
                };
                cur = inner;
            }
            _ => break,
        }
    }
    parts.reverse();
    parts
}

type GoTypeOrCtor = (Option<(String, String)>, Option<(String, String)>);

fn infer_rhs_type_or_ctor(rhs: Node<'_>, source: &str) -> GoTypeOrCtor {
    match rhs.kind() {
        "unary_expression" => rhs
            .child_by_field_name("operand")
            .map_or((None, None), |op| infer_rhs_type_or_ctor(op, source)),
        "composite_literal" => (
            rhs.child_by_field_name("type")
                .and_then(|t| extract_go_type_ref(t, source)),
            None,
        ),
        "call_expression" => {
            if let Some(func) = rhs.child_by_field_name("function") {
                let segs = split_selector_chain(func, source);
                if segs.len() == 1 {
                    if segs[0] == "new"
                        && let Some(a0) = rhs
                            .child_by_field_name("arguments")
                            .and_then(|a| a.named_child(0))
                    {
                        return (extract_go_type_ref(a0, source), None);
                    }
                    return (None, Some((String::new(), segs[0].clone())));
                } else if segs.len() == 2 {
                    return (None, Some((segs[0].clone(), segs[1].clone())));
                }
            }
            (None, None)
        }
        _ => (None, None),
    }
}

fn walk_go_body_calls(
    node: Node<'_>,
    source: &str,
    from_symbol: &str,
    local_types: &mut HashMap<String, (String, String)>,
    local_ctors: &mut HashMap<String, (String, String)>,
    calls: &mut Vec<GoCallSite>,
) {
    let mut record_rhs = |name: String, rnode: Node<'_>| {
        if name.is_empty() || name == "_" {
            return;
        }
        let (ty, ctor) = infer_rhs_type_or_ctor(rnode, source);
        if let Some(t) = ty {
            local_types.insert(name, t);
        } else if let Some(c) = ctor {
            local_ctors.insert(name, c);
        }
    };
    match node.kind() {
        "short_var_declaration" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let (mut lc, mut rc) = (left.walk(), right.walk());
                let lhs: Vec<String> = left
                    .named_children(&mut lc)
                    .filter(|n| n.kind() == "identifier")
                    .map(|n| source[n.byte_range()].trim().into())
                    .collect();
                let rhs: Vec<Node<'_>> = right.named_children(&mut rc).collect();
                if rhs.len() == 1 && !lhs.is_empty() {
                    record_rhs(lhs[0].clone(), rhs[0]);
                } else {
                    for (n, rn) in lhs.into_iter().zip(rhs) {
                        record_rhs(n, rn);
                    }
                }
            }
        }
        "var_spec" => {
            if let Some(ty_ref) = node
                .child_by_field_name("type")
                .and_then(|t| extract_go_type_ref(t, source))
            {
                let mut vc = node.walk();
                for ch in node
                    .named_children(&mut vc)
                    .filter(|n| n.kind() == "identifier")
                {
                    let name = source[ch.byte_range()].trim();
                    if !name.is_empty() && name != "_" {
                        local_types.insert(name.into(), ty_ref.clone());
                    }
                }
            } else if let Some(val_n) = node.child_by_field_name("value") {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim().to_string())
                    .unwrap_or_default();
                if let Some(r) = if val_n.kind() == "expression_list" {
                    val_n.named_child(0)
                } else {
                    Some(val_n)
                } {
                    record_rhs(name, r);
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let segs = split_selector_chain(func, source);
                if !segs.is_empty() {
                    let first = segs.first().map(String::as_str);
                    calls.push(GoCallSite {
                        from_symbol: from_symbol.into(),
                        line: node.start_position().row + 1,
                        resolved_first_type: first.and_then(|k| local_types.get(k).cloned()),
                        resolved_first_ctor: first.and_then(|k| local_ctors.get(k).cloned()),
                        segments: segs,
                    });
                }
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_go_body_calls(ch, source, from_symbol, local_types, local_ctors, calls);
    }
}

fn parse_go_file(rel: &str, source: &str) -> ParsedGoFile {
    let mut parsed = ParsedGoFile {
        rel: rel.into(),
        pkg_dir: rel_parent_dir(rel),
        pkg_name: String::new(),
        is_test: rel.ends_with("_test.go"),
        imports: Vec::new(),
        decls: Vec::new(),
        struct_fields: HashMap::new(),
        interfaces: HashMap::new(),
        calls: Vec::new(),
    };
    let Some(tree) = parse_tree(GrammarId::Go, source) else {
        return parsed;
    };
    let root = tree.root_node();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "package_clause" => {
                let mut pc = child.walk();
                if let Some(sub) = child
                    .named_children(&mut pc)
                    .find(|s| s.kind() == "package_identifier")
                {
                    parsed.pkg_name = source[sub.byte_range()].trim().into();
                }
            }
            "import_declaration" => {
                let mut stack = vec![child];
                while let Some(n) = stack.pop() {
                    if n.kind() == "import_spec" {
                        let path = n
                            .child_by_field_name("path")
                            .map(|p| unquote_go_string(&source[p.byte_range()]))
                            .unwrap_or_default();
                        if !path.is_empty() {
                            let alias = n
                                .child_by_field_name("name")
                                .map(|a| source[a.byte_range()].trim().to_string())
                                .filter(|s| !s.is_empty());
                            parsed.imports.push(GoImport {
                                alias,
                                path,
                                line: n.start_position().row + 1,
                            });
                        }
                    } else {
                        let mut ic = n.walk();
                        stack.extend(n.named_children(&mut ic));
                    }
                }
            }
            "type_declaration" => {
                let mut tc = child.walk();
                for spec in child
                    .named_children(&mut tc)
                    .filter(|s| s.kind() == "type_spec")
                {
                    let Some(name) = spec
                        .child_by_field_name("name")
                        .map(|n| source[n.byte_range()].trim().to_string())
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let (line, sig, mut kind) = (
                        spec.start_position().row + 1,
                        first_line_header(spec, source),
                        "type".to_string(),
                    );
                    if let Some(ty_n) = spec.child_by_field_name("type") {
                        match ty_n.kind() {
                            "struct_type" => {
                                kind = "struct".into();
                                let (mut fields, mut stack) = (HashMap::new(), vec![ty_n]);
                                while let Some(sn) = stack.pop() {
                                    if sn.kind() == "field_declaration" {
                                        if let Some(tr) = sn
                                            .child_by_field_name("type")
                                            .and_then(|ft| extract_go_type_ref(ft, source))
                                        {
                                            let (mut found, mut fc) = (false, sn.walk());
                                            for sub in sn
                                                .named_children(&mut fc)
                                                .filter(|s| s.kind() == "field_identifier")
                                            {
                                                let fnm = source[sub.byte_range()].trim();
                                                if !fnm.is_empty() {
                                                    fields.insert(fnm.into(), tr.clone());
                                                    found = true;
                                                }
                                            }
                                            if !found {
                                                fields.insert(tr.1.clone(), tr);
                                            }
                                        }
                                    } else {
                                        let mut sc = sn.walk();
                                        stack.extend(sn.named_children(&mut sc));
                                    }
                                }
                                parsed.struct_fields.insert(name.clone(), fields);
                            }
                            "interface_type" => {
                                kind = "interface".into();
                                let (mut methods, mut stack) = (HashSet::new(), vec![ty_n]);
                                while let Some(in_n) = stack.pop() {
                                    if matches!(in_n.kind(), "method_elem" | "method_spec") {
                                        let mn = in_n.child_by_field_name("name").or_else(|| {
                                            let mut mc = in_n.walk();
                                            in_n.named_children(&mut mc)
                                                .find(|c| c.kind() == "field_identifier")
                                        });
                                        if let Some(mname) = mn
                                            .map(|n| source[n.byte_range()].trim())
                                            .filter(|s| !s.is_empty())
                                        {
                                            methods.insert(mname.into());
                                        }
                                    } else {
                                        let mut ic = in_n.walk();
                                        stack.extend(in_n.named_children(&mut ic));
                                    }
                                }
                                if !methods.is_empty() {
                                    parsed.interfaces.insert(name.clone(), (line, methods));
                                }
                            }
                            _ => {}
                        }
                    }
                    parsed.decls.push(GoDecl {
                        file: rel.into(),
                        symbol: name.clone(),
                        bare_name: name,
                        receiver: None,
                        kind,
                        line,
                        signature: sig,
                        return_type: None,
                    });
                }
            }
            "function_declaration" | "method_declaration" => {
                let Some(name) = child
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let is_method = child.kind() == "method_declaration";
                let recv = is_method
                    .then(|| extract_go_receiver_type(child, source))
                    .flatten();
                let symbol = recv
                    .as_ref()
                    .map_or_else(|| name.clone(), |r| format!("{r}::{name}"));
                parsed.decls.push(GoDecl {
                    file: rel.into(),
                    symbol: symbol.clone(),
                    bare_name: name,
                    receiver: recv,
                    kind: if is_method { "method" } else { "func" }.into(),
                    line: child.start_position().row + 1,
                    signature: first_line_header(child, source),
                    return_type: extract_go_return_type(child, source),
                });
                let (mut local_types, mut local_ctors) = (HashMap::new(), HashMap::new());
                if let Some(r_node) = child.child_by_field_name("receiver") {
                    collect_go_params_types(r_node, source, &mut local_types);
                }
                if let Some(params) = child.child_by_field_name("parameters") {
                    collect_go_params_types(params, source, &mut local_types);
                }
                if let Some(body) = child.child_by_field_name("body") {
                    walk_go_body_calls(
                        body,
                        source,
                        &symbol,
                        &mut local_types,
                        &mut local_ctors,
                        &mut parsed.calls,
                    );
                }
            }
            _ => {}
        }
    }
    parsed
}

fn parse_go_modules(
    canon_root: &Path,
    walked: &[crate::search::WalkedFileEntry],
) -> Vec<(String, String)> {
    let parse_mod_line = |txt: &str| {
        txt.lines().find_map(|l| {
            l.trim()
                .strip_prefix("module ")
                .and_then(|r| r.split_whitespace().next())
                .map(|s| s.trim_matches('"').to_string())
                .filter(|s| !s.is_empty())
        })
    };
    let mut mods: Vec<(String, String)> = walked
        .iter()
        .filter_map(|e| {
            let rel = e.rel_path.replace('\\', "/");
            (rel == "go.mod" || rel.ends_with("/go.mod"))
                .then(|| {
                    std::fs::read_to_string(&e.abs_path)
                        .ok()
                        .and_then(|t| parse_mod_line(&t))
                        .map(|mp| (rel_parent_dir(&rel), mp))
                })
                .flatten()
        })
        .collect();
    if let Ok(text) = std::fs::read_to_string(canon_root.join("go.work")) {
        for t in text
            .lines()
            .map(|l| l.trim().trim_start_matches("use ").trim())
        {
            if t.is_empty() || t.starts_with("//") || t == "(" || t == ")" || t.starts_with("go ") {
                continue;
            }
            let dir = t
                .trim_matches('"')
                .trim_start_matches("./")
                .trim_end_matches('/');
            if let Ok(mtxt) = std::fs::read_to_string(canon_root.join(dir).join("go.mod"))
                && let Some(mp) = parse_mod_line(&mtxt)
                && !mods.iter().any(|(_, m)| m == &mp)
            {
                mods.push((dir.into(), mp));
            }
        }
    }
    mods.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    mods
}

fn resolve_go_import_dir(
    import_path: &str,
    mods: &[(String, String)],
    pkg_dirs: &HashSet<String>,
) -> Option<String> {
    for (mod_dir, mod_path) in mods {
        if import_path == mod_path && pkg_dirs.contains(mod_dir) {
            return Some(mod_dir.clone());
        }
        if let Some(sub) = import_path
            .strip_prefix(mod_path)
            .and_then(|s| s.strip_prefix('/'))
        {
            let td = if mod_dir.is_empty() {
                sub.into()
            } else {
                format!("{mod_dir}/{sub}")
            };
            if pkg_dirs.contains(&td) {
                return Some(td);
            }
        }
    }
    None
}

pub fn index_go_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| index_go_worktree_inner(root, worktree_id))
}

fn go_parsed_file_cache() -> &'static SemanticParsedFileCache<ParsedGoFile> {
    static CACHE: OnceLock<SemanticParsedFileCache<ParsedGoFile>> = OnceLock::new();
    CACHE.get_or_init(SemanticParsedFileCache::default)
}

fn index_go_worktree_inner(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    let (canon_root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(
        root,
        GO_SEMANTIC_ANALYZER_VERSION,
        StampLookupMode::FullIndex,
        is_go_source,
        is_go_config,
    );
    let parsed_files = load_or_parse_sources(
        go_parsed_file_cache(),
        &canon_root,
        &walked,
        is_go_source,
        parse_go_file,
    );
    if parsed_files.is_empty() {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: "go".into(),
            config_hash,
            tree_stamp,
            edges: vec![],
            exports: vec![],
        });
    }
    let mods = parse_go_modules(&canon_root, &walked);

    let (mut pkg_dirs, mut pkg_dir_name, mut pkg_rep_file) =
        (HashSet::new(), HashMap::new(), HashMap::new());
    type FieldMap = HashMap<String, (String, String)>;
    let mut pkg_top_decls: HashMap<(String, String), &GoDecl> = HashMap::new();
    let mut pkg_methods: HashMap<(String, String, String), &GoDecl> = HashMap::new();
    let mut pkg_struct_fields: HashMap<(String, String), FieldMap> = HashMap::new();
    let mut type_method_sets: HashMap<(String, String), HashMap<String, &GoDecl>> = HashMap::new();
    let (mut all_interfaces, mut type_defs, mut exports) = (Vec::new(), HashMap::new(), Vec::new());

    for pf in &parsed_files {
        pkg_dirs.insert(pf.pkg_dir.clone());
        if !pf.is_test {
            pkg_rep_file
                .entry(pf.pkg_dir.clone())
                .or_insert_with(|| pf.rel.clone());
            if !pf.pkg_name.is_empty() && !pf.pkg_name.ends_with("_test") {
                pkg_dir_name
                    .entry(pf.pkg_dir.clone())
                    .or_insert_with(|| pf.pkg_name.clone());
            }
        }
        for d in &pf.decls {
            if !pf.is_test {
                exports.push(make_export_sig(
                    &d.file,
                    &d.symbol,
                    &d.kind,
                    d.signature.clone(),
                    d.line,
                ));
            }
            if let Some(ref recv) = d.receiver {
                pkg_methods
                    .entry((pf.pkg_dir.clone(), recv.clone(), d.bare_name.clone()))
                    .or_insert(d);
                type_method_sets
                    .entry((pf.pkg_dir.clone(), recv.clone()))
                    .or_default()
                    .insert(d.bare_name.clone(), d);
            } else {
                let key = (pf.pkg_dir.clone(), d.bare_name.clone());
                if !pf.is_test || !pkg_top_decls.contains_key(&key) {
                    pkg_top_decls.entry(key.clone()).or_insert(d);
                }
                if matches!(d.kind.as_str(), "struct" | "interface" | "type") {
                    type_defs
                        .entry(key)
                        .or_insert_with(|| (d.file.clone(), d.line));
                }
            }
        }
        for (sname, fields) in &pf.struct_fields {
            pkg_struct_fields
                .entry((pf.pkg_dir.clone(), sname.clone()))
                .or_default()
                .extend(fields.clone());
        }
        for (iname, (line, methods)) in &pf.interfaces {
            all_interfaces.push((
                pf.pkg_dir.clone(),
                pf.rel.clone(),
                iname.clone(),
                *line,
                methods.clone(),
            ));
        }
    }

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
    let iface_by_key: HashMap<(&str, &str), usize> = all_interfaces
        .iter()
        .enumerate()
        .map(|(i, (d, _, n, _, _))| ((d.as_str(), n.as_str()), i))
        .collect();

    // 1. Interface structural satisfaction via inverted method -> type BitSet
    let type_vec: Vec<_> = type_method_sets.iter().collect();
    let num_words = type_vec.len().div_ceil(64);
    let mut method_to_type_bits: HashMap<&str, Vec<u64>> = HashMap::new();
    for (tid, (_, m_map)) in type_vec.iter().enumerate() {
        let (word, bit) = (tid >> 6, 1u64 << (tid & 63));
        for mname in m_map.keys() {
            method_to_type_bits
                .entry(mname.as_str())
                .or_insert_with(|| vec![0u64; num_words])[word] |= bit;
        }
    }
    let mut cand_bits = vec![0u64; num_words];
    for (iface_dir, iface_file, iface_name, iface_line, iface_methods) in &all_interfaces {
        if iface_methods.is_empty() || num_words == 0 {
            continue;
        }
        let mut iter = iface_methods.iter();
        let Some(first_bits) = iter
            .next()
            .and_then(|m| method_to_type_bits.get(m.as_str()))
        else {
            continue;
        };
        cand_bits.copy_from_slice(first_bits);
        if !iter.all(|m| {
            method_to_type_bits.get(m.as_str()).is_some_and(|mb| {
                let mut nz = false;
                for (dst, &src) in cand_bits.iter_mut().zip(mb) {
                    *dst &= src;
                    nz |= *dst != 0;
                }
                nz
            })
        }) {
            continue;
        }
        let mut impl_count = 0usize;
        'words: for (w_idx, &mut_word) in cand_bits.iter().enumerate() {
            let mut w = mut_word;
            while w != 0 {
                let tid = (w_idx << 6) + w.trailing_zeros() as usize;
                w &= w - 1;
                let ((t_dir, t_name), m_map) = type_vec[tid];
                if t_dir == iface_dir && t_name == iface_name {
                    continue;
                }
                impl_count += 1;
                if impl_count > MAX_DYNAMIC_IMPLS_PER_IFACE {
                    break 'words;
                }
                if let Some((t_file, t_line)) = type_defs.get(&(t_dir.clone(), t_name.clone())) {
                    push_edge(
                        t_file,
                        t_name,
                        *t_line,
                        iface_file,
                        iface_name,
                        *iface_line,
                        EdgeKind::ImplementsTrait,
                        EdgeSource::DynamicCandidate,
                        format!("go_iface_impl:{t_name}->{iface_name}"),
                    );
                }
                for m in iface_methods {
                    if let Some(md) = m_map.get(m) {
                        push_edge(
                            &md.file,
                            &md.symbol,
                            md.line,
                            iface_file,
                            &format!("{iface_name}::{m}"),
                            *iface_line,
                            EdgeKind::ImplementsTrait,
                            EdgeSource::DynamicCandidate,
                            format!("go_iface_method:{}->{iface_name}::{m}", md.symbol),
                        );
                    }
                }
            }
        }
    }

    // 2. Per-file imports and calls
    for pf in &parsed_files {
        let (mut import_map, mut dot_imports) = (HashMap::new(), Vec::new());
        for imp in &pf.imports {
            let Some(target_dir) = resolve_go_import_dir(&imp.path, &mods, &pkg_dirs) else {
                continue;
            };
            if let Some(rep) = pkg_rep_file.get(&target_dir) {
                push_edge(
                    &pf.rel,
                    "<module>",
                    imp.line,
                    rep,
                    "*",
                    1,
                    EdgeKind::Imports,
                    EdgeSource::SyntaxInferred,
                    format!("go_import:{}", imp.path),
                );
            }
            match imp.alias.as_deref() {
                Some("_") => {}
                Some(".") => dot_imports.push(target_dir),
                Some(a) => {
                    import_map.insert(a.to_string(), target_dir);
                }
                None => {
                    let alias = pkg_dir_name
                        .get(&target_dir)
                        .cloned()
                        .unwrap_or_else(|| imp.path.rsplit('/').next().unwrap_or(&imp.path).into());
                    import_map.insert(alias, target_dir);
                }
            }
        }
        let resolve_var_type = |call: &GoCallSite| -> Option<(String, String)> {
            if let Some((pkg_a, ty_name)) = &call.resolved_first_type {
                let td = if pkg_a.is_empty() {
                    pf.pkg_dir.clone()
                } else {
                    import_map.get(pkg_a).cloned()?
                };
                return Some((td, ty_name.clone()));
            }
            let (pkg_a, fn_name) = call.resolved_first_ctor.as_ref()?;
            let fn_dir = if pkg_a.is_empty() {
                pf.pkg_dir.clone()
            } else {
                import_map.get(pkg_a).cloned()?
            };
            let (ret_pkg, ret_ty) = pkg_top_decls
                .get(&(fn_dir.clone(), fn_name.clone()))?
                .return_type
                .as_ref()?;
            let ret_dir = if ret_pkg.is_empty() {
                fn_dir
            } else {
                import_map.get(ret_pkg).cloned().unwrap_or(fn_dir)
            };
            Some((ret_dir, ret_ty.clone()))
        };
        for call in &pf.calls {
            match call.segments.as_slice() {
                [bare] => {
                    let target = pkg_top_decls
                        .get(&(pf.pkg_dir.clone(), bare.clone()))
                        .copied()
                        .or_else(|| {
                            dot_imports.iter().find_map(|d| {
                                pkg_top_decls.get(&(d.clone(), bare.clone())).copied()
                            })
                        });
                    if let Some(td) = target
                        && !(td.file == pf.rel && td.symbol == call.from_symbol)
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &td.file,
                            &td.symbol,
                            td.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("go_call:{bare}"),
                        );
                    }
                }
                [lhs, rhs] => {
                    if let Some(td) = import_map
                        .get(lhs)
                        .and_then(|d| pkg_top_decls.get(&(d.clone(), rhs.clone())))
                    {
                        push_edge(
                            &pf.rel,
                            &call.from_symbol,
                            call.line,
                            &td.file,
                            &td.symbol,
                            td.line,
                            EdgeKind::Calls,
                            EdgeSource::SyntaxInferred,
                            format!("go_pkg_call:{lhs}.{rhs}"),
                        );
                    } else if let Some((ty_dir, ty_name)) = resolve_var_type(call) {
                        if let Some(md) =
                            pkg_methods.get(&(ty_dir.clone(), ty_name.clone(), rhs.clone()))
                        {
                            if !(md.file == pf.rel && md.symbol == call.from_symbol) {
                                push_edge(
                                    &pf.rel,
                                    &call.from_symbol,
                                    call.line,
                                    &md.file,
                                    &md.symbol,
                                    md.line,
                                    EdgeKind::Calls,
                                    EdgeSource::SyntaxInferred,
                                    format!("go_method_call:{ty_name}.{rhs}"),
                                );
                            }
                        } else if let Some(&i_idx) =
                            iface_by_key.get(&(ty_dir.as_str(), ty_name.as_str()))
                        {
                            let (_, ifile, iname, iline, imethods) = &all_interfaces[i_idx];
                            if imethods.contains(rhs) {
                                push_edge(
                                    &pf.rel,
                                    &call.from_symbol,
                                    call.line,
                                    ifile,
                                    &format!("{iname}::{rhs}"),
                                    *iline,
                                    EdgeKind::Calls,
                                    EdgeSource::SyntaxInferred,
                                    format!("go_iface_call:{iname}.{rhs}"),
                                );
                            }
                        }
                    }
                }
                [_recv, field, method] => {
                    if let Some((ty_dir, ty_name)) = resolve_var_type(call)
                        && let Some((f_pkg, f_ty)) = pkg_struct_fields
                            .get(&(ty_dir.clone(), ty_name))
                            .and_then(|fs| fs.get(field))
                    {
                        let f_dir = if f_pkg.is_empty() {
                            ty_dir
                        } else {
                            import_map.get(f_pkg).cloned().unwrap_or(ty_dir)
                        };
                        if let Some(md) =
                            pkg_methods.get(&(f_dir.clone(), f_ty.clone(), method.clone()))
                        {
                            push_edge(
                                &pf.rel,
                                &call.from_symbol,
                                call.line,
                                &md.file,
                                &md.symbol,
                                md.line,
                                EdgeKind::Calls,
                                EdgeSource::SyntaxInferred,
                                format!("go_field_method:{f_ty}.{method}"),
                            );
                        } else if let Some(&i_idx) =
                            iface_by_key.get(&(f_dir.as_str(), f_ty.as_str()))
                        {
                            let (_, ifile, iname, iline, imethods) = &all_interfaces[i_idx];
                            if imethods.contains(method) {
                                push_edge(
                                    &pf.rel,
                                    &call.from_symbol,
                                    call.line,
                                    ifile,
                                    &format!("{iname}::{method}"),
                                    *iline,
                                    EdgeKind::Calls,
                                    EdgeSource::SyntaxInferred,
                                    format!("go_field_iface_call:{iname}.{method}"),
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(),
        lang: "go".into(),
        config_hash,
        tree_stamp,
        edges: dedup_edges(edges),
        exports: dedup_exports(exports),
    })
}
