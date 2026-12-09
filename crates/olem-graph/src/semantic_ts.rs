use anyhow::Result;
use olem_proto::{
    DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge,
    SemanticIndexSnapshot,
};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::scip_wire::{decode_scip_index, extract_edges_from_scip};
use crate::search::{cached_file_blake3, collect_walk_files_cached, load_cached_search_text};

#[derive(Debug, Clone, Default)]
pub struct TsConfigResolved {
    pub base_url: Option<String>,
    pub paths: BTreeMap<String, Vec<String>>,
    pub source_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct TsExportDef {
    file: String,
    exported_name: String,
    local_name: String,
    kind: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
enum TsReExport {
    Named {
        exported_name: String,
        imported_name: String,
        specifier: String,
        line: usize,
    },
    Star {
        specifier: String,
        line: usize,
    },
}

#[derive(Debug, Clone)]
struct TsImportBinding {
    local_name: String,
    imported_name: String, // "default", "*", or named export
    specifier: String,
    line: usize,
}

/// Strips JSONC `//` comments, `/* ... */` block comments, and trailing commas outside strings.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(b);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings
    let s = String::from_utf8_lossy(&no_comments);
    let sb = s.as_bytes();
    let mut out = Vec::with_capacity(sb.len());
    let mut j = 0;
    in_str = false;
    escaped = false;
    while j < sb.len() {
        let b = sb[j];
        if in_str {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < sb.len() && sb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < sb.len() && (sb[k] == b'}' || sb[k] == b']') {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn load_tsconfig_resolved(root: &Path) -> TsConfigResolved {
    fn load_one(
        root: &Path,
        cfg_path: &Path,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
    ) -> TsConfigResolved {
        if depth > 8 || !cfg_path.is_file() {
            return TsConfigResolved::default();
        }
        let canon = fs::canonicalize(cfg_path).unwrap_or_else(|_| cfg_path.to_path_buf());
        if !visited.insert(canon.clone()) {
            return TsConfigResolved::default();
        }
        let Ok(raw) = fs::read_to_string(&canon) else {
            return TsConfigResolved::default();
        };
        let cleaned = strip_jsonc(&raw);
        let Ok(val) = serde_json::from_str::<Value>(&cleaned) else {
            return TsConfigResolved::default();
        };

        let mut merged = if let Some(ext) = val.get("extends").and_then(Value::as_str) {
            let base_dir = canon.parent().unwrap_or(root);
            let mut cand = base_dir.join(ext);
            if !cand.is_file() && !ext.ends_with(".json") {
                cand = base_dir.join(format!("{ext}.json"));
            }
            load_one(root, &cand, depth + 1, visited)
        } else {
            TsConfigResolved::default()
        };

        if let Ok(rel) = canon.strip_prefix(root) {
            merged
                .source_files
                .push(rel.to_string_lossy().replace('\\', "/"));
        }

        if let Some(opts) = val.get("compilerOptions").and_then(Value::as_object) {
            if let Some(base_url) = opts.get("baseUrl").and_then(Value::as_str) {
                merged.base_url = Some(base_url.to_string());
            }
            if let Some(paths_obj) = opts.get("paths").and_then(Value::as_object) {
                for (pat, targets) in paths_obj {
                    if let Some(arr) = targets.as_array() {
                        let list: Vec<String> = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect();
                        if !list.is_empty() {
                            merged.paths.insert(pat.clone(), list);
                        }
                    }
                }
            }
        }
        merged
    }

    let mut visited = HashSet::new();
    load_one(root, &root.join("tsconfig.json"), 0, &mut visited)
}

fn is_ts_source_file(rel: &str) -> bool {
    rel.ends_with(".ts")
        || rel.ends_with(".tsx")
        || rel.ends_with(".mts")
        || rel.ends_with(".cts")
        || rel.ends_with(".js")
        || rel.ends_with(".jsx")
        || rel.ends_with(".mjs")
        || rel.ends_with(".cjs")
}

/// Bump whenever TypeScript/NodeNext resolution rules change so stale SQLite snapshots invalidate.
pub const TS_SEMANTIC_ANALYZER_VERSION: &str = "ts-sem-v3";

/// Computes `(config_hash, tree_stamp)` for TypeScript/TSX sources and tsconfig/package.json.
pub fn compute_ts_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| compute_ts_stamps_inner(root))
}

fn compute_ts_stamps_inner(root: &Path) -> (String, String) {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let tsconfig = load_tsconfig_resolved(&canon_root);
    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(b"analyzer:");
    cfg_hasher.update(TS_SEMANTIC_ANALYZER_VERSION.as_bytes());
    cfg_hasher.update(b"\n");
    let mut tree_hasher = blake3::Hasher::new();

    let mut cfg_paths: Vec<String> = tsconfig.source_files;
    if canon_root.join("package.json").is_file() {
        cfg_paths.push("package.json".to_string());
    }
    cfg_paths.sort();
    cfg_paths.dedup();
    for rel in cfg_paths {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"\0");
        if let Some(hash) = cached_file_blake3(&canon_root.join(&rel)) {
            cfg_hasher.update(&hash);
        }
        cfg_hasher.update(b"\n");
    }

    let scip_candidate = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if let Some(hash) = cached_file_blake3(&scip_candidate) {
        cfg_hasher.update(b"scip:");
        cfg_hasher.update(&hash);
    }

    let walked = collect_walk_files_cached(&canon_root).unwrap_or_default();
    let src_files: Vec<(&str, &Path)> = walked
        .iter()
        .filter(|e| is_ts_source_file(&e.rel_path))
        .map(|e| (e.rel_path.as_str(), e.abs_path.as_path()))
        .collect();
    let ts_hashes: Vec<(&str, Option<[u8; 32]>)> = src_files
        .par_iter()
        .map(|&(rel, path)| (rel, cached_file_blake3(path)))
        .collect();
    for (rel, hash_opt) in ts_hashes {
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(b"\0");
        if let Some(hash) = hash_opt {
            tree_hasher.update(&hash);
        }
        tree_hasher.update(b"\n");
    }

    (
        cfg_hasher.finalize().to_hex().to_string(),
        tree_hasher.finalize().to_hex().to_string(),
    )
}

fn normalize_rel_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            _ => {}
        }
    }
    parts.join("/")
}

fn try_match_ts_file(candidate_rel: &str, known_files: &HashSet<String>) -> Option<String> {
    let norm = normalize_rel_path(Path::new(candidate_rel));
    // TypeScript NodeNext / Node16 extension substitution rules:
    // `.mjs` -> `.mts` / `.d.mts` / `.mjs`, `.cjs` -> `.cts` / `.d.cts` / `.cjs`,
    // `.js` -> `.ts` / `.tsx` / `.d.ts` / `.js` / `.jsx`, `.jsx` -> `.tsx` / `.ts` / `.d.ts` / `.jsx` / `.js`.
    if let Some(stem) = norm.strip_suffix(".mjs") {
        for ext in [".mts", ".d.mts", ".mjs"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }
    if let Some(stem) = norm.strip_suffix(".cjs") {
        for ext in [".cts", ".d.cts", ".cjs"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }
    if let Some(stem) = norm.strip_suffix(".js") {
        for ext in [".ts", ".tsx", ".d.ts", ".js", ".jsx"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }
    if let Some(stem) = norm.strip_suffix(".jsx") {
        for ext in [".tsx", ".ts", ".d.ts", ".jsx", ".js"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }

    if known_files.contains(&norm) {
        return Some(norm);
    }
    for ext in [
        ".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts", ".d.cts", ".js", ".jsx", ".mjs", ".cjs",
    ] {
        let cand = format!("{norm}{ext}");
        if known_files.contains(&cand) {
            return Some(cand);
        }
    }
    for idx in [
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.cts",
        "/index.d.ts",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
    ] {
        let cand = format!("{norm}{idx}");
        if known_files.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_ts_module_specifier(
    from_file: &str,
    specifier: &str,
    tsconfig: &TsConfigResolved,
    known_files: &HashSet<String>,
) -> Option<(String, String)> {
    let spec = specifier.trim();
    if spec.is_empty() {
        return None;
    }

    // 1. Relative imports (`./`, `../`)
    if spec.starts_with("./") || spec.starts_with("../") {
        let base = Path::new(from_file).parent().unwrap_or(Path::new(""));
        let joined = normalize_rel_path(&base.join(spec));
        if let Some(hit) = try_match_ts_file(&joined, known_files) {
            return Some((hit, format!("ts_relative:{spec}")));
        }
        return None;
    }

    let base_prefix = tsconfig
        .base_url
        .as_deref()
        .unwrap_or(".")
        .trim_start_matches("./")
        .trim_end_matches('/');

    // 2. tsconfig.json `paths` aliases (wildcard `*` or exact)
    for (pattern, targets) in &tsconfig.paths {
        if let Some((pat_pre, pat_suf)) = pattern.split_once('*') {
            if spec.starts_with(pat_pre)
                && spec.ends_with(pat_suf)
                && spec.len() >= pat_pre.len() + pat_suf.len()
            {
                let captured = &spec[pat_pre.len()..spec.len() - pat_suf.len()];
                for tgt in targets {
                    let replaced = tgt.replace('*', captured);
                    let candidate = if base_prefix.is_empty() || base_prefix == "." {
                        replaced.clone()
                    } else {
                        format!("{base_prefix}/{replaced}")
                    };
                    if let Some(hit) = try_match_ts_file(&candidate, known_files) {
                        return Some((hit, format!("tsconfig_path:{pattern}->{tgt}")));
                    }
                }
            }
        } else if spec == pattern {
            for tgt in targets {
                let candidate = if base_prefix.is_empty() || base_prefix == "." {
                    tgt.clone()
                } else {
                    format!("{base_prefix}/{tgt}")
                };
                if let Some(hit) = try_match_ts_file(&candidate, known_files) {
                    return Some((hit, format!("tsconfig_path:{pattern}->{tgt}")));
                }
            }
        }
    }

    // 3. `baseUrl` non-relative resolution
    if tsconfig.base_url.is_some() {
        let candidate = if base_prefix.is_empty() || base_prefix == "." {
            spec.to_string()
        } else {
            format!("{base_prefix}/{spec}")
        };
        if let Some(hit) = try_match_ts_file(&candidate, known_files) {
            return Some((hit, format!("tsconfig_baseurl:{spec}")));
        }
    }

    None
}

fn unquote_js_str(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        t[1..t.len().saturating_sub(1)].to_string()
    } else {
        t.to_string()
    }
}

fn normalize_sig(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_header(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let head = slice.split('{').next().unwrap_or(slice);
    normalize_sig(head)
}

#[derive(Debug, Clone)]
struct TsLocalDef {
    name: String,
    start_line: usize,
    end_line: usize,
    class: Option<String>,
}

fn collect_local_defs(
    node: Node<'_>,
    source: &str,
    class: Option<&str>,
    out: &mut Vec<TsLocalDef>,
) {
    let name_of = |n: Node<'_>| -> Option<String> {
        n.child_by_field_name("name")
            .map(|x| source[x.start_byte()..x.end_byte()].trim().to_string())
            .filter(|x| !x.is_empty())
    };
    let span = |n: Node<'_>| (n.start_position().row + 1, n.end_position().row + 1);
    let is_class = matches!(node.kind(), "class_declaration" | "class");
    let own_class = if is_class { name_of(node) } else { None };
    let in_class = if is_class {
        own_class.as_deref()
    } else {
        class
    };
    match node.kind() {
        "function_declaration" => {
            if let Some(name) = name_of(node) {
                let (start_line, end_line) = span(node);
                out.push(TsLocalDef {
                    name,
                    start_line,
                    end_line,
                    class: None,
                });
            }
        }
        "variable_declarator" => {
            let is_fn_val = node
                .child_by_field_name("value")
                .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"));
            if is_fn_val && let Some(name) = name_of(node) {
                let (start_line, end_line) = span(node);
                out.push(TsLocalDef {
                    name,
                    start_line,
                    end_line,
                    class: None,
                });
            }
        }
        "method_definition" => {
            if let Some(name) = name_of(node) {
                let (start_line, end_line) = span(node);
                out.push(TsLocalDef {
                    name,
                    start_line,
                    end_line,
                    class: class.map(str::to_string),
                });
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_local_defs(ch, source, in_class, out);
    }
}

type ParsedTsFile = (
    Vec<TsExportDef>,
    Vec<TsReExport>,
    Vec<TsImportBinding>,
    Vec<(String, usize, String, EdgeKind)>,
    Vec<TsLocalDef>,
);

fn parse_ts_file(rel: &str, grammar: GrammarId, source: &str) -> ParsedTsFile {
    let mut exports = Vec::new();
    let mut reexports = Vec::new();
    let mut imports = Vec::new();
    // (from_symbol, line, referenced_ident, kind)
    let mut usages = Vec::new();
    let mut local_defs = Vec::new();

    let Some(tree) = parse_tree(grammar, source) else {
        return (exports, reexports, imports, usages, local_defs);
    };
    let root = tree.root_node();

    // Pass 1: Top-level imports & exports
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_statement" => {
                let line = child.start_position().row + 1;
                let Some(src_node) = child.child_by_field_name("source") else {
                    continue;
                };
                let spec = unquote_js_str(&source[src_node.start_byte()..src_node.end_byte()]);
                let mut ic = child.walk();
                for part in child.named_children(&mut ic) {
                    if part.kind() == "import_clause" {
                        extract_import_clause(part, source, &spec, line, &mut imports);
                    }
                }
            }
            "export_statement" => {
                let line = child.start_position().row + 1;
                let txt = &source[child.start_byte()..child.end_byte()];
                let is_default = txt.contains("export default");
                if let Some(src_node) = child.child_by_field_name("source") {
                    let spec = unquote_js_str(&source[src_node.start_byte()..src_node.end_byte()]);
                    if txt.contains("export *") {
                        reexports.push(TsReExport::Star {
                            specifier: spec,
                            line,
                        });
                    } else {
                        extract_export_clause_reexports(child, source, &spec, line, &mut reexports);
                    }
                } else if let Some(decl) = child.child_by_field_name("declaration") {
                    extract_exported_decl(rel, decl, source, is_default, &mut exports);
                } else {
                    // `export { foo, bar as baz }` or `export default Foo`
                    let mut ec = child.walk();
                    let mut found_clause = false;
                    for sub in child.named_children(&mut ec) {
                        if sub.kind() == "export_clause" {
                            found_clause = true;
                            let mut sc = sub.walk();
                            for spec_n in sub.named_children(&mut sc) {
                                if spec_n.kind() == "export_specifier" {
                                    let local = spec_n
                                        .child_by_field_name("name")
                                        .map(|n| {
                                            source[n.start_byte()..n.end_byte()].trim().to_string()
                                        })
                                        .unwrap_or_default();
                                    let exported = spec_n
                                        .child_by_field_name("alias")
                                        .map(|n| {
                                            source[n.start_byte()..n.end_byte()].trim().to_string()
                                        })
                                        .unwrap_or_else(|| local.clone());
                                    if !local.is_empty() {
                                        exports.push(TsExportDef {
                                            file: rel.to_string(),
                                            exported_name: exported,
                                            local_name: local.clone(),
                                            kind: "export".to_string(),
                                            line,
                                            signature: normalize_sig(txt),
                                        });
                                    }
                                }
                            }
                        } else if is_default
                            && matches!(
                                sub.kind(),
                                "identifier" | "function_declaration" | "class_declaration"
                            )
                        {
                            let local = if sub.kind() == "identifier" {
                                source[sub.start_byte()..sub.end_byte()].trim().to_string()
                            } else {
                                sub.child_by_field_name("name")
                                    .map(|n| {
                                        source[n.start_byte()..n.end_byte()].trim().to_string()
                                    })
                                    .unwrap_or_else(|| "default".to_string())
                            };
                            exports.push(TsExportDef {
                                file: rel.to_string(),
                                exported_name: "default".to_string(),
                                local_name: local,
                                kind: "default".to_string(),
                                line,
                                signature: first_header(sub, source),
                            });
                        }
                    }
                    let _ = found_clause;
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                // CommonJS `const { a, b: alias } = require("./cost.cjs")` or `const mod = require("./cost.cjs")`
                extract_cjs_require_imports(child, source, &mut imports);
            }
            "expression_statement" => {
                // CommonJS `module.exports.foo = ...` / `exports.foo = ...` / `module.exports = { foo }`
                extract_cjs_exports(rel, child, source, &mut exports);
            }
            _ => {}
        }
    }

    // Pass 2: Walk body for calls, JSX component usage (`<Btn />`), and `implements` / `extends`
    fn walk_usages(
        node: Node<'_>,
        source: &str,
        cur_sym: Option<&str>,
        usages: &mut Vec<(String, usize, String, EdgeKind)>,
    ) {
        let kind = node.kind();
        let next_sym: Option<String> = match kind {
            "function_declaration" | "method_definition" | "class_declaration" => node
                .child_by_field_name("name")
                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string()),
            "variable_declarator" => {
                let is_fn_val = node
                    .child_by_field_name("value")
                    .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"));
                if is_fn_val {
                    node.child_by_field_name("name")
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                } else {
                    None
                }
            }
            _ => None,
        };
        let active_sym = next_sym.as_deref().or(cur_sym);
        let caller = active_sym.unwrap_or("<module>").to_string();
        let line = node.start_position().row + 1;

        match kind {
            "call_expression" => {
                if let Some(f) = node.child_by_field_name("function") {
                    let ftxt = source[f.start_byte()..f.end_byte()].trim();
                    let root_ident = ftxt.split('.').next().unwrap_or(ftxt).trim().to_string();
                    if !root_ident.is_empty() {
                        usages.push((caller.clone(), line, ftxt.to_string(), EdgeKind::Calls));
                        if root_ident != ftxt {
                            usages.push((caller.clone(), line, root_ident, EdgeKind::Calls));
                        }
                    }
                }
            }
            "jsx_opening_element" | "jsx_self_closing_element" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let tag = source[name_n.start_byte()..name_n.end_byte()].trim();
                    if tag.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                        let root_ident = tag.split('.').next().unwrap_or(tag).to_string();
                        usages.push((caller.clone(), line, root_ident, EdgeKind::Calls));
                    }
                }
            }
            "implements_clause" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    let t = source[ch.start_byte()..ch.end_byte()]
                        .split('<')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !t.is_empty() {
                        usages.push((caller.clone(), line, t, EdgeKind::ImplementsTrait));
                    }
                }
            }
            "type_identifier" => {
                let t = source[node.start_byte()..node.end_byte()]
                    .trim()
                    .to_string();
                if !t.is_empty() {
                    usages.push((caller.clone(), line, t, EdgeKind::TypeRef));
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk_usages(ch, source, active_sym, usages);
        }
    }

    walk_usages(root, source, None, &mut usages);
    collect_local_defs(root, source, None, &mut local_defs);

    (exports, reexports, imports, usages, local_defs)
}

fn extract_cjs_require_imports(decl: Node<'_>, source: &str, out: &mut Vec<TsImportBinding>) {
    let line = decl.start_position().row + 1;
    let mut c = decl.walk();
    for ch in decl.named_children(&mut c) {
        if ch.kind() != "variable_declarator" {
            continue;
        }
        let Some(val) = ch.child_by_field_name("value") else {
            continue;
        };
        if val.kind() != "call_expression" {
            continue;
        }
        let is_require = val
            .child_by_field_name("function")
            .is_some_and(|f| source[f.start_byte()..f.end_byte()].trim() == "require");
        if !is_require {
            continue;
        }
        let Some(args) = val.child_by_field_name("arguments") else {
            continue;
        };
        let mut ac = args.walk();
        let spec_opt = args.named_children(&mut ac).next().and_then(|n| {
            matches!(n.kind(), "string" | "template_string")
                .then(|| unquote_js_str(&source[n.start_byte()..n.end_byte()]))
        });
        let Some(spec) = spec_opt else {
            continue;
        };
        let Some(name_n) = ch.child_by_field_name("name") else {
            continue;
        };
        match name_n.kind() {
            "identifier" => {
                let local = source[name_n.start_byte()..name_n.end_byte()]
                    .trim()
                    .to_string();
                if !local.is_empty() {
                    out.push(TsImportBinding {
                        local_name: local,
                        imported_name: "*".to_string(),
                        specifier: spec,
                        line,
                    });
                }
            }
            "object_pattern" => {
                let mut oc = name_n.walk();
                for prop in name_n.named_children(&mut oc) {
                    match prop.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let id = source[prop.start_byte()..prop.end_byte()]
                                .trim()
                                .to_string();
                            if !id.is_empty() {
                                out.push(TsImportBinding {
                                    local_name: id.clone(),
                                    imported_name: id,
                                    specifier: spec.clone(),
                                    line,
                                });
                            }
                        }
                        "pair_pattern" => {
                            let imported = prop
                                .child_by_field_name("key")
                                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                                .unwrap_or_default();
                            let local = prop
                                .child_by_field_name("value")
                                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                                .unwrap_or_else(|| imported.clone());
                            if !imported.is_empty() && !local.is_empty() {
                                out.push(TsImportBinding {
                                    local_name: local,
                                    imported_name: imported,
                                    specifier: spec.clone(),
                                    line,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_cjs_exports(rel: &str, stmt: Node<'_>, source: &str, exports: &mut Vec<TsExportDef>) {
    let mut c = stmt.walk();
    for ch in stmt.named_children(&mut c) {
        if ch.kind() != "assignment_expression" {
            continue;
        }
        let (Some(left), Some(right)) = (
            ch.child_by_field_name("left"),
            ch.child_by_field_name("right"),
        ) else {
            continue;
        };
        let lhs = source[left.start_byte()..left.end_byte()].trim();
        let line = ch.start_position().row + 1;
        if let Some(name) = lhs
            .strip_prefix("module.exports.")
            .or_else(|| lhs.strip_prefix("exports."))
        {
            let clean = name.trim();
            if !clean.is_empty() && !clean.contains('.') {
                exports.push(TsExportDef {
                    file: rel.to_string(),
                    exported_name: clean.to_string(),
                    local_name: clean.to_string(),
                    kind: "cjs_export".to_string(),
                    line,
                    signature: first_header(ch, source),
                });
            }
        } else if lhs == "module.exports" && right.kind() == "object" {
            let mut oc = right.walk();
            for prop in right.named_children(&mut oc) {
                let name = match prop.kind() {
                    "shorthand_property_identifier" => source[prop.start_byte()..prop.end_byte()]
                        .trim()
                        .to_string(),
                    "pair" | "method_definition" => prop
                        .child_by_field_name("key")
                        .or_else(|| prop.child_by_field_name("name"))
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                if !name.is_empty() {
                    exports.push(TsExportDef {
                        file: rel.to_string(),
                        exported_name: name.clone(),
                        local_name: name,
                        kind: "cjs_export".to_string(),
                        line: prop.start_position().row + 1,
                        signature: first_header(prop, source),
                    });
                }
            }
        }
    }
}

fn extract_import_clause(
    clause: Node<'_>,
    source: &str,
    specifier: &str,
    line: usize,
    out: &mut Vec<TsImportBinding>,
) {
    let mut c = clause.walk();
    for ch in clause.named_children(&mut c) {
        match ch.kind() {
            "identifier" => {
                let local = source[ch.start_byte()..ch.end_byte()].trim().to_string();
                out.push(TsImportBinding {
                    local_name: local,
                    imported_name: "default".to_string(),
                    specifier: specifier.to_string(),
                    line,
                });
            }
            "namespace_import" => {
                let mut nc = ch.walk();
                for n in ch.named_children(&mut nc) {
                    if n.kind() == "identifier" {
                        let local = source[n.start_byte()..n.end_byte()].trim().to_string();
                        out.push(TsImportBinding {
                            local_name: local,
                            imported_name: "*".to_string(),
                            specifier: specifier.to_string(),
                            line,
                        });
                    }
                }
            }
            "named_imports" => {
                let mut nc = ch.walk();
                for spec in ch.named_children(&mut nc) {
                    if spec.kind() == "import_specifier" {
                        let imported = spec
                            .child_by_field_name("name")
                            .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                            .unwrap_or_default();
                        let local = spec
                            .child_by_field_name("alias")
                            .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                            .unwrap_or_else(|| imported.clone());
                        if !imported.is_empty() {
                            out.push(TsImportBinding {
                                local_name: local,
                                imported_name: imported,
                                specifier: specifier.to_string(),
                                line,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_export_clause_reexports(
    export_node: Node<'_>,
    source: &str,
    specifier: &str,
    line: usize,
    out: &mut Vec<TsReExport>,
) {
    let mut c = export_node.walk();
    for ch in export_node.named_children(&mut c) {
        if ch.kind() == "export_clause" {
            let mut sc = ch.walk();
            for spec in ch.named_children(&mut sc) {
                if spec.kind() == "export_specifier" {
                    let imported = spec
                        .child_by_field_name("name")
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                        .unwrap_or_default();
                    let exported = spec
                        .child_by_field_name("alias")
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                        .unwrap_or_else(|| imported.clone());
                    if !imported.is_empty() {
                        out.push(TsReExport::Named {
                            exported_name: exported,
                            imported_name: imported,
                            specifier: specifier.to_string(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

fn extract_exported_decl(
    rel: &str,
    decl: Node<'_>,
    source: &str,
    is_default: bool,
    exports: &mut Vec<TsExportDef>,
) {
    let line = decl.start_position().row + 1;
    let sig = first_header(decl, source);
    match decl.kind() {
        "function_declaration"
        | "class_declaration"
        | "interface_declaration"
        | "type_alias_declaration"
        | "enum_declaration" => {
            let local = decl
                .child_by_field_name("name")
                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                .unwrap_or_else(|| "default".to_string());
            let exported_name = if is_default {
                "default".to_string()
            } else {
                local.clone()
            };
            exports.push(TsExportDef {
                file: rel.to_string(),
                exported_name,
                local_name: local,
                kind: decl.kind().trim_end_matches("_declaration").to_string(),
                line,
                signature: sig,
            });
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut c = decl.walk();
            for ch in decl.named_children(&mut c) {
                if ch.kind() == "variable_declarator"
                    && let Some(n) = ch.child_by_field_name("name")
                {
                    let name = source[n.start_byte()..n.end_byte()].trim().to_string();
                    exports.push(TsExportDef {
                        file: rel.to_string(),
                        exported_name: if is_default {
                            "default".to_string()
                        } else {
                            name.clone()
                        },
                        local_name: name,
                        kind: "const".to_string(),
                        line: ch.start_position().row + 1,
                        signature: first_header(ch, source),
                    });
                }
            }
        }
        _ => {}
    }
}

fn try_run_ts_semantic_tool(root: &Path) -> Option<Vec<SemanticEdge>> {
    if std::env::var("OLEM_DISABLE_TSC").ok().as_deref() == Some("1") {
        return None;
    }
    // Optional explicit semantic CLI override (emitting SCIP or JSON edges)
    if let Ok(bin) = std::env::var("OLEM_TSC_BIN")
        && !bin.trim().is_empty()
    {
        let ver_args = vec!["--version".to_string()];
        let check = olem_proto::run_command_bounded_sync(
            &bin,
            &ver_args,
            root,
            &[],
            std::time::Duration::from_secs(5),
            16 * 1024,
        )
        .ok()?;
        if check.success {
            let tmp = tempfile::tempdir().ok()?;
            let out_scip = tmp.path().join("ts_index.scip");
            let idx_args = vec![
                "index".to_string(),
                "--output".to_string(),
                out_scip.to_string_lossy().into_owned(),
            ];
            let run = olem_proto::run_command_bounded_sync(
                &bin,
                &idx_args,
                root,
                &[],
                std::time::Duration::from_secs(30),
                256 * 1024,
            )
            .ok()?;
            if run.success
                && out_scip.is_file()
                && let Ok(bytes) = fs::read(&out_scip)
            {
                let idx = decode_scip_index(&bytes);
                if let Some(edges) = extract_edges_from_scip(
                    root,
                    &idx,
                    "typescript",
                    EdgeSource::TypeScriptCompiler,
                ) && !edges.is_empty()
                {
                    return Some(edges);
                }
            }
        }
    }
    None
}

const TS_FILE_SEMANTIC_CACHE_CAP: usize = 131_072;
const MAX_TS_FILE_CACHE_BYTES: usize = 128 * 1024 * 1024;

struct CachedTsFileExtracted {
    blake3_hash: [u8; 32],
    grammar: GrammarId,
    exports: Vec<TsExportDef>,
    reexports: Vec<TsReExport>,
    imports: Vec<TsImportBinding>,
    usages: Vec<(String, usize, String, EdgeKind)>,
    local_defs: Vec<TsLocalDef>,
    approx_bytes: usize,
    access_tick: std::sync::atomic::AtomicU64,
}

type TsFileSemanticCacheMap = HashMap<(PathBuf, String), Arc<CachedTsFileExtracted>>;

fn ts_file_semantic_cache() -> &'static RwLock<TsFileSemanticCacheMap> {
    static CACHE: OnceLock<RwLock<TsFileSemanticCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn next_ts_sem_tick() -> u64 {
    static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Builds the cross-file TypeScript/TSX semantic index for a worktree, sharing the exact
/// `SemanticIndexSnapshot` and `SemanticEdge` schema as Rust.
pub fn index_typescript_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| {
        index_typescript_worktree_inner(root, worktree_id)
    })
}

/// Resolves same-file `this.method()` and plain local-function calls to a unique definition.
fn resolve_local_call(
    defs: &[TsLocalDef],
    line: usize,
    ident: &str,
) -> Option<(String, usize, String)> {
    let contains = |d: &TsLocalDef| d.start_line <= line && line <= d.end_line;
    if let Some(m) = ident.strip_prefix("this.") {
        if m.is_empty() || m.contains('.') {
            return None;
        }
        let cls = defs
            .iter()
            .filter(|d| d.class.is_some() && contains(d))
            .min_by_key(|d| d.end_line - d.start_line)?
            .class
            .as_deref()?;
        let mut cands = defs
            .iter()
            .filter(|d| d.name == m && d.class.as_deref() == Some(cls));
        let def = cands.next()?;
        if cands.next().is_some() || contains(def) {
            return None;
        }
        return Some((
            m.to_string(),
            def.start_line,
            format!("ts_this_call:{cls}.{m}"),
        ));
    }
    if ident.contains('.') {
        return None;
    }
    let mut cands = defs.iter().filter(|d| d.name == ident && d.class.is_none());
    let def = cands.next()?;
    if cands.next().is_some() || contains(def) {
        return None;
    }
    Some((
        ident.to_string(),
        def.start_line,
        format!("ts_local_call:{ident}"),
    ))
}

fn index_typescript_worktree_inner(
    root: &Path,
    worktree_id: &str,
) -> Result<SemanticIndexSnapshot> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let tsconfig = load_tsconfig_resolved(&canon_root);
    let (config_hash, tree_stamp) = compute_ts_stamps(&canon_root);

    let walked = collect_walk_files_cached(&canon_root).unwrap_or_default();
    let ts_entries: Vec<&crate::search::WalkedFileEntry> = walked
        .iter()
        .filter(|e| is_ts_source_file(&e.rel_path))
        .collect();

    let extracted_files: Vec<(String, Arc<CachedTsFileExtracted>, bool)> = ts_entries
        .par_iter()
        .filter_map(|e| {
            let file_hash = cached_file_blake3(&e.abs_path)?;
            let cache_key = (canon_root.clone(), e.rel_path.clone());
            if let Ok(guard) = ts_file_semantic_cache().read()
                && let Some(hit) = guard.get(&cache_key)
                && hit.blake3_hash == file_hash
                && hit.grammar == e.grammar
            {
                hit.access_tick
                    .store(next_ts_sem_tick(), std::sync::atomic::Ordering::Relaxed);
                return Some((e.rel_path.clone(), Arc::clone(hit), false));
            }
            let text = load_cached_search_text(&e.abs_path).or_else(|| {
                fs::read(&e.abs_path)
                    .ok()
                    .map(|b| Arc::from(DecodedFile::from_bytes(&b).text))
            })?;
            let (exports, reexports, imports, usages, local_defs) =
                parse_ts_file(&e.rel_path, e.grammar, &text);
            let approx_bytes = 128
                + exports.len() * 128
                + reexports.len() * 96
                + imports.len() * 96
                + usages.len() * 64
                + local_defs.len() * 64;
            let fresh = Arc::new(CachedTsFileExtracted {
                blake3_hash: file_hash,
                grammar: e.grammar,
                exports,
                reexports,
                imports,
                usages,
                local_defs,
                approx_bytes,
                access_tick: std::sync::atomic::AtomicU64::new(next_ts_sem_tick()),
            });
            Some((e.rel_path.clone(), fresh, true))
        })
        .collect();

    if extracted_files.iter().any(|(_, _, is_new)| *is_new)
        && let Ok(mut guard) = ts_file_semantic_cache().write()
    {
        for (rel, arc, is_new) in &extracted_files {
            if *is_new {
                guard.insert((canon_root.clone(), rel.clone()), Arc::clone(arc));
            }
        }
        let total_bytes: usize = guard.values().map(|v| v.approx_bytes).sum();
        if guard.len() > TS_FILE_SEMANTIC_CACHE_CAP || total_bytes > MAX_TS_FILE_CACHE_BYTES {
            let mut ticks: Vec<((PathBuf, String), u64, usize)> = guard
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.access_tick.load(std::sync::atomic::Ordering::Relaxed),
                        v.approx_bytes,
                    )
                })
                .collect();
            ticks.sort_unstable_by_key(|(_, t, _)| *t);
            let target_len = TS_FILE_SEMANTIC_CACHE_CAP * 3 / 4;
            let target_bytes = MAX_TS_FILE_CACHE_BYTES * 3 / 4;
            let mut cur_bytes = total_bytes;
            for (k, _, b) in ticks {
                if guard.len() <= target_len && cur_bytes <= target_bytes {
                    break;
                }
                if guard.remove(&k).is_some() {
                    cur_bytes = cur_bytes.saturating_sub(b);
                }
            }
        }
    }

    let mut known_files: HashSet<String> = HashSet::with_capacity(extracted_files.len());
    let mut exports_by_file: HashMap<String, Vec<TsExportDef>> = HashMap::new();
    let mut reexports_by_file: HashMap<String, Vec<TsReExport>> = HashMap::new();
    let mut imports_by_file: HashMap<String, Vec<TsImportBinding>> = HashMap::new();
    let mut usages_by_file: HashMap<String, Vec<(String, usize, String, EdgeKind)>> =
        HashMap::new();
    let mut local_defs_by_file: HashMap<String, Vec<TsLocalDef>> = HashMap::new();

    for (rel, extracted, _) in &extracted_files {
        known_files.insert(rel.clone());
        exports_by_file.insert(rel.clone(), extracted.exports.clone());
        reexports_by_file.insert(rel.clone(), extracted.reexports.clone());
        imports_by_file.insert(rel.clone(), extracted.imports.clone());
        usages_by_file.insert(rel.clone(), extracted.usages.clone());
        local_defs_by_file.insert(rel.clone(), extracted.local_defs.clone());
    }

    let exports: Vec<ExportedSymbolSig> = exports_by_file
        .values()
        .flatten()
        .map(|d| ExportedSymbolSig {
            file: d.file.clone(),
            symbol: if d.exported_name == "default" {
                d.local_name.clone()
            } else {
                d.exported_name.clone()
            },
            kind: d.kind.clone(),
            signature: d.signature.clone(),
            sig_hash: blake3::hash(d.signature.as_bytes()).to_hex().to_string(),
            line: d.line,
        })
        .collect();

    // Tier 1: Existing SCIP index
    let scip_path = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if scip_path.is_file()
        && let Ok(bytes) = fs::read(&scip_path)
    {
        let idx = decode_scip_index(&bytes);
        if let Some(edges) =
            extract_edges_from_scip(&canon_root, &idx, "typescript", EdgeSource::Scip)
            && !edges.is_empty()
        {
            return Ok(SemanticIndexSnapshot {
                worktree_id: worktree_id.to_string(),
                lang: "typescript".to_string(),
                config_hash,
                tree_stamp,
                edges,
                exports,
            });
        }
    }

    // Tier 2: Runnable TypeScript semantic tool
    if let Some(edges) = try_run_ts_semantic_tool(&canon_root) {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.to_string(),
            lang: "typescript".to_string(),
            config_hash,
            tree_stamp,
            edges,
            exports,
        });
    }

    // Tier 3: Deterministic tsconfig + transitive barrel re-export + Tree-sitter TS/TSX resolver
    fn resolve_export_origin(
        file: &str,
        export_name: &str,
        tsconfig: &TsConfigResolved,
        known_files: &HashSet<String>,
        exports_by_file: &HashMap<String, Vec<TsExportDef>>,
        reexports_by_file: &HashMap<String, Vec<TsReExport>>,
        visited: &mut HashSet<(String, String)>,
    ) -> Option<(String, String, usize, String)> {
        if !visited.insert((file.to_string(), export_name.to_string())) {
            return None;
        }
        if let Some(defs) = exports_by_file.get(file)
            && let Some(d) = defs.iter().find(|d| d.exported_name == export_name)
        {
            let sym = if d.exported_name == "default" {
                d.local_name.clone()
            } else {
                d.exported_name.clone()
            };
            return Some((d.file.clone(), sym, d.line, "direct_export".to_string()));
        }
        if let Some(rex_list) = reexports_by_file.get(file) {
            for rex in rex_list {
                match rex {
                    TsReExport::Named {
                        exported_name,
                        imported_name,
                        specifier,
                        ..
                    } if exported_name == export_name => {
                        if let Some((next_file, via)) =
                            resolve_ts_module_specifier(file, specifier, tsconfig, known_files)
                        {
                            if let Some((orig_f, orig_sym, orig_line, chain)) =
                                resolve_export_origin(
                                    &next_file,
                                    imported_name,
                                    tsconfig,
                                    known_files,
                                    exports_by_file,
                                    reexports_by_file,
                                    visited,
                                )
                            {
                                return Some((
                                    orig_f,
                                    orig_sym,
                                    orig_line,
                                    format!("reexport({file}->{via})/{chain}"),
                                ));
                            }
                            return Some((
                                next_file,
                                imported_name.clone(),
                                1,
                                format!("reexport({file}->{via})"),
                            ));
                        }
                    }
                    TsReExport::Star { specifier, .. } => {
                        if let Some((next_file, via)) =
                            resolve_ts_module_specifier(file, specifier, tsconfig, known_files)
                            && let Some((orig_f, orig_sym, orig_line, chain)) =
                                resolve_export_origin(
                                    &next_file,
                                    export_name,
                                    tsconfig,
                                    known_files,
                                    exports_by_file,
                                    reexports_by_file,
                                    visited,
                                )
                        {
                            return Some((
                                orig_f,
                                orig_sym,
                                orig_line,
                                format!("reexport_star({file}->{via})/{chain}"),
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    }

    let mut edges = Vec::new();
    let mut seen = HashSet::new();
    let mut push_edge = |edge: SemanticEdge| {
        let key = (
            edge.from_file.clone(),
            edge.from_symbol.clone(),
            edge.from_line,
            edge.to_file.clone(),
            edge.to_symbol.clone(),
            edge.kind.as_str().to_string(),
        );
        if seen.insert(key) {
            edges.push(edge);
        }
    };

    for (rel, _, _) in &extracted_files {
        let imps = imports_by_file.get(rel).map(Vec::as_slice).unwrap_or(&[]);
        // local_name -> (target_file, target_symbol, target_line, resolution_detail)
        let mut resolved_bindings: HashMap<String, (String, String, usize, String)> =
            HashMap::new();
        // namespace_name -> target_module_file
        let mut namespace_bindings: HashMap<String, (String, String)> = HashMap::new();

        for imp in imps {
            let Some((mod_file, mod_via)) =
                resolve_ts_module_specifier(rel, &imp.specifier, &tsconfig, &known_files)
            else {
                continue;
            };

            if imp.imported_name == "*" {
                namespace_bindings
                    .insert(imp.local_name.clone(), (mod_file.clone(), mod_via.clone()));
                push_edge(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: "<module>".to_string(),
                    from_line: imp.line,
                    to_file: mod_file,
                    to_symbol: "*".to_string(),
                    to_line: 1,
                    kind: EdgeKind::Imports,
                    source: EdgeSource::SyntaxInferred,
                    detail: mod_via,
                });
                continue;
            }

            let mut visited = HashSet::new();
            let (to_file, to_sym, to_line, chain) = resolve_export_origin(
                &mod_file,
                &imp.imported_name,
                &tsconfig,
                &known_files,
                &exports_by_file,
                &reexports_by_file,
                &mut visited,
            )
            .unwrap_or_else(|| {
                let sym = if imp.imported_name == "default" {
                    imp.local_name.clone()
                } else {
                    imp.imported_name.clone()
                };
                (mod_file.clone(), sym, 1, "module_fallback".to_string())
            });

            let detail = format!("{mod_via}|{chain}");
            resolved_bindings.insert(
                imp.local_name.clone(),
                (to_file.clone(), to_sym.clone(), to_line, detail.clone()),
            );
            push_edge(SemanticEdge {
                from_file: rel.clone(),
                from_symbol: "<module>".to_string(),
                from_line: imp.line,
                to_file,
                to_symbol: to_sym,
                to_line,
                kind: EdgeKind::Imports,
                source: EdgeSource::SyntaxInferred,
                detail,
            });
        }

        // Emit explicit ReExports edges for barrel files
        if let Some(rex_list) = reexports_by_file.get(rel) {
            for rex in rex_list {
                match rex {
                    TsReExport::Named {
                        exported_name,
                        imported_name,
                        specifier,
                        line,
                    } => {
                        if let Some((mod_file, mod_via)) =
                            resolve_ts_module_specifier(rel, specifier, &tsconfig, &known_files)
                        {
                            push_edge(SemanticEdge {
                                from_file: rel.clone(),
                                from_symbol: exported_name.clone(),
                                from_line: *line,
                                to_file: mod_file,
                                to_symbol: imported_name.clone(),
                                to_line: 1,
                                kind: EdgeKind::ReExports,
                                source: EdgeSource::SyntaxInferred,
                                detail: mod_via,
                            });
                        }
                    }
                    TsReExport::Star { specifier, line } => {
                        if let Some((mod_file, mod_via)) =
                            resolve_ts_module_specifier(rel, specifier, &tsconfig, &known_files)
                        {
                            push_edge(SemanticEdge {
                                from_file: rel.clone(),
                                from_symbol: "*".to_string(),
                                from_line: *line,
                                to_file: mod_file,
                                to_symbol: "*".to_string(),
                                to_line: 1,
                                kind: EdgeKind::ReExports,
                                source: EdgeSource::SyntaxInferred,
                                detail: mod_via,
                            });
                        }
                    }
                }
            }
        }

        // Resolve call / JSX / implements / type references against file's resolved imports
        if let Some(usages) = usages_by_file.get(rel) {
            for (from_sym, line, ident, kind) in usages {
                if let Some((ns, member)) = ident.split_once('.')
                    && let Some((ns_file, ns_via)) = namespace_bindings.get(ns)
                {
                    let mut visited = HashSet::new();
                    let (to_file, to_sym, to_line, chain) = resolve_export_origin(
                        ns_file,
                        member,
                        &tsconfig,
                        &known_files,
                        &exports_by_file,
                        &reexports_by_file,
                        &mut visited,
                    )
                    .unwrap_or_else(|| {
                        (
                            ns_file.clone(),
                            member.to_string(),
                            1,
                            "ns_member".to_string(),
                        )
                    });
                    push_edge(SemanticEdge {
                        from_file: rel.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *line,
                        to_file,
                        to_symbol: to_sym,
                        to_line,
                        kind: *kind,
                        source: EdgeSource::SyntaxInferred,
                        detail: format!("{ns_via}|{chain}"),
                    });
                    continue;
                }
                if let Some((to_file, to_sym, to_line, detail)) = resolved_bindings.get(ident) {
                    push_edge(SemanticEdge {
                        from_file: rel.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *line,
                        to_file: to_file.clone(),
                        to_symbol: to_sym.clone(),
                        to_line: *to_line,
                        kind: *kind,
                        source: EdgeSource::SyntaxInferred,
                        detail: detail.clone(),
                    });
                } else if *kind == EdgeKind::Calls
                    && let Some(defs) = local_defs_by_file.get(rel)
                    && let Some((to_sym, to_line, detail)) = resolve_local_call(defs, *line, ident)
                {
                    push_edge(SemanticEdge {
                        from_file: rel.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *line,
                        to_file: rel.clone(),
                        to_symbol: to_sym,
                        to_line,
                        kind: *kind,
                        source: EdgeSource::SyntaxInferred,
                        detail,
                    });
                }
            }
        }
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "typescript".to_string(),
        config_hash,
        tree_stamp,
        edges,
        exports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn identical_tsx_caller_resolves_differently_across_tsconfig_and_barrel_exports() {
        let dir = tempdir().unwrap();
        let wt_a = dir.path().join("wt_a");
        let wt_b = dir.path().join("wt_b");

        let caller_tsx = r#"import { Button } from "@ui/Button";
import { calcTotal } from "./service";

export function CheckoutPage() {
    const total = calcTotal(100);
    return <Button label={String(total)} />;
}
"#;

        // Worktree A: @ui/* -> src/v1/* and service/index.ts -> ./fast
        fs::create_dir_all(wt_a.join("src/v1")).unwrap();
        fs::create_dir_all(wt_a.join("src/service")).unwrap();
        fs::write(
            wt_a.join("tsconfig.json"),
            r#"{
                // JSONC comment in tsconfig
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": { "@ui/*": ["src/v1/*"], },
                }
            }"#,
        )
        .unwrap();
        fs::write(
            wt_a.join("src/v1/Button.tsx"),
            "export function Button(props: { label: string }) { return <button>{props.label}</button>; }\n",
        )
        .unwrap();
        fs::write(
            wt_a.join("src/service/fast.ts"),
            "export function calcTotal(x: number): number { return x * 2; }\n",
        )
        .unwrap();
        fs::write(
            wt_a.join("src/service/index.ts"),
            "export { calcTotal } from \"./fast\";\n",
        )
        .unwrap();
        fs::write(wt_a.join("src/App.tsx"), caller_tsx).unwrap();

        // Worktree B: IDENTICAL App.tsx bytes, but @ui/* -> src/v2/* and service/index.ts -> ./precise
        fs::create_dir_all(wt_b.join("src/v2")).unwrap();
        fs::create_dir_all(wt_b.join("src/service")).unwrap();
        fs::write(
            wt_b.join("tsconfig.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": { "@ui/*": ["src/v2/*"] }
                }
            }"#,
        )
        .unwrap();
        fs::write(
            wt_b.join("src/v2/Button.tsx"),
            "export function Button(props: { label: string }) { return <span>{props.label}</span>; }\n",
        )
        .unwrap();
        fs::write(
            wt_b.join("src/service/precise.ts"),
            "export function calcTotal(x: number): number { return Math.round(x * 1.1); }\n",
        )
        .unwrap();
        fs::write(
            wt_b.join("src/service/index.ts"),
            "export { calcTotal } from \"./precise\";\n",
        )
        .unwrap();
        fs::write(wt_b.join("src/App.tsx"), caller_tsx).unwrap();

        assert_eq!(
            fs::read(wt_a.join("src/App.tsx")).unwrap(),
            fs::read(wt_b.join("src/App.tsx")).unwrap()
        );

        let snap_a = index_typescript_worktree(&wt_a, "wt-a").unwrap();
        let snap_b = index_typescript_worktree(&wt_b, "wt-b").unwrap();

        assert_ne!(snap_a.config_hash, snap_b.config_hash);

        assert!(snap_a.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/v1/Button.tsx"
                && e.to_symbol == "Button"
                && e.kind == EdgeKind::Calls
                && e.source == EdgeSource::SyntaxInferred
        }));
        assert!(snap_a.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/service/fast.ts"
                && e.to_symbol == "calcTotal"
                && e.kind == EdgeKind::Calls
        }));

        assert!(snap_b.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/v2/Button.tsx"
                && e.to_symbol == "Button"
                && e.kind == EdgeKind::Calls
        }));
        assert!(snap_b.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/service/precise.ts"
                && e.to_symbol == "calcTotal"
                && e.kind == EdgeKind::Calls
        }));
    }

    #[tokio::test]
    async fn dual_worktree_identical_caller_coexists_in_sqlite_store() {
        let dir = tempdir().unwrap();
        let wt_a = dir.path().join("wt_a");
        let wt_b = dir.path().join("wt_b");
        let caller =
            "import { fmt } from \"@lib/fmt\";\nexport function run() { return fmt(1); }\n";

        fs::create_dir_all(wt_a.join("src/a")).unwrap();
        fs::write(
            wt_a.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/a/*"]}}}"#,
        )
        .unwrap();
        fs::write(
            wt_a.join("src/a/fmt.ts"),
            "export function fmt(x: number) { return x; }\n",
        )
        .unwrap();
        fs::write(wt_a.join("src/App.tsx"), caller).unwrap();

        fs::create_dir_all(wt_b.join("src/b")).unwrap();
        fs::write(
            wt_b.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/b/*"]}}}"#,
        )
        .unwrap();
        fs::write(
            wt_b.join("src/b/fmt.ts"),
            "export function fmt(x: number) { return x + 1; }\n",
        )
        .unwrap();
        fs::write(wt_b.join("src/App.tsx"), caller).unwrap();

        let snap_a = index_typescript_worktree(&wt_a, "wt-a").unwrap();
        let snap_b = index_typescript_worktree(&wt_b, "wt-b").unwrap();

        let store = olem_store::StoreHandle::open(dir.path().join("olem.db")).unwrap();
        store.save_semantic_index(snap_a.clone()).await.unwrap();
        store.save_semantic_index(snap_b.clone()).await.unwrap();

        let load_a = store
            .load_semantic_index(
                "wt-a",
                "typescript",
                &snap_a.config_hash,
                &snap_a.tree_stamp,
            )
            .await
            .unwrap()
            .expect("wt-a snapshot must persist");
        let load_b = store
            .load_semantic_index(
                "wt-b",
                "typescript",
                &snap_b.config_hash,
                &snap_b.tree_stamp,
            )
            .await
            .unwrap()
            .expect("wt-b snapshot must persist");

        assert!(
            load_a
                .edges
                .iter()
                .any(|e| e.to_file == "src/a/fmt.ts" && e.source == EdgeSource::SyntaxInferred)
        );
        assert!(!load_a.edges.iter().any(|e| e.to_file == "src/b/fmt.ts"));
        assert!(
            load_b
                .edges
                .iter()
                .any(|e| e.to_file == "src/b/fmt.ts" && e.source == EdgeSource::SyntaxInferred)
        );
        assert!(!load_b.edges.iter().any(|e| e.to_file == "src/a/fmt.ts"));
        store.shutdown().await;
    }

    #[test]
    fn ts_nodenext_resolves_cjs_to_cts_and_mjs_to_mts() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("esm")).unwrap();
        fs::create_dir_all(root.join("common")).unwrap();
        fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"module":"NodeNext","moduleResolution":"NodeNext","noEmit":true}}"#,
        )
        .unwrap();
        fs::write(
            root.join("esm/main.mts"),
            "import { p } from \"./cost.mjs\";\nexport function esmTotal() { return p(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("esm/cost.mts"),
            "export function p() { return 2; }\n",
        )
        .unwrap();
        fs::write(
            root.join("common/main.cts"),
            "import { p } from \"./cost.cjs\";\nexport function commonTotal() { return p(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("common/cost.cts"),
            "export function p() { return 3; }\n",
        )
        .unwrap();
        fs::write(
            root.join("common/req.cjs"),
            "const { p } = require(\"./cost.cjs\");\nfunction cjsTotal() { return p(); }\nmodule.exports = { cjsTotal };\n",
        )
        .unwrap();

        let snap = index_typescript_worktree(root, "wt-nodenext").unwrap();
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "esm/main.mts"
                    && e.to_file == "esm/cost.mts"
                    && e.kind == EdgeKind::Imports
            }),
            "expected esm/main.mts -> esm/cost.mts import: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "common/main.cts"
                    && e.to_file == "common/cost.cts"
                    && e.kind == EdgeKind::Imports
            }),
            "expected common/main.cts -> common/cost.cts import: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "common/main.cts"
                    && e.to_file == "common/cost.cts"
                    && e.kind == EdgeKind::Calls
                    && e.to_symbol == "p"
            }),
            "expected common/main.cts -> common/cost.cts call edge: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "common/req.cjs"
                    && e.to_file == "common/cost.cts"
                    && e.kind == EdgeKind::Imports
            }),
            "expected common/req.cjs require('./cost.cjs') -> common/cost.cts import: {:?}",
            snap.edges
        );
    }
    #[test]
    fn same_file_this_and_local_calls_resolve_but_imports_keep_priority() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/svc.ts"),
            "export class Svc {\n  run() {\n    this.helper();\n    format(1);\n    other.helper();\n  }\n  helper() {\n    return 1;\n  }\n}\nclass Other {\n  helper() {\n    return 2;\n  }\n}\nfunction format(x: number) {\n  return x;\n}\nexport const arrow = () => {\n  format(2);\n};\n",
        )
        .unwrap();
        fs::write(
            root.join("src/fmt.ts"),
            "export function format(x: number) {\n  return x;\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/use.ts"),
            "import { format } from \"./fmt\";\nfunction format2() {}\nexport function go() {\n  format(3);\n}\nfunction format() {}\n",
        )
        .unwrap();
        let snap = index_typescript_worktree(root, "wt-ts-local").unwrap();
        let from = |file: &str, sym: &str| -> Vec<&SemanticEdge> {
            snap.edges
                .iter()
                .filter(|e| {
                    e.from_file == file && e.from_symbol == sym && e.kind == EdgeKind::Calls
                })
                .collect()
        };
        let run = from("src/svc.ts", "run");
        assert!(
            run.iter()
                .any(|e| e.to_file == "src/svc.ts" && e.to_symbol == "helper" && e.to_line == 7),
            "{run:?}"
        );
        assert!(
            run.iter()
                .any(|e| e.to_symbol == "format" && e.to_line == 16),
            "{run:?}"
        );
        assert!(
            !snap
                .edges
                .iter()
                .any(|e| e.to_file == "src/svc.ts" && e.to_line == 12),
            "{:?}",
            snap.edges
        );
        let arrow = from("src/svc.ts", "arrow");
        assert!(
            arrow
                .iter()
                .any(|e| e.to_symbol == "format" && e.to_line == 16),
            "{arrow:?}"
        );
        let go = from("src/use.ts", "go");
        assert!(
            go.iter()
                .any(|e| e.to_file == "src/fmt.ts" && e.to_symbol == "format"),
            "{go:?}"
        );
        assert!(!go.iter().any(|e| e.to_file == "src/use.ts"), "{go:?}");
    }
}
